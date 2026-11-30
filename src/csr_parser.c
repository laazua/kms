/*
 * src/csr_parser.c — C3-01 PKCS#10 CSR 解析实现
 *
 * 全部 X.509 / ASN.1 结构由 OpenSSL 解析，本模块只做字段提取、长度校验、可打印性校验与
 * 缓冲零化。所有 X509_REQ / BIO / 扩展对象在成功与错误路径均释放；失败返回统一错误码与可读信息。
 */
#include "csr_parser.h"

#include "mem_guard.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int s_last_buffer_zeroized = -1;

static void set_error(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        snprintf(err, err_cap, "%s", msg);
    }
}

static void set_error_for_rc(char* err, size_t err_cap, int rc)
{
    switch (rc)
    {
    case KMS_CSR_ERR_INVALID:
        set_error(err, err_cap, "CSR 参数非法或含非法字符");
        break;
    case KMS_CSR_ERR_RANGE:
        set_error(err, err_cap, "CSR 长度或字段超出上限");
        break;
    case KMS_CSR_ERR_NOMEM:
        set_error(err, err_cap, "CSR 解析内存/锁定失败");
        break;
    case KMS_CSR_ERR_VERIFY:
        set_error(err, err_cap, "CSR 自签名校验失败");
        break;
    case KMS_CSR_ERR_IO:
        set_error(err, err_cap, "CSR 文件 IO 失败");
        break;
    default:
        set_error(err, err_cap, "PKCS#10 CSR 解析失败");
        break;
    }
}

/* 字段值只接受可打印 ASCII；NUL、控制字节与非 ASCII 字节（含非法 UTF-8）一律拒绝，避免长度歧义。 */
static int string_is_printable(const unsigned char* data, size_t len)
{
    if (data == NULL || len == 0u)
    {
        return 0;
    }
    for (size_t i = 0u; i < len; ++i)
    {
        if (data[i] < 0x20u || data[i] > 0x7eu)
        {
            return 0;
        }
    }
    return 1;
}

static int push_field(KmsCsrView* view, KmsCsrFieldType type, const unsigned char* data, size_t len, int printable)
{
    if (view->field_count >= KMS_CSR_MAX_FIELDS || len == 0u || len > KMS_CSR_MAX_VALUE)
    {
        return KMS_CSR_ERR_RANGE;
    }
    if (printable && string_is_printable(data, len) == 0)
    {
        return KMS_CSR_ERR_INVALID;
    }
    KmsCsrField* field = &view->fields[view->field_count];
    field->type = type;
    field->len = len;
    memcpy(field->value, data, len);
    view->field_count++;
    return KMS_CSR_OK;
}

static int add_subject_entries(KmsCsrView* view, X509_NAME* name, int nid, KmsCsrFieldType type)
{
    int index = -1;
    while ((index = X509_NAME_get_index_by_NID(name, nid, index)) >= 0)
    {
        const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
        if (entry == NULL)
        {
            return KMS_CSR_ERR_PARSE;
        }
        const ASN1_STRING* str = X509_NAME_ENTRY_get_data(entry);
        if (str == NULL)
        {
            return KMS_CSR_ERR_PARSE;
        }
        const unsigned char* data = ASN1_STRING_get0_data(str);
        int len = ASN1_STRING_length(str);
        if (data == NULL || len <= 0)
        {
            return KMS_CSR_ERR_INVALID;
        }
        int rc = push_field(view, type, data, (size_t)len, 1);
        if (rc != KMS_CSR_OK)
        {
            return rc;
        }
    }
    return KMS_CSR_OK;
}

static X509_EXTENSION* find_extension(STACK_OF(X509_EXTENSION) * exts, int nid)
{
    if (exts == NULL)
    {
        return NULL;
    }
    for (int i = 0; i < sk_X509_EXTENSION_num(exts); ++i)
    {
        X509_EXTENSION* ext = sk_X509_EXTENSION_value(exts, i);
        if (ext != NULL && OBJ_obj2nid(X509_EXTENSION_get_object(ext)) == nid)
        {
            return ext;
        }
    }
    return NULL;
}

static int add_san(KmsCsrView* view, STACK_OF(X509_EXTENSION) * exts)
{
    X509_EXTENSION* ext = find_extension(exts, NID_subject_alt_name);
    if (ext == NULL)
    {
        return KMS_CSR_OK;
    }
    GENERAL_NAMES* names = (GENERAL_NAMES*)X509V3_EXT_d2i(ext);
    if (names == NULL)
    {
        return KMS_CSR_ERR_PARSE;
    }
    int rc = KMS_CSR_OK;
    for (int i = 0; i < sk_GENERAL_NAME_num(names) && rc == KMS_CSR_OK; ++i)
    {
        const GENERAL_NAME* name = sk_GENERAL_NAME_value(names, i);
        if (name == NULL)
        {
            rc = KMS_CSR_ERR_PARSE;
            break;
        }
        KmsCsrFieldType type;
        ASN1_STRING* str = NULL;
        int printable = 1;
        switch (name->type)
        {
        case GEN_DNS:
            type = KMS_CSR_FIELD_SAN_DNS;
            str = name->d.dNSName;
            break;
        case GEN_EMAIL:
            type = KMS_CSR_FIELD_SAN_EMAIL;
            str = name->d.rfc822Name;
            break;
        case GEN_URI:
            type = KMS_CSR_FIELD_SAN_URI;
            str = name->d.uniformResourceIdentifier;
            break;
        case GEN_IPADD:
            type = KMS_CSR_FIELD_SAN_IP;
            str = name->d.iPAddress;
            printable = 0;
            break;
        default:
            continue; /* 其余 GeneralName 类型不在本 sprint 策略范围 */
        }
        if (str == NULL)
        {
            rc = KMS_CSR_ERR_PARSE;
            break;
        }
        const unsigned char* data = ASN1_STRING_get0_data(str);
        int len = ASN1_STRING_length(str);
        if (data == NULL || len <= 0)
        {
            rc = KMS_CSR_ERR_INVALID;
            break;
        }
        rc = push_field(view, type, data, (size_t)len, printable);
    }
    GENERAL_NAMES_free(names);
    return rc;
}

static int add_key_usage(KmsCsrView* view, STACK_OF(X509_EXTENSION) * exts)
{
    X509_EXTENSION* ext = find_extension(exts, NID_key_usage);
    if (ext == NULL)
    {
        return KMS_CSR_OK;
    }
    ASN1_BIT_STRING* bits = (ASN1_BIT_STRING*)X509V3_EXT_d2i(ext);
    if (bits == NULL)
    {
        return KMS_CSR_ERR_PARSE;
    }
    unsigned int mask = 0u;
    for (int bit = 0; bit <= 8; ++bit)
    {
        if (ASN1_BIT_STRING_get_bit(bits, bit) != 0)
        {
            mask |= 1u << bit;
        }
    }
    ASN1_BIT_STRING_free(bits);

    unsigned char raw[4];
    raw[0] = (unsigned char)(mask & 0xffu);
    raw[1] = (unsigned char)((mask >> 8) & 0xffu);
    raw[2] = (unsigned char)((mask >> 16) & 0xffu);
    raw[3] = (unsigned char)((mask >> 24) & 0xffu);
    int rc = push_field(view, KMS_CSR_FIELD_KEY_USAGE, raw, sizeof(raw), 0);
    if (rc != KMS_CSR_OK)
    {
        return rc;
    }
    view->key_usage = mask;
    view->has_key_usage = 1;
    return KMS_CSR_OK;
}

static int add_basic_constraints(KmsCsrView* view, STACK_OF(X509_EXTENSION) * exts)
{
    X509_EXTENSION* ext = find_extension(exts, NID_basic_constraints);
    if (ext == NULL)
    {
        return KMS_CSR_OK;
    }
    BASIC_CONSTRAINTS* bc = (BASIC_CONSTRAINTS*)X509V3_EXT_d2i(ext);
    if (bc == NULL)
    {
        return KMS_CSR_ERR_PARSE;
    }
    unsigned char ca = bc->ca != 0 ? 1u : 0u;
    long pathlen = -1L;
    if (bc->pathlen != NULL)
    {
        pathlen = ASN1_INTEGER_get(bc->pathlen);
    }
    BASIC_CONSTRAINTS_free(bc);
    if (pathlen > (long)INT_MAX)
    {
        return KMS_CSR_ERR_RANGE;
    }

    int rc = push_field(view, KMS_CSR_FIELD_BASIC_CA, &ca, 1u, 0);
    if (rc != KMS_CSR_OK)
    {
        return rc;
    }
    view->basic_ca = (int)ca;
    if (pathlen >= 0L)
    {
        char text[16] = {0};
        int n = snprintf(text, sizeof(text), "%ld", pathlen);
        if (n <= 0 || (size_t)n >= sizeof(text))
        {
            return KMS_CSR_ERR_RANGE;
        }
        rc = push_field(view, KMS_CSR_FIELD_BASIC_PATHLEN, (const unsigned char*)text, (size_t)n, 1);
        if (rc != KMS_CSR_OK)
        {
            return rc;
        }
        view->basic_pathlen = (int)pathlen;
    }
    return KMS_CSR_OK;
}

static int parse_into_view(X509_REQ* req, KmsCsrView* view)
{
    X509_NAME* subject = X509_REQ_get_subject_name(req);
    if (subject == NULL)
    {
        return KMS_CSR_ERR_PARSE;
    }
    int rc = add_subject_entries(view, subject, NID_countryName, KMS_CSR_FIELD_SUBJECT_C);
    if (rc == KMS_CSR_OK)
    {
        rc = add_subject_entries(view, subject, NID_organizationName, KMS_CSR_FIELD_SUBJECT_O);
    }
    if (rc == KMS_CSR_OK)
    {
        rc = add_subject_entries(view, subject, NID_organizationalUnitName, KMS_CSR_FIELD_SUBJECT_OU);
    }
    if (rc == KMS_CSR_OK)
    {
        rc = add_subject_entries(view, subject, NID_commonName, KMS_CSR_FIELD_SUBJECT_CN);
    }
    if (rc != KMS_CSR_OK)
    {
        return rc;
    }

    STACK_OF(X509_EXTENSION)* exts = X509_REQ_get_extensions(req);
    if (rc == KMS_CSR_OK)
    {
        rc = add_san(view, exts);
    }
    if (rc == KMS_CSR_OK)
    {
        rc = add_key_usage(view, exts);
    }
    if (rc == KMS_CSR_OK)
    {
        rc = add_basic_constraints(view, exts);
    }
    if (exts != NULL)
    {
        sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    }
    if (rc != KMS_CSR_OK)
    {
        return rc;
    }

    EVP_PKEY* pubkey = X509_REQ_get0_pubkey(req);
    if (pubkey == NULL)
    {
        return KMS_CSR_ERR_PARSE;
    }
    view->signature_valid = X509_REQ_verify(req, pubkey) == 1 ? 1 : 0;
    return view->signature_valid == 1 ? KMS_CSR_OK : KMS_CSR_ERR_VERIFY;
}

int kms_csr_parse(const unsigned char* buf, size_t len, int format, KmsCsrView* out, char* err, size_t err_cap)
{
    if (err != NULL && err_cap > 0u)
    {
        err[0] = '\0';
    }
    if (out == NULL || err == NULL || err_cap == 0u || buf == NULL || len == 0u)
    {
        set_error(err, err_cap, "CSR 参数非法");
        return KMS_CSR_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->basic_ca = -1;
    out->basic_pathlen = -1;
    if (len > KMS_CSR_MAX_INPUT)
    {
        set_error(err, err_cap, "CSR 长度超出上限");
        return KMS_CSR_ERR_RANGE;
    }
    if (format != KMS_CSR_FORMAT_PEM && format != KMS_CSR_FORMAT_DER)
    {
        set_error(err, err_cap, "CSR 格式非法");
        return KMS_CSR_ERR_INVALID;
    }

    X509_REQ* req = NULL;
    if (format == KMS_CSR_FORMAT_PEM)
    {
        BIO* bio = BIO_new_mem_buf(buf, (int)len);
        if (bio == NULL)
        {
            set_error(err, err_cap, "CSR 内存 BIO 分配失败");
            return KMS_CSR_ERR_NOMEM;
        }
        req = PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL);
        BIO_free(bio);
    }
    else
    {
        const unsigned char* cursor = buf;
        req = d2i_X509_REQ(NULL, &cursor, (long)len);
    }
    if (req == NULL)
    {
        set_error(err, err_cap, "PKCS#10 CSR 结构解析失败");
        return KMS_CSR_ERR_PARSE;
    }

    int rc = parse_into_view(req, out);
    X509_REQ_free(req);
    if (rc != KMS_CSR_OK)
    {
        set_error_for_rc(err, err_cap, rc);
    }
    return rc;
}

static int detect_format(const unsigned char* buf, size_t len)
{
    if (len >= 11u && memcmp(buf, "-----BEGIN ", 11u) == 0)
    {
        return KMS_CSR_FORMAT_PEM;
    }
    if (len > 0u && buf[0] == 0x30u)
    {
        return KMS_CSR_FORMAT_DER;
    }
    return KMS_CSR_FORMAT_PEM; /* 交由 PEM 解析返回可控错误 */
}

int kms_csr_parse_file(const char* path, KmsCsrView* out, char* err, size_t err_cap)
{
    s_last_buffer_zeroized = -1;
    if (path == NULL || out == NULL || err == NULL || err_cap == 0u)
    {
        return KMS_CSR_ERR_INVALID;
    }
    FILE* fp = fopen(path, "rb");
    if (fp == NULL)
    {
        set_error(err, err_cap, "CSR 文件不可读");
        return KMS_CSR_ERR_IO;
    }
    if (fseek(fp, 0L, SEEK_END) != 0L)
    {
        fclose(fp);
        set_error(err, err_cap, "CSR 文件定位失败");
        return KMS_CSR_ERR_IO;
    }
    long size = ftell(fp);
    if (size <= 0L || (unsigned long)size > (unsigned long)KMS_CSR_MAX_INPUT || fseek(fp, 0L, SEEK_SET) != 0L)
    {
        fclose(fp);
        set_error(err, err_cap, "CSR 文件为空或超出上限");
        return KMS_CSR_ERR_RANGE;
    }

    unsigned char* buf = (unsigned char*)malloc((size_t)size);
    if (buf == NULL)
    {
        fclose(fp);
        set_error(err, err_cap, "CSR 缓冲分配失败");
        return KMS_CSR_ERR_NOMEM;
    }
    if (kms_mem_lock(buf, (size_t)size) != KMS_MEM_OK)
    {
        free(buf);
        fclose(fp);
        set_error(err, err_cap, "CSR 缓冲锁定失败");
        return KMS_CSR_ERR_NOMEM;
    }
    size_t read_len = fread(buf, 1u, (size_t)size, fp);
    fclose(fp);
    if (read_len != (size_t)size)
    {
        kms_mem_unlock_zero(buf, (size_t)size);
        free(buf);
        set_error(err, err_cap, "CSR 文件读取不完整");
        return KMS_CSR_ERR_IO;
    }

    int rc = kms_csr_parse(buf, read_len, detect_format(buf, read_len), out, err, err_cap);
    kms_mem_unlock_zero(buf, (size_t)size);
    volatile const unsigned char* check = buf;
    s_last_buffer_zeroized = 1;
    for (size_t i = 0u; i < (size_t)size; ++i)
    {
        if (check[i] != 0U)
        {
            s_last_buffer_zeroized = 0;
            break;
        }
    }
    free(buf);
    buf = NULL;
    return rc;
}

int kms_csr_file_buffer_zeroized(void)
{
    return s_last_buffer_zeroized;
}
