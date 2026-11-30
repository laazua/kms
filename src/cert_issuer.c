/*
 * src/cert_issuer.c — C3-03/C3-04 终端与子 CA 证书签发实现
 *
 * 全部 X.509 结构由 OpenSSL X509 / X509V3_EXT 构造与编码，不自行实现 ASN.1/DER 解析。
 * Subject / SAN / KeyUsage / BasicConstraints 取自 KmsCsrView；CRLDistributionPoints
 * 只取自策略的 crl.uri 键。签名经 openssl_p11_signer 委托 HSM，应用只持句柄与公开证书。
 */
#include "cert_issuer.h"

#include "mem_guard.h"
#include "openssl_p11_signer.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string.h>

#define KMS_CERT_SIG_CAP 512u

static int s_sig_zeroized = -1;

static const char* policy_find(const KmsCertPolicy* policy, const char* key)
{
    for (size_t i = 0u; i < policy->count; ++i)
    {
        if (strcmp(policy->key[i], key) == 0)
        {
            return policy->value[i];
        }
    }
    return NULL;
}

static int all_zero(const unsigned char* buf, size_t len)
{
    volatile const unsigned char* cursor = buf;
    for (size_t i = 0u; i < len; ++i)
    {
        if (cursor[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static int add_name_entries(X509_NAME* name, const KmsCsrView* csr, KmsCsrFieldType type, int nid)
{
    for (size_t i = 0u; i < csr->field_count; ++i)
    {
        const KmsCsrField* field = &csr->fields[i];
        if (field->type != type)
        {
            continue;
        }
        if (X509_NAME_add_entry_by_NID(name, nid, MBSTRING_ASC, field->value, (int)field->len, -1, 0) != 1)
        {
            return 0;
        }
    }
    return 1;
}

static int add_san_extension(X509* cert, const KmsCsrView* csr)
{
    GENERAL_NAMES* names = sk_GENERAL_NAME_new_null();
    if (names == NULL)
    {
        return 0;
    }
    int ok = 1;
    for (size_t i = 0u; i < csr->field_count && ok != 0; ++i)
    {
        const KmsCsrField* field = &csr->fields[i];
        KmsCsrFieldType type = field->type;
        if (type != KMS_CSR_FIELD_SAN_DNS && type != KMS_CSR_FIELD_SAN_IP && type != KMS_CSR_FIELD_SAN_EMAIL &&
            type != KMS_CSR_FIELD_SAN_URI)
        {
            continue;
        }
        ASN1_STRING* value =
            type == KMS_CSR_FIELD_SAN_IP ? (ASN1_STRING*)ASN1_OCTET_STRING_new() : (ASN1_STRING*)ASN1_IA5STRING_new();
        if (value == NULL || ASN1_STRING_set(value, field->value, (int)field->len) != 1)
        {
            ASN1_STRING_free(value);
            ok = 0;
            break;
        }
        GENERAL_NAME* name = GENERAL_NAME_new();
        if (name == NULL)
        {
            ASN1_STRING_free(value);
            ok = 0;
            break;
        }
        switch (type)
        {
        case KMS_CSR_FIELD_SAN_DNS:
            name->type = GEN_DNS;
            name->d.dNSName = value;
            break;
        case KMS_CSR_FIELD_SAN_EMAIL:
            name->type = GEN_EMAIL;
            name->d.rfc822Name = value;
            break;
        case KMS_CSR_FIELD_SAN_URI:
            name->type = GEN_URI;
            name->d.uniformResourceIdentifier = value;
            break;
        default:
            name->type = GEN_IPADD;
            name->d.iPAddress = value;
            break;
        }
        if (sk_GENERAL_NAME_push(names, name) == 0)
        {
            GENERAL_NAME_free(name);
            ok = 0;
        }
    }
    if (ok != 0)
    {
        X509_EXTENSION* ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, names);
        if (ext == NULL || X509_add_ext(cert, ext, -1) != 1)
        {
            ok = 0;
        }
        X509_EXTENSION_free(ext);
    }
    sk_GENERAL_NAME_pop_free(names, GENERAL_NAME_free);
    return ok;
}

static int add_key_usage_extension(X509* cert, unsigned int mask)
{
    ASN1_BIT_STRING* bits = ASN1_BIT_STRING_new();
    if (bits == NULL)
    {
        return 0;
    }
    for (int bit = 0; bit <= 8; ++bit)
    {
        if ((mask & (1u << bit)) != 0u && ASN1_BIT_STRING_set_bit(bits, bit, 1) != 1)
        {
            ASN1_BIT_STRING_free(bits);
            return 0;
        }
    }
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_key_usage, 1, bits);
    ASN1_BIT_STRING_free(bits);
    if (ext == NULL)
    {
        return 0;
    }
    int ok = X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

static int add_basic_constraints_extension(X509* cert, int is_ca, int pathlen)
{
    BASIC_CONSTRAINTS* bc = BASIC_CONSTRAINTS_new();
    if (bc == NULL)
    {
        return 0;
    }
    bc->ca = is_ca != 0 ? 1 : 0;
    if (is_ca != 0 && pathlen >= 0)
    {
        bc->pathlen = ASN1_INTEGER_new();
        if (bc->pathlen == NULL || ASN1_INTEGER_set(bc->pathlen, (long)pathlen) != 1)
        {
            BASIC_CONSTRAINTS_free(bc);
            return 0;
        }
    }
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_basic_constraints, 1, bc);
    BASIC_CONSTRAINTS_free(bc);
    if (ext == NULL)
    {
        return 0;
    }
    int ok = X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

static int add_crl_distribution_extension(X509* cert, const char* uri)
{
    size_t uri_len = strlen(uri);
    if (uri_len == 0u || uri_len >= KMS_POLICY_VALUE_MAX)
    {
        return 0;
    }
    for (size_t i = 0u; i < uri_len; ++i)
    {
        if ((unsigned char)uri[i] < 0x20u || (unsigned char)uri[i] > 0x7eu)
        {
            return 0; /* 拒绝控制字符，避免注入 X509V3 配置串 */
        }
    }
    char value[KMS_POLICY_VALUE_MAX + 8u];
    int written = snprintf(value, sizeof(value), "URI:%s", uri);
    if (written <= 0 || (size_t)written >= sizeof(value))
    {
        return 0;
    }
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(NULL, &ctx, NID_crl_distribution_points, value);
    if (ext == NULL)
    {
        return 0;
    }
    int ok = X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

/* OpenSSL 3.5 无 X509 签名算法/签名值的公开 setter；结构仍由 OpenSSL 维护，仅经 get0 指针写入。 */
static void set_signature_algorithm(X509* cert, int key_algorithm)
{
    int nid = key_algorithm == KMS_KEY_ALG_ECDSA ? NID_ecdsa_with_SHA256 : NID_sha256WithRSAEncryption;
    const ASN1_BIT_STRING* sig = NULL;
    const X509_ALGOR* outer = NULL;
    X509_get0_signature(&sig, &outer, cert);
    (void)sig;
    (void)X509_ALGOR_set0((X509_ALGOR*)outer, OBJ_nid2obj(nid), V_ASN1_NULL, NULL);
    (void)X509_ALGOR_set0((X509_ALGOR*)X509_get0_tbs_sigalg(cert), OBJ_nid2obj(nid), V_ASN1_NULL, NULL);
}

static int issue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsIssueParams* params, int is_ca,
                 X509** out_cert)
{
    s_sig_zeroized = -1;
    if (out_cert == NULL)
    {
        return KMS_ISSUE_ERR_INVALID;
    }
    *out_cert = NULL;
    if (session == CK_INVALID_HANDLE || ca_private_key == CK_INVALID_OBJECT_HANDLE || params == NULL ||
        params->csr == NULL || params->policy == NULL || params->subject_pubkey == NULL || params->issuer_cn == NULL ||
        params->issuer_cn[0] == '\0' || params->serial <= 0L || params->validity_days <= 0 ||
        (params->key_algorithm != KMS_KEY_ALG_RSA && params->key_algorithm != KMS_KEY_ALG_ECDSA))
    {
        return KMS_ISSUE_ERR_INVALID;
    }
    const char* crl_uri = policy_find(params->policy, "crl.uri");
    if (crl_uri == NULL || crl_uri[0] == '\0')
    {
        return KMS_ISSUE_ERR_POLICY;
    }

    X509* cert = X509_new();
    if (cert == NULL)
    {
        return KMS_ISSUE_ERR_ALLOC;
    }
    int rc = KMS_ISSUE_ERR_EXT;
    if (X509_set_version(cert, 2L) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(cert), params->serial) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(cert), 0L) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), (long)params->validity_days * 86400L) == NULL)
    {
        goto fail;
    }

    const KmsCsrView* csr = params->csr;
    if (!add_name_entries(X509_get_subject_name(cert), csr, KMS_CSR_FIELD_SUBJECT_C, NID_countryName) ||
        !add_name_entries(X509_get_subject_name(cert), csr, KMS_CSR_FIELD_SUBJECT_O, NID_organizationName) ||
        !add_name_entries(X509_get_subject_name(cert), csr, KMS_CSR_FIELD_SUBJECT_OU, NID_organizationalUnitName) ||
        !add_name_entries(X509_get_subject_name(cert), csr, KMS_CSR_FIELD_SUBJECT_CN, NID_commonName))
    {
        goto fail;
    }
    if (X509_NAME_add_entry_by_NID(X509_get_issuer_name(cert), NID_commonName, MBSTRING_ASC,
                                   (const unsigned char*)params->issuer_cn, (int)strlen(params->issuer_cn), -1,
                                   0) != 1 ||
        X509_set_pubkey(cert, params->subject_pubkey) != 1)
    {
        goto fail;
    }

    unsigned int key_usage = csr->key_usage;
    if (is_ca != 0)
    {
        key_usage |= KMS_KU_KEY_CERT_SIGN | KMS_KU_CRL_SIGN; /* 子 CA 必须具备签发与吊销签名位 */
    }
    if (!add_san_extension(cert, csr) || !add_key_usage_extension(cert, key_usage) ||
        !add_basic_constraints_extension(cert, is_ca, is_ca != 0 ? params->pathlen : -1) ||
        !add_crl_distribution_extension(cert, crl_uri))
    {
        goto fail;
    }
    set_signature_algorithm(cert, params->key_algorithm);

    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_tbs(cert, &tbs);
    if (tbs_len <= 0)
    {
        goto fail;
    }
    unsigned char signature[KMS_CERT_SIG_CAP];
    memset(signature, 0, sizeof(signature));
    if (kms_mem_lock(signature, sizeof(signature)) != KMS_MEM_OK)
    {
        OPENSSL_free(tbs);
        rc = KMS_ISSUE_ERR_ALLOC;
        goto fail;
    }
    size_t signature_len = 0u;
    int sign_rc = kms_p11_signer_sign(session, ca_private_key, tbs, (size_t)tbs_len, params->key_algorithm, NID_sha256,
                                      signature, sizeof(signature), &signature_len);
    OPENSSL_free(tbs);
    if (sign_rc != KMS_SIGNER_OK)
    {
        (void)kms_mem_unlock_zero(signature, sizeof(signature));
        s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
        rc = sign_rc == KMS_SIGNER_ERR_BUF
                 ? KMS_ISSUE_ERR_BUF
                 : (sign_rc == KMS_SIGNER_ERR_PKCS11 ? KMS_ISSUE_ERR_PKCS11 : KMS_ISSUE_ERR_SIGN);
        goto fail;
    }
    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_get0_signature(&out_sig, &out_alg, cert);
    (void)out_alg;
    ASN1_BIT_STRING* mutable_sig = (ASN1_BIT_STRING*)out_sig;
    if (mutable_sig == NULL)
    {
        (void)kms_mem_unlock_zero(signature, sizeof(signature));
        s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
        goto fail;
    }
    if (ASN1_BIT_STRING_set(mutable_sig, signature, (int)signature_len) != 1)
    {
        (void)kms_mem_unlock_zero(signature, sizeof(signature));
        s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
        goto fail;
    }
    /* 显式置 bits-left 标志且低三位未用位为 0，避免 DER 编码写入随机未用位数。 */
    mutable_sig->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    (void)kms_mem_unlock_zero(signature, sizeof(signature));
    s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
    *out_cert = cert;
    return KMS_ISSUE_OK;

fail:
    X509_free(cert);
    return rc;
}

int kms_cert_issue_terminal(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsIssueParams* params,
                            X509** out_cert)
{
    return issue(session, ca_private_key, params, 0, out_cert);
}

int kms_cert_issue_subca(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsIssueParams* params,
                         X509** out_cert)
{
    return issue(session, ca_private_key, params, 1, out_cert);
}

int kms_cert_export_der(const X509* cert, unsigned char* out, size_t cap, size_t* out_len)
{
    if (cert == NULL || out == NULL || cap == 0u || out_len == NULL)
    {
        return KMS_ISSUE_ERR_INVALID;
    }
    int len = i2d_X509(cert, NULL);
    if (len <= 0)
    {
        return KMS_ISSUE_ERR_EXT;
    }
    if ((size_t)len > cap)
    {
        return KMS_ISSUE_ERR_BUF;
    }
    unsigned char* cursor = out;
    if (i2d_X509(cert, &cursor) != len)
    {
        return KMS_ISSUE_ERR_EXT;
    }
    *out_len = (size_t)len;
    return KMS_ISSUE_OK;
}

int kms_cert_export_pem(const X509* cert, char* out, size_t cap, size_t* out_len)
{
    if (cert == NULL || out == NULL || cap == 0u || out_len == NULL)
    {
        return KMS_ISSUE_ERR_INVALID;
    }
    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
    {
        return KMS_ISSUE_ERR_ALLOC;
    }
    if (PEM_write_bio_X509(bio, (X509*)cert) != 1)
    {
        BIO_free(bio);
        return KMS_ISSUE_ERR_EXT;
    }
    char* data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || data == NULL)
    {
        BIO_free(bio);
        return KMS_ISSUE_ERR_EXT;
    }
    if ((size_t)len > cap)
    {
        BIO_free(bio);
        return KMS_ISSUE_ERR_BUF;
    }
    memcpy(out, data, (size_t)len);
    *out_len = (size_t)len;
    BIO_free(bio);
    return KMS_ISSUE_OK;
}

int kms_cert_sig_buffer_zeroized(void)
{
    return s_sig_zeroized;
}
