/*
 * src/cert_acl.c — R4-02 基于客户端证书 Subject CN 的访问控制实现
 *
 * 行格式 `allow <subject_cn> <ops> <key_id,...>`；ops 十进制位掩码位 1<<(op-1)；
 * # 开头为注释；非法行拒绝加载。仅放行表中明确授权的 (CN, op, key_id)；
 * 未授权/不在表/字段异常一律 KMS_ACL_ERR_DENIED。
 */
#include "cert_acl.h"

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

/* 取客户端证书 Subject CN；成功返回 0，字段异常返回 -1。 */
static int peer_cn(X509* peer_cert, char* out, size_t out_cap)
{
    if (peer_cert == NULL || out == NULL || out_cap == 0u)
    {
        return -1;
    }
    X509_NAME* name = X509_get_subject_name(peer_cert);
    if (name == NULL)
    {
        return -1;
    }
    int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (idx < 0)
    {
        return -1;
    }
    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, idx);
    if (entry == NULL)
    {
        return -1;
    }
    const ASN1_STRING* value = X509_NAME_ENTRY_get_data((X509_NAME_ENTRY*)entry);
    if (value == NULL)
    {
        return -1;
    }
    int vlen = ASN1_STRING_length(value);
    if (vlen <= 0 || (size_t)vlen >= out_cap)
    {
        return -1;
    }
    const unsigned char* data = ASN1_STRING_get0_data(value);
    if (data == NULL)
    {
        return -1;
    }
    /* CN 必须为可打印 ASCII，无内嵌 NUL */
    for (int i = 0; i < vlen; ++i)
    {
        if (data[i] == '\0' || !isprint((unsigned char)data[i]))
        {
            return -1;
        }
    }
    memcpy(out, data, (size_t)vlen);
    out[vlen] = '\0';
    return 0;
}

int kms_acl_load(const char* acl_file, KmsAclEntry* out, size_t cap, size_t* out_count, char* err, size_t err_cap)
{
    if (acl_file == NULL || out == NULL || out_count == NULL || cap == 0u)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_ACL_ERR_INVALID;
    }
    *out_count = 0u;

    FILE* fp = fopen(acl_file, "r");
    if (fp == NULL)
    {
        set_err(err, err_cap, "打开 ACL 文件失败");
        return KMS_ACL_ERR_INVALID;
    }

    char line[2048];
    int rc = KMS_ACL_OK;
    size_t count = 0u;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        size_t llen = strlen(line);
        while (llen > 0u && (line[llen - 1u] == '\n' || line[llen - 1u] == '\r'))
        {
            line[--llen] = '\0';
        }
        char* p = line;
        while (*p == ' ' || *p == '\t')
        {
            ++p;
        }
        if (*p == '\0' || *p == '#')
        {
            continue;
        }
        if (strncmp(p, "allow", 5u) != 0 || (p[5] != ' ' && p[5] != '\t'))
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "非法行：仅支持 allow <cn> <ops> <key_ids>");
            break;
        }
        /* 复制一份行体做 tokenize，保留原始可读性 */
        char body[2048];
        size_t blen = strlen(p + 5);
        if (blen >= sizeof(body))
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "行过长");
            break;
        }
        memcpy(body, p + 5, blen + 1u);

        /* 第 1 段 CN */
        char* cn = body;
        while (*cn == ' ' || *cn == '\t')
        {
            ++cn;
        }
        char* rest = cn;
        while (*rest != '\0' && *rest != ' ' && *rest != '\t')
        {
            ++rest;
        }
        if (*rest == '\0')
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "缺 ops");
            break;
        }
        *rest = '\0';
        ++rest;
        while (*rest == ' ' || *rest == '\t')
        {
            ++rest;
        }

        /* 第 2 段 ops */
        char* ops = rest;
        while (*rest != '\0' && *rest != ' ' && *rest != '\t')
        {
            ++rest;
        }
        if (*rest == '\0')
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "缺 key_ids");
            break;
        }
        *rest = '\0';
        ++rest;
        while (*rest == ' ' || *rest == '\t')
        {
            ++rest;
        }

        /* 第 3 段 key_ids（逗号列表，token 结尾） */
        char* keylist = rest;
        size_t klen = strlen(keylist);
        while (klen > 0u && (keylist[klen - 1u] == ' ' || keylist[klen - 1u] == '\t'))
        {
            keylist[--klen] = '\0';
        }
        /* key_ids 后不允许多余字段：检查内部空白 */
        for (size_t i = 0u; i < klen; ++i)
        {
            if (keylist[i] == ' ' || keylist[i] == '\t')
            {
                rc = KMS_ACL_ERR_INVALID;
                set_err(err, err_cap, "key_ids 后多余字段");
                goto done;
            }
        }

        /* CN 长度 */
        size_t cn_len = strlen(cn);
        if (cn_len == 0u || cn_len >= KMS_ACL_SUBJECT_MAX)
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "CN 长度非法");
            break;
        }

        /* ops 十进制位掩码 */
        unsigned long allowed_ops = 0UL;
        const char* q = ops;
        int ndigits = 0;
        while (isdigit((unsigned char)*q))
        {
            allowed_ops = allowed_ops * 10u + (unsigned long)(*q - '0');
            ++q;
            ++ndigits;
            if (allowed_ops > 0xFFFFFFFFUL)
            {
                rc = KMS_ACL_ERR_INVALID;
                break;
            }
        }
        if (rc != KMS_ACL_OK || *q != '\0' || ndigits == 0)
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "ops 非法");
            break;
        }

        /* key_ids 逗号列表，至少一条非空 */
        if (klen == 0u)
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "key_ids 为空");
            break;
        }

        if (count >= cap || count >= KMS_ACL_MAX_ENTRIES)
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "条目数超限");
            break;
        }

        KmsAclEntry* e = &out[count];
        memset(e, 0, sizeof(*e));
        memcpy(e->subject_cn, cn, cn_len + 1u);
        e->allowed_ops = (unsigned int)allowed_ops;

        /* 逗号切分 key_ids */
        size_t kid = 0u;
        char* field = keylist;
        char* next = NULL;
        for (field = keylist; field != NULL && *field != '\0'; field = next)
        {
            next = strchr(field, ',');
            if (next != NULL)
            {
                *next = '\0';
                ++next;
            }
            size_t flen = strlen(field);
            if (flen == 0u || flen >= KMS_SIGN_REQ_MAX_KEY_ID)
            {
                rc = KMS_ACL_ERR_INVALID;
                set_err(err, err_cap, "key_id 长度非法");
                goto done;
            }
            if (kid >= KMS_ACL_MAX_KEY_IDS)
            {
                rc = KMS_ACL_ERR_INVALID;
                set_err(err, err_cap, "key_id 数超限");
                goto done;
            }
            memcpy(e->key_ids[kid], field, flen + 1u);
            ++kid;
        }
        if (kid == 0u)
        {
            rc = KMS_ACL_ERR_INVALID;
            set_err(err, err_cap, "key_ids 为空");
            break;
        }
        e->key_id_count = kid;
        ++count;
    }

done:
    (void)fclose(fp);
    if (rc != KMS_ACL_OK)
    {
        *out_count = 0u;
        return rc;
    }
    *out_count = count;
    return KMS_ACL_OK;
}

int kms_acl_authorize(const KmsAclEntry* entries, size_t count, X509* peer_cert, int op, const char* key_id)
{
    if (entries == NULL || peer_cert == NULL || count == 0u)
    {
        return KMS_ACL_ERR_DENIED;
    }
    if (op < 1 || op > 31)
    {
        return KMS_ACL_ERR_DENIED;
    }
    int key_required = (op == KMS_SIGN_OP_SIGN || op == KMS_SIGN_OP_ISSUE);
    if (key_required)
    {
        if (key_id == NULL || key_id[0] == '\0')
        {
            return KMS_ACL_ERR_DENIED;
        }
        if (strlen(key_id) >= KMS_SIGN_REQ_MAX_KEY_ID)
        {
            return KMS_ACL_ERR_DENIED;
        }
    }
    else
    {
        if (key_id != NULL && key_id[0] != '\0' && strlen(key_id) >= KMS_SIGN_REQ_MAX_KEY_ID)
        {
            return KMS_ACL_ERR_DENIED;
        }
    }

    char cn[KMS_ACL_SUBJECT_MAX];
    if (peer_cn(peer_cert, cn, sizeof(cn)) != 0)
    {
        return KMS_ACL_ERR_DENIED;
    }
    unsigned int op_bit = 1u << (unsigned int)(op - 1);
    for (size_t i = 0u; i < count; ++i)
    {
        const KmsAclEntry* e = &entries[i];
        if (e->subject_cn[0] == '\0')
        {
            continue;
        }
        if (strcmp(e->subject_cn, cn) != 0)
        {
            continue;
        }
        if ((e->allowed_ops & op_bit) == 0u)
        {
            continue;
        }
        if (!key_required && (key_id == NULL || key_id[0] == '\0'))
        {
            /* 非密钥作用域 op（query/list/revoke/crl）仅校验 CN+op */
            return KMS_ACL_OK;
        }
        for (size_t k = 0u; k < e->key_id_count && k < KMS_ACL_MAX_KEY_IDS; ++k)
        {
            if (e->key_ids[k][0] == '\0')
            {
                continue;
            }
            if (strcmp(e->key_ids[k], key_id) == 0)
            {
                return KMS_ACL_OK;
            }
        }
    }
    return KMS_ACL_ERR_DENIED;
}
