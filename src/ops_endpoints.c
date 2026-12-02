/*
 * src/ops_endpoints.c — R4-05 运维接口实现。只读、脱敏、不调用 C_Sign；逐条检查 CK_RV；错误路径完整释放。
 *
 * kms_ops_key_list 不读取私钥 / 不从私钥对象读取任何材料 / 不读取私钥 CKA_VALUE / CKA_PRIVATE_EXPONENT /
 * 不调用 kms_key_export_private_attempt；仅经 C_FindObjectsInit/C_FindObjects/C_FindObjectsFinal + C_GetAttributeValue
 * 读取公钥对象非私密属性 + 公钥 CKA_VALUE；复用 kms_key_find_by_label / kms_key_meta_free；公钥字节仅来自公钥对象。
 */
#include "ops_endpoints.h"

#include "cert_registry.h"
#include "crl_publish.h"
#include "pkcs11.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* 会话池探测口径固定：kms_pool_acquire + kms_pool_release 试探；不暴露 PIN/句柄密钥材料 */
int kms_ops_hsm_session_status(KmsOpsHsmSession* out)
{
    if (out == NULL)
    {
        return KMS_OPS_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    CK_SESSION_HANDLE probe = CK_INVALID_HANDLE;
    int rc = kms_pool_acquire(&probe);
    out->last_pool_rc = rc;
    if (rc == KMS_ERR_POOL_NOT_INIT)
    {
        out->pool_initialized = 0;
        out->session_ok = 0;
        out->exhausted = 0;
        return KMS_OPS_OK;
    }
    out->pool_initialized = 1;
    if (rc == KMS_ERR_POOL_EXHAUSTED)
    {
        out->exhausted = 1;
        out->session_ok = 0;
        return KMS_OPS_OK;
    }
    if (rc == KMS_ERR_POOL_OK)
    {
        out->session_ok = 1;
        /* 归还试探会话；不输出句柄 */
        (void)kms_pool_release(probe);
        return KMS_OPS_OK;
    }
    /* 其他 KMS_ERR_POOL_* → session_ok=0，不崩溃 */
    out->session_ok = 0;
    return KMS_OPS_OK;
}

int kms_ops_health(KmsOpsHealth* out)
{
    if (out == NULL)
    {
        return KMS_OPS_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    KmsOpsHsmSession hs;
    int rc = kms_ops_hsm_session_status(&hs);
    if (rc != KMS_OPS_OK)
    {
        out->ready = 0;
        (void)snprintf(out->status, sizeof(out->status), "%s", "down");
        return KMS_OPS_OK;
    }
    out->hsm_pool_initialized = hs.pool_initialized;
    out->hsm_session_ok = hs.session_ok;
    out->hsm_pool_exhausted = hs.exhausted;
    out->ready = (hs.pool_initialized == 1 && hs.session_ok == 1 && hs.exhausted == 0) ? 1 : 0;
    if (out->ready == 1)
    {
        (void)snprintf(out->status, sizeof(out->status), "%s", "ok");
    }
    else if (hs.pool_initialized == 1)
    {
        (void)snprintf(out->status, sizeof(out->status), "%s", "degraded");
    }
    else
    {
        (void)snprintf(out->status, sizeof(out->status), "%s", "down");
    }
    return KMS_OPS_OK;
}

/* 读取对象 CKA_LABEL（非私密公开属性）；逐条检查 CK_RV */
static int read_label(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj, char* label, size_t label_cap)
{
    CK_ATTRIBUTE attr;
    attr.type = CKA_LABEL;
    attr.pValue = label;
    attr.ulValueLen = (CK_ULONG)(label_cap - 1u);
    memset(label, 0, label_cap);
    CK_RV rv = C_GetAttributeValue(session, obj, &attr, 1u); /* 非私密属性；逐条检查 CK_RV */
    if (rv != CKR_OK)
    {
        return -1;
    }
    size_t len = (size_t)attr.ulValueLen;
    if (len >= label_cap)
    {
        len = label_cap - 1u;
    }
    label[len] = '\0';
    return 0;
}

int kms_ops_key_list(CK_SESSION_HANDLE session, KmsKeyMeta* out, size_t cap, size_t* out_count)
{
    if (out_count == NULL)
    {
        return KMS_OPS_ERR_INVALID;
    }
    *out_count = 0u;
    if (session == CK_INVALID_HANDLE || out == NULL)
    {
        return KMS_OPS_ERR_INVALID;
    }
    if (cap == 0u)
    {
        return KMS_OPS_OK; /* cap 截断 */
    }

    /* 枚举公钥对象（仅非私密；不读私钥；不从私钥对象读取任何材料）。逐条检查 CK_RV。 */
    CK_OBJECT_CLASS public_class = CKO_PUBLIC_KEY;
    CK_ATTRIBUTE find_template[1];
    find_template[0].type = CKA_CLASS;
    find_template[0].pValue = &public_class;
    find_template[0].ulValueLen = (CK_ULONG)sizeof(public_class);

    CK_RV rv = C_FindObjectsInit(session, find_template, 1u); /* CK_RV */
    if (rv != CKR_OK)
    {
        return KMS_OPS_ERR_UNAVAILABLE;
    }

    /* 分批枚举；不收集私钥对象 */
    size_t emitted = 0u;
    for (;;)
    {
        CK_OBJECT_HANDLE batch[8];
        CK_ULONG count = 0u;
        rv = C_FindObjects(session, batch, 8u, &count); /* CK_RV */
        if (rv != CKR_OK)
        {
            (void)C_FindObjectsFinal(session);
            return KMS_OPS_ERR_UNAVAILABLE;
        }
        if (count == 0u)
        {
            break;
        }
        for (CK_ULONG i = 0u; i < count; i++)
        {
            if (emitted >= cap)
            {
                break; /* cap 截断 */
            }
            char label[KMS_KEY_LABEL_MAX];
            if (read_label(session, batch[i], label, sizeof(label)) != 0)
            {
                (void)C_FindObjectsFinal(session);
                return KMS_OPS_ERR_UNAVAILABLE; /* CK_RV 检查 */
            }
            if (label[0] == '\0')
            {
                continue;
            }
            /* 复用 kms_key_find_by_label 填充仅元数据+公钥；不读私钥 CKA_VALUE/CKA_PRIVATE_EXPONENT */
            KmsKeyMeta meta;
            memset(&meta, 0, sizeof(meta));
            int krc = kms_key_find_by_label(session, label, &meta); /* 复用 kms_key_find_by_label */
            if (krc != KMS_KEY_OK)
            {
                kms_key_meta_free(&meta);
                (void)C_FindObjectsFinal(session); /* 错误路径完整释放 */
                /* 清理已输出项 */
                for (size_t j = 0u; j < emitted; j++)
                {
                    kms_key_meta_free(&out[j]);
                }
                *out_count = 0u;
                return KMS_OPS_ERR_UNAVAILABLE;
            }
            out[emitted] = meta; /* 转移公钥缓冲所有权；调用方 kms_key_meta_free */
            emitted++;
        }
        if (emitted >= cap)
        {
            break;
        }
    }

    rv = C_FindObjectsFinal(session); /* CK_RV */
    if (rv != CKR_OK)
    {
        for (size_t j = 0u; j < emitted; j++)
        {
            kms_key_meta_free(&out[j]);
        }
        *out_count = 0u;
        return KMS_OPS_ERR_UNAVAILABLE;
    }
    *out_count = emitted;
    return KMS_OPS_OK;
}

int kms_ops_audit_log(KmsAuditLog* log, char* out, size_t cap, size_t* out_len)
{
    if (log == NULL || out == NULL || out_len == NULL || cap == 0u)
    {
        return KMS_OPS_ERR_INVALID;
    }
    int rc = kms_audit_log_read(log, out, cap, out_len); /* 透传已脱敏内容 */
    if (rc != KMS_AUDIT_OK)
    {
        return (rc == KMS_AUDIT_ERR_INVALID) ? KMS_OPS_ERR_INVALID : KMS_OPS_ERR_UNAVAILABLE;
    }
    return KMS_OPS_OK;
}

int kms_ops_registry_status(const char* cert_registry_path, const char* crl_output_path, KmsOpsRegistryStatus* out)
{
    if (out == NULL)
    {
        return KMS_OPS_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->crl_number = 0ul;
    out->pending_crl_number = 0ul;
    out->crl_publish_pending = 0;
    out->crl_stale = 0;
    out->crl_warning = 0;
    out->last_crl_this_update[0] = '\0';
    out->last_crl_next_update[0] = '\0';
    out->crl_output_exists = 0;
    out->crl_output_readable = 0;

    if (cert_registry_path != NULL && cert_registry_path[0] != '\0')
    {
        KmsCertRegistry* reg = NULL;
        char err[128];
        int rc = kms_cert_registry_open(cert_registry_path, &reg, NULL, err, sizeof(err));
        if (rc == KMS_CERT_REG_OK)
        {
            size_t eff = 0u;
            int warn = 0;
            (void)kms_cert_registry_count_effective(reg, &eff, err, sizeof(err));
            (void)kms_cert_registry_warning(reg, &warn, err, sizeof(err));
            out->registry_effective_count = eff;
            out->registry_warning = warn;
            kms_cert_registry_close(reg);
        }
        else
        {
            out->registry_effective_count = 0u;
            out->registry_warning = 0;
        }

        KmsCrlState st;
        char serr[128];
        if (kms_crl_state_read(cert_registry_path, &st, serr, sizeof(serr)) == KMS_CRL_PUB_OK)
        {
            out->crl_number = (unsigned long)st.crl_number;
            out->pending_crl_number = (unsigned long)(st.has_pending ? st.pending_crl_number : 0u);
            out->crl_publish_pending = st.has_pending ? 1 : 0;
            out->crl_stale = st.stale ? 1 : 0;
            (void)snprintf(out->last_crl_this_update, sizeof(out->last_crl_this_update), "%s", st.last_this_update);
            (void)snprintf(out->last_crl_next_update, sizeof(out->last_crl_next_update), "%s", st.last_next_update);
        }
    }

    if (crl_output_path != NULL && crl_output_path[0] != '\0')
    {
        struct stat stf;
        if (stat(crl_output_path, &stf) == 0)
        {
            out->crl_output_exists = 1;
            out->crl_output_readable = (access(crl_output_path, R_OK) == 0) ? 1 : 0;
            if (stf.st_size >= (off_t)KMS_CRL_PUB_WARN_DER)
            {
                out->crl_warning = 1;
            }
            else
            {
                out->crl_warning = 0;
            }
        }
        else
        {
            out->crl_output_exists = 0;
            out->crl_output_readable = 0;
            out->crl_warning = 0;
        }
    }
    return KMS_OPS_OK;
}
