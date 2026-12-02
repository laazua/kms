/*
 * src/ops_endpoints.h — R4-05 运维接口：只读、脱敏、无私钥/PIN
 *
 * 健康检查 / HSM 会话状态 / 密钥列表仅元数据+公钥 / 审计日志查询。不调用 C_Sign、不产生签名；
 * 不读取私钥 / 不导出私钥 / 不读取私钥 CKA_VALUE / CKA_PRIVATE_EXPONENT / 不调用 kms_key_export_private_attempt；
 * 公钥字节仅来自公钥对象；密钥列表仅元数据+公钥（KMS_KEY_META_PRIVATE_FIELD_COUNT == 0）。
 * 远程暴露时须经 S4.1 mTLS + cert_acl + ip_acl；本 sprint 只交付 C API。不改任何既有接口。
 */
#ifndef KMS_OPS_ENDPOINTS_H_
#define KMS_OPS_ENDPOINTS_H_

#include "audit_log.h"
#include "key_manager.h"
#include "pkcs11_adapter.h"
#include "session_pool.h"

#include <stddef.h>

#define KMS_OPS_OK 0
#define KMS_OPS_ERR_INVALID (-1)
#define KMS_OPS_ERR_UNAVAILABLE (-2)
#define KMS_OPS_ERR_NOMEM (-3)
#define KMS_OPS_STATUS_MAX 16u

/* 健康检查（无私钥/PIN 字段） */
typedef struct KmsOpsHealth
{
    int ready;                        /* 1 ready，0 degraded/down */
    int hsm_session_ok;               /* HSM 会话探测成功 */
    int hsm_pool_initialized;
    int hsm_pool_exhausted;
    char status[KMS_OPS_STATUS_MAX];  /* "ok"/"degraded"/"down" */
} KmsOpsHealth;
int kms_ops_health(KmsOpsHealth* out);

/* HSM 会话状态（复用 session_pool 探测；不输出 PIN/句柄密钥材料；不暴露 CKA 私钥属性） */
typedef struct KmsOpsHsmSession
{
    int pool_initialized;
    int session_ok;
    int exhausted;    /* probe rc == KMS_ERR_POOL_EXHAUSTED */
    int last_pool_rc; /* KMS_ERR_POOL_* 数字 */
} KmsOpsHsmSession;
int kms_ops_hsm_session_status(KmsOpsHsmSession* out);

/* 密钥列表（元数据+公钥，输出公钥字节；复用 kms_key_find_by_label / kms_key_meta_free / KmsKeyMeta；
   KMS_KEY_META_PRIVATE_FIELD_COUNT == 0；无私钥/PIN；仅读非私密属性 + 公钥对象 CKA_VALUE；逐条检查 CK_RV） */
int kms_ops_key_list(CK_SESSION_HANDLE session, KmsKeyMeta* out, size_t cap, size_t* out_count);
/* 调用方对每个元素 kms_key_meta_free；返回字段仅 句柄/标签/算法/key_type/disabled/公钥字节；公钥字节仅来自公钥对象 */

/* 审计日志查询（返回已脱敏内容；调用方先满足 mTLS/ACL） */
int kms_ops_audit_log(KmsAuditLog* log, char* out, size_t cap, size_t* out_len);

/* S6.1: 注册表/CRL 只读观测（不暴露私钥/PIN/证书 DER） */
typedef struct KmsOpsRegistryStatus
{
    size_t registry_effective_count;
    int registry_warning;
    unsigned long crl_number;
    unsigned long pending_crl_number;
    int crl_publish_pending;
    int crl_stale;
    int crl_warning;
    char last_crl_this_update[32];
    char last_crl_next_update[32];
    int crl_output_exists;
    int crl_output_readable;
} KmsOpsRegistryStatus;

int kms_ops_registry_status(const char* cert_registry_path, const char* crl_output_path, KmsOpsRegistryStatus* out);

#endif /* KMS_OPS_ENDPOINTS_H_ */
