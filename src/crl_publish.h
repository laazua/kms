#ifndef KMS_CRL_PUBLISH_H_
#define KMS_CRL_PUBLISH_H_

#include "cert_registry.h"
#include "pkcs11_adapter.h"

#include <stddef.h>
#include <stdint.h>

#define KMS_CRL_PUB_OK 0
#define KMS_CRL_PUB_ERR_INVALID (-1)
#define KMS_CRL_PUB_ERR_IO (-2)
#define KMS_CRL_PUB_ERR_STATE (-3)
#define KMS_CRL_PUB_ERR_SIGN (-4)
#define KMS_CRL_PUB_ERR_TOO_LARGE (-5)
#define KMS_CRL_PUB_ERR_NOT_FOUND (-6)
#define KMS_CRL_PUB_ERR_CORRUPT (-7)

#define KMS_CRL_PUB_MAX_DER (16u * 1024u * 1024u)
#define KMS_CRL_PUB_WARN_DER (12u * 1024u * 1024u)

typedef struct KmsCrlState
{
    uint64_t crl_number;
    int has_pending;
    uint64_t pending_crl_number;
    char pending_crl_sha256[65]; /* hex64 or empty */
    int stale;                   /* 1=CRL 需重新发布 */
    char last_this_update[32];   /* UTC ISO8601 "YYYY-MM-DDTHH:MM:SSZ" or "" */
    char last_next_update[32];   /* UTC ISO8601 "YYYY-MM-DDTHH:MM:SSZ" or "" */
} KmsCrlState;

/* sidecar 路径：<cert_registry_path>.state.json */
int kms_crl_state_path(const char* cert_registry_path, char* out, size_t cap);

/* 加载 state；文件不存在则初始化 {crl_number:0,pending_crl_number:null,pending_crl_sha256:null,stale:false,last_this_update:"",last_next_update:""}。
 * 若 pending_crl_number 非空，执行 spec-6 恢复规则：
 *  - 读取已发布 CRL DER，解析 CRL Number；若 pending_crl_sha256 非空且 number/sha256 匹配
 *    -> finalized（crl_number=pending, pending 清空），*out_recovered=1, *out_recovery="recovered_published"
 *  - 否则 -> consumed_not_published（crl_number=max(crl_number,pending), pending 清空, stale=1）
 *    *out_recovered=1, *out_recovery="consumed_not_published"
 * 恢复过程不得复用已占用 number。 */
int kms_crl_state_load_recover(const char* cert_registry_path, const char* crl_output_path, KmsCrlState* out,
                               int* out_recovered, char* out_recovery, size_t recovery_cap, char* err, size_t err_cap);

/* 将 registry 标记 stale=1 并持久化 state（tmp+fsync+rename 0600）。 */
int kms_crl_state_mark_stale(const char* cert_registry_path, char* err, size_t err_cap);

/* 读取 state（不执行恢复），供 ops/status 使用。 */
int kms_crl_state_read(const char* cert_registry_path, KmsCrlState* out, char* err, size_t err_cap);

/* 执行 CRL_PUBLISH 5 步事务（spec-6 F6-06 冻结）：
 * 1) target=max(crl_number,pending||0)+1，持久化 pending_crl_number=target,pending_crl_sha256=null
 * 2) 生成含 CRL Number=target 的 CRL DER，经 HSM C_Sign 签名，计算 SHA-256
 * 3) 持久化 pending_crl_sha256=<sha256>
 * 4) tmp+fsync+rename 发布到 crl_output_path（0644），不覆盖前：rename 成功前旧 CRL 有效
 * 5) finalized: crl_number=target,pending 清空, stale=0, last_this/next 更新并持久化
 * 失败语义：1-4 任一步失败返回 KMS_CRL_PUB_ERR_SIGN/IO/TOO_LARGE，不覆盖已有有效 CRL；
 * 步骤5失败返回 KMS_CRL_PUB_ERR_STATE，CRL 已发布但 state 未 finalized，不回滚。
 * CRL 输入：registry 当前状态为 revoked 的所有证书条目（按 serial 去重取最新记录）。
 * key_algorithm 必须为 KMS_KEY_ALG_RSA 或 KMS_KEY_ALG_ECDSA，且由调用方按第 10 节从 CA 密钥元数据解析后传入；非法值返回 KMS_CRL_PUB_ERR_INVALID，不调用 HSM。
 */
int kms_crl_publish(KmsCertRegistry* registry, const char* cert_registry_path, const char* crl_output_path,
                    int crl_validity_seconds, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                    int key_algorithm, const char* issuer_cn, uint64_t* out_crl_number, char* err, size_t err_cap);

/* 读取最新已发布 CRL DER；不存在返回 NOT_FOUND。 */
int kms_crl_read_published(const char* crl_output_path, unsigned char* out, size_t cap, size_t* out_len, char* err,
                           size_t err_cap);

#endif /* KMS_CRL_PUBLISH_H_ */
