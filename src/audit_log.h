/*
 * src/audit_log.h — R4-05 脱敏审计日志
 *
 * 审计事件字段白名单（唯一可记录字段）：timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event。
 * 禁止记录：私钥、PIN、待签原文、签名位串、CSR 私钥、任何私钥类字段、口令。
 * 输出格式固定单行：ts=<n> event=<s> op=<n> result=<n> session=<n> object=<n> key_id=<s>；
 * key_id 与 event 写入前清洗（去 =、换行、非可打印、限长、敏感串）；
 * 敏感缓冲用后 kms_mem_zeroize（复用 src/mem_guard，不重复造实现）。
 */
#ifndef KMS_AUDIT_LOG_H_
#define KMS_AUDIT_LOG_H_

#include "mem_guard.h"
#include "sign_request.h"

#include <stddef.h>

#define KMS_AUDIT_OK 0
#define KMS_AUDIT_ERR_INVALID (-1)
#define KMS_AUDIT_ERR_IO (-2)
#define KMS_AUDIT_ERR_NOMEM (-3)
#define KMS_AUDIT_LINE_MAX 512u
#define KMS_AUDIT_PATH_MAX 512u
#define KMS_AUDIT_EVENT_MAX 32u

/* 审计事件字段白名单（唯一可记录字段；无私钥/PIN/待签原文/签名位串/CSR/口令） */
typedef struct KmsAuditEvent
{
    unsigned long timestamp_ms;               /* 时间戳 */
    int event_code;                           /* 事件类型枚举 */
    int op;                                   /* KMS_SIGN_OP_SIGN/ISSUE 或运维类型；非密钥 */
    int result_code;                          /* 结果码 */
    unsigned long session;                    /* 句柄数字 */
    unsigned long object_handle;              /* 句柄数字 */
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID];     /* 密钥标识（非密钥材料） */
    char event[KMS_AUDIT_EVENT_MAX];          /* 事件名，如 sign/issue/ops/failover/config */
} KmsAuditEvent;

typedef struct KmsAuditLog
{
    char path[KMS_AUDIT_PATH_MAX];
    size_t count;
} KmsAuditLog;

int kms_audit_log_open(KmsAuditLog* log, const char* path); /* 截断创建；path 必填非空 */
int kms_audit_log_write(KmsAuditLog* log, const KmsAuditEvent* ev);
int kms_audit_log_read(const KmsAuditLog* log, char* out, size_t cap, size_t* out_len); /* 读回脱敏内容 */
int kms_audit_log_close(KmsAuditLog* log);
size_t kms_audit_log_count(const KmsAuditLog* log);
int kms_audit_line_is_clean(const char* line);          /* 1 干净；扫描敏感串，供 C 断言 */
int kms_audit_event_is_whitelisted(const KmsAuditEvent* ev); /* 字段白名单校验 */

#endif /* KMS_AUDIT_LOG_H_ */
