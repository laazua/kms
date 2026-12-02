/*
 * src/cert_registry.h — S6.1 文件型证书注册表（JSONL append-only）
 */
#ifndef KMS_CERT_REGISTRY_H_
#define KMS_CERT_REGISTRY_H_

#include "audit_log.h"

#include <stddef.h>

#define KMS_CERT_REG_OK 0
#define KMS_CERT_REG_ERR_INVALID (-1)
#define KMS_CERT_REG_ERR_IO (-2)
#define KMS_CERT_REG_ERR_NOT_FOUND (-3)
#define KMS_CERT_REG_ERR_DUPLICATE_SERIAL (-4)
#define KMS_CERT_REG_ERR_FULL (-5)
#define KMS_CERT_REG_ERR_CORRUPT (-6)

#define KMS_CERT_REG_SERIAL_HEX_MAX 64u
#define KMS_CERT_REG_FPR_HEX_LEN 64u
#define KMS_CERT_REG_SUBJECT_MAX 256u
#define KMS_CERT_REG_ISSUER_MAX 256u
#define KMS_CERT_REG_TIME_MAX 32u /* "YYYY-MM-DDTHH:MM:SSZ" + NUL */
#define KMS_CERT_REG_KEY_ID_MAX 64u
#define KMS_CERT_REG_STATUS_MAX 16u
#define KMS_CERT_REG_RECORD_MAX 8192u
#define KMS_CERT_REG_EFFECTIVE_MAX 10000u
#define KMS_CERT_REG_FILE_MAX (64u * 1024u * 1024u)
#define KMS_CERT_REG_WARN_EFFECTIVE 8000u
#define KMS_CERT_REG_WARN_FILE (48u * 1024u * 1024u)

typedef struct KmsCertRecord
{
    char serial[KMS_CERT_REG_SERIAL_HEX_MAX + 1];          /* hex, 1-64 */
    char subject_cn[KMS_CERT_REG_SUBJECT_MAX];
    char issuer_cn[KMS_CERT_REG_ISSUER_MAX];
    char not_before[KMS_CERT_REG_TIME_MAX];                /* UTC ISO8601 */
    char not_after[KMS_CERT_REG_TIME_MAX];                 /* UTC ISO8601 */
    char fingerprint_sha256[KMS_CERT_REG_FPR_HEX_LEN + 1]; /* hex, 64 */
    char* cert_der_b64;                                    /* malloc 所有权，调用方 kms_cert_record_free */
    size_t cert_der_b64_len;
    char status[KMS_CERT_REG_STATUS_MAX];   /* "active"|"revoked"|"expired" */
    char revoked_at[KMS_CERT_REG_TIME_MAX]; /* active 时为空字符串 "" */
    int revoke_reason;                      /* active 时为 -1 */
    char key_id[KMS_CERT_REG_KEY_ID_MAX];
    char issued_at[KMS_CERT_REG_TIME_MAX]; /* UTC ISO8601 */
} KmsCertRecord;

typedef struct KmsCertRegistry KmsCertRegistry; /* opaque */

int kms_cert_registry_open(const char* path, KmsCertRegistry** out, KmsAuditLog* audit, char* err, size_t err_cap);
void kms_cert_registry_close(KmsCertRegistry* reg);
int kms_cert_registry_append_issue(KmsCertRegistry* reg, const KmsCertRecord* rec, char* err, size_t err_cap);
/* S6.1 测试/扩展辅助：允许同 serial 追加（吊销场景）；不增加有效记录数但计入文件大小。 */
int kms_cert_registry_append_record(KmsCertRegistry* reg, const KmsCertRecord* rec, char* err, size_t err_cap);
int kms_cert_registry_query(KmsCertRegistry* reg, const char* serial, const char* fingerprint_sha256,
                            KmsCertRecord* out, char* err, size_t err_cap);
int kms_cert_registry_list(KmsCertRegistry* reg, int offset, int limit, KmsCertRecord* out_items, size_t cap,
                           size_t* out_count, size_t* out_total, char* err, size_t err_cap);
int kms_cert_registry_count_effective(KmsCertRegistry* reg, size_t* out_count, char* err, size_t err_cap);
int kms_cert_registry_warning(KmsCertRegistry* reg, int* out_warn, char* err, size_t err_cap);
void kms_cert_record_free(KmsCertRecord* rec);
void kms_cert_record_free_array(KmsCertRecord* items, size_t count);

#endif /* KMS_CERT_REGISTRY_H_ */
