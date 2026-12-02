/*
 * src/sign_request.h — R4-01 REST 签名请求解析与响应构造
 *
 * wire 格式为固定字段子集的小 JSON：op / digest / data_b64 / key_id / alg / template。
 * data_b64 用 OpenSSL EVP_DecodeBlock 解码；未知字段（尤其私钥类字段）一律拒绝。
 * 请求只含公开待签数据/摘要、密钥标识与模板参数，不含任何私钥材料；
 * 响应只含签名（SIGN）或证书 DER（ISSUE），不含私钥。
 * 请求缓冲与响应临时量经 src/mem_guard 锁定并用后零化。
 */
#ifndef KMS_SIGN_REQUEST_H_
#define KMS_SIGN_REQUEST_H_

#include "key_manager.h"

#include <stddef.h>

typedef struct KmsCertRegistry KmsCertRegistry; /* forward decl，S6.1 证书注册表 */
typedef struct KmsAuditLog KmsAuditLog;         /* forward decl，S6.2 审计 */

#define KMS_SIGN_REQ_OK 0
#define KMS_SIGN_REQ_ERR_INVALID (-1)
#define KMS_SIGN_REQ_ERR_PARSE (-2)
#define KMS_SIGN_REQ_ERR_RANGE (-3)
#define KMS_SIGN_REQ_ERR_DENIED (-4)
#define KMS_SIGN_REQ_ERR_SIGN (-5)
#define KMS_SIGN_REQ_ERR_PKCS11 (-6)
#define KMS_SIGN_REQ_ERR_UNSUPPORTED (-7)       /* op 5-7 预留拒绝（S6.2 中 5-7 已实现） */
#define KMS_SIGN_REQ_ERR_NOT_FOUND (-8)         /* CERT_QUERY 不存在 */
#define KMS_SIGN_REQ_ERR_REGISTRY_WRITE (-9)    /* 登记写入失败 */
#define KMS_SIGN_REQ_ERR_REGISTRY_FULL (-10)    /* 注册表满 */
#define KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT (-11) /* 注册表损坏 */
#define KMS_SIGN_REQ_ERR_ALREADY_REVOKED (-12)  /* F6-05 已吊销 */
#define KMS_SIGN_REQ_ERR_NOT_ACTIVE (-13)       /* F6-05 非 active/revoked */
#define KMS_SIGN_REQ_ERR_CRL_PUBLISH (-14)      /* CRL 发布失败 */
#define KMS_SIGN_REQ_ERR_CRL_STATE (-15)        /* CRL state finalized 失败 */
#define KMS_SIGN_REQ_ERR_CRL_TOO_LARGE (-16)    /* CRL 超 16MiB */

#define KMS_SIGN_OP_SIGN 1
#define KMS_SIGN_OP_ISSUE 2
#define KMS_SIGN_OP_CERT_QUERY 3
#define KMS_SIGN_OP_CERT_LIST 4
#define KMS_SIGN_OP_CERT_REVOKE 5  /* S6.1 预留，dispatch 返回 UNSUPPORTED */
#define KMS_SIGN_OP_CRL_PUBLISH 6  /* S6.1 预留 */
#define KMS_SIGN_OP_CRL_GET 7      /* S6.1 预留 */

#define KMS_SIGN_REQ_MAX_DATA 1048576u
#define KMS_SIGN_REQ_MAX_KEY_ID 64u
#define KMS_SIGN_REQ_SERIAL_MAX 64u
#define KMS_SIGN_REQ_FPR_HEX_LEN 64u

typedef struct KmsSignRequest
{
    int op;                               /* KMS_SIGN_OP_SIGN / KMS_SIGN_OP_ISSUE / CERT_QUERY/LIST/... */
    int digest_nid;                       /* NID_sha256 等 OpenSSL 摘要 NID */
    const unsigned char* data;            /* 待签数据或摘要（公开材料）；op=ISSUE 时为 CSR（DER/PEM） */
    size_t data_len;                      /* 0 < data_len <= KMS_SIGN_REQ_MAX_DATA */
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID]; /* 密钥标识/标签，非私钥 */
    int key_algorithm;                    /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
    const char* template_json;            /* 模板参数（KmsIssueParams 公开字段子集），可空 */
    /* S6.1 新增 */
    char serial[KMS_SIGN_REQ_SERIAL_MAX + 1];              /* CERT_QUERY: hex 1-64 */
    int has_serial;                                         /* 0/1 */
    char fingerprint_sha256[KMS_SIGN_REQ_FPR_HEX_LEN + 1]; /* CERT_QUERY: hex 64 */
    int has_fingerprint;                                    /* 0/1 */
    int limit;                                              /* CERT_LIST: 默认50 */
    int offset;                                             /* CERT_LIST: 默认0 */
    /* S6.2 新增 */
    int revoke_reason;     /* CERT_REVOKE: 0-6 */
    int has_revoke_reason; /* 0/1 */
} KmsSignRequest;

typedef struct KmsSignResponse
{
    unsigned char* sig; /* 签名结果，调用方 kms_sign_response_free 释放 */
    size_t sig_len;
    unsigned char* cert_der; /* ISSUE 响应：证书 DER，调用方释放 */
    size_t cert_der_len;
    /* S6.1 新增：query/list JSON 响应体（UTF-8, NUL 结尾），调用方 kms_sign_response_free 释放 */
    char* json_body;
    size_t json_body_len;
} KmsSignResponse;

typedef struct KmsSignDispatchCtx
{
    CK_SESSION_HANDLE session;
    KmsCertRegistry* registry;
    const char* cert_registry_path; /* CRL state sidecar 定位 */
    const char* crl_output_path;    /* CRL 发布路径 */
    int crl_validity_seconds;
    const char* ca_key_id;    /* 用于查找 CA 私钥句柄，来自 KmsServerConfig.ca_key_id */
    int ca_key_algorithm;     /* KMS_KEY_ALG_RSA/KMS_KEY_ALG_ECDSA；op6 时由 ca_key_id 查 KmsKeyMeta.algorithm 得到 */
    const char* issuer_cn;    /* CRL issuer CN；NULL/空时 dispatch 视为 "KMS Sub CA" */
    KmsAuditLog* audit;       /* 可选，CRL_PUBLISH_RECOVERED/发布审计 */
} KmsSignDispatchCtx;

int kms_sign_request_parse(const char* wire, size_t len, KmsSignRequest* out, char* err, size_t err_cap);
int kms_sign_request_handle_ctx(const KmsSignDispatchCtx* ctx, const KmsSignRequest* req, KmsSignResponse* out, char* err,
                                size_t err_cap);
int kms_sign_request_handle(CK_SESSION_HANDLE session, KmsCertRegistry* registry, const KmsSignRequest* req,
                            KmsSignResponse* out, char* err, size_t err_cap);
void kms_sign_response_free(KmsSignResponse* resp);
int kms_sign_wire_no_private_field(const char* wire, size_t len); /* 仅测试用 */

/* 额外：释放 kms_sign_request_parse 产出的 owned 缓冲（零化+解锁+释放）。 */
void kms_sign_request_free(KmsSignRequest* req);
/* 仅测试用：最近一次释放的请求缓冲是否已 volatile 回读为全零。 */
int kms_sign_request_last_buffer_zeroized(void);

#endif /* KMS_SIGN_REQUEST_H_ */
