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

#define KMS_SIGN_REQ_OK 0
#define KMS_SIGN_REQ_ERR_INVALID (-1)
#define KMS_SIGN_REQ_ERR_PARSE (-2)
#define KMS_SIGN_REQ_ERR_RANGE (-3)
#define KMS_SIGN_REQ_ERR_DENIED (-4)
#define KMS_SIGN_REQ_ERR_SIGN (-5)
#define KMS_SIGN_REQ_ERR_PKCS11 (-6)
#define KMS_SIGN_OP_SIGN 1
#define KMS_SIGN_OP_ISSUE 2
#define KMS_SIGN_REQ_MAX_DATA 1048576u
#define KMS_SIGN_REQ_MAX_KEY_ID 64u

typedef struct KmsSignRequest
{
    int op;                               /* KMS_SIGN_OP_SIGN / KMS_SIGN_OP_ISSUE */
    int digest_nid;                       /* NID_sha256 等 OpenSSL 摘要 NID */
    const unsigned char* data;            /* 待签数据或摘要（公开材料）；op=ISSUE 时为 CSR（DER/PEM） */
    size_t data_len;                      /* 0 < data_len <= KMS_SIGN_REQ_MAX_DATA */
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID]; /* 密钥标识/标签，非私钥 */
    int key_algorithm;                    /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
    const char* template_json;            /* 模板参数（KmsIssueParams 公开字段子集），可空 */
} KmsSignRequest;

typedef struct KmsSignResponse
{
    unsigned char* sig; /* 签名结果，调用方 kms_sign_response_free 释放 */
    size_t sig_len;
    unsigned char* cert_der; /* ISSUE 响应：证书 DER，调用方释放 */
    size_t cert_der_len;
} KmsSignResponse;

int kms_sign_request_parse(const char* wire, size_t len, KmsSignRequest* out, char* err, size_t err_cap);
int kms_sign_request_handle(CK_SESSION_HANDLE session, const KmsSignRequest* req, KmsSignResponse* out, char* err,
                            size_t err_cap);
void kms_sign_response_free(KmsSignResponse* resp);
int kms_sign_wire_no_private_field(const char* wire, size_t len); /* 仅测试用 */

/* 额外：释放 kms_sign_request_parse 产出的 owned 缓冲（零化+解锁+释放）。 */
void kms_sign_request_free(KmsSignRequest* req);
/* 仅测试用：最近一次释放的请求缓冲是否已 volatile 回读为全零。 */
int kms_sign_request_last_buffer_zeroized(void);

#endif /* KMS_SIGN_REQUEST_H_ */
