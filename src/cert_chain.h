/*
 * src/cert_chain.h — C3-08 证书链验证接口
 *
 * 纯公开材料验证：唯一信任锚为显式传入的根 CA 证书，中间证书仅由 untrusted 提供；
 * 不取系统默认 CA 库、不从待验链自选锚点，无 PKCS#11 调用、无私钥入参。
 */
#ifndef KMS_CERT_CHAIN_H_
#define KMS_CERT_CHAIN_H_

#include <openssl/x509.h>

#include <stddef.h>

#define KMS_CHAIN_OK 0
#define KMS_CHAIN_ERR_INVALID (-1)
#define KMS_CHAIN_ERR_VERIFY (-2)
#define KMS_CHAIN_ERR_ALLOC (-3)

/**
 * 验证 leaf → 中间 CA（untrusted）→ trust_anchor 证书链。
 * @param untrusted       仅提供中间 CA 证书（借用指针，本函数不释放元素）
 * @param trust_anchor    唯一信任锚（根 CA 证书）
 * @param err             错误缓冲；成功时为空串，失败时写非空可读错误信息
 */
int kms_chain_verify(X509* leaf, X509* const* untrusted, size_t untrusted_count, X509* trust_anchor, char* err,
                     size_t err_cap);

#endif /* KMS_CERT_CHAIN_H_ */
