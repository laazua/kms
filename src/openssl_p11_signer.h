/*
 * src/openssl_p11_signer.h — C3-05 OpenSSL ↔ PKCS#11 签名委托桥接接口
 *
 * 等价 ENGINE/provider 委托点：OpenSSL 侧只提供待签数据（TBS）和摘要算法，
 * 签名唯一经 crypto_ops 的 kms_crypto_sign → C_Sign 在 HSM 内完成。
 * 桥接只持会话句柄、私钥句柄、摘要与签名缓冲，不接收/缓存/导出私钥字节。
 */
#ifndef KMS_OPENSSL_P11_SIGNER_H_
#define KMS_OPENSSL_P11_SIGNER_H_

#include "key_manager.h"

#include <stddef.h>

#define KMS_SIGNER_OK 0
#define KMS_SIGNER_ERR_INVALID (-1)
#define KMS_SIGNER_ERR_DIGEST (-2)
#define KMS_SIGNER_ERR_MEM (-3)
#define KMS_SIGNER_ERR_PKCS11 (-4)
#define KMS_SIGNER_ERR_BUF (-5)

/**
 * 经 PKCS#11 委托 HSM 对 data 签名。
 * RSA：OpenSSL 计算 SHA-256 摘要并按 PKCS#1 v1.5 DigestInfo 封装后交 C_Sign；
 * EC：OpenSSL 计算摘要后以裸摘要交 C_Sign（ECDSA）。
 * @param key_algorithm KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA
 * @param digest_nid    OpenSSL 摘要 NID（如 NID_sha256）
 */
int kms_p11_signer_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* data, size_t data_len,
                        int key_algorithm, int digest_nid, unsigned char* out_sig, size_t sig_cap, size_t* out_len);

/** 仅测试用：最近一次调用的内部摘要/DigestInfo 缓冲是否已 volatile 回读为全零。 */
int kms_signer_buffers_zeroized(void);

#endif /* KMS_OPENSSL_P11_SIGNER_H_ */
