/*
 * src/crypto_ops.h — 签名与解密统一经 PKCS#11 委托 HSM（K2-05）
 *
 * 接口只接受密钥句柄、待签数据/密文与输出缓冲，不设私钥材料入参或出参；
 * 私钥只以 CK_OBJECT_HANDLE 形式出现，签名/解密由 HSM 内部完成。
 */
#ifndef KMS_CRYPTO_OPS_H_
#define KMS_CRYPTO_OPS_H_

#include "pkcs11_adapter.h"

#include <stddef.h>

#ifndef CK_INVALID_OBJECT_HANDLE
#define CK_INVALID_OBJECT_HANDLE ((CK_OBJECT_HANDLE)0UL)
#endif

#define KMS_CRYPTO_OK 0
#define KMS_CRYPTO_ERR_INVALID (-1)
#define KMS_CRYPTO_ERR_PKCS11 (-2)
#define KMS_CRYPTO_ERR_BUF (-3)

/**
 * 经 C_Sign 委托 HSM 签名。
 * @param key 私钥对象句柄（应用不持有私钥材料）
 */
int kms_crypto_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* data, size_t data_len,
                    unsigned char* out_sig, size_t sig_cap, size_t* out_len);

/** 经 C_Decrypt 委托 HSM 解密。 */
int kms_crypto_decrypt(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* cipher, size_t cipher_len,
                       unsigned char* out_plain, size_t plain_cap, size_t* out_len);

#endif /* KMS_CRYPTO_OPS_H_ */
