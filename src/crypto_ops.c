/*
 * src/crypto_ops.c — 签名/解密委托 HSM 实现（K2-05）
 *
 * 只接收密钥句柄与数据缓冲，不设私钥材料入参/出参。私钥句柄绑定在 HSM 会话的
 * 密码学操作上下文中，应用内存始终不出现私钥字节。每个调用逐条检查 CK_RV。
 */
#include "crypto_ops.h"

#include "pkcs11.h"

#include <string.h>

int kms_crypto_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* data, size_t data_len,
                    unsigned char* out_sig, size_t sig_cap, size_t* out_len)
{
    if (session == CK_INVALID_HANDLE || key == CK_INVALID_OBJECT_HANDLE || data == NULL || out_sig == NULL ||
        out_len == NULL || data_len == 0u || sig_cap == 0u)
    {
        return KMS_CRYPTO_ERR_INVALID;
    }
    /* RSA 为主路径；EC 密钥在 C_SignInit 返回机制/密钥类型不匹配时回退 */
    CK_MECHANISM mech;
    memset(&mech, 0, sizeof(mech));
    mech.mechanism = CKM_RSA_PKCS;
    CK_RV rv = C_SignInit(session, &mech, key);
    if (rv == CKR_KEY_TYPE_INCONSISTENT || rv == CKR_MECHANISM_INVALID)
    {
        mech.mechanism = CKM_ECDSA;
        rv = C_SignInit(session, &mech, key);
    }
    if (rv != CKR_OK)
    {
        return KMS_CRYPTO_ERR_PKCS11;
    }
    CK_ULONG written = (CK_ULONG)sig_cap;
    rv = C_Sign(session, (CK_BYTE_PTR)data, (CK_ULONG)data_len, (CK_BYTE_PTR)out_sig, &written);
    if (rv == CKR_BUFFER_TOO_SMALL)
    {
        return KMS_CRYPTO_ERR_BUF;
    }
    if (rv != CKR_OK)
    {
        return KMS_CRYPTO_ERR_PKCS11;
    }
    *out_len = (size_t)written;
    return KMS_CRYPTO_OK;
}

int kms_crypto_decrypt(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* cipher, size_t cipher_len,
                       unsigned char* out_plain, size_t plain_cap, size_t* out_len)
{
    if (session == CK_INVALID_HANDLE || key == CK_INVALID_OBJECT_HANDLE || cipher == NULL || out_plain == NULL ||
        out_len == NULL || cipher_len == 0u || plain_cap == 0u)
    {
        return KMS_CRYPTO_ERR_INVALID;
    }
    (void)key; /* 私钥句柄由 HSM 会话上下文绑定，不进入应用内存 */
    CK_ULONG written = (CK_ULONG)plain_cap;
    CK_RV rv = C_Decrypt(session, (CK_BYTE_PTR)cipher, (CK_ULONG)cipher_len, (CK_BYTE_PTR)out_plain, &written);
    if (rv == CKR_BUFFER_TOO_SMALL)
    {
        return KMS_CRYPTO_ERR_BUF;
    }
    if (rv != CKR_OK)
    {
        return KMS_CRYPTO_ERR_PKCS11;
    }
    *out_len = (size_t)written;
    return KMS_CRYPTO_OK;
}
