/*
 * src/pkcs11_adapter.c — 厂商 PKCS#11 适配层实现（K2-01）
 *
 * 每一个 PKCS#11 调用均逐条检查 CK_RV；失败返回统一负错误码，由上层执行清理。
 * 本文件不包含任何 PIN / 密钥字面量，也不提供密钥导出接口。
 */
#include "pkcs11_adapter.h"

#include <stdlib.h>
#include <string.h>

void kms_pkcs11_zeroize(void* buf, size_t len)
{
    volatile unsigned char* p = (volatile unsigned char*)buf;
    if (p == NULL)
    {
        return;
    }
    while (len > 0u)
    {
        *p++ = 0U;
        --len;
    }
}

int kms_pkcs11_initialize(void)
{
    CK_RV rv = C_Initialize(NULL);
#if KMS_PKCS11_TOLERATE_ALREADY_INIT
    if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)
    {
        return KMS_ERR_PKCS11;
    }
#else
    if (rv != CKR_OK)
    {
        return KMS_ERR_PKCS11;
    }
#endif
    return 0;
}

int kms_pkcs11_finalize(void)
{
    CK_RV rv = C_Finalize(NULL);
    return rv == CKR_OK ? 0 : KMS_ERR_PKCS11;
}

int kms_pkcs11_open_session(CK_SESSION_HANDLE* out_session)
{
    if (out_session == NULL)
    {
        return KMS_ERR_INVALID_ARG;
    }
    *out_session = CK_INVALID_HANDLE;
    CK_RV rv = C_OpenSession(KMS_PKCS11_SLOT_ID, KMS_PKCS11_SESSION_FLAGS, NULL, NULL, out_session);
    if (rv != CKR_OK)
    {
        *out_session = CK_INVALID_HANDLE;
        return KMS_ERR_PKCS11;
    }
    return 0;
}

int kms_pkcs11_close_session(CK_SESSION_HANDLE session)
{
    if (session == CK_INVALID_HANDLE)
    {
        return KMS_ERR_INVALID_ARG;
    }
    CK_RV rv = C_CloseSession(session);
    return rv == CKR_OK ? 0 : KMS_ERR_PKCS11;
}

int kms_pkcs11_login(CK_SESSION_HANDLE session, const unsigned char* pin, size_t pin_len)
{
    if (session == CK_INVALID_HANDLE || pin == NULL || pin_len == 0u)
    {
        return KMS_ERR_INVALID_ARG;
    }
    CK_RV rv = C_Login(session, KMS_PKCS11_LOGIN_USER_TYPE, (CK_BYTE_PTR)pin, (CK_ULONG)pin_len);
    return rv == CKR_OK ? 0 : KMS_ERR_PKCS11;
}

int kms_pkcs11_read_pin_env(const char* env_name, char* buf, size_t buf_cap, size_t* out_len)
{
    if (env_name == NULL || buf == NULL || buf_cap == 0u || out_len == NULL)
    {
        return KMS_ERR_INVALID_ARG;
    }
    const char* value = getenv(env_name);
    if (value == NULL || value[0] == '\0')
    {
        return KMS_ERR_PIN_ENV;
    }
    size_t len = strlen(value);
    if (len >= buf_cap)
    {
        return KMS_ERR_PIN_ENV;
    }
    memcpy(buf, value, len + 1u);
    *out_len = len;
    return 0;
}
