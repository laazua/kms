/*
 * tests/integration/test_nonexportable.c — K2-06 私钥不可导出集成测试（真实 C 断言）
 *
 * 覆盖：RSA/ECDSA 私钥导出尝试 100% 被 HSM 拒绝（CKR_ATTRIBUTE_SENSITIVE /
 * CKR_ATTRIBUTE_TYPE_INVALID）、应用缓冲不产生任何私钥字节、元数据无私钥字段。
 * 断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "key_manager.h"
#include "pkcs11.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define SESSION ((CK_SESSION_HANDLE)1UL)

static int buffer_all_zero(const unsigned char* buf, size_t len)
{
    volatile const unsigned char* p = buf;
    for (size_t i = 0u; i < len; ++i)
    {
        if (p[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static void attempt_and_assert(CK_OBJECT_HANDLE priv, int expected_attr_rv)
{
    unsigned char out[64];
    memset(out, 0xdd, sizeof(out));
    ASSERT(kms_key_export_private_attempt(SESSION, priv, out, sizeof(out)) == KMS_KEY_ERR_EXPORT_DENIED,
           "私钥导出尝试必须 100% 被拒绝");
    ASSERT(buffer_all_zero(out, sizeof(out)) == 1, "导出尝试后应用缓冲不得含任何私钥字节");

    CK_BBOOL value = CK_TRUE;
    CK_ATTRIBUTE value_attr = {CKA_VALUE, &value, sizeof(value)};
    ASSERT(C_GetAttributeValue(SESSION, priv, &value_attr, 1u) == (CK_RV)expected_attr_rv,
           "CKA_VALUE 读回应被 HSM 拒绝");
    CK_ATTRIBUTE exponent_attr = {CKA_PRIVATE_EXPONENT, &value, sizeof(value)};
    ASSERT(C_GetAttributeValue(SESSION, priv, &exponent_attr, 1u) == CKR_ATTRIBUTE_SENSITIVE,
           "CKA_PRIVATE_EXPONENT 读回应被 HSM 拒绝");
}

int main(void)
{
    kms_stub_reset();
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "元数据接口不得暴露私钥字段");

    KmsKeyMeta rsa;
    memset(&rsa, 0, sizeof(rsa));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "nonexport-rsa", &rsa) == KMS_KEY_OK, "RSA 密钥生成成功");
    KmsKeyMeta ec;
    memset(&ec, 0, sizeof(ec));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_ECDSA, "nonexport-ec", &ec) == KMS_KEY_OK, "ECDSA 密钥生成成功");

    attempt_and_assert(rsa.private_handle, (int)CKR_ATTRIBUTE_SENSITIVE);
    attempt_and_assert(ec.private_handle, (int)CKR_ATTRIBUTE_SENSITIVE);

    /* HSM 也可能以 CKR_ATTRIBUTE_TYPE_INVALID 拒绝敏感属性 */
    kms_stub_set_attr_rv(CKA_VALUE, CKR_ATTRIBUTE_TYPE_INVALID);
    attempt_and_assert(rsa.private_handle, (int)CKR_ATTRIBUTE_TYPE_INVALID);
    attempt_and_assert(ec.private_handle, (int)CKR_ATTRIBUTE_TYPE_INVALID);

    kms_key_meta_free(&rsa);
    kms_key_meta_free(&ec);
    ASSERT(kms_key_destroy(SESSION, rsa.private_handle) == KMS_KEY_OK, "销毁 RSA 密钥");
    ASSERT(kms_key_destroy(SESSION, ec.private_handle) == KMS_KEY_OK, "销毁 ECDSA 密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "不可导出测试后无对象泄漏");

    printf("test_nonexportable 集成测试全部通过（导出拒绝率 100%%，应用缓冲无私钥字节）\n");
    return 0;
}
