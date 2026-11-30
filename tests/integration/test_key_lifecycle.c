/*
 * tests/integration/test_key_lifecycle.c — K2-09 密钥生命周期集成测试（真实 C 断言）
 *
 * 跨模块协作：会话池获取会话 → key_manager 生成 → 按标签检索元数据 →
 * crypto_ops 签名/解密 → 禁用 → 销毁 → 会话/库清理。断言每步返回值、
 * stub 调用序列顺序与无会话/对象句柄泄漏。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crypto_ops.h"
#include "key_manager.h"
#include "pkcs11.h"
#include "session_pool.h"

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

/* 从 from 之后查找 token，返回 token 之后的指针，用于验证调用顺序 */
static const char* expect_after(const char* from, const char* token, const char* msg)
{
    const char* found = strstr(from, token);
    ASSERT(found != NULL, msg);
    return found + strlen(token);
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "lifecycle-pin", 1) == 0, "注入伪 PIN 环境变量");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 50) == 0, "会话池初始化成功");

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == 0, "从会话池获取会话成功");
    ASSERT(session != CK_INVALID_HANDLE, "会话句柄有效");

    KmsKeyMeta generated;
    memset(&generated, 0, sizeof(generated));
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "lifecycle-key", &generated) == KMS_KEY_OK, "密钥生成成功");
    CK_OBJECT_HANDLE priv = generated.private_handle;
    ASSERT(priv != CK_INVALID_OBJECT_HANDLE, "私钥句柄有效");
    kms_key_meta_free(&generated);

    KmsKeyMeta found;
    memset(&found, 0, sizeof(found));
    ASSERT(kms_key_find_by_label(session, "lifecycle-key", &found) == KMS_KEY_OK, "按标签检索成功");
    ASSERT(found.private_handle == priv, "检索得到同一私钥句柄");
    ASSERT(found.disabled == 0, "新生成密钥未禁用");
    kms_key_meta_free(&found);

    const unsigned char data[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    unsigned char sig[64];
    unsigned char plain[64];
    size_t sig_len = 0u;
    size_t plain_len = 0u;
    ASSERT(kms_crypto_sign(session, priv, data, sizeof(data), sig, sizeof(sig), &sig_len) == KMS_CRYPTO_OK,
           "生命周期内签名成功");
    ASSERT(sig_len > 0u, "签名输出非空");
    ASSERT(kms_crypto_decrypt(session, priv, data, sizeof(data), plain, sizeof(plain), &plain_len) == KMS_CRYPTO_OK,
           "生命周期内解密成功");
    ASSERT(plain_len > 0u, "解密输出非空");

    ASSERT(kms_key_disable(session, priv) == KMS_KEY_OK, "禁用密钥成功");
    memset(&found, 0, sizeof(found));
    ASSERT(kms_key_find_by_label(session, "lifecycle-key", &found) == KMS_KEY_ERR_NOT_FOUND,
           "禁用后按标签检索不再返回可用句柄");
    ASSERT(kms_key_destroy(session, priv) == KMS_KEY_OK, "销毁密钥成功");
    ASSERT(kms_stub_live_object_count() == 0u, "生命周期结束后无对象句柄泄漏");

    ASSERT(kms_pool_release(session) == 0, "归还会话成功");
    ASSERT(kms_pool_cleanup_thread() == 0, "线程退出前关闭会话成功");
    ASSERT(kms_stub_open_handle_count() == 0u, "清理后无未关闭会话");
    ASSERT(kms_pool_finalize() == 0, "C_Finalize 成功");
    ASSERT(kms_stub_call_count("C_Finalize") == 1, "C_Finalize 调用一次");
    ASSERT(unsetenv("KMS_TEST_PIN") == 0, "清理伪 PIN 环境变量");

    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    const char* cursor = log;
    cursor = expect_after(cursor, "C_GenerateKeyPair", "调用序列：先生成密钥");
    cursor = expect_after(cursor, "C_FindObjectsInit", "调用序列：生成后按标签检索");
    cursor = expect_after(cursor, "C_FindObjectsFinal", "调用序列：检索结束");
    cursor = expect_after(cursor, "C_Sign", "调用序列：检索后签名");
    cursor = expect_after(cursor, "C_Decrypt", "调用序列：签名后解密");
    cursor = expect_after(cursor, "C_SetAttributeValue", "调用序列：解密后禁用");
    cursor = expect_after(cursor, "C_DestroyObject", "调用序列：禁用后销毁");
    cursor = expect_after(cursor, "C_CloseSession", "调用序列：销毁后关闭会话");
    (void)expect_after(cursor, "C_Finalize", "调用序列：最后调用 C_Finalize");

    printf("test_key_lifecycle 集成测试全部通过（生成→检索→签名/解密→禁用→销毁→清理）\n");
    return 0;
}
