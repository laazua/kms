/*
 * tests/integration/test_rotation.c — S2.3 轮转全流程 + PIN 配置切换跨模块集成测试（真实 C 断言）
 *
 * 跨模块协作：会话池获取会话 → pin_provider 按来源取 PIN → 登录 → key_rotation 轮转 →
 * crypto_ops 分别用新/旧句柄签名断言 → PIN 来源切换后重新登录再轮转 → 清理。
 * 断言每步返回值、stub 调用序列顺序与无会话/对象句柄泄漏。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crypto_ops.h"
#include "key_manager.h"
#include "key_rotation.h"
#include "pin_provider.h"
#include "pkcs11.h"
#include "session_pool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define PIN_ENV "KMS_ROTATION_TEST_PIN"
#define SIGN_DATA ((const unsigned char*)"integration-data")

static const char* expect_after(const char* from, const char* token, const char* msg)
{
    const char* found = strstr(from, token);
    ASSERT(found != NULL, msg);
    return found + strlen(token);
}

static void login_with_pin(CK_SESSION_HANDLE session, const KmsPinConfig* config, const char* msg)
{
    KmsPinBuffer pin;
    memset(&pin, 0, sizeof(pin));
    ASSERT(kms_pin_acquire(config, &pin) == KMS_PIN_OK, msg);
    ASSERT(pin.len > 0u && pin.locked == 1, "取到的 PIN 应非空且已锁定");
    ASSERT(kms_pkcs11_login(session, pin.bytes, pin.len) == 0, "用配置来源的 PIN 登录应成功");
    const volatile unsigned char* bytes = (const volatile unsigned char*)pin.bytes;
    ASSERT(kms_pin_release(&pin) == KMS_PIN_OK, "释放 PIN 应成功");
    for (size_t i = 0u; i < KMS_PIN_MAX_LEN; ++i)
    {
        ASSERT(bytes[i] == 0U, "登录后 PIN 缓冲必须逐字节零化");
    }
}

static void sign_expect(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, int should_pass, const char* msg)
{
    unsigned char sig[64];
    size_t sig_len = 0u;
    memset(sig, 0, sizeof(sig));
    int rc = kms_crypto_sign(session, handle, SIGN_DATA, strlen((const char*)SIGN_DATA), sig, sizeof(sig), &sig_len);
    if (should_pass)
    {
        ASSERT(rc == KMS_CRYPTO_OK && sig_len > 0u, msg);
    }
    else
    {
        ASSERT(rc != KMS_CRYPTO_OK && sig_len == 0u, msg);
    }
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv(PIN_ENV, "env-integration-pin", 1) == 0, "注入环境变量伪 PIN");
    ASSERT(kms_pool_init(PIN_ENV, 4, 50) == 0, "会话池初始化成功");

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == 0, "从会话池获取会话成功");
    ASSERT(session != CK_INVALID_HANDLE, "会话句柄有效");

    KmsPinConfig config;
    memset(&config, 0, sizeof(config));
    config.source = KMS_PIN_SOURCE_ENV;
    config.env_name = PIN_ENV;
    login_with_pin(session, &config, "环境变量来源 PIN 获取应成功");

    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "int-old", &meta) == KMS_KEY_OK, "前置旧密钥生成成功");
    CK_OBJECT_HANDLE first_old = meta.private_handle;
    kms_key_meta_free(&meta);

    KmsRotationResult first;
    memset(&first, 0, sizeof(first));
    ASSERT(kms_key_rotate(session, KMS_KEY_ALG_RSA, "int-old", "int-new", &first) == KMS_ROTATE_OK, "首次轮转成功");
    ASSERT(first.old_private_handle == first_old && first.new_private_handle != first_old, "首次轮转句柄应正确");
    kms_stub_bind_sign_key(session, first_old);
    sign_expect(session, first_old, 0, "首次轮转后旧句柄签名必须被拒");
    kms_stub_bind_sign_key(session, first.new_private_handle);
    sign_expect(session, first.new_private_handle, 1, "首次轮转后新句柄签名应成功");

    /* 切换 PIN 来源到受控文件并重新登录 */
    char pin_path[] = "/tmp/kms-rotation-pin-XXXXXX";
    int fd = mkstemp(pin_path);
    ASSERT(fd >= 0, "创建受控临时 PIN 文件");
    const char* file_pin = "file-integration-pin";
    ASSERT(write(fd, file_pin, strlen(file_pin)) == (ssize_t)strlen(file_pin), "写入文件来源伪 PIN");
    ASSERT(close(fd) == 0, "关闭受控文件");
    config.source = KMS_PIN_SOURCE_FILE;
    config.file_path = pin_path;
    login_with_pin(session, &config, "受控文件来源 PIN 获取应成功");
    ASSERT(kms_stub_call_count("C_Login") == 3, "会话池登录 + 两次配置来源登录共 3 次");

    KmsRotationResult second;
    memset(&second, 0, sizeof(second));
    ASSERT(kms_key_rotate(session, KMS_KEY_ALG_RSA, "int-new", "int-next", &second) == KMS_ROTATE_OK,
           "PIN 来源切换后再次轮转应成功");
    ASSERT(second.old_private_handle == first.new_private_handle, "二次轮转应接替首次的新密钥");
    kms_stub_bind_sign_key(session, first.new_private_handle);
    sign_expect(session, first.new_private_handle, 0, "二次轮转后旧句柄签名必须被拒");
    kms_stub_bind_sign_key(session, second.new_private_handle);
    sign_expect(session, second.new_private_handle, 1, "二次轮转后新句柄签名应成功");

    ASSERT(kms_stub_live_object_count() == 6u, "三次密钥对（旧/中/新）共 6 个对象");
    ASSERT(kms_key_destroy(session, first_old) == KMS_KEY_OK, "清理首次旧密钥");
    ASSERT(kms_key_destroy(session, first.new_private_handle) == KMS_KEY_OK, "清理首次新密钥");
    ASSERT(kms_key_destroy(session, second.new_private_handle) == KMS_KEY_OK, "清理二次新密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "集成结束后无对象句柄泄漏");

    ASSERT(kms_pool_release(session) == 0, "归还会话成功");
    ASSERT(kms_pool_cleanup_thread() == 0, "线程退出前关闭会话成功");
    ASSERT(kms_stub_open_handle_count() == 0u, "清理后无未关闭会话");
    ASSERT(kms_pool_finalize() == 0, "C_Finalize 成功");
    ASSERT(kms_stub_call_count("C_Finalize") == 1, "C_Finalize 调用一次");
    ASSERT(unlink(pin_path) == 0, "清理受控临时文件");
    ASSERT(unsetenv(PIN_ENV) == 0, "清理环境变量伪 PIN");

    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    const char* cursor = log;
    cursor = expect_after(cursor, "C_OpenSession", "调用序列：先打开会话");
    cursor = expect_after(cursor, "C_Login", "调用序列：打开后登录");
    cursor = expect_after(cursor, "C_GenerateKeyPair", "调用序列：登录后生成密钥");
    cursor = expect_after(cursor, "C_SetAttributeValue", "调用序列：生成后停用旧密钥");
    cursor = expect_after(cursor, "C_Sign", "调用序列：停用后验证新密钥签名");
    cursor = expect_after(cursor, "C_Sign(rejected)", "调用序列：旧句柄签名被拒");
    cursor = expect_after(cursor, "C_CloseSession", "调用序列：结束时关闭会话");
    (void)expect_after(cursor, "C_Finalize", "调用序列：最后调用 C_Finalize");

    printf("test_rotation 集成测试全部通过（轮转全流程 + PIN 来源切换跨模块协作）\n");
    return 0;
}
