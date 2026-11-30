/*
 * tests/unit/test_pkcs11_adapter.c — K2-01 适配层单元测试（真实 C 断言）
 *
 * 覆盖：C_Initialize/C_Finalize 成功与失败、会话打开/关闭、CK_RV 失败返回、
 * PIN 环境变量读取与显式清零、方言宏分支可编译。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pkcs11.h"
#include "pkcs11_adapter.h"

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

static void expect_call(const char* name, const char* msg)
{
    char log[1024];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, name) != NULL, msg);
}

static void test_initialize_ok(void)
{
    kms_stub_reset();
    ASSERT(kms_pkcs11_initialize() == 0, "C_Initialize 成功应返回 0");
    ASSERT(kms_stub_call_count("C_Initialize") == 1, "C_Initialize 应被调用一次");
    printf("PASS test_initialize_ok\n");
}

static void test_initialize_failure(void)
{
    kms_stub_reset();
    kms_stub_inject(CKR_GENERAL_ERROR, CKR_OK, CKR_OK, CKR_OK, CKR_OK);
    ASSERT(kms_pkcs11_initialize() == KMS_ERR_PKCS11, "C_Initialize 失败应返回 KMS_ERR_PKCS11");
    expect_call("C_Initialize", "失败路径仍应记录 C_Initialize 调用");
    printf("PASS test_initialize_failure\n");
}

static void test_open_close_session(void)
{
    kms_stub_reset();
    CK_SESSION_HANDLE first = CK_INVALID_HANDLE;
    CK_SESSION_HANDLE second = CK_INVALID_HANDLE;
    ASSERT(kms_pkcs11_open_session(&first) == 0, "首次打开会话应成功");
    ASSERT(first != CK_INVALID_HANDLE, "会话句柄应有效");
    ASSERT(kms_pkcs11_open_session(&second) == 0, "再次打开会话应成功");
    ASSERT(second != first, "不同会话应获得不同句柄");
    ASSERT(kms_stub_open_handle_count() == 2, "两个会话均未关闭");
    ASSERT(kms_pkcs11_close_session(first) == 0, "关闭会话应成功");
    ASSERT(kms_pkcs11_close_session(second) == 0, "关闭第二个会话应成功");
    ASSERT(kms_stub_open_handle_count() == 0, "关闭后无未关闭句柄");
    printf("PASS test_open_close_session\n");
}

static void test_open_failure(void)
{
    kms_stub_reset();
    kms_stub_inject(CKR_OK, CKR_OK, CKR_GENERAL_ERROR, CKR_OK, CKR_OK);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pkcs11_open_session(&session) == KMS_ERR_PKCS11, "C_OpenSession 失败应返回 KMS_ERR_PKCS11");
    ASSERT(session == CK_INVALID_HANDLE, "失败时输出句柄应置为无效值");
    ASSERT(kms_stub_open_handle_count() == 0, "打开失败不应产生泄漏句柄");
    printf("PASS test_open_failure\n");
}

static void test_login_failure(void)
{
    kms_stub_reset();
    kms_stub_inject(CKR_OK, CKR_PIN_INCORRECT, CKR_OK, CKR_OK, CKR_OK);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pkcs11_open_session(&session) == 0, "登录测试前置：打开会话成功");
    const unsigned char pin[] = {'1', '2', '3', '4'};
    ASSERT(kms_pkcs11_login(session, pin, sizeof(pin)) == KMS_ERR_PKCS11, "C_Login 失败应返回 KMS_ERR_PKCS11");
    expect_call("C_Login", "失败路径应记录 C_Login 调用");
    ASSERT(kms_pkcs11_close_session(session) == 0, "登录失败后调用方应能关闭会话");
    ASSERT(kms_stub_open_handle_count() == 0, "清理后无会话泄漏");
    printf("PASS test_login_failure\n");
}

static void test_finalize_failure(void)
{
    kms_stub_reset();
    kms_stub_inject(CKR_OK, CKR_OK, CKR_OK, CKR_OK, CKR_GENERAL_ERROR);
    ASSERT(kms_pkcs11_finalize() == KMS_ERR_PKCS11, "C_Finalize 失败应返回 KMS_ERR_PKCS11");
    expect_call("C_Finalize", "失败路径仍应记录 C_Finalize 调用");
    printf("PASS test_finalize_failure\n");
}

static void test_pin_env_read_and_zeroize(void)
{
    char buf[64];
    size_t len = 0;
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "env-pin-value", 1) == 0, "注入伪 PIN 环境变量");
    ASSERT(kms_pkcs11_read_pin_env("KMS_TEST_PIN", buf, sizeof(buf), &len) == 0, "从环境变量读取 PIN 应成功");
    ASSERT(len == strlen("env-pin-value"), "PIN 长度应正确");
    ASSERT(strcmp(buf, "env-pin-value") == 0, "PIN 内容应正确");
    kms_pkcs11_zeroize(buf, sizeof(buf));
    for (size_t i = 0; i < sizeof(buf); ++i)
    {
        ASSERT(buf[i] == '\0', "PIN 缓冲区用后应显式清零");
    }
    ASSERT(unsetenv("KMS_TEST_PIN") == 0, "清理伪 PIN 环境变量");
    printf("PASS test_pin_env_read_and_zeroize\n");
}

static void test_pin_env_missing(void)
{
    char buf[64];
    size_t len = 0;
    kms_stub_reset();
    ASSERT(unsetenv("KMS_TEST_PIN") == 0, "确保无 PIN 环境变量");
    ASSERT(kms_pkcs11_read_pin_env("KMS_TEST_PIN", buf, sizeof(buf), &len) == KMS_ERR_PIN_ENV,
           "缺失 PIN 环境变量应返回 KMS_ERR_PIN_ENV");
    printf("PASS test_pin_env_missing\n");
}

int main(void)
{
    test_initialize_ok();
    test_initialize_failure();
    test_open_close_session();
    test_open_failure();
    test_login_failure();
    test_finalize_failure();
    test_pin_env_read_and_zeroize();
    test_pin_env_missing();
    printf("test_pkcs11_adapter 全部通过（方言宏：%s）\n",
#ifdef KMS_PKCS11_VENDOR_A
           "KMS_PKCS11_VENDOR_A"
#elif defined(KMS_PKCS11_VENDOR_B)
           "KMS_PKCS11_VENDOR_B"
#else
           "默认"
#endif
    );
    return 0;
}
