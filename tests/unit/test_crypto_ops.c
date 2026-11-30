/*
 * tests/unit/test_crypto_ops.c — K2-05 签名/解密委托单元测试（真实 C 断言）
 *
 * 覆盖：C_Sign / C_Decrypt 成功注入与失败注入、输出缓冲与 stub 预置一致、
 * 调用序列、输出长度与容量校验、接口无私钥入参/出参，以及 N=10000 性能基线。
 * 断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crypto_ops.h"
#include "pkcs11.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
#define KEY_HANDLE ((CK_OBJECT_HANDLE)7UL)

static void expect_call(const char* name, const char* msg)
{
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, name) != NULL, msg);
}

static void test_sign_ok(void)
{
    kms_stub_reset();
    const unsigned char sig[4] = {0xde, 0xad, 0xbe, 0xef};
    kms_stub_set_sign_output(sig, sizeof(sig));
    const unsigned char data[] = {0x01, 0x02, 0x03};
    unsigned char out[32];
    memset(out, 0, sizeof(out));
    size_t out_len = 0u;
    ASSERT(kms_crypto_sign(SESSION, KEY_HANDLE, data, sizeof(data), out, sizeof(out), &out_len) == KMS_CRYPTO_OK,
           "签名应成功");
    ASSERT(out_len == sizeof(sig), "签名长度应与 stub 预置一致");
    ASSERT(memcmp(out, sig, sizeof(sig)) == 0, "签名内容应与 stub 预置一致");
    ASSERT(kms_stub_call_count("C_Sign") == 1, "C_Sign 应被调用一次");
    expect_call("C_Sign", "调用序列应含 C_Sign");
    printf("PASS test_sign_ok\n");
}

static void test_decrypt_ok(void)
{
    kms_stub_reset();
    const unsigned char plain[4] = {0xca, 0xfe, 0xba, 0xbe};
    kms_stub_set_decrypt_output(plain, sizeof(plain));
    const unsigned char cipher[] = {0x09, 0x08, 0x07};
    unsigned char out[32];
    memset(out, 0, sizeof(out));
    size_t out_len = 0u;
    ASSERT(kms_crypto_decrypt(SESSION, KEY_HANDLE, cipher, sizeof(cipher), out, sizeof(out), &out_len) == KMS_CRYPTO_OK,
           "解密应成功");
    ASSERT(out_len == sizeof(plain), "明文长度应与 stub 预置一致");
    ASSERT(memcmp(out, plain, sizeof(plain)) == 0, "明文内容应与 stub 预置一致");
    ASSERT(kms_stub_call_count("C_Decrypt") == 1, "C_Decrypt 应被调用一次");
    expect_call("C_Decrypt", "调用序列应含 C_Decrypt");
    printf("PASS test_decrypt_ok\n");
}

static void test_sign_decrypt_failure(void)
{
    kms_stub_reset();
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    unsigned char out[32];
    memset(out, 0x77, sizeof(out));
    size_t out_len = 99u;
    const unsigned char data[] = {0x01};
    ASSERT(kms_crypto_sign(SESSION, KEY_HANDLE, data, sizeof(data), out, sizeof(out), &out_len) ==
               KMS_CRYPTO_ERR_PKCS11,
           "C_Sign 失败应返回统一错误码");
    ASSERT(out[0] == 0x77, "失败路径不得写入输出缓冲");
    kms_stub_set_rv("C_Sign", CKR_OK);

    kms_stub_set_rv("C_Decrypt", CKR_GENERAL_ERROR);
    ASSERT(kms_crypto_decrypt(SESSION, KEY_HANDLE, data, sizeof(data), out, sizeof(out), &out_len) ==
               KMS_CRYPTO_ERR_PKCS11,
           "C_Decrypt 失败应返回统一错误码");
    ASSERT(out[0] == 0x77, "失败路径不得写入输出缓冲");
    printf("PASS test_sign_decrypt_failure\n");
}

static void test_buffer_and_args(void)
{
    kms_stub_reset();
    const unsigned char data[] = {0x01, 0x02};
    unsigned char small[2];
    size_t out_len = 0u;
    ASSERT(kms_crypto_sign(SESSION, KEY_HANDLE, data, sizeof(data), small, sizeof(small), &out_len) ==
               KMS_CRYPTO_ERR_BUF,
           "输出容量不足应返回 KMS_CRYPTO_ERR_BUF");
    ASSERT(kms_crypto_sign(SESSION, CK_INVALID_OBJECT_HANDLE, data, sizeof(data), small, sizeof(small), &out_len) ==
               KMS_CRYPTO_ERR_INVALID,
           "无效密钥句柄应返回非法参数错误");
    ASSERT(kms_crypto_sign(SESSION, KEY_HANDLE, NULL, sizeof(data), small, sizeof(small), &out_len) ==
               KMS_CRYPTO_ERR_INVALID,
           "空输入应返回非法参数错误");
    ASSERT(kms_crypto_decrypt(SESSION, KEY_HANDLE, data, sizeof(data), NULL, sizeof(small), &out_len) ==
               KMS_CRYPTO_ERR_INVALID,
           "空输出应返回非法参数错误");
    printf("PASS test_buffer_and_args\n");
}

static void test_perf_10000(void)
{
    kms_stub_reset();
    const unsigned char data[32] = {0};
    unsigned char sig[64];
    unsigned char plain[64];
    size_t sig_len = 0u;
    size_t plain_len = 0u;
    struct timespec start;
    struct timespec end;
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "读取起始单调时钟");
    for (int i = 0; i < 10000; ++i)
    {
        ASSERT(kms_crypto_sign(SESSION, KEY_HANDLE, data, sizeof(data), sig, sizeof(sig), &sig_len) == KMS_CRYPTO_OK,
               "性能测试签名应成功");
        ASSERT(kms_crypto_decrypt(SESSION, KEY_HANDLE, data, sizeof(data), plain, sizeof(plain), &plain_len) ==
                   KMS_CRYPTO_OK,
               "性能测试解密应成功");
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 10000000000.0;
    printf("性能：10000 次 C_Sign+C_Decrypt 平均 %.6f ms/次（stub mock，基线 < 1 ms）\n", avg_ms);
    ASSERT(avg_ms < 1.0, "平均耗时必须低于 1 ms/次（契约性能阈值）");
    printf("PASS test_perf_10000\n");
}

int main(void)
{
    test_sign_ok();
    test_decrypt_ok();
    test_sign_decrypt_failure();
    test_buffer_and_args();
    test_perf_10000();
    printf("test_crypto_ops 全部通过（接口无私钥入参/出参）\n");
    return 0;
}
