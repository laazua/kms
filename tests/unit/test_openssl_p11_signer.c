/*
 * tests/unit/test_openssl_p11_signer.c — C3-05 OpenSSL ↔ PKCS#11 签名委托桥接单元测试
 *
 * 真实 C 断言：签名经 C_Sign 委托、调用序列/次数、CK_RV 注入负例、
 * 禁用句柄拒绝、敏感缓冲零化、无私钥材料入参/出参。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "openssl_p11_signer.h"

#include "crypto_ops.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "pkcs11.h"

#include <openssl/objects.h>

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

static void setup_key(CK_SESSION_HANDLE* session, KmsKeyMeta* meta)
{
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, session) == CKR_OK, "打开会话应成功");
    ASSERT(kms_key_generate(*session, KMS_KEY_ALG_RSA, "signer-test-key", meta) == KMS_KEY_OK, "HSM 内生成签名密钥");
    ASSERT(kms_stub_get_attribute(*session, meta->private_handle, CKA_SENSITIVE) == 1, "私钥敏感属性应为 true");
    ASSERT(kms_stub_get_attribute(*session, meta->private_handle, CKA_EXTRACTABLE) == 0, "私钥不可导出属性应为 false");
    kms_stub_enable_real_sign(1);
}

static void test_rsa_delegation(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);

    const unsigned char tbs[] = {0x30, 0x03, 0x02, 0x01, 0x01};
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, tbs, sizeof(tbs), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_OK,
           "RSA 委托签名应成功");
    ASSERT(sig_len > 0u && sig_len <= sizeof(sig), "签名长度应在缓冲范围内");
    ASSERT(kms_stub_call_count("C_Sign") == 1, "每次委托签名应恰好调用一次 C_Sign");
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign") != NULL, "调用序列应含 C_Sign");
    ASSERT(strstr(log, "C_GetAttributeValue(CKA_VALUE") == NULL, "应用不得请求私钥值属性");
    ASSERT(strstr(log, "C_GetAttributeValue(CKA_PRIVATE_EXPONENT") == NULL, "应用不得请求私钥指数属性");
    ASSERT(kms_signer_buffers_zeroized() == 1, "摘要与 DigestInfo 缓冲用后应逐字节为零");
    kms_key_meta_free(&meta);
    printf("PASS test_rsa_delegation\n");
}

static void test_call_count_growth(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);

    const unsigned char tbs[16] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    int previous = kms_stub_call_count("C_Sign");
    for (int i = 0; i < 5; ++i)
    {
        ASSERT(kms_p11_signer_sign(session, meta.private_handle, tbs, sizeof(tbs), KMS_KEY_ALG_RSA, NID_sha256, sig,
                                   sizeof(sig), &sig_len) == KMS_SIGNER_OK,
               "批量委托签名应成功");
        ASSERT(kms_stub_call_count("C_Sign") == previous + i + 1, "C_Sign 次数应随签名次数递增");
    }
    kms_key_meta_free(&meta);
    printf("PASS test_call_count_growth\n");
}

static void test_invalid_args(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);

    const unsigned char data[8] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, NULL, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_INVALID,
           "空输入应拒绝");
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, 0u, KMS_KEY_ALG_RSA, NID_sha256, sig, sizeof(sig),
                               &sig_len) == KMS_SIGNER_ERR_INVALID,
           "零长度输入应拒绝");
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, NULL,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_INVALID,
           "空输出应拒绝");
    ASSERT(kms_p11_signer_sign(session, CK_INVALID_OBJECT_HANDLE, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_INVALID,
           "无效密钥句柄应拒绝");
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_undef, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_DIGEST,
           "未知摘要算法应拒绝");
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), 99, NID_sha256, sig, sizeof(sig),
                               &sig_len) == KMS_SIGNER_ERR_INVALID,
           "未知密钥算法应拒绝");
    kms_key_meta_free(&meta);
    printf("PASS test_invalid_args\n");
}

static void test_ckrv_injection(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);

    const unsigned char data[8] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_PKCS11,
           "C_Sign 一般失败应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_BUFFER_TOO_SMALL);
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_BUF,
           "C_Sign 缓冲不足应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_OK);
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig, 1u,
                               &sig_len) == KMS_SIGNER_ERR_BUF,
           "签名输出缓冲过小应返回可控错误码");
    kms_key_meta_free(&meta);
    printf("PASS test_ckrv_injection\n");
}

static void test_disabled_handle(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);
    ASSERT(kms_key_disable(session, meta.private_handle) == KMS_KEY_OK, "禁用私钥句柄应成功");

    const unsigned char data[8] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_PKCS11,
           "禁用句柄的签名应被拒绝");
    ASSERT(kms_stub_sign_reject_count() >= 1u, "stub 应记录一次拒绝");
    kms_key_meta_free(&meta);
    printf("PASS test_disabled_handle\n");
}

static void test_ecdsa_path(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);
    kms_stub_enable_real_sign(0); /* stub 固定测试密钥为 RSA，ECDSA 路径只验证委托调用 */

    const unsigned char data[32] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_ECDSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_OK,
           "ECDSA 裸摘要委托应成功");
    ASSERT(sig_len > 0u, "ECDSA 签名输出应非空");
    ASSERT(kms_stub_call_count("C_Sign") == 1, "ECDSA 路径也应经 C_Sign");
    kms_key_meta_free(&meta);
    printf("PASS test_ecdsa_path\n");
}

static void test_lock_failure(void)
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    setup_key(&session, &meta);
    const unsigned char data[8] = {0};
    unsigned char sig[512];
    size_t sig_len = 0u;
    kms_mem_inject_lock_failure(1);
    ASSERT(kms_p11_signer_sign(session, meta.private_handle, data, sizeof(data), KMS_KEY_ALG_RSA, NID_sha256, sig,
                               sizeof(sig), &sig_len) == KMS_SIGNER_ERR_MEM,
           "敏感缓冲锁定失败应返回可控错误码");
    kms_mem_inject_lock_failure(0);
    kms_key_meta_free(&meta);
    printf("PASS test_lock_failure\n");
}

static void test_no_private_field(void)
{
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "密钥元数据不得暴露私钥字段");
    printf("PASS test_no_private_field\n");
}

int main(void)
{
    test_rsa_delegation();
    test_call_count_growth();
    test_invalid_args();
    test_ckrv_injection();
    test_disabled_handle();
    test_ecdsa_path();
    test_lock_failure();
    test_no_private_field();
    printf("test_openssl_p11_signer 全部通过（签名唯一经 C_Sign，无私钥材料进入应用内存）\n");
    return 0;
}
