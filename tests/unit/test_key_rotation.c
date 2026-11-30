/*
 * tests/unit/test_key_rotation.c — K2-09 子 CA 密钥轮转单元测试（真实 C 断言）
 *
 * 覆盖：生成→停用旧→新生效基本流程、旧句柄停用后签名 100% 拒绝、
 * 每个 PKCS#11 调用点 CK_RV 注入与错误清理、两处失败注入点的原子性回退、
 * 新密钥 CKA 属性读回、元数据无私钥字段与 N=1000 性能基线。
 * 断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crypto_ops.h"
#include "key_manager.h"
#include "key_rotation.h"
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
#define SIGN_DATA ((const unsigned char*)"rotation-data")

static CK_OBJECT_HANDLE make_key(const char* label)
{
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, label, &meta) == KMS_KEY_OK, "前置生成密钥应成功");
    CK_OBJECT_HANDLE handle = meta.private_handle;
    ASSERT(handle != CK_INVALID_OBJECT_HANDLE, "前置密钥句柄应有效");
    kms_key_meta_free(&meta);
    return handle;
}

static void sign_must_fail(CK_OBJECT_HANDLE handle, const char* msg)
{
    unsigned char sig[64];
    size_t sig_len = 0u;
    memset(sig, 0, sizeof(sig));
    ASSERT(kms_crypto_sign(SESSION, handle, SIGN_DATA, strlen((const char*)SIGN_DATA), sig, sizeof(sig), &sig_len) !=
               KMS_CRYPTO_OK,
           msg);
}

static void sign_must_pass(CK_OBJECT_HANDLE handle, const char* msg)
{
    unsigned char sig[64];
    size_t sig_len = 0u;
    memset(sig, 0, sizeof(sig));
    ASSERT(kms_crypto_sign(SESSION, handle, SIGN_DATA, strlen((const char*)SIGN_DATA), sig, sizeof(sig), &sig_len) ==
               KMS_CRYPTO_OK,
           msg);
    ASSERT(sig_len > 0u, "成功签名应有非空输出");
}

static void test_rotate_basic(void)
{
    kms_stub_reset();
    CK_OBJECT_HANDLE old_handle = make_key("ca-old");
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) == KMS_ROTATE_OK, "轮转应成功");

    ASSERT(result.old_private_handle == old_handle, "结果中的旧句柄应与轮转前一致");
    ASSERT(result.new_private_handle != CK_INVALID_OBJECT_HANDLE, "结果中的新句柄应有效");
    ASSERT(result.new_private_handle != old_handle, "新句柄必须与旧句柄不同");
    ASSERT(result.old_disabled == 1 && result.new_active == 1, "旧密钥应停用且新密钥生效");
    ASSERT(strcmp(result.old_label, "ca-old") == 0, "结果旧标签应正确");
    ASSERT(strcmp(result.new_label, "ca-new") == 0, "结果新标签应正确");
    ASSERT(kms_stub_object_disabled(old_handle) == 1, "stub 中旧对象应标记禁用");
    ASSERT(kms_stub_object_disabled(result.new_private_handle) == 0, "stub 中新对象应可用");
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "元数据不得暴露私钥字段");

    CK_BBOOL sensitive = CK_FALSE;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE attrs[2] = {{CKA_SENSITIVE, &sensitive, sizeof(sensitive)},
                             {CKA_EXTRACTABLE, &extractable, sizeof(extractable)}};
    ASSERT(C_GetAttributeValue(SESSION, result.new_private_handle, attrs, 2u) == CKR_OK, "新密钥属性读回应成功");
    ASSERT(sensitive == CK_TRUE && extractable == CK_FALSE, "新密钥必须 CKA_SENSITIVE=true / CKA_EXTRACTABLE=false");

    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    const char* cursor = strstr(log, "C_GenerateKeyPair");
    ASSERT(cursor != NULL, "调用序列应含 C_GenerateKeyPair");
    ASSERT(strstr(cursor, "C_SetAttributeValue") != NULL, "调用序列应为生成后停用旧密钥");
    ASSERT(strstr(cursor, "C_Sign") != NULL, "调用序列应为停用后新密钥签名验证");

    char setattr_log[2048];
    (void)kms_stub_setattr_log(setattr_log, sizeof(setattr_log));
    char expected[80];
    (void)snprintf(expected, sizeof(expected), "h=%lu,t=%lu,v=1", old_handle, (unsigned long)CKA_DISABLED);
    ASSERT(strstr(setattr_log, expected) != NULL, "CKA_DISABLED=true 必须作用于旧句柄");

    sign_must_pass(result.new_private_handle, "轮转后新句柄签名应成功");

    ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥应成功");
    ASSERT(kms_key_destroy(SESSION, result.new_private_handle) == KMS_KEY_OK, "清理新密钥应成功");
    ASSERT(kms_stub_live_object_count() == 0u, "轮转结束后不得残留对象");
    printf("PASS test_rotate_basic\n");
}

static void test_old_key_sign_rejected(void)
{
    kms_stub_reset();
    CK_OBJECT_HANDLE old_handle = make_key("ca-old");
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) == KMS_ROTATE_OK, "轮转应成功");

    kms_stub_bind_sign_key(SESSION, old_handle);
    for (int i = 0; i < 100; ++i)
    {
        sign_must_fail(old_handle, "旧句柄停用后签名必须全部被拒绝");
    }
    ASSERT(kms_stub_sign_reject_count() == 100u, "100 次旧句柄签名应全部被 stub 拒绝");
    ASSERT(kms_stub_call_count("C_Sign") == 101, "C_Sign 应为 1 次新密钥验证 + 100 次旧句柄拒绝");

    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign(rejected)") != NULL, "调用序列应记录旧句柄签名被拒");

    kms_stub_bind_sign_key(SESSION, result.new_private_handle);
    sign_must_pass(result.new_private_handle, "新句柄签名仍应成功");
    ASSERT(kms_stub_call_count("C_Sign") == 102, "新句柄签名后 C_Sign 总次数应为 102");

    ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥");
    ASSERT(kms_key_destroy(SESSION, result.new_private_handle) == KMS_KEY_OK, "清理新密钥");
    printf("PASS test_old_key_sign_rejected\n");
}

static void test_rollback_before_disable(void)
{
    kms_stub_reset();
    CK_OBJECT_HANDLE old_handle = make_key("ca-old");
    kms_stub_set_rv("C_SetAttributeValue", CKR_GENERAL_ERROR);
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) == KMS_ROTATE_ERR_PKCS11,
           "停用旧密钥失败应返回统一错误码");
    ASSERT(kms_stub_object_disabled(old_handle) == 0, "旧密钥从未停用，应保持可用状态");
    ASSERT(kms_stub_live_object_count() == 2u, "失败注入点一：新密钥应被销毁，无残留对象");
    ASSERT(kms_stub_call_count("C_DestroyObject") >= 2, "回退应调用 C_DestroyObject 清理新密钥");

    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_DestroyObject") != NULL, "调用序列应含回退清理");

    kms_stub_set_rv("C_SetAttributeValue", CKR_OK);
    kms_stub_bind_sign_key(SESSION, old_handle);
    sign_must_pass(old_handle, "回退后旧密钥仍可签名");
    ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "回退后无对象泄漏");
    printf("PASS test_rollback_before_disable\n");
}

static void test_rollback_after_disable(void)
{
    kms_stub_reset();
    CK_OBJECT_HANDLE old_handle = make_key("ca-old");
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) == KMS_ROTATE_ERR_PKCS11,
           "停用后新密钥验证失败应返回统一错误码");
    ASSERT(kms_stub_object_disabled(old_handle) == 0, "失败注入点二：旧密钥应被重新启用");
    ASSERT(kms_stub_live_object_count() == 2u, "失败注入点二：新密钥应被销毁，无半停用中间态");
    ASSERT(kms_stub_call_count("C_DestroyObject") >= 2, "回退应销毁新密钥");

    char setattr_log[2048];
    (void)kms_stub_setattr_log(setattr_log, sizeof(setattr_log));
    char expected[80];
    (void)snprintf(expected, sizeof(expected), "h=%lu,t=%lu,v=0", old_handle, (unsigned long)CKA_DISABLED);
    ASSERT(strstr(setattr_log, expected) != NULL, "回退必须把旧密钥 CKA_DISABLED 恢复为 false");

    kms_stub_set_rv("C_Sign", CKR_OK);
    kms_stub_bind_sign_key(SESSION, old_handle);
    sign_must_pass(old_handle, "回退后旧密钥仍可签名");
    ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "回退后无对象泄漏");
    printf("PASS test_rollback_after_disable\n");
}

static void test_ckrv_injection_matrix(void)
{
    const char* fn_names[] = {"C_GenerateKeyPair", "C_GetAttributeValue", "C_SetAttributeValue", "C_Sign"};
    for (size_t i = 0u; i < sizeof(fn_names) / sizeof(fn_names[0]); ++i)
    {
        kms_stub_reset();
        CK_OBJECT_HANDLE old_handle = make_key("ca-old");
        /* 属性读回用按调用点注入：第 8 次调用是新密钥生成后的属性读回（前 4 次前置生成 + 3 次检索旧密钥） */
        int attribute_case = strcmp(fn_names[i], "C_GetAttributeValue") == 0;
        if (attribute_case)
        {
            kms_stub_set_rv_at(fn_names[i], 8, CKR_GENERAL_ERROR);
        }
        else
        {
            kms_stub_set_rv(fn_names[i], CKR_GENERAL_ERROR);
        }
        KmsRotationResult result;
        memset(&result, 0, sizeof(result));
        ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) != KMS_ROTATE_OK,
               "注入 CK_RV 失败必须返回错误码");
        ASSERT(kms_stub_object_disabled(old_handle) == 0, "任一调用点失败后旧密钥都应可用");
        ASSERT(kms_stub_live_object_count() == 2u, "任一调用点失败后都不应残留新对象");
        ASSERT(kms_stub_open_handle_count() == 0u, "轮转不得打开未关闭的会话");

        char log[4096];
        (void)kms_stub_call_log(log, sizeof(log));
        ASSERT(strstr(log, fn_names[i]) != NULL, "失败调用点应出现在调用序列中");
        if (i > 0u)
        {
            ASSERT(kms_stub_call_count("C_DestroyObject") >= 2, "生成成功后失败应调用 C_DestroyObject 清理");
        }
        if (attribute_case)
        {
            kms_stub_set_rv_at(fn_names[i], 0, CKR_OK);
        }
        else
        {
            kms_stub_set_rv(fn_names[i], CKR_OK);
        }
        kms_stub_bind_sign_key(SESSION, old_handle);
        sign_must_pass(old_handle, "错误路径清理后旧密钥仍可签名");
        ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥");
        ASSERT(kms_stub_live_object_count() == 0u, "矩阵每轮无对象泄漏");
    }
    printf("PASS test_ckrv_injection_matrix\n");
}

static void test_destroy_failure_rollback(void)
{
    kms_stub_reset();
    CK_OBJECT_HANDLE old_handle = make_key("ca-old");
    kms_stub_set_rv("C_SetAttributeValue", CKR_GENERAL_ERROR);
    kms_stub_set_rv("C_DestroyObject", CKR_GENERAL_ERROR);
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "ca-old", "ca-new", &result) == KMS_ROTATE_ERR_ROLLBACK,
           "C_DestroyObject 失败应返回回退失败错误码");
    ASSERT(kms_stub_object_disabled(old_handle) == 0, "旧密钥仍保持可用");
    ASSERT(kms_stub_live_object_count() == 4u, "清理失败时新对象仍在，供调用方二次清理");

    kms_stub_set_rv("C_DestroyObject", CKR_OK);
    KmsKeyMeta leftover;
    memset(&leftover, 0, sizeof(leftover));
    ASSERT(kms_key_find_by_label(SESSION, "ca-new", &leftover) == KMS_KEY_OK, "残留新密钥可按标签找到");
    CK_OBJECT_HANDLE new_handle = leftover.private_handle;
    kms_key_meta_free(&leftover);
    ASSERT(kms_key_destroy(SESSION, new_handle) == KMS_KEY_OK, "二次清理新密钥应成功");
    ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "二次清理旧密钥应成功");
    ASSERT(kms_stub_live_object_count() == 0u, "二次清理后无对象泄漏");
    printf("PASS test_destroy_failure_rollback\n");
}

static void test_invalid_args(void)
{
    kms_stub_reset();
    KmsRotationResult result;
    memset(&result, 0, sizeof(result));
    ASSERT(kms_key_rotate(CK_INVALID_HANDLE, KMS_KEY_ALG_RSA, "a", "b", &result) == KMS_ROTATE_ERR_INVALID,
           "无效会话应返回非法参数错误");
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, NULL, "b", &result) == KMS_ROTATE_ERR_INVALID,
           "空旧标签应返回非法参数错误");
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "a", NULL, &result) == KMS_ROTATE_ERR_INVALID,
           "空新标签应返回非法参数错误");
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "a", "b", NULL) == KMS_ROTATE_ERR_INVALID,
           "空结果应返回非法参数错误");
    ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "missing", "b", &result) == KMS_ROTATE_ERR_OLD_UNAVAILABLE,
           "旧密钥不存在应返回可控错误");
    printf("PASS test_invalid_args\n");
}

static void test_perf_1000(void)
{
    kms_stub_reset();
    unsigned char sig[64];
    size_t sig_len = 0u;
    struct timespec start;
    struct timespec end;
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "读取起始单调时钟");
    for (int i = 0; i < 1000; ++i)
    {
        CK_OBJECT_HANDLE old_handle = make_key("perf-old");
        KmsRotationResult result;
        memset(&result, 0, sizeof(result));
        ASSERT(kms_key_rotate(SESSION, KMS_KEY_ALG_RSA, "perf-old", "perf-new", &result) == KMS_ROTATE_OK,
               "性能循环内轮转应成功");
        ASSERT(kms_crypto_sign(SESSION, result.new_private_handle, SIGN_DATA, strlen((const char*)SIGN_DATA), sig,
                               sizeof(sig), &sig_len) == KMS_CRYPTO_OK,
               "性能循环内签名应成功");
        ASSERT(kms_key_destroy(SESSION, old_handle) == KMS_KEY_OK, "清理旧密钥");
        ASSERT(kms_key_destroy(SESSION, result.new_private_handle) == KMS_KEY_OK, "清理新密钥");
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 1000000000.0;
    printf("性能：N=1000 生成→停用旧→新签名平均 %.6f ms/次（stub mock，基线 < 1 ms）\n", avg_ms);
    ASSERT(avg_ms < 1.0, "平均耗时必须低于 1 ms/次（契约性能阈值）");
    ASSERT(kms_stub_live_object_count() == 0u, "性能循环后无对象泄漏");
    printf("PASS test_perf_1000\n");
}

int main(void)
{
    test_rotate_basic();
    test_old_key_sign_rejected();
    test_rollback_before_disable();
    test_rollback_after_disable();
    test_ckrv_injection_matrix();
    test_destroy_failure_rollback();
    test_invalid_args();
    test_perf_1000();
    printf("test_key_rotation 全部通过（轮转 + 失败回退 + 旧密钥签名拒绝）\n");
    return 0;
}
