/*
 * tests/unit/test_key_manager.c — K2-03/04/06 密钥管理单元测试（真实 C 断言）
 *
 * 覆盖：HSM 内生成 RSA/ECDSA 密钥对与 CKA 属性读回、属性不匹配清理、
 * 生成失败注入、按标签/句柄检索、禁用与销毁、调用序列、错误路径对象无泄漏、
 * 元数据无私钥字段。断言失败即非零退出。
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

static void expect_call(const char* name, const char* msg)
{
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, name) != NULL, msg);
}

static void test_generate_rsa_attributes(void)
{
    kms_stub_reset();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "rsa-key", &meta) == KMS_KEY_OK, "RSA 生成应成功");
    ASSERT(meta.private_handle != CK_INVALID_OBJECT_HANDLE, "应返回有效私钥句柄");
    ASSERT(meta.public_handle != CK_INVALID_OBJECT_HANDLE, "应返回有效公钥句柄");
    ASSERT(meta.algorithm == KMS_KEY_ALG_RSA, "算法应为 RSA");
    ASSERT(meta.key_type == CKK_RSA, "密钥类型应为 CKK_RSA");
    ASSERT(strcmp(meta.label, "rsa-key") == 0, "标签读回应一致");
    ASSERT(meta.public_len == 48u, "公钥字节长度应与 stub 预置一致");
    unsigned char expected[48];
    memset(expected, 0x5a, sizeof(expected));
    ASSERT(memcmp(meta.public_bytes, expected, sizeof(expected)) == 0, "公钥字节应与 stub 预置一致");
    ASSERT(kms_stub_live_object_count() == 2u, "生成后应有公钥与私钥两个对象");
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "元数据不得暴露私钥字段");
    expect_call("C_GenerateKeyPair", "生成调用序列应含 C_GenerateKeyPair");
    expect_call("C_GetAttributeValue", "生成调用序列应含属性读回");
    ASSERT(kms_stub_call_count("C_GetAttributeValue") >= 3, "至少读回敏感/可导出/密钥类型属性");
    CK_OBJECT_HANDLE priv = meta.private_handle;
    kms_key_meta_free(&meta);
    ASSERT(meta.public_bytes == NULL && meta.public_len == 0u, "释放后元数据指针与长度应清零");
    ASSERT(kms_key_destroy(SESSION, priv) == KMS_KEY_OK, "测试结束应能销毁密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "销毁后无对象泄漏");
    printf("PASS test_generate_rsa_attributes\n");
}

static void test_generate_ecdsa(void)
{
    kms_stub_reset();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_ECDSA, "ec-key", &meta) == KMS_KEY_OK, "ECDSA 生成应成功");
    ASSERT(meta.algorithm == KMS_KEY_ALG_ECDSA, "算法应为 ECDSA");
    ASSERT(meta.key_type == CKK_EC, "密钥类型应为 CKK_EC");
    CK_OBJECT_HANDLE priv = meta.private_handle;
    kms_key_meta_free(&meta);
    ASSERT(kms_key_destroy(SESSION, priv) == KMS_KEY_OK, "ECDSA 密钥销毁应成功");
    ASSERT(kms_stub_live_object_count() == 0u, "ECDSA 销毁后无对象泄漏");
    printf("PASS test_generate_ecdsa\n");
}

static void test_generate_failure_injection(void)
{
    kms_stub_reset();
    kms_stub_set_rv("C_GenerateKeyPair", CKR_GENERAL_ERROR);
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "fail-key", &meta) == KMS_KEY_ERR_PKCS11,
           "C_GenerateKeyPair 失败应返回统一错误码");
    ASSERT(meta.private_handle == CK_INVALID_OBJECT_HANDLE, "失败路径不得返回私钥句柄");
    ASSERT(kms_stub_live_object_count() == 0u, "生成失败不得留下对象句柄");
    expect_call("C_GenerateKeyPair", "失败路径仍有 C_GenerateKeyPair 调用记录");
    printf("PASS test_generate_failure_injection\n");
}

static void test_attribute_mismatch_cleanup(void)
{
    kms_stub_reset();
    /* 注入与算法不符的密钥类型，模拟 HSM 返回的属性不满足 CKA 要求 */
    kms_stub_inject_generate_key_type(CKK_EC);
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "mismatch", &meta) == KMS_KEY_ERR_ATTR,
           "属性不匹配应返回 KMS_KEY_ERR_ATTR");
    ASSERT(meta.private_handle == CK_INVALID_OBJECT_HANDLE, "属性不匹配不得返回句柄");
    ASSERT(kms_stub_call_count("C_DestroyObject") == 2, "属性不匹配应销毁已创建的两个对象");
    ASSERT(kms_stub_live_object_count() == 0u, "属性不匹配清理后无对象泄漏");
    printf("PASS test_attribute_mismatch_cleanup\n");
}

static void test_attribute_read_failure_cleanup(void)
{
    kms_stub_reset();
    kms_stub_set_rv("C_GetAttributeValue", CKR_GENERAL_ERROR);
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_ECDSA, "attrfail", &meta) == KMS_KEY_ERR_PKCS11,
           "属性读回失败应返回统一错误码");
    ASSERT(kms_stub_call_count("C_DestroyObject") == 2, "读回失败应销毁两个对象");
    ASSERT(kms_stub_live_object_count() == 0u, "读回失败清理后无对象泄漏");
    printf("PASS test_attribute_read_failure_cleanup\n");
}

static void test_find_by_label_and_handle(void)
{
    kms_stub_reset();
    KmsKeyMeta generated;
    memset(&generated, 0, sizeof(generated));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "find-key", &generated) == KMS_KEY_OK, "前置生成成功");
    CK_OBJECT_HANDLE priv = generated.private_handle;
    kms_key_meta_free(&generated);

    KmsKeyMeta by_label;
    memset(&by_label, 0, sizeof(by_label));
    ASSERT(kms_key_find_by_label(SESSION, "find-key", &by_label) == KMS_KEY_OK, "按标签检索应成功");
    ASSERT(by_label.private_handle == priv, "按标签检索应得到同一私钥句柄");
    ASSERT(strcmp(by_label.label, "find-key") == 0, "检索元数据标签应正确");
    ASSERT(by_label.disabled == 0, "新生成密钥未被禁用");
    kms_key_meta_free(&by_label);

    KmsKeyMeta by_handle;
    memset(&by_handle, 0, sizeof(by_handle));
    ASSERT(kms_key_find_by_handle(SESSION, priv, &by_handle) == KMS_KEY_OK, "按句柄检索应成功");
    ASSERT(by_handle.private_handle == priv, "按句柄检索应得到同一句柄");
    kms_key_meta_free(&by_handle);

    expect_call("C_FindObjectsInit", "检索调用序列应含 C_FindObjectsInit");
    expect_call("C_FindObjects", "检索调用序列应含 C_FindObjects");
    expect_call("C_FindObjectsFinal", "检索调用序列应含 C_FindObjectsFinal");
    /* 生成时加载公钥 + 两次检索各含一次外层 Find + 各自加载公钥，共 4 次 */
    ASSERT(kms_stub_call_count("C_FindObjectsInit") == 4, "FindObjectsInit 调用次数应为 4");
    ASSERT(kms_stub_call_count("C_FindObjectsFinal") == 4, "FindObjectsFinal 调用次数应为 4");
    ASSERT(kms_key_destroy(SESSION, priv) == KMS_KEY_OK, "清理密钥");
    ASSERT(kms_stub_live_object_count() == 0u, "检索测试后无对象泄漏");
    printf("PASS test_find_by_label_and_handle\n");
}

static void test_disable_and_destroy(void)
{
    kms_stub_reset();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_ECDSA, "disable-key", &meta) == KMS_KEY_OK, "前置生成成功");
    CK_OBJECT_HANDLE priv = meta.private_handle;
    kms_key_meta_free(&meta);

    ASSERT(kms_key_disable(SESSION, priv) == KMS_KEY_OK, "禁用应成功");
    ASSERT(kms_stub_call_count("C_SetAttributeValue") == 1, "禁用应调用 C_SetAttributeValue");
    expect_call("C_SetAttributeValue", "禁用调用序列应含 C_SetAttributeValue");

    KmsKeyMeta after;
    memset(&after, 0, sizeof(after));
    ASSERT(kms_key_find_by_label(SESSION, "disable-key", &after) == KMS_KEY_ERR_NOT_FOUND,
           "禁用后按标签检索不得再返回可用句柄");
    ASSERT(kms_key_find_by_handle(SESSION, priv, &after) == KMS_KEY_OK, "禁用后按句柄仍可读元数据");
    ASSERT(after.disabled == 1, "按句柄检索应标记 disabled");
    kms_key_meta_free(&after);

    ASSERT(kms_key_destroy(SESSION, priv) == KMS_KEY_OK, "销毁应成功");
    ASSERT(kms_stub_live_object_count() == 0u, "销毁后句柄失效且无对象泄漏");
    ASSERT(kms_key_find_by_handle(SESSION, priv, &after) == KMS_KEY_ERR_NOT_FOUND, "销毁后句柄不应再被检索到");
    printf("PASS test_disable_and_destroy\n");
}

static void test_find_error_injection(void)
{
    kms_stub_reset();
    kms_stub_set_rv("C_FindObjectsInit", CKR_GENERAL_ERROR);
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_find_by_label(SESSION, "none", &meta) == KMS_KEY_ERR_PKCS11,
           "C_FindObjectsInit 失败应返回统一错误码");
    kms_stub_set_rv("C_FindObjectsInit", CKR_OK);

    kms_stub_set_rv("C_FindObjects", CKR_GENERAL_ERROR);
    ASSERT(kms_key_find_by_label(SESSION, "none", &meta) == KMS_KEY_ERR_PKCS11, "C_FindObjects 失败应返回统一错误码");
    ASSERT(kms_stub_call_count("C_FindObjectsFinal") == 1, "FindObjects 失败仍需调用 FindObjectsFinal 清理");
    kms_stub_set_rv("C_FindObjects", CKR_OK);

    kms_stub_set_rv("C_FindObjectsFinal", CKR_GENERAL_ERROR);
    ASSERT(kms_key_find_by_label(SESSION, "none", &meta) == KMS_KEY_ERR_PKCS11,
           "C_FindObjectsFinal 失败应返回统一错误码");
    printf("PASS test_find_error_injection\n");
}

static void test_invalid_args(void)
{
    kms_stub_reset();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(CK_INVALID_HANDLE, KMS_KEY_ALG_RSA, "x", &meta) == KMS_KEY_ERR_INVALID,
           "无效会话应返回非法参数错误");
    ASSERT(kms_key_generate(SESSION, 99, "x", &meta) == KMS_KEY_ERR_INVALID, "未知算法应返回非法参数错误");
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, NULL, &meta) == KMS_KEY_ERR_INVALID, "空标签应返回非法参数错误");
    ASSERT(kms_key_generate(SESSION, KMS_KEY_ALG_RSA, "x", NULL) == KMS_KEY_ERR_INVALID, "空输出应返回非法参数错误");
    ASSERT(kms_key_find_by_label(SESSION, NULL, &meta) == KMS_KEY_ERR_INVALID, "空检索标签应返回非法参数错误");
    ASSERT(kms_key_destroy(SESSION, CK_INVALID_OBJECT_HANDLE) == KMS_KEY_ERR_INVALID, "无效句柄销毁应返回非法参数错误");
    printf("PASS test_invalid_args\n");
}

int main(void)
{
    test_generate_rsa_attributes();
    test_generate_ecdsa();
    test_generate_failure_injection();
    test_attribute_mismatch_cleanup();
    test_attribute_read_failure_cleanup();
    test_find_by_label_and_handle();
    test_disable_and_destroy();
    test_find_error_injection();
    test_invalid_args();
    printf("test_key_manager 全部通过\n");
    return 0;
}
