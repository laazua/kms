/*
 * tests/integration/test_cert_issue.c — S3.2 跨模块全流程集成测试（真实 C 断言）
 *
 * 加载策略 → 解析合法 CSR → 策略校验 → HSM 句柄签发终端/子 CA → X509_verify 验签
 * → 断言 C_Sign 委托次数 → 完整释放 X509 / 元数据 / 会话。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_issuer.h"

#include "cert_policy.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"

#include <openssl/evp.h>
#include <openssl/x509v3.h>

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

int main(void)
{
    char err[256];
    kms_stub_reset();
    KmsCertPolicy policy;
    ASSERT(kms_policy_load("tests/fixtures/cert-policy.conf", &policy, err, sizeof(err)) == KMS_POLICY_OK,
           "策略文件加载应成功");
    const char* crl_uri = NULL;
    for (size_t i = 0u; i < policy.count; ++i)
    {
        if (strcmp(policy.key[i], "crl.uri") == 0)
        {
            crl_uri = policy.value[i];
        }
    }
    ASSERT(crl_uri != NULL && crl_uri[0] != '\0', "策略应含唯一 crl.uri 来源");

    KmsCsrView csr;
    ASSERT(kms_csr_parse_file("tests/fixtures/csr_valid.pem", &csr, err, sizeof(err)) == KMS_CSR_OK,
           "合法 CSR 解析应成功");
    ASSERT(kms_policy_validate(&policy, &csr, err, sizeof(err)) == KMS_POLICY_OK, "合法 CSR 应通过策略校验");

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &session) == CKR_OK, "打开会话应成功");
    KmsKeyMeta meta;
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "integration-ca-key", &meta) == KMS_KEY_OK,
           "HSM 内生成子 CA 签名密钥");
    kms_stub_enable_real_sign(1);

    EVP_PKEY* ca_pubkey = kms_stub_get_test_pubkey();
    ASSERT(ca_pubkey != NULL, "stub 测试公钥应可用");
    KmsIssueParams params;
    memset(&params, 0, sizeof(params));
    params.csr = &csr;
    params.policy = &policy;
    params.subject_pubkey = ca_pubkey;
    params.issuer_cn = "Example Corp Sub CA";
    params.serial = 2001L;
    params.validity_days = 365;
    params.pathlen = 0;
    params.key_algorithm = KMS_KEY_ALG_RSA;

    int signs_before = kms_stub_call_count("C_Sign");
    X509* terminal = NULL;
    X509* subca = NULL;
    ASSERT(kms_cert_issue_terminal(session, meta.private_handle, &params, &terminal) == KMS_ISSUE_OK,
           "终端证书签发应成功");
    ASSERT(X509_verify(terminal, ca_pubkey) == 1, "终端证书验签应成功");
    ASSERT(X509_check_ca(terminal) == 0, "终端证书 CA:FALSE");
    params.serial = 2002L;
    ASSERT(kms_cert_issue_subca(session, meta.private_handle, &params, &subca) == KMS_ISSUE_OK, "子 CA 证书签发应成功");
    ASSERT(X509_verify(subca, ca_pubkey) == 1, "子 CA 证书验签应成功");
    ASSERT(X509_check_ca(subca) == 1, "子 CA 证书 CA:TRUE");

    CRL_DIST_POINTS* dps = (CRL_DIST_POINTS*)X509_get_ext_d2i(terminal, NID_crl_distribution_points, NULL, NULL);
    ASSERT(dps != NULL, "终端证书应含 CRLDistributionPoints");
    CRL_DIST_POINTS_free(dps);
    dps = (CRL_DIST_POINTS*)X509_get_ext_d2i(subca, NID_crl_distribution_points, NULL, NULL);
    ASSERT(dps != NULL, "子 CA 证书应含 CRLDistributionPoints");
    CRL_DIST_POINTS_free(dps);

    ASSERT(kms_stub_call_count("C_Sign") - signs_before >= 2, "两次签发至少调用两次 C_Sign");
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign") != NULL, "调用序列应含 C_Sign");
    ASSERT(kms_cert_sig_buffer_zeroized() == 1, "签名缓冲用后应零化");
    ASSERT(kms_signer_buffers_zeroized() == 1, "摘要缓冲用后应零化");

    X509_free(subca);
    X509_free(terminal);
    kms_key_meta_free(&meta);
    ASSERT(C_CloseSession(session) == CKR_OK, "关闭会话应成功");
    printf("test_cert_issue 集成全流程通过（CSR 解析 → 策略校验 → 签发 → 验签，C_Sign 委托）\n");
    return 0;
}
