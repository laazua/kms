/*
 * tests/unit/test_cert_issuer.c — C3-03/C3-04 终端与子 CA 签发单元测试（真实 C 断言）
 *
 * 覆盖：DER/PEM 输出、X509_verify 验签、Subject/SAN/KU/BC/CRLDistributionPoints
 * 扩展读回、CKA 属性、禁用句柄、CK_RV 注入、零化、性能基线。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_issuer.h"

#include "cert_policy.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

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

#define POLICY_PATH "tests/fixtures/cert-policy.conf"
#define CSR_PATH "tests/fixtures/csr_valid.pem"

typedef struct Fixture
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    KmsCsrView csr;
    KmsCertPolicy policy;
    KmsIssueParams params;
    EVP_PKEY* ca_pubkey;
} Fixture;

static const char* policy_value(const KmsCertPolicy* policy, const char* key)
{
    for (size_t i = 0u; i < policy->count; ++i)
    {
        if (strcmp(policy->key[i], key) == 0)
        {
            return policy->value[i];
        }
    }
    return NULL;
}

static void fixture_init(Fixture* f)
{
    memset(f, 0, sizeof(*f));
    char err[256];
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &f->session) == CKR_OK, "打开会话应成功");
    ASSERT(kms_key_generate(f->session, KMS_KEY_ALG_RSA, "ca-sign-key", &f->meta) == KMS_KEY_OK,
           "HSM 内生成子 CA 私钥");
    ASSERT(kms_csr_parse_file(CSR_PATH, &f->csr, err, sizeof(err)) == KMS_CSR_OK, "合法 CSR 解析应成功");
    ASSERT(kms_policy_load(POLICY_PATH, &f->policy, err, sizeof(err)) == KMS_POLICY_OK, "策略加载应成功");
    ASSERT(kms_policy_validate(&f->policy, &f->csr, err, sizeof(err)) == KMS_POLICY_OK, "合法 CSR 应通过策略校验");
    f->ca_pubkey = kms_stub_get_test_pubkey();
    ASSERT(f->ca_pubkey != NULL, "stub 测试公钥应可用（仅公开材料）");
    f->params.csr = &f->csr;
    f->params.policy = &f->policy;
    f->params.subject_pubkey = f->ca_pubkey;
    f->params.issuer_cn = "Example Corp Sub CA";
    f->params.serial = 1001L;
    f->params.validity_days = 365;
    f->params.pathlen = 1;
    f->params.key_algorithm = KMS_KEY_ALG_RSA;
    kms_stub_enable_real_sign(1);
}

static void fixture_cleanup(Fixture* f)
{
    kms_key_meta_free(&f->meta);
}

static void expect_name_field(const X509* cert, int nid, const char* expected)
{
    X509_NAME* subject = X509_get_subject_name((X509*)cert);
    int index = X509_NAME_get_index_by_NID(subject, nid, -1);
    ASSERT(index >= 0, "证书 Subject 应包含指定字段");
    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(subject, index);
    const ASN1_STRING* value = X509_NAME_ENTRY_get_data(entry);
    const unsigned char* data = ASN1_STRING_get0_data(value);
    int len = ASN1_STRING_length(value);
    ASSERT(len == (int)strlen(expected) && memcmp(data, expected, (size_t)len) == 0, "Subject 字段应与 CSR 一致");
}

static void expect_san(const X509* cert, const KmsCsrView* csr)
{
    GENERAL_NAMES* names = (GENERAL_NAMES*)X509_get_ext_d2i((X509*)cert, NID_subject_alt_name, NULL, NULL);
    ASSERT(names != NULL, "证书应含 SAN 扩展");
    int count = sk_GENERAL_NAME_num(names);
    int expected = 0;
    for (size_t i = 0u; i < csr->field_count; ++i)
    {
        if (csr->fields[i].type == KMS_CSR_FIELD_SAN_DNS || csr->fields[i].type == KMS_CSR_FIELD_SAN_IP ||
            csr->fields[i].type == KMS_CSR_FIELD_SAN_EMAIL || csr->fields[i].type == KMS_CSR_FIELD_SAN_URI)
        {
            ++expected;
        }
    }
    ASSERT(count == expected, "SAN 条目数应与 CSR 视图一致");
    GENERAL_NAMES_free(names);
}

static void expect_crl_uri(const X509* cert, const char* expected)
{
    CRL_DIST_POINTS* dps = (CRL_DIST_POINTS*)X509_get_ext_d2i((X509*)cert, NID_crl_distribution_points, NULL, NULL);
    ASSERT(dps != NULL && sk_DIST_POINT_num(dps) >= 1, "证书应含 CRLDistributionPoints 扩展");
    DIST_POINT* dp = sk_DIST_POINT_value(dps, 0);
    ASSERT(dp != NULL && dp->distpoint != NULL, "CRL DP 应含分发点");
    ASSERT(dp->distpoint->type == 0, "CRL DP 应为 fullname");
    GENERAL_NAMES* names = dp->distpoint->name.fullname;
    ASSERT(names != NULL && sk_GENERAL_NAME_num(names) >= 1, "CRL DP 应含 URI");
    GENERAL_NAME* name = sk_GENERAL_NAME_value(names, 0);
    ASSERT(name->type == GEN_URI, "CRL DP 第一项应为 URI");
    ASN1_STRING* uri = name->d.uniformResourceIdentifier;
    const unsigned char* bytes = ASN1_STRING_get0_data(uri);
    int len = ASN1_STRING_length(uri);
    ASSERT(len == (int)strlen(expected) && memcmp(bytes, expected, (size_t)len) == 0,
           "CRLDistributionPoints URI 应与策略唯一来源一致");
    CRL_DIST_POINTS_free(dps);
}

static void test_terminal_der(void)
{
    Fixture f;
    fixture_init(&f);
    X509* cert = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_OK,
           "终端证书签发应成功");
    ASSERT(cert != NULL, "签发应输出证书对象");
    ASSERT(X509_verify(cert, f.ca_pubkey) == 1, "终端证书应可用子 CA 公钥验签");
    ASSERT(X509_check_ca(cert) == 0, "终端证书 CA:FALSE");
    expect_name_field(cert, NID_countryName, "CN");
    expect_name_field(cert, NID_organizationName, "Example Corp");
    expect_name_field(cert, NID_organizationalUnitName, "Engineering");
    expect_name_field(cert, NID_commonName, "server.example.com");
    expect_san(cert, &f.csr);
    expect_crl_uri(cert, policy_value(&f.policy, "crl.uri"));

    ASN1_BIT_STRING* ku = (ASN1_BIT_STRING*)X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
    ASSERT(ku != NULL, "终端证书应含 KeyUsage");
    ASSERT(ASN1_BIT_STRING_get_bit(ku, 0) == 1 && ASN1_BIT_STRING_get_bit(ku, 2) == 1,
           "终端 KeyUsage 应与 CSR/策略一致");
    ASSERT(ASN1_BIT_STRING_get_bit(ku, 5) == 0 && ASN1_BIT_STRING_get_bit(ku, 6) == 0,
           "终端证书不得含 keyCertSign/cRLSign");
    ASN1_BIT_STRING_free(ku);
    BASIC_CONSTRAINTS* bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(cert, NID_basic_constraints, NULL, NULL);
    ASSERT(bc != NULL && bc->ca == 0, "终端 BasicConstraints CA:FALSE");
    BASIC_CONSTRAINTS_free(bc);

    unsigned char der[4096];
    size_t der_len = 0u;
    ASSERT(kms_cert_export_der(cert, der, sizeof(der), &der_len) == KMS_ISSUE_OK, "DER 导出应成功");
    const unsigned char* cursor = der;
    X509* parsed = d2i_X509(NULL, &cursor, (long)der_len);
    ASSERT(parsed != NULL, "DER 应可被 OpenSSL 解析");
    ASSERT(X509_verify(parsed, f.ca_pubkey) == 1, "DER 往返后仍可验签");
    X509_free(parsed);
    ASSERT(kms_cert_export_der(cert, der, 8u, &der_len) == KMS_ISSUE_ERR_BUF, "DER 缓冲不足应返回可控错误码");
    ASSERT(kms_cert_sig_buffer_zeroized() == 1, "签名临时缓冲用后应逐字节为零");
    ASSERT(kms_signer_buffers_zeroized() == 1, "摘要临时缓冲用后应逐字节为零");
    X509_free(cert);
    fixture_cleanup(&f);
    printf("PASS test_terminal_der\n");
}

static void test_terminal_pem(void)
{
    Fixture f;
    fixture_init(&f);
    X509* cert = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_OK,
           "终端证书签发应成功");
    char pem[8192];
    size_t pem_len = 0u;
    ASSERT(kms_cert_export_pem(cert, pem, sizeof(pem), &pem_len) == KMS_ISSUE_OK, "PEM 导出应成功");
    BIO* bio = BIO_new_mem_buf(pem, (int)pem_len);
    ASSERT(bio != NULL, "PEM BIO 分配应成功");
    X509* parsed = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    ASSERT(parsed != NULL, "PEM 应可被 OpenSSL 解析");
    ASSERT(X509_verify(parsed, f.ca_pubkey) == 1, "PEM 往返后仍可验签");
    BIO_free(bio);
    X509_free(parsed);
    ASSERT(kms_cert_export_pem(cert, pem, 8u, &pem_len) == KMS_ISSUE_ERR_BUF, "PEM 缓冲不足应返回可控错误码");
    X509_free(cert);
    fixture_cleanup(&f);
    printf("PASS test_terminal_pem\n");
}

static void test_subca_extensions(void)
{
    Fixture f;
    fixture_init(&f);
    X509* cert = NULL;
    ASSERT(kms_cert_issue_subca(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_OK,
           "子 CA 证书签发应成功");
    ASSERT(X509_check_ca(cert) == 1, "子 CA 证书 CA:TRUE");
    ASSERT(X509_verify(cert, f.ca_pubkey) == 1, "子 CA 证书应可验签");
    BASIC_CONSTRAINTS* bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(cert, NID_basic_constraints, NULL, NULL);
    ASSERT(bc != NULL && bc->ca == 1, "子 CA BasicConstraints CA:TRUE");
    ASSERT(bc->pathlen != NULL && ASN1_INTEGER_get(bc->pathlen) == 1, "子 CA pathLen 应与模板一致");
    BASIC_CONSTRAINTS_free(bc);
    ASN1_BIT_STRING* ku = (ASN1_BIT_STRING*)X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
    ASSERT(ku != NULL, "子 CA 证书应含 KeyUsage");
    ASSERT(ASN1_BIT_STRING_get_bit(ku, 5) == 1 && ASN1_BIT_STRING_get_bit(ku, 6) == 1,
           "子 CA KeyUsage 应含 keyCertSign | cRLSign");
    ASN1_BIT_STRING_free(ku);
    expect_crl_uri(cert, policy_value(&f.policy, "crl.uri"));
    X509_free(cert);
    fixture_cleanup(&f);
    printf("PASS test_subca_extensions\n");
}

static void test_cka_and_disabled(void)
{
    Fixture f;
    fixture_init(&f);
    ASSERT(kms_stub_get_attribute(f.session, f.meta.private_handle, CKA_SENSITIVE) == 1, "CKA_SENSITIVE 应为 true");
    ASSERT(kms_stub_get_attribute(f.session, f.meta.private_handle, CKA_EXTRACTABLE) == 0,
           "CKA_EXTRACTABLE 应为 false");
    ASSERT(kms_stub_get_attribute(f.session, 9999UL, CKA_SENSITIVE) == -1, "未知句柄读回应失败");

    X509* cert = NULL;
    ASSERT(kms_key_disable(f.session, f.meta.private_handle) == KMS_KEY_OK, "禁用私钥应成功");
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_ERR_PKCS11,
           "禁用句柄签发应被拒绝");
    ASSERT(cert == NULL, "失败路径不得输出证书");
    ASSERT(kms_stub_sign_reject_count() >= 1u, "stub 应记录拒绝次数");
    fixture_cleanup(&f);
    printf("PASS test_cka_and_disabled\n");
}

static void test_ckrv_and_leaks(void)
{
    Fixture f;
    fixture_init(&f);
    size_t baseline = kms_stub_live_object_count();
    X509* cert = NULL;
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_ERR_PKCS11,
           "C_Sign 一般失败应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_BUFFER_TOO_SMALL);
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_ERR_BUF,
           "C_Sign 缓冲不足应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_OK);
    ASSERT(cert == NULL, "失败路径不得输出证书");
    ASSERT(kms_stub_live_object_count() == baseline, "错误路径不得泄漏 HSM 对象");
    fixture_cleanup(&f);
    printf("PASS test_ckrv_and_leaks\n");
}

static void test_invalid_args_and_policy(void)
{
    Fixture f;
    fixture_init(&f);
    X509* cert = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, NULL, &cert) == KMS_ISSUE_ERR_INVALID,
           "空模板应拒绝");
    KmsIssueParams bad = f.params;
    bad.csr = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &bad, &cert) == KMS_ISSUE_ERR_INVALID,
           "空 CSR 视图应拒绝");
    bad = f.params;
    bad.subject_pubkey = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &bad, &cert) == KMS_ISSUE_ERR_INVALID,
           "空公钥应拒绝");
    bad = f.params;
    bad.serial = 0L;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &bad, &cert) == KMS_ISSUE_ERR_INVALID,
           "非法序列号应拒绝");

    KmsCertPolicy no_crl = f.policy;
    for (size_t i = 0u; i < no_crl.count; ++i)
    {
        if (strcmp(no_crl.key[i], "crl.uri") == 0)
        {
            no_crl.value[i][0] = '\0';
        }
    }
    bad = f.params;
    bad.policy = &no_crl;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &bad, &cert) == KMS_ISSUE_ERR_POLICY,
           "策略缺 crl.uri 应拒绝签发");
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "签发路径不得暴露私钥字段");
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, NULL) == KMS_ISSUE_ERR_INVALID,
           "空输出参数应拒绝");
    unsigned char der[16];
    size_t out_len = 0u;
    ASSERT(kms_cert_export_der(NULL, der, sizeof(der), &out_len) == KMS_ISSUE_ERR_INVALID, "DER 空证书应拒绝");
    ASSERT(kms_cert_export_pem(NULL, (char*)der, sizeof(der), &out_len) == KMS_ISSUE_ERR_INVALID, "PEM 空证书应拒绝");
    kms_mem_inject_lock_failure(1);
    X509* locked = NULL;
    ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &locked) == KMS_ISSUE_ERR_ALLOC,
           "签名缓冲锁定失败应返回可控错误码");
    kms_mem_inject_lock_failure(0);
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign") == NULL, "未签发时不应有 C_Sign 调用");
    fixture_cleanup(&f);
    printf("PASS test_invalid_args_and_policy\n");
}

static void test_perf_1000(void)
{
    Fixture f;
    fixture_init(&f);
    struct timespec start;
    struct timespec end;
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "读取起始单调时钟");
    for (int i = 0; i < 1000; ++i)
    {
        X509* cert = NULL;
        ASSERT(kms_cert_issue_terminal(f.session, f.meta.private_handle, &f.params, &cert) == KMS_ISSUE_OK,
               "性能测试签发应成功");
        ASSERT(X509_verify(cert, f.ca_pubkey) == 1, "性能测试验签应成功");
        X509_free(cert);
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 1000000000.0;
    printf("性能：1000 次签发+验签平均 %.6f ms/次（stub mock，阈值 < 5 ms）\n", avg_ms);
    ASSERT(avg_ms < 5.0, "平均耗时必须低于 5 ms/次（契约性能阈值）");
    fixture_cleanup(&f);
    printf("PASS test_perf_1000\n");
}

int main(void)
{
    test_terminal_der();
    test_terminal_pem();
    test_subca_extensions();
    test_cka_and_disabled();
    test_ckrv_and_leaks();
    test_invalid_args_and_policy();
    test_perf_1000();
    printf("test_cert_issuer 全部通过\n");
    return 0;
}
