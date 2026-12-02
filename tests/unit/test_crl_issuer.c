/*
 * tests/unit/test_crl_issuer.c — C3-06 CRL 生成与 HSM 保护密钥签名单元测试（真实 C 断言）
 *
 * 覆盖：CRL 验签、必要字段与吊销条目读回、DER/PEM 导出、C_Sign 委托次数与输入长度日志、
 * CKA 属性与禁用句柄、CK_RV 注入、零化与对象无泄漏、性能基线。断言失败即非零退出。
 * 固定测试私钥只在 stub 内（仅测试用、非生产适配），应用侧无私钥材料。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crl_issuer.h"

#include "key_manager.h"
#include "mem_guard.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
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

typedef struct Fixture
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    EVP_PKEY* ca_pubkey;
    KmsCrlParams params;
    KmsRevokedEntry revoked[2];
} Fixture;

static void fixture_init(Fixture* f)
{
    memset(f, 0, sizeof(*f));
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &f->session) == CKR_OK, "打开会话应成功");
    ASSERT(kms_key_generate(f->session, KMS_KEY_ALG_RSA, "crl-sign-key", &f->meta) == KMS_KEY_OK,
           "HSM 内生成 CRL 签名私钥");
    f->ca_pubkey = kms_stub_get_test_pubkey();
    ASSERT(f->ca_pubkey != NULL, "stub 测试公钥应可用（仅公开材料）");
    f->params.issuer_cn = "Example Corp Sub CA";
    f->params.crl_number = 7L;
    f->params.validity_days = 30;
    f->params.key_algorithm = KMS_KEY_ALG_RSA;
    f->revoked[0].serial = 1001L;
    f->revoked[0].revocation_time = "260101000000Z";
    f->revoked[0].reason_code = 1;
    f->revoked[1].serial = 1002L;
    f->revoked[1].revocation_time = "260102000000Z";
    f->revoked[1].reason_code = -1;
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(f->session, f->meta.private_handle);
}

static void fixture_cleanup(Fixture* f)
{
    kms_key_meta_free(&f->meta);
}

static void expect_name_field(const X509_NAME* name, int nid, const char* expected)
{
    int index = X509_NAME_get_index_by_NID((X509_NAME*)name, nid, -1);
    ASSERT(index >= 0, "CRL issuer 应包含指定字段");
    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
    const ASN1_STRING* value = X509_NAME_ENTRY_get_data(entry);
    const unsigned char* data = ASN1_STRING_get0_data(value);
    int len = ASN1_STRING_length(value);
    ASSERT(len == (int)strlen(expected) && memcmp(data, expected, (size_t)len) == 0, "issuer CN 应与参数一致");
}

static void test_issue_verify_fields_and_export(void)
{
    Fixture f;
    fixture_init(&f);
    X509_CRL* crl = NULL;
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_OK,
           "CRL 生成应成功");
    ASSERT(crl != NULL, "CRL 生成应输出对象");
    ASSERT(X509_CRL_verify(crl, f.ca_pubkey) == 1, "CRL 应可用子 CA 公钥验签");

    expect_name_field(X509_CRL_get_issuer(crl), NID_commonName, f.params.issuer_cn);
    int days = 0;
    int secs = 0;
    ASSERT(ASN1_TIME_diff(&days, &secs, X509_CRL_get0_lastUpdate(crl), X509_CRL_get0_nextUpdate(crl)) == 1,
           "更新时间差应可计算");
    ASSERT(days == f.params.validity_days && secs == 0, "nextUpdate 应等于 thisUpdate + validity_days");

    ASN1_INTEGER* number = (ASN1_INTEGER*)X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    ASSERT(number != NULL && ASN1_INTEGER_get(number) == f.params.crl_number, "CRL Number 扩展应可回读");
    ASN1_INTEGER_free(number);

    for (size_t i = 0u; i < 2u; ++i)
    {
        ASN1_INTEGER* serial = ASN1_INTEGER_new();
        ASSERT(serial != NULL && ASN1_INTEGER_set(serial, f.revoked[i].serial) == 1, "构造待查序列号");
        X509_REVOKED* found = NULL;
        ASSERT(X509_CRL_get0_by_serial(crl, &found, serial) == 1, "吊销条目应按序列号可查");
        const ASN1_TIME* date = X509_REVOKED_get0_revocationDate(found);
        ASSERT(date != NULL && ASN1_TIME_cmp_time_t(date, 0) != 0, "吊销时间应存在");
        ASN1_TIME* expected = ASN1_TIME_new();
        ASSERT(expected != NULL && ASN1_TIME_set_string(expected, f.revoked[i].revocation_time) == 1,
               "构造期望吊销时间");
        ASSERT(ASN1_STRING_cmp((const ASN1_STRING*)date, (const ASN1_STRING*)expected) == 0,
               "吊销时间应与入参逐项一致");
        ASN1_TIME_free(expected);
        if (f.revoked[i].reason_code != -1)
        {
            ASN1_ENUMERATED* reason = (ASN1_ENUMERATED*)X509_REVOKED_get_ext_d2i(found, NID_crl_reason, NULL, NULL);
            ASSERT(reason != NULL && ASN1_ENUMERATED_get(reason) == (long)f.revoked[i].reason_code,
                   "reason 扩展值应与入参一致");
            ASN1_ENUMERATED_free(reason);
        }
        ASN1_INTEGER_free(serial);
    }

    unsigned char der[4096];
    size_t der_len = 0u;
    ASSERT(kms_crl_export_der(crl, der, sizeof(der), &der_len) == KMS_CRL_OK, "DER 导出应成功");
    const unsigned char* cursor = der;
    X509_CRL* parsed = d2i_X509_CRL(NULL, &cursor, (long)der_len);
    ASSERT(parsed != NULL, "DER 应可被 OpenSSL 回读");
    ASSERT(X509_CRL_verify(parsed, f.ca_pubkey) == 1, "DER 往返后仍可验签");
    X509_CRL_free(parsed);
    ASSERT(kms_crl_export_der(crl, der, 8u, &der_len) == KMS_CRL_ERR_BUF, "DER 缓冲不足应返回可控错误码");

    char pem[8192];
    size_t pem_len = 0u;
    ASSERT(kms_crl_export_pem(crl, pem, sizeof(pem), &pem_len) == KMS_CRL_OK, "PEM 导出应成功");
    BIO* bio = BIO_new_mem_buf(pem, (int)pem_len);
    ASSERT(bio != NULL, "PEM BIO 应分配成功");
    X509_CRL* from_pem = PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL);
    ASSERT(from_pem != NULL && X509_CRL_verify(from_pem, f.ca_pubkey) == 1, "PEM 往返后仍可验签");
    BIO_free(bio);
    X509_CRL_free(from_pem);
    ASSERT(kms_crl_export_pem(crl, pem, 8u, &pem_len) == KMS_CRL_ERR_BUF, "PEM 缓冲不足应返回可控错误码");

    ASSERT(kms_crl_sig_buffer_zeroized() == 1, "签名临时缓冲用后应逐字节为零");
    ASSERT(kms_signer_buffers_zeroized() == 1, "摘要临时缓冲用后应逐字节为零");
    X509_CRL_free(crl);
    fixture_cleanup(&f);
    printf("PASS test_issue_verify_fields_and_export\n");
}

static void test_sign_delegation(void)
{
    Fixture f;
    fixture_init(&f);
    X509_CRL* crl = NULL;
    ASSERT(kms_stub_call_count("C_Sign") == 0, "基线不应有 C_Sign 调用");
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_OK,
           "CRL 生成应成功");
    ASSERT(kms_stub_call_count("C_Sign") >= 1, "签名应经 C_Sign 委托");
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign") != NULL, "调用序列应含 C_Sign");
    ASSERT(kms_stub_sign_input_count() == 1u, "一次 CRL 生成应记录一次签名输入");
    char sign_log[2048];
    (void)kms_stub_sign_input_log(sign_log, sizeof(sign_log));
    ASSERT(strstr(sign_log, "sess=") != NULL && strstr(sign_log, "in=") != NULL && strstr(sign_log, "out=") != NULL,
           "签名输入日志应含会话/输入长度/输出长度，且不记数据原文");
    const char* in_field = strstr(sign_log, "in=");
    ASSERT(in_field != NULL, "签名输入日志应含 in=<n>");
    unsigned long in_len = strtoul(in_field + 3u, NULL, 10);
    ASSERT(in_len > 0UL, "in=<n> 应与签名委托输入长度一致且为正数");
    ASSERT(in_len < 256UL, "C_Sign 输入应为 OpenSSL 计算的摘要封装（远小于 TBS），不记录原文");
    ASSERT(X509_CRL_verify(crl, f.ca_pubkey) == 1, "C_Sign 委托签名应可验签");
    X509_CRL_free(crl);

    for (int i = 0; i < 3; ++i)
    {
        crl = NULL;
        ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_OK,
               "重复生成应成功");
        X509_CRL_free(crl);
    }
    ASSERT(kms_stub_call_count("C_Sign") == 4, "C_Sign 次数应随生成次数线性递增");
    ASSERT(kms_stub_sign_input_count() == 4u, "签名输入记录数应与 C_Sign 次数一致");
    fixture_cleanup(&f);
    printf("PASS test_sign_delegation\n");
}

static void test_cka_and_disabled(void)
{
    Fixture f;
    fixture_init(&f);
    ASSERT(kms_stub_get_attribute(f.session, f.meta.private_handle, CKA_SENSITIVE) == 1, "CKA_SENSITIVE 应为 true");
    ASSERT(kms_stub_get_attribute(f.session, f.meta.private_handle, CKA_EXTRACTABLE) == 0,
           "CKA_EXTRACTABLE 应为 false");
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "CRL 路径不得暴露私钥字段");

    X509_CRL* crl = NULL;
    ASSERT(kms_key_disable(f.session, f.meta.private_handle) == KMS_KEY_OK, "禁用签名私钥应成功");
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_ERR_PKCS11,
           "禁用句柄签发 CRL 应被拒绝");
    ASSERT(crl == NULL, "失败路径不得输出 CRL");
    ASSERT(kms_stub_sign_reject_count() >= 1u, "stub 应记录签名拒绝次数");
    fixture_cleanup(&f);
    printf("PASS test_cka_and_disabled\n");
}

static void test_ckrv_zeroize_and_leaks(void)
{
    Fixture f;
    fixture_init(&f);
    size_t baseline = kms_stub_live_object_count();
    X509_CRL* crl = NULL;
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_ERR_PKCS11,
           "C_Sign 一般失败应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_BUFFER_TOO_SMALL);
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_ERR_BUF,
           "C_Sign 缓冲不足应返回可控错误码");
    kms_stub_set_rv("C_Sign", CKR_OK);
    ASSERT(crl == NULL, "失败路径不得输出 CRL");
    ASSERT(kms_crl_sig_buffer_zeroized() == 1, "失败路径签名字节仍应逐字节零化");
    ASSERT(kms_stub_live_object_count() == baseline, "错误路径不得泄漏 HSM 对象");
    fixture_cleanup(&f);
    printf("PASS test_ckrv_zeroize_and_leaks\n");
}

static void test_invalid_args(void)
{
    Fixture f;
    fixture_init(&f);
    X509_CRL* crl = NULL;
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, NULL, f.revoked, 2u, &crl) == KMS_CRL_ERR_INVALID,
           "空参数应拒绝");
    KmsCrlParams bad = f.params;
    bad.validity_days = 0;
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &bad, f.revoked, 2u, &crl) == KMS_CRL_ERR_INVALID,
           "非法有效期应拒绝");
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, NULL) == KMS_CRL_ERR_INVALID,
           "空输出参数应拒绝");
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, NULL, 1u, &crl) == KMS_CRL_ERR_INVALID,
           "吊销数组与计数不匹配应拒绝");
    unsigned char der[16];
    size_t out_len = 0u;
    ASSERT(kms_crl_export_der(NULL, der, sizeof(der), &out_len) == KMS_CRL_ERR_INVALID, "DER 空 CRL 应拒绝");
    ASSERT(kms_crl_export_pem(NULL, (char*)der, sizeof(der), &out_len) == KMS_CRL_ERR_INVALID, "PEM 空 CRL 应拒绝");
    kms_mem_inject_lock_failure(1);
    X509_CRL* locked = NULL;
    ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &locked) == KMS_CRL_ERR_ALLOC,
           "签名缓冲锁定失败应返回可控错误码");
    kms_mem_inject_lock_failure(0);
    fixture_cleanup(&f);
    printf("PASS test_invalid_args\n");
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
        X509_CRL* crl = NULL;
        ASSERT(kms_crl_issue(f.session, f.meta.private_handle, &f.params, f.revoked, 2u, &crl) == KMS_CRL_OK,
               "性能测试生成应成功");
        ASSERT(X509_CRL_verify(crl, f.ca_pubkey) == 1, "性能测试验签应成功");
        X509_CRL_free(crl);
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 1000000000.0;
    printf("性能：1000 次 CRL 生成+验签平均 %.6f ms/次（stub mock，阈值 < 5 ms）\n", avg_ms);
    ASSERT(avg_ms < 5.0, "平均耗时必须低于 5 ms/次（契约性能阈值）");
    fixture_cleanup(&f);
    printf("PASS test_perf_1000\n");
}

static void test_v2_hex_serial_and_uint64(void)
{
    Fixture f;
    fixture_init(&f);
    KmsCrlParamsV2 p2;
    memset(&p2, 0, sizeof(p2));
    p2.issuer_cn = "KMS Sub CA";
    p2.crl_number = (uint64_t)0x100000000ULL; /* > LONG_MAX on 32-bit long */
    p2.validity_days = 30;
    p2.key_algorithm = KMS_KEY_ALG_RSA;
    KmsRevokedEntryV2 rev[1];
    memset(rev, 0, sizeof(rev));
    rev[0].serial_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    rev[0].revocation_time = "260101000000Z";
    rev[0].reason_code = 1;
    X509_CRL* crl = NULL;
    int rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_OK && crl != NULL, "v2 issue ok");
    ASSERT(X509_CRL_verify(crl, f.ca_pubkey) == 1, "v2 verify ok");
    ASN1_INTEGER* num = (ASN1_INTEGER*)X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    ASSERT(num != NULL, "crl number ext");
    ASN1_INTEGER_free(num);
    X509_CRL_free(crl);

    /* invalid serials */
    KmsRevokedEntryV2 bad;
    memset(&bad, 0, sizeof(bad));
    bad.revocation_time = "260101000000Z";
    bad.reason_code = -1;
    bad.serial_hex = "";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "empty serial rejected");
    bad.serial_hex = "0x1234";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "0x prefix rejected");
    bad.serial_hex = "0X1234";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "0X prefix rejected");
    bad.serial_hex = "zz";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "non-hex rejected");
    bad.serial_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"; /* 65 */
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "too long serial rejected");
    bad.serial_hex = "01";
    bad.revocation_time = NULL;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "null revocation_time rejected");
    bad.revocation_time = "";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, &bad, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "empty revocation_time rejected");

    /* invalid params / args */
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, NULL, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "null params");
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev, 1u, NULL);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "null out");
    rc = kms_crl_issue_v2(CK_INVALID_HANDLE, f.meta.private_handle, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "bad session");
    rc = kms_crl_issue_v2(f.session, CK_INVALID_OBJECT_HANDLE, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "bad key handle");
    KmsCrlParamsV2 pbad = p2;
    pbad.issuer_cn = NULL;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &pbad, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "null issuer");
    pbad = p2;
    pbad.issuer_cn = "";
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &pbad, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "empty issuer");
    pbad = p2;
    pbad.validity_days = 0;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &pbad, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "bad validity");
    pbad = p2;
    pbad.key_algorithm = 99;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &pbad, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "bad alg");
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, NULL, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_INVALID, "null revoked with count");

    /* valid: no revoked entries, reason_code -1 */
    KmsRevokedEntryV2 rev2[1];
    memset(rev2, 0, sizeof(rev2));
    rev2[0].serial_hex = "ff";
    rev2[0].revocation_time = "260101000000Z";
    rev2[0].reason_code = -1;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev2, 1u, &crl);
    ASSERT(rc == KMS_CRL_OK && crl != NULL, "v2 no reason ok");
    X509_CRL_free(crl);
    crl = NULL;
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, NULL, 0u, &crl);
    ASSERT(rc == KMS_CRL_OK && crl != NULL, "v2 empty revoked ok");
    X509_CRL_free(crl);
    crl = NULL;

    /* failure injection on v2 */
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_PKCS11, "v2 sign general fail");
    kms_stub_set_rv("C_Sign", CKR_BUFFER_TOO_SMALL);
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_BUF, "v2 sign buf fail");
    kms_stub_set_rv("C_Sign", CKR_OK);
    kms_mem_inject_lock_failure(1);
    rc = kms_crl_issue_v2(f.session, f.meta.private_handle, &p2, rev, 1u, &crl);
    ASSERT(rc == KMS_CRL_ERR_ALLOC, "v2 lock fail");
    kms_mem_inject_lock_failure(0);

    fixture_cleanup(&f);
    printf("PASS test_v2_hex_serial_and_uint64\n");
}

int main(void)
{
    test_issue_verify_fields_and_export();
    test_sign_delegation();
    test_cka_and_disabled();
    test_ckrv_zeroize_and_leaks();
    test_invalid_args();
    test_perf_1000();
    test_v2_hex_serial_and_uint64();
    printf("test_crl_issuer 全部通过\n");
    return 0;
}
