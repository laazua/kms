/*
 * tests/integration/test_crl_chain.c — S3.3 跨模块全流程集成测试（真实 C 断言）
 *
 * 加载策略 → 解析合法 CSR → 策略校验 → 签发子 CA/终端 → 生成 CRL 并验签 →
 * 证书链验证成功 → OCSP 声明编译期存在 → 断言 C_Sign 委托次数 → 完整释放对象/会话。
 * 固定测试私钥只在 stub 内（仅测试用、非生产适配），应用侧无私钥材料。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_chain.h"
#include "cert_issuer.h"
#include "crl_issuer.h"
#include "ocsp_sign.h"

#include "cert_policy.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"

#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include <stddef.h>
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

#define ROOT_CN "Integration Test Root CA"
#define SUBCA_CN "Integration Test Sub CA"
#define LEAF_CN "server.example.com"

typedef int (*KmsOcspSignFn)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, const unsigned char*, size_t, int, int,
                             unsigned char*, size_t, size_t*);
_Static_assert(__builtin_types_compatible_p(__typeof__(&kms_ocsp_sign_response), KmsOcspSignFn),
               "OCSP 响应签名接口声明必须与契约一致（阶段 4/5 预留）");

static void set_sig_alg(X509* cert)
{
    const ASN1_BIT_STRING* sig = NULL;
    const X509_ALGOR* outer = NULL;
    X509_get0_signature(&sig, &outer, cert);
    (void)sig;
    (void)X509_ALGOR_set0((X509_ALGOR*)outer, OBJ_nid2obj(NID_sha256WithRSAEncryption), V_ASN1_NULL, NULL);
    (void)X509_ALGOR_set0((X509_ALGOR*)X509_get0_tbs_sigalg(cert), OBJ_nid2obj(NID_sha256WithRSAEncryption),
                          V_ASN1_NULL, NULL);
}

static X509* make_root(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, EVP_PKEY* pub)
{
    X509* root = X509_new();
    ASSERT(root != NULL, "根证书对象分配应成功");
    X509_NAME* name = X509_get_subject_name(root);
    ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)ROOT_CN,
                                      (int)strlen(ROOT_CN), -1, 0) == 1,
           "根 Subject CN 写入应成功");
    ASSERT(X509_set_issuer_name(root, name) == 1, "根自签 issuer 应等于 subject");
    ASSERT(X509_set_version(root, 2L) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(root), 4001L) == 1,
           "根版本与序列号写入应成功");
    ASSERT(X509_gmtime_adj(X509_getm_notBefore(root), 0L) != NULL &&
               X509_gmtime_adj(X509_getm_notAfter(root), 365L * 86400L) != NULL,
           "根有效期写入应成功");
    ASSERT(X509_set_pubkey(root, pub) == 1, "根仅公钥写入应成功");

    BASIC_CONSTRAINTS* bc = BASIC_CONSTRAINTS_new();
    ASN1_INTEGER* pathlen = ASN1_INTEGER_new();
    ASSERT(bc != NULL && pathlen != NULL && ASN1_INTEGER_set(pathlen, 2L) == 1, "根 BasicConstraints 构造应成功");
    bc->ca = 1;
    bc->pathlen = pathlen;
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_basic_constraints, 1, bc);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "根 BasicConstraints 写入应成功");
    X509_EXTENSION_free(ext);
    BASIC_CONSTRAINTS_free(bc);

    ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
    ASSERT(ku != NULL && ASN1_BIT_STRING_set_bit(ku, 5, 1) == 1 && ASN1_BIT_STRING_set_bit(ku, 6, 1) == 1,
           "根 KeyUsage 构造应成功");
    ext = X509V3_EXT_i2d(NID_key_usage, 1, ku);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "根 KeyUsage 写入应成功");
    X509_EXTENSION_free(ext);
    ASN1_BIT_STRING_free(ku);

    set_sig_alg(root);
    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_tbs(root, &tbs);
    ASSERT(tbs_len > 0, "根 TBS 编码应成功");
    unsigned char signature[512];
    size_t signature_len = 0u;
    ASSERT(kms_p11_signer_sign(session, key, tbs, (size_t)tbs_len, KMS_KEY_ALG_RSA, NID_sha256, signature,
                               sizeof(signature), &signature_len) == KMS_SIGNER_OK,
           "根经 C_Sign 自签应成功");
    OPENSSL_free(tbs);
    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_get0_signature(&out_sig, &out_alg, root);
    (void)out_alg;
    ASN1_BIT_STRING* mutable_sig = (ASN1_BIT_STRING*)out_sig;
    ASSERT(mutable_sig != NULL && ASN1_BIT_STRING_set(mutable_sig, signature, (int)signature_len) == 1,
           "根签名写回应成功");
    mutable_sig->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    ASSERT(X509_verify(root, pub) == 1, "根证书自签应有效");
    return root;
}

static void make_cn_view(const KmsCsrView* src, const char* cn, KmsCsrView* out)
{
    memset(out, 0, sizeof(*out));
    for (size_t i = 0u; i < src->field_count; ++i)
    {
        if (src->fields[i].type == KMS_CSR_FIELD_SUBJECT_CN)
        {
            out->fields[0] = src->fields[i];
            out->field_count = 1u;
            break;
        }
    }
    ASSERT(out->field_count == 1u, "CSR 视图应含唯一 Subject CN");
    size_t len = strlen(cn);
    memcpy(out->fields[0].value, cn, len);
    out->fields[0].len = len;
    out->key_usage = KMS_KU_DIGITAL_SIGNATURE;
    out->has_key_usage = 1;
}

int main(void)
{
    char err[256];
    kms_stub_reset();

    KmsCertPolicy policy;
    ASSERT(kms_policy_load("tests/fixtures/cert-policy.conf", &policy, err, sizeof(err)) == KMS_POLICY_OK,
           "策略加载应成功");
    KmsCsrView csr;
    ASSERT(kms_csr_parse_file("tests/fixtures/csr_valid.pem", &csr, err, sizeof(err)) == KMS_CSR_OK,
           "合法 CSR 解析应成功");
    ASSERT(kms_policy_validate(&policy, &csr, err, sizeof(err)) == KMS_POLICY_OK, "合法 CSR 应通过策略校验");
    /* 签发接口只写 issuer CN：子 CA 与终端使用不同 CN 的仅 CN 视图，确保 DN 精确匹配且终端非自签。 */
    KmsCsrView subca_csr;
    KmsCsrView leaf_csr;
    make_cn_view(&csr, SUBCA_CN, &subca_csr);
    make_cn_view(&csr, LEAF_CN, &leaf_csr);

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &session) == CKR_OK, "打开会话应成功");
    KmsKeyMeta meta;
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "integration-crl-chain-key", &meta) == KMS_KEY_OK,
           "HSM 内生成签名私钥");
    EVP_PKEY* ca_pubkey = kms_stub_get_test_pubkey();
    ASSERT(ca_pubkey != NULL, "stub 测试公钥应可用");
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(session, meta.private_handle);

    KmsIssueParams params;
    memset(&params, 0, sizeof(params));
    params.csr = &subca_csr;
    params.policy = &policy;
    params.subject_pubkey = ca_pubkey;
    params.issuer_cn = ROOT_CN;
    params.serial = 4002L;
    params.validity_days = 365;
    params.pathlen = 1;
    params.key_algorithm = KMS_KEY_ALG_RSA;

    X509* subca = NULL;
    X509* leaf = NULL;
    ASSERT(kms_cert_issue_subca(session, meta.private_handle, &params, &subca) == KMS_ISSUE_OK, "子 CA 签发应成功");
    ASSERT(X509_verify(subca, ca_pubkey) == 1, "子 CA 验签应成功");
    params.csr = &leaf_csr;
    params.issuer_cn = SUBCA_CN;
    params.serial = 4003L;
    params.pathlen = -1;
    ASSERT(kms_cert_issue_terminal(session, meta.private_handle, &params, &leaf) == KMS_ISSUE_OK, "终端证书签发应成功");
    ASSERT(X509_verify(leaf, ca_pubkey) == 1, "终端证书验签应成功");

    X509* root = make_root(session, meta.private_handle, ca_pubkey);

    KmsCrlParams crl_params;
    memset(&crl_params, 0, sizeof(crl_params));
    crl_params.issuer_cn = "Integration Test Sub CA";
    crl_params.crl_number = 9L;
    crl_params.validity_days = 30;
    crl_params.key_algorithm = KMS_KEY_ALG_RSA;
    KmsRevokedEntry revoked[1];
    revoked[0].serial = 4003L;
    revoked[0].revocation_time = "260101000000Z";
    revoked[0].reason_code = -1;
    X509_CRL* crl = NULL;
    ASSERT(kms_crl_issue(session, meta.private_handle, &crl_params, revoked, 1u, &crl) == KMS_CRL_OK, "CRL 生成应成功");
    ASSERT(X509_CRL_verify(crl, ca_pubkey) == 1, "CRL 验签应成功");
    ASSERT(kms_crl_sig_buffer_zeroized() == 1, "CRL 签名缓冲用后应零化");

    ASSERT(kms_chain_verify(leaf, &subca, 1u, root, err, sizeof(err)) == KMS_CHAIN_OK, "三级证书链应验证成功");
    ASSERT(err[0] == '\0', "链验证成功时错误信息应为空");

    ASSERT(kms_stub_call_count("C_Sign") >= 4, "根自签 + 子 CA + 终端 + CRL 应至少调用四次 C_Sign");
    ASSERT(kms_stub_sign_input_count() == 4u, "四次签名应各有一次输入长度记录");
    char log[4096];
    (void)kms_stub_call_log(log, sizeof(log));
    ASSERT(strstr(log, "C_Sign") != NULL, "调用序列应含 C_Sign");
    ASSERT(sizeof(&kms_ocsp_sign_response) == sizeof(KmsOcspSignFn), "OCSP 接口声明应在集成测试中可见");

    X509_CRL_free(crl);
    X509_free(root);
    X509_free(leaf);
    X509_free(subca);
    kms_key_meta_free(&meta);
    ASSERT(C_CloseSession(session) == CKR_OK, "关闭会话应成功");
    printf("test_crl_chain 集成全流程通过（策略→CSR→校验→签发→CRL→链验证→OCSP 声明，C_Sign 委托）\n");
    return 0;
}
