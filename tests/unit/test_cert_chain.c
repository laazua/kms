/*
 * tests/unit/test_cert_chain.c — C3-08 证书链验证单元测试（真实 C 断言）
 *
 * 覆盖：根→子 CA→终端三级链正例、缺中间证书/篡改节点/错误信任锚三类负例、参数校验、
 * 性能基线。链节点全部由运行时签发接口与 stub 固定测试公钥构造（不引入第二套私钥来源），
 * 成功/错误路径完整释放 X509 / X509_STORE / X509_STORE_CTX / BIO。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_chain.h"

#include "cert_issuer.h"
#include "cert_policy.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"

#include <openssl/asn1.h>
#include <openssl/objects.h>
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

#define ROOT_CN "KMS Test Root CA"
#define SUBCA_CN "KMS Test Sub CA"
#define LEAF_CN "server.example.com"

typedef struct Fixture
{
    CK_SESSION_HANDLE session;
    KmsKeyMeta meta;
    EVP_PKEY* pubkey;
    KmsCsrView csr;
    KmsCsrView subca_csr;
    KmsCsrView leaf_csr;
    KmsCertPolicy policy;
    X509* root;
    X509* subca;
    X509* leaf;
} Fixture;

static void set_sig_alg(X509* cert, int key_algorithm)
{
    int nid = key_algorithm == KMS_KEY_ALG_ECDSA ? NID_ecdsa_with_SHA256 : NID_sha256WithRSAEncryption;
    const ASN1_BIT_STRING* sig = NULL;
    const X509_ALGOR* outer = NULL;
    X509_get0_signature(&sig, &outer, cert);
    (void)sig;
    (void)X509_ALGOR_set0((X509_ALGOR*)outer, OBJ_nid2obj(nid), V_ASN1_NULL, NULL);
    (void)X509_ALGOR_set0((X509_ALGOR*)X509_get0_tbs_sigalg(cert), OBJ_nid2obj(nid), V_ASN1_NULL, NULL);
}

/* 根为自签证书，用根私钥句柄经 C_Sign 自签（不引入第二套私钥来源）。 */
static X509* make_root(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, EVP_PKEY* pub)
{
    X509* root = X509_new();
    ASSERT(root != NULL, "根证书对象分配应成功");
    X509_NAME* name = X509_get_subject_name(root);
    ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)ROOT_CN,
                                      (int)strlen(ROOT_CN), -1, 0) == 1,
           "根证书 Subject CN 写入应成功");
    ASSERT(X509_set_issuer_name(root, name) == 1, "根证书自签 issuer 应等于 subject");
    ASSERT(X509_set_version(root, 2L) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(root), 2001L) == 1,
           "根证书版本与序列号写入应成功");
    ASSERT(X509_gmtime_adj(X509_getm_notBefore(root), 0L) != NULL &&
               X509_gmtime_adj(X509_getm_notAfter(root), 365L * 86400L) != NULL,
           "根证书有效期写入应成功");
    ASSERT(X509_set_pubkey(root, pub) == 1, "根证书仅公钥写入应成功");

    BASIC_CONSTRAINTS* bc = BASIC_CONSTRAINTS_new();
    ASN1_INTEGER* pathlen = ASN1_INTEGER_new();
    ASSERT(bc != NULL && pathlen != NULL, "BasicConstraints 分配应成功");
    bc->ca = 1;
    ASSERT(ASN1_INTEGER_set(pathlen, 2L) == 1, "根 pathLen 写入应成功");
    bc->pathlen = pathlen;
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_basic_constraints, 1, bc);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "根 BasicConstraints 扩展写入应成功");
    X509_EXTENSION_free(ext);
    BASIC_CONSTRAINTS_free(bc);

    ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
    ASSERT(ku != NULL && ASN1_BIT_STRING_set_bit(ku, 5, 1) == 1 && ASN1_BIT_STRING_set_bit(ku, 6, 1) == 1,
           "根 KeyUsage 应含 keyCertSign | cRLSign");
    ext = X509V3_EXT_i2d(NID_key_usage, 1, ku);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "根 KeyUsage 扩展写入应成功");
    X509_EXTENSION_free(ext);
    ASN1_BIT_STRING_free(ku);

    set_sig_alg(root, KMS_KEY_ALG_RSA);
    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_tbs(root, &tbs);
    ASSERT(tbs_len > 0, "根证书 TBS 编码应成功");
    unsigned char signature[512];
    memset(signature, 0, sizeof(signature));
    size_t signature_len = 0u;
    int rc = kms_p11_signer_sign(session, key, tbs, (size_t)tbs_len, KMS_KEY_ALG_RSA, NID_sha256, signature,
                                 sizeof(signature), &signature_len);
    OPENSSL_free(tbs);
    ASSERT(rc == KMS_SIGNER_OK, "根证书经 C_Sign 自签应成功");
    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_get0_signature(&out_sig, &out_alg, root);
    (void)out_alg;
    ASN1_BIT_STRING* mutable_sig = (ASN1_BIT_STRING*)out_sig;
    ASSERT(mutable_sig != NULL && ASN1_BIT_STRING_set(mutable_sig, signature, (int)signature_len) == 1,
           "根证书签名写回应成功");
    mutable_sig->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    ASSERT(X509_verify(root, pub) == 1, "根证书应自签名有效");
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

static void fixture_init(Fixture* f)
{
    memset(f, 0, sizeof(*f));
    char err[256];
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &f->session) == CKR_OK, "打开会话应成功");
    ASSERT(kms_key_generate(f->session, KMS_KEY_ALG_RSA, "chain-ca-key", &f->meta) == KMS_KEY_OK,
           "HSM 内生成链签名私钥");
    f->pubkey = kms_stub_get_test_pubkey();
    ASSERT(f->pubkey != NULL, "stub 测试公钥应可用");
    ASSERT(kms_csr_parse_file("tests/fixtures/csr_valid.pem", &f->csr, err, sizeof(err)) == KMS_CSR_OK,
           "合法 CSR 解析应成功");
    ASSERT(kms_policy_load("tests/fixtures/cert-policy.conf", &f->policy, err, sizeof(err)) == KMS_POLICY_OK,
           "策略加载应成功");
    /* 签发接口只写 issuer CN：收敛为仅 CN 视图，且子 CA 与终端 CN 不同，避免终端被视为自签。 */
    make_cn_view(&f->csr, SUBCA_CN, &f->subca_csr);
    make_cn_view(&f->csr, LEAF_CN, &f->leaf_csr);
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(f->session, f->meta.private_handle);

    f->root = make_root(f->session, f->meta.private_handle, f->pubkey);

    KmsIssueParams params;
    memset(&params, 0, sizeof(params));
    params.csr = &f->subca_csr;
    params.policy = &f->policy;
    params.subject_pubkey = f->pubkey;
    params.issuer_cn = ROOT_CN;
    params.serial = 3001L;
    params.validity_days = 365;
    params.pathlen = 1;
    params.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_cert_issue_subca(f->session, f->meta.private_handle, &params, &f->subca) == KMS_ISSUE_OK,
           "子 CA 证书签发应成功");
    ASSERT(X509_verify(f->subca, f->pubkey) == 1, "子 CA 证书应可验签");

    params.csr = &f->leaf_csr;
    params.issuer_cn = SUBCA_CN;
    params.serial = 3002L;
    params.pathlen = -1;
    ASSERT(kms_cert_issue_terminal(f->session, f->meta.private_handle, &params, &f->leaf) == KMS_ISSUE_OK,
           "终端证书签发应成功");
    ASSERT(X509_verify(f->leaf, f->pubkey) == 1, "终端证书应可验签");
}

static void fixture_cleanup(Fixture* f)
{
    X509_free(f->leaf);
    X509_free(f->subca);
    X509_free(f->root);
    kms_key_meta_free(&f->meta);
}

static void test_chain_ok(void)
{
    Fixture f;
    fixture_init(&f);
    char err[256];
    memset(err, 0, sizeof(err));
    ASSERT(kms_chain_verify(f.leaf, &f.subca, 1u, f.root, err, sizeof(err)) == KMS_CHAIN_OK,
           "根→子 CA→终端三级链应验证成功");
    ASSERT(err[0] == '\0', "成功路径错误信息应为空");
    fixture_cleanup(&f);
    printf("PASS test_chain_ok\n");
}

static void test_negative_missing_intermediate(void)
{
    Fixture f;
    fixture_init(&f);
    char err[256];
    memset(err, 0, sizeof(err));
    ASSERT(kms_chain_verify(f.leaf, NULL, 0u, f.root, err, sizeof(err)) == KMS_CHAIN_ERR_VERIFY,
           "缺中间证书应验证失败");
    ASSERT(err[0] != '\0', "负例应写非空错误信息");
    fixture_cleanup(&f);
    printf("PASS test_negative_missing_intermediate\n");
}

static void test_negative_tampered_node(void)
{
    Fixture f;
    fixture_init(&f);
    unsigned char* der = NULL;
    int der_len = i2d_X509(f.leaf, &der);
    ASSERT(der_len > 8, "终端证书 DER 编码应成功");
    der[der_len - 1] ^= 0xFFu; /* 翻转签名位串末字节，结构仍可解析但签名失配 */
    const unsigned char* cursor = der;
    X509* tampered = d2i_X509(NULL, &cursor, der_len);
    ASSERT(tampered != NULL, "篡改后的 DER 仍应可解析");
    char err[256];
    memset(err, 0, sizeof(err));
    ASSERT(kms_chain_verify(tampered, &f.subca, 1u, f.root, err, sizeof(err)) == KMS_CHAIN_ERR_VERIFY,
           "篡改节点应验证失败");
    ASSERT(err[0] != '\0', "负例应写非空错误信息");
    X509_free(tampered);
    OPENSSL_free(der);
    fixture_cleanup(&f);
    printf("PASS test_negative_tampered_node\n");
}

static void test_negative_wrong_anchor(void)
{
    Fixture f;
    fixture_init(&f);
    X509* wrong = X509_dup(f.root);
    ASSERT(wrong != NULL, "信任锚副本应可创建");
    X509_NAME* name = X509_NAME_new();
    ASSERT(name != NULL, "X509_NAME 分配应成功");
    const unsigned char* wrong_cn = (const unsigned char*)"Wrong Trust Anchor";
    ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, wrong_cn, (int)strlen((const char*)wrong_cn),
                                      -1, 0) == 1,
           "错误锚 Subject 写入应成功");
    ASSERT(X509_set_subject_name(wrong, name) == 1, "错误锚 Subject 设置应成功");
    X509_NAME_free(name);
    char err[256];
    memset(err, 0, sizeof(err));
    ASSERT(kms_chain_verify(f.leaf, &f.subca, 1u, wrong, err, sizeof(err)) == KMS_CHAIN_ERR_VERIFY,
           "错误信任锚应验证失败");
    ASSERT(err[0] != '\0', "负例应写非空错误信息");
    X509_free(wrong);
    fixture_cleanup(&f);
    printf("PASS test_negative_wrong_anchor\n");
}

static void test_invalid_args(void)
{
    Fixture f;
    fixture_init(&f);
    char err[256];
    ASSERT(kms_chain_verify(NULL, &f.subca, 1u, f.root, err, sizeof(err)) == KMS_CHAIN_ERR_INVALID, "空终端证书应拒绝");
    ASSERT(kms_chain_verify(f.leaf, &f.subca, 1u, NULL, err, sizeof(err)) == KMS_CHAIN_ERR_INVALID, "空信任锚应拒绝");
    ASSERT(kms_chain_verify(f.leaf, &f.subca, 1u, f.root, NULL, sizeof(err)) == KMS_CHAIN_ERR_INVALID,
           "空错误缓冲应拒绝");
    ASSERT(kms_chain_verify(f.leaf, &f.subca, 1u, f.root, err, 0u) == KMS_CHAIN_ERR_INVALID, "零容量错误缓冲应拒绝");
    ASSERT(kms_chain_verify(f.leaf, NULL, 1u, f.root, err, sizeof(err)) == KMS_CHAIN_ERR_INVALID,
           "中间证书数组与计数不匹配应拒绝");
    X509* bad_intermediates[2];
    bad_intermediates[0] = f.subca;
    bad_intermediates[1] = NULL;
    ASSERT(kms_chain_verify(f.leaf, bad_intermediates, 2u, f.root, err, sizeof(err)) == KMS_CHAIN_ERR_INVALID,
           "中间证书数组含空节点应拒绝");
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
        X509* leaf = X509_dup(f.leaf);
        X509* subca = X509_dup(f.subca);
        X509* root = X509_dup(f.root);
        ASSERT(leaf != NULL && subca != NULL && root != NULL, "构造链节点副本应成功");
        char err[256];
        ASSERT(kms_chain_verify(leaf, &subca, 1u, root, err, sizeof(err)) == KMS_CHAIN_OK, "性能测试链验证应成功");
        X509_free(leaf);
        X509_free(subca);
        X509_free(root);
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 1000000000.0;
    printf("性能：1000 次链验证平均 %.6f ms/次（纯 OpenSSL，阈值 < 2 ms）\n", avg_ms);
    ASSERT(avg_ms < 2.0, "平均耗时必须低于 2 ms/次（契约性能阈值）");
    fixture_cleanup(&f);
    printf("PASS test_perf_1000\n");
}

int main(void)
{
    test_chain_ok();
    test_negative_missing_intermediate();
    test_negative_tampered_node();
    test_negative_wrong_anchor();
    test_invalid_args();
    test_perf_1000();
    printf("test_cert_chain 全部通过\n");
    return 0;
}
