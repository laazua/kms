/*
 * tests/regression/test_regression_core.c — S5.1 T5-04
 *
 * kms-init 7 项验收烟雾级回归检查（真实 C 断言，失败非零退出）。
 * 复用既有模块，不复制业务逻辑。stub 口径（KMS_TEST_STUB=1）。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_chain.h"
#include "cert_issuer.h"
#include "cert_policy.h"
#include "crl_issuer.h"
#include "crypto_ops.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "mtls_client.h"
#include "openssl_p11_signer.h"
#include "pkcs11.h"
#include "rest_server.h"
#include "session_pool.h"

#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define TLS_DIR "target/tls"
#define CA_CRT TLS_DIR "/ca.crt"
#define SERVER_CRT TLS_DIR "/server.crt"
#define SERVER_KEY TLS_DIR "/server.key"
#define ACL_R "target/reg_acl.conf"
#define IP_R "target/reg_ip_acl.conf"

static KmsServerConfig g_cfg;

static int all_zero(const unsigned char* p, size_t n)
{
    volatile const unsigned char* v = p;
    for (size_t i = 0u; i < n; ++i)
    {
        if (v[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static int make_listener(int* out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(fd >= 0, "socket");
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(0);
    ASSERT(bind(fd, (struct sockaddr*)&a, sizeof(a)) == 0, "bind");
    ASSERT(listen(fd, 8) == 0, "listen");
    socklen_t al = sizeof(a);
    ASSERT(getsockname(fd, (struct sockaddr*)&a, &al) == 0, "getsockname");
    *out_port = ntohs(a.sin_port);
    return fd;
}

typedef struct
{
    int lfd;
    int rc;
    size_t sign_before;
    size_t sign_after;
} SJob;

static void* srv_once(void* arg)
{
    SJob* j = (SJob*)arg;
    struct sockaddr_in peer;
    socklen_t pl = sizeof(peer);
    int cfd = accept(j->lfd, (struct sockaddr*)&peer, &pl);
    if (cfd < 0)
    {
        j->rc = -100;
        return NULL;
    }
    char err[256];
    j->sign_before = kms_stub_call_count("C_Sign");
    j->rc = kms_rest_server_handle_conn(&g_cfg, cfd, "127.0.0.1", err, sizeof(err));
    j->sign_after = kms_stub_call_count("C_Sign");
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    return NULL;
}

/* [1] 私钥不可导出 */
static void smoke_nonexportable(CK_SESSION_HANDLE s)
{
    KmsKeyMeta m;
    memset(&m, 0, sizeof(m));
    ASSERT(kms_key_generate(s, KMS_KEY_ALG_RSA, "reg-ne", &m) == KMS_KEY_OK, "gen");
    unsigned char buf[64];
    memset(buf, 0xcc, sizeof(buf));
    ASSERT(kms_key_export_private_attempt(s, m.private_handle, buf, sizeof(buf)) == KMS_KEY_ERR_EXPORT_DENIED,
           "export denied");
    ASSERT(all_zero(buf, sizeof(buf)) == 1, "buf zero");
    ASSERT(kms_key_destroy(s, m.private_handle) == KMS_KEY_OK, "destroy");
    kms_key_meta_free(&m);
}

/* [2] CSR签发+证书链验证 */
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

static X509* make_root(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, EVP_PKEY* pub)
{
    X509* root = X509_new();
    ASSERT(root != NULL, "root");
    X509_NAME* name = X509_get_subject_name(root);
    ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)"Reg Root", 8, -1,
                                      0) == 1,
           "cn");
    ASSERT(X509_set_issuer_name(root, name) == 1, "issuer");
    ASSERT(X509_set_version(root, 2L) == 1, "ver");
    ASSERT(ASN1_INTEGER_set(X509_get_serialNumber(root), 8001L) == 1, "serial");
    ASSERT(X509_gmtime_adj(X509_getm_notBefore(root), 0L) != NULL, "nb");
    ASSERT(X509_gmtime_adj(X509_getm_notAfter(root), 365L * 86400L) != NULL, "na");
    ASSERT(X509_set_pubkey(root, pub) == 1, "pub");
    BASIC_CONSTRAINTS* bc = BASIC_CONSTRAINTS_new();
    ASN1_INTEGER* pl = ASN1_INTEGER_new();
    ASSERT(bc && pl && ASN1_INTEGER_set(pl, 2L) == 1, "bc");
    bc->ca = 1;
    bc->pathlen = pl;
    X509_EXTENSION* ex = X509V3_EXT_i2d(NID_basic_constraints, 1, bc);
    ASSERT(ex && X509_add_ext(root, ex, -1) == 1, "addbc");
    X509_EXTENSION_free(ex);
    BASIC_CONSTRAINTS_free(bc);
    ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
    ASSERT(ku && ASN1_BIT_STRING_set_bit(ku, 5, 1) == 1 && ASN1_BIT_STRING_set_bit(ku, 6, 1) == 1, "ku");
    ex = X509V3_EXT_i2d(NID_key_usage, 1, ku);
    ASSERT(ex && X509_add_ext(root, ex, -1) == 1, "addku");
    X509_EXTENSION_free(ex);
    ASN1_BIT_STRING_free(ku);
    set_sig_alg(root);
    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_tbs(root, &tbs);
    ASSERT(tbs_len > 0, "tbs");
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(s, k, tbs, (size_t)tbs_len, KMS_KEY_ALG_RSA, NID_sha256, sig, sizeof(sig), &sig_len) ==
               KMS_SIGNER_OK,
           "sign");
    OPENSSL_free(tbs);
    const ASN1_BIT_STRING* os = NULL;
    const X509_ALGOR* oa = NULL;
    X509_get0_signature(&os, &oa, root);
    (void)oa;
    ASN1_BIT_STRING* ms = (ASN1_BIT_STRING*)os;
    ASSERT(ASN1_BIT_STRING_set(ms, sig, (int)sig_len) == 1, "setsig");
    ms->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    ASSERT(X509_verify(root, pub) == 1, "root verify");
    return root;
}

static void make_cn(const KmsCsrView* src, const char* cn, KmsCsrView* out)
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
    ASSERT(out->field_count == 1u, "cn field");
    size_t len = strlen(cn);
    memcpy(out->fields[0].value, cn, len);
    out->fields[0].len = len;
    out->key_usage = KMS_KU_DIGITAL_SIGNATURE;
    out->has_key_usage = 1;
}

static void smoke_cert_chain(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, EVP_PKEY* pub)
{
    char err[256];
    KmsCertPolicy policy;
    ASSERT(kms_policy_load("tests/fixtures/cert-policy.conf", &policy, err, sizeof(err)) == KMS_POLICY_OK, "policy");
    KmsCsrView csr;
    ASSERT(kms_csr_parse_file("tests/fixtures/csr_valid.pem", &csr, err, sizeof(err)) == KMS_CSR_OK, "csr");
    KmsCsrView subca_csr;
    KmsCsrView leaf_csr;
    make_cn(&csr, "Reg Sub", &subca_csr);
    make_cn(&csr, "leaf.reg.test", &leaf_csr);
    KmsIssueParams p;
    memset(&p, 0, sizeof(p));
    p.csr = &subca_csr;
    p.policy = &policy;
    p.subject_pubkey = pub;
    p.issuer_cn = "Reg Root";
    p.serial = 8101L;
    p.validity_days = 365;
    p.pathlen = 1;
    p.key_algorithm = KMS_KEY_ALG_RSA;
    X509* sub = NULL;
    X509* leaf = NULL;
    ASSERT(kms_cert_issue_subca(s, k, &p, &sub) == KMS_ISSUE_OK, "subca");
    p.csr = &leaf_csr;
    p.issuer_cn = "Reg Sub";
    p.serial = 8102L;
    p.pathlen = -1;
    ASSERT(kms_cert_issue_terminal(s, k, &p, &leaf) == KMS_ISSUE_OK, "leaf");
    X509* root = make_root(s, k, pub);
    err[0] = '\0';
    ASSERT(kms_chain_verify(leaf, &sub, 1u, root, err, sizeof(err)) == KMS_CHAIN_OK, "chain");
    X509_free(root);
    X509_free(leaf);
    X509_free(sub);
}

/* [3] CRL 签名验证 */
static void smoke_crl(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, EVP_PKEY* pub)
{
    KmsCrlParams cp;
    memset(&cp, 0, sizeof(cp));
    cp.issuer_cn = "Reg Sub";
    cp.crl_number = 7L;
    cp.validity_days = 30;
    cp.key_algorithm = KMS_KEY_ALG_RSA;
    KmsRevokedEntry re;
    memset(&re, 0, sizeof(re));
    re.serial = 8102L;
    re.revocation_time = "260101000000Z";
    re.reason_code = -1;
    X509_CRL* crl = NULL;
    ASSERT(kms_crl_issue(s, k, &cp, &re, 1u, &crl) == KMS_CRL_OK, "crl");
    ASSERT(X509_CRL_verify(crl, pub) == 1, "crl verify");
    X509_CRL_free(crl);
}

/* [4] 无客户端证书拒绝 */
static void smoke_mtls_reject(int port, int lfd)
{
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"YWNj\",\"key_id\":\"reg-sign\","
                      "\"alg\":\"RSA\",\"template\":null}");
    ASSERT(wn > 0, "wire");
    SJob job;
    memset(&job, 0, sizeof(job));
    job.lfd = lfd;
    job.rc = -999;
    pthread_t th;
    ASSERT(pthread_create(&th, NULL, srv_once, &job) == 0, "th");
    char resp[4096];
    size_t rl = 0u;
    char err[256];
    int rc = kms_mtls_client_call("127.0.0.1", port, CA_CRT, NULL, NULL, wire, (size_t)wn, resp, sizeof(resp), &rl,
                                  err, sizeof(err));
    pthread_join(th, NULL);
    ASSERT(rc != 0, "no cert should fail");
    ASSERT(job.rc < 0, "server reject");
    ASSERT(job.sign_after == job.sign_before, "no C_Sign");
}

/* [5] 错误路径无泄漏 */
static void smoke_no_leak(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k)
{
    size_t base = kms_stub_live_object_count();
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    unsigned char sig[256];
    size_t sl = 0u;
    const unsigned char d[] = "x";
    int rc = kms_crypto_sign(s, k, d, 1u, sig, sizeof(sig), &sl);
    ASSERT(rc == KMS_CRYPTO_ERR_PKCS11, "sign fail");
    kms_stub_set_rv("C_Sign", CKR_OK);
    ASSERT(kms_stub_live_object_count() == base, "obj baseline");
}

/* [6] 并发签名压力烟雾 */
typedef struct
{
    CK_OBJECT_HANDLE k;
    int n;
    int ok;
    int fail;
} WArg;

static void* wfn(void* a)
{
    WArg* w = (WArg*)a;
    const unsigned char d[] = "reg-concurrent";
    for (int i = 0; i < w->n; ++i)
    {
        CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
        if (kms_pool_acquire(&s) != KMS_ERR_POOL_OK)
        {
            __sync_fetch_and_add(&w->fail, 1);
            continue;
        }
        unsigned char sig[512];
        size_t sl = 0u;
        int rc = kms_crypto_sign(s, w->k, d, sizeof(d) - 1u, sig, sizeof(sig), &sl);
        (void)kms_pool_release(s);
        if (rc == KMS_CRYPTO_OK)
        {
            __sync_fetch_and_add(&w->ok, 1);
        }
        else
        {
            __sync_fetch_and_add(&w->fail, 1);
        }
    }
    (void)kms_pool_cleanup_thread();
    return NULL;
}

static void smoke_concurrent(CK_OBJECT_HANDLE k)
{
    size_t base = kms_stub_live_object_count();
    size_t bc = kms_stub_call_count("C_Sign");
    enum
    {
        TH = 8,
        N = 32
    };
    pthread_t th[TH];
    WArg args[TH];
    for (int i = 0; i < TH; ++i)
    {
        args[i].k = k;
        args[i].n = N;
        args[i].ok = 0;
        args[i].fail = 0;
        ASSERT(pthread_create(&th[i], NULL, wfn, &args[i]) == 0, "create");
    }
    int ok = 0;
    int fail = 0;
    for (int i = 0; i < TH; ++i)
    {
        ASSERT(pthread_join(th[i], NULL) == 0, "join");
        ok += args[i].ok;
        fail += args[i].fail;
    }
    ASSERT(ok == TH * N, "all ok");
    ASSERT(fail == 0, "no fail");
    ASSERT(kms_stub_call_count("C_Sign") - bc == (size_t)(TH * N), "csign delta");
    ASSERT(kms_stub_live_object_count() == base, "obj baseline");
}

/* [7] 零化 */
static void smoke_zeroize(void)
{
    unsigned char buf[64];
    memset(buf, 0x5a, sizeof(buf));
    kms_mem_inject_lock_failure(0);
    ASSERT(kms_mem_lock(buf, sizeof(buf)) == KMS_MEM_OK, "lock");
    ASSERT(kms_mem_unlock_zero(buf, sizeof(buf)) == KMS_MEM_OK, "zero");
    ASSERT(all_zero(buf, sizeof(buf)) == 1, "all zero");
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "regression-pin", 1) == 0, "env");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 16u, 2000L) == KMS_ERR_POOL_OK, "pool");
    kms_stub_enable_real_sign(1);

    CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&s) == KMS_ERR_POOL_OK, "acquire");
    KmsKeyMeta km;
    memset(&km, 0, sizeof(km));
    ASSERT(kms_key_generate(s, KMS_KEY_ALG_RSA, "reg-sign", &km) == KMS_KEY_OK, "gen");
    kms_stub_bind_sign_key(s, km.private_handle);
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "pub");

    smoke_nonexportable(s);                         /* 1 */
    kms_stub_bind_sign_key(s, km.private_handle);   /* 重新绑定：smoke_nonexportable生成临时密钥覆盖绑定 */
    smoke_cert_chain(s, km.private_handle, pub);    /* 2 */
    smoke_crl(s, km.private_handle, pub);           /* 3 */
    smoke_no_leak(s, km.private_handle);            /* 5 */
    smoke_concurrent(km.private_handle);            /* 6 */
    smoke_zeroize();                                /* 7 */

    /* 4: mTLS no-client-cert */
    (void)kms_pool_release(s);
    (void)kms_pool_cleanup_thread();
    ASSERT(system("mkdir -p target") == 0, "mkdir");
    FILE* fp = fopen(ACL_R, "w");
    ASSERT(fp != NULL, "acl");
    (void)fputs("allow client-ok 3 reg-sign\n", fp);
    (void)fclose(fp);
    fp = fopen(IP_R, "w");
    ASSERT(fp != NULL, "ip");
    (void)fputs("allow 127.0.0.1\n", fp);
    (void)fclose(fp);
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.ca_file = CA_CRT;
    g_cfg.server_cert = SERVER_CRT;
    g_cfg.server_key = SERVER_KEY;
    g_cfg.acl_file = ACL_R;
    g_cfg.ip_acl_file = IP_R;
    g_cfg.listen_addr = "127.0.0.1";
    int lfd = make_listener(&g_cfg.port);
    smoke_mtls_reject(g_cfg.port, lfd);
    (void)close(lfd);

    kms_key_meta_free(&km);
    (void)kms_pool_cleanup_thread();
    printf("PASS test_regression_core (kms-init 7 smoke)\n");
    return 0;
}
