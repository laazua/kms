/*
 * tests/integration/test_acceptance_kms_init.c — S5.1 T5-03
 *
 * 聚合 kms-init 7 项验收的集成级断言（真实 C 断言，失败非零退出）：
 * 1) 私钥不可导出  2) CSR 签发+证书链验证  3) CRL 签名验证
 * 4) 无客户端证书 mTLS 请求被拒绝  5) 错误路径无会话/对象泄漏
 * 6) 并发签名压力 8 线程×32 请求=256 次，30s 内，0 崩溃/0 非预期失败/无死锁，
 *    C_Sign 调用计数符合预期，对象回基线；+1 个并发错误注入用例
 * 7) 密钥内存零化检查
 *
 * 仅测试用（stub 口径），复用 src/stub/fixtures 与 target/tls 夹具。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_acl.h"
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
#include "tls_transport.h"

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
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
#define CLIENT_CRT TLS_DIR "/client.crt"
#define CLIENT_KEY TLS_DIR "/client.key"
#define ACL_PATH "target/acceptance_acl.conf"
#define IP_ACL_PATH "target/acceptance_ip_acl.conf"

#define SIGN_KEY_LABEL "acc-sign-key"
#define STRESS_THREADS 8
#define STRESS_REQ_PER_THREAD 32
#define STRESS_TOTAL (STRESS_THREADS * STRESS_REQ_PER_THREAD)

static KmsServerConfig g_srv_cfg;

/* ---- 工具 ---- */

static int buffer_all_zero(const unsigned char* buf, size_t len)
{
    volatile const unsigned char* p = buf;
    for (size_t i = 0u; i < len; ++i)
    {
        if (p[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static double now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void b64_encode(const unsigned char* in, size_t in_len, char* out, size_t cap)
{
    int n = EVP_EncodeBlock((unsigned char*)out, in, (int)in_len);
    ASSERT(n >= 0 && (size_t)n < cap, "base64 encode");
    out[n] = '\0';
}



static int make_listener(int* out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(fd >= 0, "socket");
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    ASSERT(bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0, "bind");
    ASSERT(listen(fd, 64) == 0, "listen");
    socklen_t alen = sizeof(addr);
    ASSERT(getsockname(fd, (struct sockaddr*)&addr, &alen) == 0, "getsockname");
    *out_port = ntohs(addr.sin_port);
    return fd;
}

typedef struct
{
    int listen_fd;
    const char* src_ip;
    int server_rc;
    size_t csign_before;
    size_t csign_after;
} ServerJob;

static void* server_run_once(void* arg)
{
    ServerJob* job = (ServerJob*)arg;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(job->listen_fd, (struct sockaddr*)&peer, &plen);
    if (cfd < 0)
    {
        job->server_rc = -100;
        return NULL;
    }
    char err[256];
    job->csign_before = kms_stub_call_count("C_Sign");
    job->server_rc = kms_rest_server_handle_conn(&g_srv_cfg, cfd, job->src_ip, err, sizeof(err));
    job->csign_after = kms_stub_call_count("C_Sign");
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    return NULL;
}

static int run_mtls_once(int listen_fd, int port, const char* src_ip, const char* ccrt, const char* ckey,
                         const char* req, size_t req_len, char* resp, size_t cap, size_t* out_len, ServerJob* job,
                         char* err, size_t err_cap)
{
    job->listen_fd = listen_fd;
    job->src_ip = src_ip;
    job->server_rc = -999;
    job->csign_before = 0u;
    job->csign_after = 0u;
    pthread_t th;
    ASSERT(pthread_create(&th, NULL, server_run_once, job) == 0, "pthread_create");
    int rc = kms_mtls_client_call("127.0.0.1", port, CA_CRT, ccrt, ckey, req, req_len, resp, cap, out_len, err,
                                  err_cap);
    pthread_join(th, NULL);
    return rc;
}

/* ---- item 1: 私钥不可导出 ---- */
static void test_nonexportable(CK_SESSION_HANDLE session)
{
    ASSERT(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "元数据不得暴露私钥字段");
    KmsKeyMeta rsa;
    memset(&rsa, 0, sizeof(rsa));
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "acc-ne-rsa", &rsa) == KMS_KEY_OK, "生成RSA");
    unsigned char out[64];
    memset(out, 0xdd, sizeof(out));
    ASSERT(kms_key_export_private_attempt(session, rsa.private_handle, out, sizeof(out)) == KMS_KEY_ERR_EXPORT_DENIED,
           "私钥导出必须被拒绝");
    ASSERT(buffer_all_zero(out, sizeof(out)) == 1, "导出后缓冲无私钥字节");
    CK_BBOOL v = CK_TRUE;
    CK_ATTRIBUTE a = {CKA_VALUE, &v, sizeof(v)};
    CK_RV rv = C_GetAttributeValue(session, rsa.private_handle, &a, 1u);
    ASSERT(rv == CKR_ATTRIBUTE_SENSITIVE || rv == CKR_ATTRIBUTE_TYPE_INVALID, "CKA_VALUE读取被拒绝");
    ASSERT(kms_key_destroy(session, rsa.private_handle) == KMS_KEY_OK, "销毁");
    kms_key_meta_free(&rsa);
    printf("  [1] 私钥不可导出: PASS\n");
}

/* ---- item 2: CSR 签发+证书链验证 ---- */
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

static X509* make_self_root(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, EVP_PKEY* pub)
{
    X509* root = X509_new();
    ASSERT(root != NULL, "root");
    X509_NAME* name = X509_get_subject_name(root);
    ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)"Acc Root CA", 11, -1,
                                      0) == 1,
           "CN");
    ASSERT(X509_set_issuer_name(root, name) == 1, "issuer");
    ASSERT(X509_set_version(root, 2L) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(root), 9001L) == 1, "ver/serial");
    ASSERT(X509_gmtime_adj(X509_getm_notBefore(root), 0L) != NULL &&
               X509_gmtime_adj(X509_getm_notAfter(root), 365L * 86400L) != NULL,
           "validity");
    ASSERT(X509_set_pubkey(root, pub) == 1, "pub");
    BASIC_CONSTRAINTS* bc = BASIC_CONSTRAINTS_new();
    ASN1_INTEGER* pathlen = ASN1_INTEGER_new();
    ASSERT(bc != NULL && pathlen != NULL && ASN1_INTEGER_set(pathlen, 2L) == 1, "bc");
    bc->ca = 1;
    bc->pathlen = pathlen;
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_basic_constraints, 1, bc);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "add bc");
    X509_EXTENSION_free(ext);
    BASIC_CONSTRAINTS_free(bc);
    ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
    ASSERT(ku != NULL && ASN1_BIT_STRING_set_bit(ku, 5, 1) == 1 && ASN1_BIT_STRING_set_bit(ku, 6, 1) == 1, "ku");
    ext = X509V3_EXT_i2d(NID_key_usage, 1, ku);
    ASSERT(ext != NULL && X509_add_ext(root, ext, -1) == 1, "add ku");
    X509_EXTENSION_free(ext);
    ASN1_BIT_STRING_free(ku);
    set_sig_alg(root);
    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_tbs(root, &tbs);
    ASSERT(tbs_len > 0, "tbs");
    unsigned char sig[512];
    size_t sig_len = 0u;
    ASSERT(kms_p11_signer_sign(session, key, tbs, (size_t)tbs_len, KMS_KEY_ALG_RSA, NID_sha256, sig, sizeof(sig),
                               &sig_len) == KMS_SIGNER_OK,
           "root sign");
    OPENSSL_free(tbs);
    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_get0_signature(&out_sig, &out_alg, root);
    (void)out_alg;
    ASN1_BIT_STRING* ms = (ASN1_BIT_STRING*)out_sig;
    ASSERT(ASN1_BIT_STRING_set(ms, sig, (int)sig_len) == 1, "set sig");
    ms->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    ASSERT(X509_verify(root, pub) == 1, "root verify");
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
    ASSERT(out->field_count == 1u, "CN");
    size_t len = strlen(cn);
    memcpy(out->fields[0].value, cn, len);
    out->fields[0].len = len;
    out->key_usage = KMS_KU_DIGITAL_SIGNATURE;
    out->has_key_usage = 1;
}

static void test_cert_chain(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, EVP_PKEY* pub)
{
    char err[256];
    KmsCertPolicy policy;
    ASSERT(kms_policy_load("tests/fixtures/cert-policy.conf", &policy, err, sizeof(err)) == KMS_POLICY_OK, "policy");
    KmsCsrView csr;
    ASSERT(kms_csr_parse_file("tests/fixtures/csr_valid.pem", &csr, err, sizeof(err)) == KMS_CSR_OK, "csr");
    ASSERT(kms_policy_validate(&policy, &csr, err, sizeof(err)) == KMS_POLICY_OK, "policy validate");

    KmsCsrView subca_csr;
    KmsCsrView leaf_csr;
    make_cn_view(&csr, "Acc Sub CA", &subca_csr);
    make_cn_view(&csr, "server.acc.test", &leaf_csr);

    KmsIssueParams p;
    memset(&p, 0, sizeof(p));
    p.csr = &subca_csr;
    p.policy = &policy;
    p.subject_pubkey = pub;
    p.issuer_cn = "Acc Root CA";
    p.serial = 9101L;
    p.validity_days = 365;
    p.pathlen = 1;
    p.key_algorithm = KMS_KEY_ALG_RSA;
    X509* subca = NULL;
    ASSERT(kms_cert_issue_subca(session, key, &p, &subca) == KMS_ISSUE_OK, "issue subca");
    ASSERT(X509_verify(subca, pub) == 1, "subca verify");

    p.csr = &leaf_csr;
    p.issuer_cn = "Acc Sub CA";
    p.serial = 9102L;
    p.pathlen = -1;
    X509* leaf = NULL;
    ASSERT(kms_cert_issue_terminal(session, key, &p, &leaf) == KMS_ISSUE_OK, "issue leaf");
    ASSERT(X509_verify(leaf, pub) == 1, "leaf verify");

    X509* root = make_self_root(session, key, pub);
    err[0] = '\0';
    ASSERT(kms_chain_verify(leaf, &subca, 1u, root, err, sizeof(err)) == KMS_CHAIN_OK, "chain verify");
    X509_free(root);
    X509_free(leaf);
    X509_free(subca);
    printf("  [2] CSR签发+证书链验证: PASS\n");
}

/* ---- item 3: CRL 签名验证 ---- */
static void test_crl_verify(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, EVP_PKEY* pub)
{
    KmsCrlParams cp;
    memset(&cp, 0, sizeof(cp));
    cp.issuer_cn = "Acc Sub CA";
    cp.crl_number = 77L;
    cp.validity_days = 30;
    cp.key_algorithm = KMS_KEY_ALG_RSA;
    KmsRevokedEntry re;
    memset(&re, 0, sizeof(re));
    re.serial = 9102L;
    re.revocation_time = "260101000000Z";
    re.reason_code = -1;
    X509_CRL* crl = NULL;
    ASSERT(kms_crl_issue(session, key, &cp, &re, 1u, &crl) == KMS_CRL_OK, "crl issue");
    ASSERT(X509_CRL_verify(crl, pub) == 1, "crl verify");
    X509_CRL_free(crl);
    printf("  [3] CRL签名验证: PASS\n");
}

/* ---- item 4: 无客户端证书的 mTLS 请求被拒绝 ---- */
static void test_mtls_no_client_cert(int port, int listen_fd)
{
    char b64[128];
    b64_encode((const unsigned char*)"acceptance", 10u, b64, sizeof(b64));
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"" SIGN_KEY_LABEL
                      "\",\"alg\":\"RSA\",\"template\":null}",
                      b64);
    ASSERT(wn > 0 && (size_t)wn < sizeof(wire), "wire");

    char resp[65536];
    size_t resp_len = 0u;
    char err[256];
    ServerJob job;
    memset(&job, 0, sizeof(job));

    size_t before = kms_stub_call_count("C_Sign");
    int rc = run_mtls_once(listen_fd, port, "127.0.0.1", NULL, NULL, wire, (size_t)wn, resp, sizeof(resp), &resp_len,
                           &job, err, sizeof(err));
    ASSERT(rc != 0, "无客户端证书应失败");
    ASSERT(job.server_rc < 0, "服务端应拒绝无客户端证书");
    ASSERT((size_t)kms_stub_call_count("C_Sign") == before, "无客户端证书不得触发 C_Sign");
    printf("  [4] 无客户端证书mTLS拒绝: PASS (server_rc=%d)\n", job.server_rc);
}

/* ---- item 5: 错误路径无会话/对象泄漏 ---- */
static void test_error_path_no_leak(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE sign_key)
{
    size_t base_objs = kms_stub_live_object_count();

    /* 5a: 导出尝试失败不泄漏对象 */
    unsigned char out[32];
    memset(out, 0xaa, sizeof(out));
    ASSERT(kms_key_export_private_attempt(session, sign_key, out, sizeof(out)) == KMS_KEY_ERR_EXPORT_DENIED,
           "导出拒绝");
    ASSERT(buffer_all_zero(out, sizeof(out)) == 1, "导出缓冲清零");
    ASSERT(kms_stub_live_object_count() == base_objs, "导出失败后对象回基线");

    /* 5b: C_Sign 注入失败 - 可控错误，无对象泄漏 */
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    unsigned char sig[512];
    size_t sig_len = 0u;
    const unsigned char data[] = "leak-check";
    int rc = kms_crypto_sign(session, sign_key, data, sizeof(data) - 1u, sig, sizeof(sig), &sig_len);
    ASSERT(rc == KMS_CRYPTO_ERR_PKCS11, "注入失败应返回PKCS11错误");
    kms_stub_set_rv("C_Sign", CKR_OK);
    ASSERT(kms_stub_live_object_count() == base_objs, "C_Sign失败后对象回基线");

    /* 5c: 非法参数签名请求不泄漏 */
    rc = kms_crypto_sign(session, CK_INVALID_OBJECT_HANDLE, data, sizeof(data) - 1u, sig, sizeof(sig), &sig_len);
    ASSERT(rc == KMS_CRYPTO_ERR_INVALID, "非法参数应返回INVALID");
    ASSERT(kms_stub_live_object_count() == base_objs, "非法参数后对象回基线");

    /* 5d: 生成后销毁，对象回基线 */
    KmsKeyMeta tmp;
    memset(&tmp, 0, sizeof(tmp));
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "acc-leak-tmp", &tmp) == KMS_KEY_OK, "生成临时密钥");
    ASSERT(kms_stub_live_object_count() == base_objs + 2u, "生成后对象+2");
    ASSERT(kms_key_destroy(session, tmp.private_handle) == KMS_KEY_OK, "销毁临时密钥");
    kms_key_meta_free(&tmp);
    ASSERT(kms_stub_live_object_count() == base_objs, "销毁后对象回基线");

    printf("  [5] 错误路径无对象泄漏: PASS\n");
}

/* ---- item 6: 并发签名压力 ---- */
typedef struct
{
    CK_OBJECT_HANDLE key;
    int iters;
    int ok;
    int fail;
} StressArg;

static void* stress_worker(void* arg)
{
    StressArg* a = (StressArg*)arg;
    const unsigned char data[] = "concurrent-sign-payload";
    for (int i = 0; i < a->iters; ++i)
    {
        CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
        if (kms_pool_acquire(&s) != KMS_ERR_POOL_OK)
        {
            __sync_fetch_and_add(&a->fail, 1);
            continue;
        }
        unsigned char sig[512];
        size_t sig_len = 0u;
        int rc = kms_crypto_sign(s, a->key, data, sizeof(data) - 1u, sig, sizeof(sig), &sig_len);
        (void)kms_pool_release(s);
        if (rc == KMS_CRYPTO_OK && sig_len > 0u)
        {
            __sync_fetch_and_add(&a->ok, 1);
        }
        else
        {
            __sync_fetch_and_add(&a->fail, 1);
        }
    }
    (void)kms_pool_cleanup_thread();
    return NULL;
}

static void test_concurrent_stress(CK_OBJECT_HANDLE sign_key)
{
    size_t base_objs = kms_stub_live_object_count();
    size_t base_csign = kms_stub_call_count("C_Sign");

    pthread_t th[STRESS_THREADS];
    StressArg args[STRESS_THREADS];
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        args[i].key = sign_key;
        args[i].iters = STRESS_REQ_PER_THREAD;
        args[i].ok = 0;
        args[i].fail = 0;
    }

    double t0 = now_ms();
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        ASSERT(pthread_create(&th[i], NULL, stress_worker, &args[i]) == 0, "create stress thread");
    }
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        ASSERT(pthread_join(th[i], NULL) == 0, "join stress thread");
    }
    double elapsed = now_ms() - t0;

    int total_ok = 0;
    int total_fail = 0;
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        total_ok += args[i].ok;
        total_fail += args[i].fail;
    }

    printf("  [6] 并发压力: %d线程x%d=%d, ok=%d fail=%d, %.2fms\n", STRESS_THREADS, STRESS_REQ_PER_THREAD,
           STRESS_TOTAL, total_ok, total_fail, elapsed);
    ASSERT(total_ok == STRESS_TOTAL, "256次签名应全部成功");
    ASSERT(total_fail == 0, "并发签名非预期失败应为0");
    ASSERT(elapsed < 30000.0, "并发签名应在30s内完成");

    size_t delta_csign = kms_stub_call_count("C_Sign") - base_csign;
    ASSERT(delta_csign == (size_t)STRESS_TOTAL, "C_Sign调用计数应增加256");
    ASSERT(kms_stub_live_object_count() == base_objs, "并发压力后对象回基线");

    /* 并发错误注入用例 */
    size_t base_objs2 = kms_stub_live_object_count();
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    pthread_t eth[STRESS_THREADS];
    StressArg eargs[STRESS_THREADS];
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        eargs[i].key = sign_key;
        eargs[i].iters = 4;
        eargs[i].ok = 0;
        eargs[i].fail = 0;
        ASSERT(pthread_create(&eth[i], NULL, stress_worker, &eargs[i]) == 0, "create err thread");
    }
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        ASSERT(pthread_join(eth[i], NULL) == 0, "join err thread");
    }
    kms_stub_set_rv("C_Sign", CKR_OK);
    int eok = 0;
    int efail = 0;
    for (int i = 0; i < STRESS_THREADS; ++i)
    {
        eok += eargs[i].ok;
        efail += eargs[i].fail;
    }
    ASSERT(eok == 0, "注入错误下不应有成功签名");
    ASSERT(efail == STRESS_THREADS * 4, "注入错误下应全部可控失败");
    ASSERT(kms_stub_live_object_count() == base_objs2, "错误注入并发后对象回基线");
    printf("  [6b] 并发错误注入: PASS (fail=%d)\n", efail);
}

/* ---- item 7: 密钥内存零化检查 ---- */
static void test_mem_zeroize(void)
{
    unsigned char buf[64];
    memset(buf, 0x5a, sizeof(buf));
    kms_mem_inject_lock_failure(0);
    ASSERT(kms_mem_lock(buf, sizeof(buf)) == KMS_MEM_OK, "mlock");
    ASSERT(kms_mem_unlock_zero(buf, sizeof(buf)) == KMS_MEM_OK, "unlock+zero");
    ASSERT(buffer_all_zero(buf, sizeof(buf)) == 1, "零化后全零");

    unsigned char buf2[32];
    memset(buf2, 0xa5, sizeof(buf2));
    kms_mem_zeroize(buf2, sizeof(buf2));
    ASSERT(buffer_all_zero(buf2, sizeof(buf2)) == 1, "kms_mem_zeroize后全零");

    /* 敏感缓冲拷贝后零化 */
    const unsigned char src[] = {1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char dst[16];
    memset(dst, 0xff, sizeof(dst));
    ASSERT(kms_mem_copy_locked(dst, sizeof(dst), src, sizeof(src)) == KMS_MEM_OK, "copy_locked");
    ASSERT(memcmp(dst, src, sizeof(src)) == 0, "copy content");
    ASSERT(kms_mem_unlock_zero(dst, sizeof(dst)) == KMS_MEM_OK, "unlock+zero dst");
    ASSERT(buffer_all_zero(dst, sizeof(dst)) == 1, "dst零化");
    printf("  [7] 密钥内存零化: PASS\n");
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "acceptance-test-pin", 1) == 0, "setenv PIN");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 16u, 2000L) == KMS_ERR_POOL_OK, "pool init");
    kms_stub_enable_real_sign(1);

    /* 生成签名密钥 */
    CK_SESSION_HANDLE setup = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&setup) == KMS_ERR_POOL_OK, "acquire setup");
    KmsKeyMeta km;
    memset(&km, 0, sizeof(km));
    ASSERT(kms_key_generate(setup, KMS_KEY_ALG_RSA, SIGN_KEY_LABEL, &km) == KMS_KEY_OK, "gen sign key");
    CK_OBJECT_HANDLE sign_key = km.private_handle;
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "test pubkey");
    kms_stub_bind_sign_key(setup, sign_key);

    printf("== kms-init 7项验收聚合 ==\n");

    /* [1] 私钥不可导出 */
    test_nonexportable(setup);
    kms_stub_bind_sign_key(setup, sign_key); /* 重新绑定：item1生成临时密钥覆盖了会话绑定 */

    /* [2] CSR签发+证书链验证 */
    test_cert_chain(setup, sign_key, pub);

    /* [3] CRL签名验证 */
    test_crl_verify(setup, sign_key, pub);

    /* [7] 内存零化（早测，无外部依赖） */
    test_mem_zeroize();

    /* [5] 错误路径无泄漏（在并发前测，基线清晰） */
    size_t base_before_leak = kms_stub_live_object_count();
    test_error_path_no_leak(setup, sign_key);
    ASSERT(kms_stub_live_object_count() == base_before_leak, "item5后对象回基线");
    kms_stub_bind_sign_key(setup, sign_key); /* 重新绑定：item5生成临时密钥覆盖了会话绑定 */

    /* [6] 并发签名压力 + 错误注入 */
    test_concurrent_stress(sign_key);

    /* [4] mTLS 无客户端证书拒绝 - 需要 TLS 夹具 */
    (void)kms_pool_release(setup);
    (void)kms_pool_cleanup_thread();

    /* 准备 ACL */
    ASSERT(system("mkdir -p target") == 0, "mkdir target");
    FILE* fp = fopen(ACL_PATH, "w");
    ASSERT(fp != NULL, "write ACL");
    (void)fprintf(fp, "allow client-ok 3 %s\n", SIGN_KEY_LABEL);
    (void)fclose(fp);
    fp = fopen(IP_ACL_PATH, "w");
    ASSERT(fp != NULL, "write IP ACL");
    (void)fputs("allow 127.0.0.1\n", fp);
    (void)fclose(fp);

    memset(&g_srv_cfg, 0, sizeof(g_srv_cfg));
    g_srv_cfg.ca_file = CA_CRT;
    g_srv_cfg.server_cert = SERVER_CRT;
    g_srv_cfg.server_key = SERVER_KEY;
    g_srv_cfg.acl_file = ACL_PATH;
    g_srv_cfg.ip_acl_file = IP_ACL_PATH;
    g_srv_cfg.listen_addr = "127.0.0.1";
    g_srv_cfg.port = 0;

    int listen_fd = make_listener(&g_srv_cfg.port);
    test_mtls_no_client_cert(g_srv_cfg.port, listen_fd);
    (void)close(listen_fd);

    /* 最终基线检查 */
    (void)kms_pool_cleanup_thread();
    kms_key_meta_free(&km);
    printf("== ALL PASS: test_acceptance_kms_init (7/7) ==\n");
    return 0;
}
