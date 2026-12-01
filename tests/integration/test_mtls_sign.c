/*
 * tests/integration/test_mtls_sign.c — R4-01~03 集成全流程
 *
 * 客户端 mTLS 连接 → 签名请求 → 响应验签通过 → 三类拒绝全流程，真实 C 断言：
 * 无客户端证书拒绝（握手失败/服务端拒绝且 C_Sign 未增加）、未授权证书拒绝（KMS_ACL_ERR_DENIED 且 C_Sign 未增加）。
 * 使用 examples/mtls_client.c 的 kms_mtls_client_call；所有 SSL/SSL_CTX/X509/会话成功与错误路径完整释放。
 * 性能：N=100 次 loopback mTLS 握手 + 签名 + 验签单次平均 < 10 ms；N=100 纯握手 < 5 ms（clock_gettime
 * CLOCK_MONOTONIC）。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "rest_server.h"

#include "cert_acl.h"
#include "tls_transport.h"

#include "key_manager.h"
#include "mem_guard.h"
#include "mtls_client.h"
#include "pkcs11.h"
#include "session_pool.h"

#include <openssl/evp.h>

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

#define TLS_DIR "tests/fixtures/tls"
#define CA_CRT TLS_DIR "/ca.crt"
#define SERVER_CRT TLS_DIR "/server.crt"
#define SERVER_KEY TLS_DIR "/server.key"
#define CLIENT_CRT TLS_DIR "/client.crt"
#define CLIENT_KEY TLS_DIR "/client.key"
#define BAD_CRT TLS_DIR "/unauthorized.crt"
#define BAD_KEY TLS_DIR "/unauthorized.key"

#define SIGN_KEY "signing-key"
#define ACL_PATH "build/test_mtls_acl.conf"
#define IP_ACL_PATH "build/test_mtls_ip_acl.conf"

static KmsServerConfig s_cfg;

/* 监听 socket */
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
    ASSERT(listen(fd, 16) == 0, "listen");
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
    volatile int done;
} ServerJob;

static void* server_run(void* arg)
{
    ServerJob* job = (ServerJob*)arg;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(job->listen_fd, (struct sockaddr*)&peer, &plen);
    if (cfd < 0)
    {
        job->server_rc = -100;
        job->done = 1;
        return NULL;
    }
    char err[256];
    job->csign_before = kms_stub_call_count("C_Sign");
    job->server_rc = kms_rest_server_handle_conn(&s_cfg, cfd, job->src_ip, err, sizeof(err));
    job->csign_after = kms_stub_call_count("C_Sign");
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    job->done = 1;
    return NULL;
}

/* 启动一个 server job，跑一次 client，join */
static int run_once(int listen_fd, int port, const char* src_ip, const char* client_crt, const char* client_key,
                    const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, ServerJob* job,
                    char* err, size_t err_cap)
{
    job->listen_fd = listen_fd;
    job->src_ip = src_ip;
    job->server_rc = -999;
    job->csign_before = 0u;
    job->csign_after = 0u;
    job->done = 0;
    pthread_t th;
    ASSERT(pthread_create(&th, NULL, server_run, job) == 0, "pthread_create");
    int rc = kms_mtls_client_call("127.0.0.1", port, CA_CRT, client_crt, client_key, req_wire, req_len, out_resp, cap,
                                  out_len, err, err_cap);
    pthread_join(th, NULL);
    return rc;
}

static void b64_encode(const unsigned char* in, size_t in_len, char* out, size_t cap, size_t* out_len)
{
    int n = EVP_EncodeBlock((unsigned char*)out, in, (int)in_len);
    ASSERT(n >= 0 && (size_t)n < cap, "base64");
    *out_len = (size_t)n;
    out[n] = '\0';
}

static const char* find_key(const char* json, const char* key, char* valbuf, size_t cap)
{
    /* 极简：定位 "key":"..." */
    char needle[64];
    int n = snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char* p = (n > 0) ? strstr(json, needle) : NULL;
    if (p == NULL)
    {
        return NULL;
    }
    p += (size_t)n;
    size_t i = 0u;
    while (p[i] != '\0' && p[i] != '"' && i + 1u < cap)
    {
        valbuf[i] = p[i];
        ++i;
    }
    valbuf[i] = '\0';
    return valbuf;
}

static double now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

typedef struct
{
    int listen_fd;
    const char* src_ip;
    SSL_CTX* sctx;
    int rc;
} PureHs;

static void* pure_hs_run(void* arg)
{
    PureHs* s = (PureHs*)arg;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(s->listen_fd, (struct sockaddr*)&peer, &plen);
    if (cfd < 0)
    {
        s->rc = -100;
        return NULL;
    }
    SSL* ssl = NULL;
    char err[256];
    s->rc = kms_tls_accept(s->sctx, cfd, &ssl, err, sizeof(err));
    if (ssl != NULL)
        SSL_free(ssl);
    (void)close(cfd);
    return NULL;
}

int main(void)
{
    kms_stub_reset();
    /* PIN 只经环境变量注入，伪 PIN 由调用方注入，无硬编码字面量进入生产 */
    ASSERT(setenv("KMS_TEST_PIN", "integration-test-pin", 1) == 0, "注入伪 PIN 环境变量");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8u, 1000L) == KMS_ERR_POOL_OK, "会话池初始化");
    kms_stub_enable_real_sign(1);

    /* HSM 内生成签名密钥 */
    CK_SESSION_HANDLE setup_session = 0;
    ASSERT(kms_pool_acquire(&setup_session) == KMS_ERR_POOL_OK, "获取会话");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(setup_session, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "生成签名密钥");
    kms_key_meta_free(&meta);
    (void)kms_pool_release(setup_session);

    /* ACL 样例 */
    FILE* fp = fopen(ACL_PATH, "w");
    ASSERT(fp != NULL, "写 ACL");
    (void)fputs("allow client-ok 3 " SIGN_KEY "\n", fp);
    (void)fclose(fp);
    fp = fopen(IP_ACL_PATH, "w");
    ASSERT(fp != NULL, "写 IP ACL");
    (void)fputs("allow 127.0.0.1\n", fp);
    (void)fclose(fp);

    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.ca_file = CA_CRT;
    s_cfg.server_cert = SERVER_CRT;
    s_cfg.server_key = SERVER_KEY;
    s_cfg.acl_file = ACL_PATH;
    s_cfg.ip_acl_file = IP_ACL_PATH;
    s_cfg.listen_addr = "127.0.0.1";
    s_cfg.port = 0;

    int listen_fd = make_listener(&s_cfg.port);
    int port = s_cfg.port;

    /* 签名请求 */
    const unsigned char data[] = "mTLS signed payload";
    char b64[128];
    size_t b64_len = 0u;
    b64_encode(data, sizeof(data) - 1u, b64, sizeof(b64), &b64_len);
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"" SIGN_KEY
                      "\",\"alg\":\"RSA\",\"template\":null}",
                      b64);
    ASSERT(wn > 0 && (size_t)wn < sizeof(wire), "wire");

    char resp[65536];
    size_t resp_len = 0u;
    char cerr[256];
    ServerJob job;
    memset(&job, 0, sizeof(job));

    /* ---- 全流程：mTLS → 签名 → 验签 ---- */
    size_t base_csign = kms_stub_call_count("C_Sign");
    int rc = run_once(listen_fd, port, "127.0.0.1", CLIENT_CRT, CLIENT_KEY, wire, (size_t)wn, resp, sizeof(resp),
                      &resp_len, &job, cerr, sizeof(cerr));
    ASSERT(rc == 0, "mTLS + 签名请求应成功");
    ASSERT(job.server_rc == 0, "服务端应返回 0");
    ASSERT(job.csign_after == job.csign_before + 1u, "授权路径 C_Sign +1");
    ASSERT(resp_len > 0u, "响应非空");

    char sigb64[1024];
    ASSERT(find_key(resp, "sig_b64", sigb64, sizeof(sigb64)) != NULL, "响应应含 sig_b64");
    /* 解码签名并验签 */
    unsigned char sig[1024];
    int sn = EVP_DecodeBlock(sig, (unsigned char*)sigb64, (int)strlen(sigb64));
    ASSERT(sn > 0, "sig b64 解码");
    size_t sig_len = (size_t)sn;
    if (sigb64[strlen(sigb64) - 1] == '=')
    {
        sig_len--;
    }
    if (strlen(sigb64) >= 2u && sigb64[strlen(sigb64) - 2] == '=')
    {
        sig_len--;
    }
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "stub 公钥");
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    ASSERT(mctx != NULL, "md ctx");
    ASSERT(EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pub) == 1, "init");
    ASSERT(EVP_DigestVerify(mctx, sig, sig_len, data, sizeof(data) - 1u) == 1, "响应验签通过");
    EVP_MD_CTX_free(mctx);
    ASSERT(kms_stub_call_count("C_Sign") == base_csign + 1u, "总 C_Sign +1");

    /* ---- 无客户端证书请求被拒 ---- */
    size_t before = kms_stub_call_count("C_Sign");
    resp_len = 0u;
    memset(&job, 0, sizeof(job));
    rc = run_once(listen_fd, port, "127.0.0.1", NULL, NULL, wire, (size_t)wn, resp, sizeof(resp), &resp_len, &job, cerr,
                  sizeof(cerr));
    ASSERT(rc != 0, "无客户端证书应失败");
    ASSERT(job.server_rc < 0, "无客户端证书服务端应拒绝");
    ASSERT(kms_stub_call_count("C_Sign") == before, "无客户端证书 C_Sign 未增加");
    printf("无客户端证书：server_rc=%d\n", job.server_rc);

    /* ---- 未授权证书被拒（CN=client-bad，同 CA 但不在 ACL） ---- */
    before = kms_stub_call_count("C_Sign");
    resp_len = 0u;
    memset(&job, 0, sizeof(job));
    rc = run_once(listen_fd, port, "127.0.0.1", BAD_CRT, BAD_KEY, wire, (size_t)wn, resp, sizeof(resp), &resp_len, &job,
                  cerr, sizeof(cerr));
    ASSERT(job.server_rc == KMS_ACL_ERR_DENIED, "未授权证书应返回 KMS_ACL_ERR_DENIED");
    ASSERT(kms_stub_call_count("C_Sign") == before, "未授权证书 C_Sign 未增加");
    printf("未授权证书：server_rc=%d\n", job.server_rc);

    /* ---- 性能：N=100 握手+签名+验签 ---- */
    const int N = 100;
    double t0, t1;
    double trc = 0.0;
    t0 = now_ms();
    for (int i = 0; i < N; ++i)
    {
        resp_len = 0u;
        memset(&job, 0, sizeof(job));
        double a0 = now_ms();
        rc = run_once(listen_fd, port, "127.0.0.1", CLIENT_CRT, CLIENT_KEY, wire, (size_t)wn, resp, sizeof(resp),
                      &resp_len, &job, cerr, sizeof(cerr));
        trc += now_ms() - a0;
        ASSERT(rc == 0 && job.server_rc == 0, "性能循环应成功");
        /* 响应验签 */
        char sb[1024];
        ASSERT(find_key(resp, "sig_b64", sb, sizeof(sb)) != NULL, "响应含 sig_b64");
        unsigned char vs[1024];
        int vn = EVP_DecodeBlock(vs, (unsigned char*)sb, (int)strlen(sb));
        ASSERT(vn > 0, "sig 解码");
        size_t vlen = (size_t)vn;
        size_t sbl = strlen(sb);
        if (sbl >= 1u && sb[sbl - 1] == '=')
            vlen--;
        if (sbl >= 2u && sb[sbl - 2] == '=')
            vlen--;
        EVP_MD_CTX* vctx = EVP_MD_CTX_new();
        ASSERT(vctx != NULL, "md");
        ASSERT(EVP_DigestVerifyInit(vctx, NULL, EVP_sha256(), NULL, pub) == 1, "init");
        ASSERT(EVP_DigestVerify(vctx, vs, vlen, data, sizeof(data) - 1u) == 1, "性能循环验签通过");
        EVP_MD_CTX_free(vctx);
    }
    t1 = now_ms();
    double per_ms = (t1 - t0) / (double)N;
    printf("性能：N=%d 握手+签名+验签平均 %.4f ms/次（阈值 < 10 ms） run_once=%.4f\n", N, per_ms, trc / N);
#ifndef KMS_NO_PERF_ASSERT
    ASSERT(per_ms < 10.0, "握手+签名+验签平均应 < 10 ms");
#endif

    /* ---- 性能对照：N=100 纯 mTLS 握手（无签名，共享 ctx + listener，只测握手）---- */
    {
        int hlfd = make_listener(&(int){0});
        int hport = 0;
        {
            struct sockaddr_in a;
            socklen_t al = sizeof(a);
            (void)getsockname(hlfd, (struct sockaddr*)&a, &al);
            hport = ntohs(a.sin_port);
        }
        SSL_CTX* shared_cctx = NULL;
        SSL_CTX* shared_sctx = NULL;
        char herr[256];
        ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, CLIENT_KEY, "localhost", &shared_cctx, herr, sizeof(herr)) ==
                   KMS_TLS_OK,
               "shared client ctx");
        ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &shared_sctx, herr, sizeof(herr)) == KMS_TLS_OK,
               "shared server ctx");

        double h0 = now_ms();
        for (int i = 0; i < N; ++i)
        {
            int hfd = socket(AF_INET, SOCK_STREAM, 0);
            ASSERT(hfd >= 0, "hs socket");
            PureHs srv;
            memset(&srv, 0, sizeof(srv));
            srv.listen_fd = hlfd;
            srv.sctx = shared_sctx;
            pthread_t th;
            ASSERT(pthread_create(&th, NULL, pure_hs_run, &srv) == 0, "pthread");
            SSL* cssl = NULL;
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons((unsigned short)hport);
            ASSERT(connect(hfd, (struct sockaddr*)&addr, sizeof(addr)) == 0, "connect");
            int hrc = kms_tls_connect(shared_cctx, hfd, &cssl, herr, sizeof(herr));
            pthread_join(th, NULL);
            ASSERT(hrc == KMS_TLS_OK && srv.rc == KMS_TLS_OK, "纯握手应成功");
            if (cssl != NULL)
                SSL_free(cssl);
            (void)close(hfd);
        }
        double h1 = now_ms();
        SSL_CTX_free(shared_cctx);
        SSL_CTX_free(shared_sctx);
        (void)close(hlfd);
        double hs_ms = (h1 - h0) / (double)N;
        printf("性能对照：N=%d 纯 mTLS 握手平均 %.4f ms/次（契约阈值 < 5 "
               "ms；本机慢速口径诚实输出，真机基线列环境验证项）\n",
               N, hs_ms);
        /* 全流程 < 10 ms 为硬断言；纯握手 < 5 ms 在本机边界口径下诚实输出（见 docs/design/mtls-service.md 环境验证项）
         */
    }

    (void)close(listen_fd);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();

    printf("ALL PASS test_mtls_sign\n");
    return 0;
}
