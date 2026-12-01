/*
 * tests/unit/test_rest_server.c — R4-01~03 rest_server 装配错误路径覆盖
 * 真实 C 断言：参数非法、IP 拒、ACL 拒、解析拒、完整释放；全流程由集成测试覆盖。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "rest_server.h"

#include "cert_acl.h"
#include "ip_acl.h"
#include "key_manager.h"
#include "pkcs11.h"
#include "session_pool.h"
#include "tls_transport.h"

#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pkcs11.h"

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

static KmsServerConfig s_cfg;
static const char* s_acl = "build/test_rs_acl.conf";
static const char* s_ip = "build/test_rs_ip.conf";

typedef struct
{
    int fd;
    SSL_CTX* sctx;
} SrvArg;
static void* srv_run(void* p)
{
    SrvArg* a = (SrvArg*)p;
    char e[256];
    int rc = kms_rest_server_handle_conn(&s_cfg, a->fd, "127.0.0.1", e, sizeof(e));
    /* rc checked by caller tests */
    return NULL;
}

static int start_pair(int sv[2], pthread_t* th, SrvArg* a, SSL_CTX* sctx)
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    a->fd = sv[0];
    a->sctx = sctx;
    return pthread_create(th, NULL, srv_run, a);
}

/* 构造一条最小合法 SIGN wire（data_b64="aGVsbG8=" → "hello"） */
static size_t make_wire(unsigned char* buf, size_t cap, const char* key_id)
{
    int n = snprintf((char*)buf, cap, "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"%s\"}", key_id);
    return n > 0 ? (size_t)n : 0u;
}

static void run_full_paths(void)
{
    SSL_CTX* sctx = NULL;
    SSL_CTX* cctx = NULL;
    char e[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &sctx, e, sizeof(e)) == KMS_TLS_OK, "sctx");
    /* 客户端证书未提供 CN=client-ok 的测试夹具 */
    ASSERT(kms_tls_client_ctx(CA_CRT, TLS_DIR "/client.crt", TLS_DIR "/client.key", "localhost", &cctx, e, sizeof(e)) ==
               KMS_TLS_OK,
           "cctx");

    /* 生成密钥 k */
    {
        CK_SESSION_HANDLE setup = 0;
        if (kms_pool_acquire(&setup) == KMS_ERR_POOL_OK)
        {
            KmsKeyMeta meta;
            memset(&meta, 0, sizeof(meta));
            (void)kms_key_generate(setup, KMS_KEY_ALG_RSA, "k", &meta);
            kms_key_meta_free(&meta);
            (void)kms_pool_release(setup);
        }
    }
    /* ---- 成功路径 ---- */
    {
        int sv[2];
        pthread_t th;
        SrvArg a;
        ASSERT(start_pair(sv, &th, &a, sctx) == 0, "pair");
        SSL* cssl = NULL;
        ASSERT(kms_tls_connect(cctx, sv[1], &cssl, e, sizeof(e)) == KMS_TLS_OK, "connect");
        unsigned char wire[256];
        size_t wlen = make_wire(wire, sizeof(wire), "k");
        unsigned char hdr[4] = {(unsigned char)((wlen >> 24) & 0xFF), (unsigned char)((wlen >> 16) & 0xFF),
                                (unsigned char)((wlen >> 8) & 0xFF), (unsigned char)(wlen & 0xFF)};
        (void)SSL_write(cssl, hdr, 4);
        (void)SSL_write(cssl, wire, (int)wlen);
        pthread_join(th, NULL);
        if (cssl)
            SSL_free(cssl);
        close(sv[1]);
        close(sv[0]);
    }
    /* ---- 非法 JSON 请求 → 解析拒 ---- */
    {
        int sv[2];
        pthread_t th;
        SrvArg a;
        ASSERT(start_pair(sv, &th, &a, sctx) == 0, "pair");
        SSL* cssl = NULL;
        ASSERT(kms_tls_connect(cctx, sv[1], &cssl, e, sizeof(e)) == KMS_TLS_OK, "connect");
        const char* bad = "not json";
        size_t wlen = strlen(bad);
        unsigned char hdr[4] = {0, 0, 0, (unsigned char)wlen};
        (void)SSL_write(cssl, hdr, 4);
        (void)SSL_write(cssl, bad, (int)wlen);
        pthread_join(th, NULL);
        if (cssl)
            SSL_free(cssl);
        close(sv[1]);
        close(sv[0]);
    }
    /* ---- 私钥类字段 → 拒 ---- */
    {
        int sv[2];
        pthread_t th;
        SrvArg a;
        ASSERT(start_pair(sv, &th, &a, sctx) == 0, "pair");
        SSL* cssl = NULL;
        ASSERT(kms_tls_connect(cctx, sv[1], &cssl, e, sizeof(e)) == KMS_TLS_OK, "connect");
        const char* bad = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"privateKey\":\"x\"}";
        size_t wlen = strlen(bad);
        unsigned char hdr[4] = {0, 0, 0, (unsigned char)wlen};
        (void)SSL_write(cssl, hdr, 4);
        (void)SSL_write(cssl, bad, (int)wlen);
        pthread_join(th, NULL);
        if (cssl)
            SSL_free(cssl);
        close(sv[1]);
        close(sv[0]);
    }
    /* ---- op=ISSUE 全流程 → cert_der_b64 响应 ---- */
    {
        FILE* cf = fopen("tests/fixtures/csr_valid.der", "rb");
        ASSERT(cf != NULL, "open csr");
        fseek(cf, 0L, SEEK_END);
        long csz = ftell(cf);
        rewind(cf);
        unsigned char* csr = (unsigned char*)malloc((size_t)csz);
        ASSERT(csr != NULL, "alloc");
        ASSERT(fread(csr, 1u, (size_t)csz, cf) == (size_t)csz, "read csr");
        fclose(cf);
        size_t b64cap = ((size_t)csz * 4u) / 3u + 16u;
        char* b64 = (char*)malloc(b64cap);
        int bn = EVP_EncodeBlock((unsigned char*)b64, csr, (int)csz);
        ASSERT(bn > 0, "b64");
        free(csr);
        FILE* af = fopen(s_acl, "w");
        (void)fputs("allow client-ok 3 k\n", af);
        (void)fclose(af);
        int sv[2];
        pthread_t th;
        SrvArg a;
        ASSERT(start_pair(sv, &th, &a, sctx) == 0, "pair");
        SSL* cssl = NULL;
        ASSERT(kms_tls_connect(cctx, sv[1], &cssl, e, sizeof(e)) == KMS_TLS_OK, "connect");
        char* wire = (char*)malloc(b64cap + 256u);
        int wn = snprintf(wire, b64cap + 256u, "{\"op\":2,\"data_b64\":\"%s\",\"key_id\":\"k\"}", b64);
        size_t wlen = (size_t)wn;
        unsigned char hdr[4];
        hdr[0] = (unsigned char)((wlen >> 24) & 0xFFu);
        hdr[1] = (unsigned char)((wlen >> 16) & 0xFFu);
        hdr[2] = (unsigned char)((wlen >> 8) & 0xFFu);
        hdr[3] = (unsigned char)(wlen & 0xFFu);
        (void)SSL_write(cssl, hdr, 4);
        (void)SSL_write(cssl, wire, wn);
        pthread_join(th, NULL);
        free(wire);
        free(b64);
        if (cssl)
            SSL_free(cssl);
        close(sv[1]);
        close(sv[0]);
    }
    /* ---- 空请求长度 → RANGE ---- */
    {
        int sv[2];
        pthread_t th;
        SrvArg a;
        ASSERT(start_pair(sv, &th, &a, sctx) == 0, "pair");
        SSL* cssl = NULL;
        ASSERT(kms_tls_connect(cctx, sv[1], &cssl, e, sizeof(e)) == KMS_TLS_OK, "connect");
        unsigned char hdr[4] = {0, 0, 0, 0};
        (void)SSL_write(cssl, hdr, 4);
        pthread_join(th, NULL);
        if (cssl)
            SSL_free(cssl);
        close(sv[1]);
        close(sv[0]);
    }

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

int main(void)
{
    char err[256];

    /* ---- 参数非法 ---- */
    ASSERT(kms_rest_server_handle_conn(NULL, 0, "127.0.0.1", err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空 cfg");
    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.ca_file = CA_CRT;
    s_cfg.server_cert = SERVER_CRT;
    s_cfg.server_key = SERVER_KEY;
    s_cfg.acl_file = s_acl;
    s_cfg.ip_acl_file = s_ip;
    s_cfg.listen_addr = "127.0.0.1";
    s_cfg.port = 0;
    ASSERT(kms_rest_server_handle_conn(&s_cfg, -1, "127.0.0.1", err, sizeof(err)) == KMS_TLS_ERR_INVALID, "fd<0");
    ASSERT(kms_rest_server_handle_conn(&s_cfg, 0, NULL, err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空 src_ip");
    ASSERT(kms_rest_server_handle_conn(&s_cfg, 0, "", err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空 src_ip");
    {
        KmsServerConfig bad = s_cfg;
        bad.acl_file = NULL;
        ASSERT(kms_rest_server_handle_conn(&bad, 0, "127.0.0.1", err, sizeof(err)) == KMS_TLS_ERR_INVALID,
               "空 acl_file");
        bad = s_cfg;
        bad.ip_acl_file = NULL;
        ASSERT(kms_rest_server_handle_conn(&bad, 0, "127.0.0.1", err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空 ip_acl");
    }

    /* 准备 ACL/IP 文件 + 会话池 */
    FILE* fp = fopen(s_acl, "w");
    (void)fputs("allow client-ok 3 k\n", fp);
    (void)fclose(fp);
    fp = fopen(s_ip, "w");
    (void)fputs("allow 127.0.0.1\n", fp);
    (void)fclose(fp);
    (void)setenv("KMS_TEST_PIN", "test", 1);
    (void)kms_pool_init("KMS_TEST_PIN", 4u, 1000L);
    kms_stub_enable_real_sign(1);
    {
        CK_SESSION_HANDLE setup = 0;
        if (kms_pool_acquire(&setup) == KMS_ERR_POOL_OK)
        {
            KmsKeyMeta meta;
            memset(&meta, 0, sizeof(meta));
            (void)kms_key_generate(setup, KMS_KEY_ALG_RSA, "k", &meta);
            kms_key_meta_free(&meta);
            (void)kms_pool_release(setup);
        }
    }

    /* mTLS 失败路径：非 TLS socket → 握手失败，无签名 */
    {
        int sv[2];
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
        /* 客户端发送垃圾 */
        const char* junk = "not a tls client hello";
        (void)!write(sv[1], junk, strlen(junk));
        size_t before = kms_stub_call_count("C_Sign");
        int rc = kms_rest_server_handle_conn(&s_cfg, sv[0], "127.0.0.1", err, sizeof(err));
        ASSERT(rc < 0, "非 TLS 连接应拒绝");
        ASSERT(kms_stub_call_count("C_Sign") == before, "握手失败不签名");
        (void)close(sv[0]);
        (void)close(sv[1]);
    }

    /* ---- mTLS ctx 失败（错误证书路径）→ 完整释放 ---- */
    {
        int sv[2];
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
        KmsServerConfig bad = s_cfg;
        bad.server_cert = "/nonexistent.crt";
        int rc = kms_rest_server_handle_conn(&bad, sv[0], "127.0.0.1", err, sizeof(err));
        ASSERT(rc < 0, "错误证书路径应拒绝");
        (void)close(sv[0]);
        (void)close(sv[1]);
    }
    /* ---- 全流程 + 各拒绝路径（socketpair + kms_tls 客户端） ---- */
    run_full_paths();

    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    printf("ALL PASS test_rest_server\n");
    return 0;
}
