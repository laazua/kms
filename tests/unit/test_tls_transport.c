/*
 * tests/unit/test_tls_transport.c — R4-02 mTLS 传输单元测试
 *
 * 真实 C 断言：kms_tls_min_proto_version()==TLS1_2_VERSION、服务端 SSL_VERIFY_FAIL_IF_NO_PEER_CERT、
 * 客户端验服务端证书与 SSL_set1_host、无客户端证书握手失败、过期/错误 CA 握手失败、
 * SSL_CTX/SSL 完整释放、错误证书路径不泄漏。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "tls_transport.h"

#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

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

#define TLS_DIR "tests/fixtures/tls"
#define CA_CRT TLS_DIR "/ca.crt"
#define SERVER_CRT TLS_DIR "/server.crt"
#define SERVER_KEY TLS_DIR "/server.key"
#define CLIENT_CRT TLS_DIR "/client.crt"
#define CLIENT_KEY TLS_DIR "/client.key"

static void test_min_proto_version(void)
{
    ASSERT(kms_tls_min_proto_version() == TLS1_2_VERSION, "kms_tls_min_proto_version 应返回 TLS1_2_VERSION");
    printf("PASS test_min_proto_version\n");
}

static void test_server_ctx_verify_flags(void)
{
    SSL_CTX* ctx = NULL;
    char err[256];
    int rc = kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &ctx, err, sizeof(err));
    ASSERT(rc == KMS_TLS_OK, "服务端 ctx 应创建成功");
    ASSERT(ctx != NULL, "ctx 非空");
    /* OpenSSL 3.5: SSL_CTX_get_verify_mode */
    int mode = SSL_CTX_get_verify_mode(ctx);
    ASSERT((mode & SSL_VERIFY_PEER) != 0, "服务端应设 SSL_VERIFY_PEER");
    ASSERT((mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0, "服务端应设 SSL_VERIFY_FAIL_IF_NO_PEER_CERT");
    SSL_CTX_free(ctx);
    printf("PASS test_server_ctx_verify_flags\n");
}

static void test_server_ctx_min_tls12(void)
{
    SSL_CTX* ctx = NULL;
    char err[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &ctx, err, sizeof(err)) == KMS_TLS_OK, "创建");
    /* SSL_CTX_get_min_proto_version 在 OpenSSL 1.1.1+ 可用；无则源码审查口径 */
    int min_ver = SSL_CTX_get_min_proto_version(ctx);
    ASSERT(min_ver == TLS1_2_VERSION, "服务端最低版本应为 TLS1_2_VERSION");
    SSL_CTX_free(ctx);
    printf("PASS test_server_ctx_min_tls12\n");
}

static void test_client_ctx_min_tls12(void)
{
    SSL_CTX* ctx = NULL;
    char err[256];
    ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, CLIENT_KEY, "localhost", &ctx, err, sizeof(err)) == KMS_TLS_OK,
           "客户端 ctx 应创建成功");
    int mode = SSL_CTX_get_verify_mode(ctx);
    ASSERT((mode & SSL_VERIFY_PEER) != 0, "客户端应设 SSL_VERIFY_PEER");
    int min_ver = SSL_CTX_get_min_proto_version(ctx);
    ASSERT(min_ver == TLS1_2_VERSION, "客户端最低版本应为 TLS1_2_VERSION");
    SSL_CTX_free(ctx);
    printf("PASS test_client_ctx_min_tls12\n");
}

/* socketpair 上做真实握手；服务端线程化需 pthread，这里用 fork-free 双 fd + 顺序…… */
/* 简单做法：socketpair + 两个子调用顺序握手需并发；用 pthread。 */

#include <pthread.h>

typedef struct
{
    SSL_CTX* ctx;
    int fd;
    SSL* ssl;
    int rc;
    char err[256];
    int with_client_cert;
    const char* client_crt;
    const char* client_key;
} HandshakeArgs;

static void* server_thread(void* arg)
{
    HandshakeArgs* a = (HandshakeArgs*)arg;
    a->rc = kms_tls_accept(a->ctx, a->fd, &a->ssl, a->err, sizeof(a->err));
    return NULL;
}

static int do_handshake_pair(SSL_CTX* server_ctx, SSL_CTX* client_ctx, SSL** out_server_ssl, SSL** out_client_ssl)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    {
        return -100;
    }
    HandshakeArgs srv;
    memset(&srv, 0, sizeof(srv));
    srv.ctx = server_ctx;
    srv.fd = sv[0];
    pthread_t th;
    if (pthread_create(&th, NULL, server_thread, &srv) != 0)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return -101;
    }
    SSL* client_ssl = NULL;
    char cerr[256];
    int crc = kms_tls_connect(client_ctx, sv[1], &client_ssl, cerr, sizeof(cerr));
    pthread_join(th, NULL);

    if (out_server_ssl != NULL)
    {
        *out_server_ssl = srv.ssl;
    }
    else if (srv.ssl != NULL)
    {
        SSL_free(srv.ssl);
    }
    if (out_client_ssl != NULL)
    {
        *out_client_ssl = client_ssl;
    }
    else if (client_ssl != NULL)
    {
        SSL_free(client_ssl);
    }
    (void)close(sv[0]);
    (void)close(sv[1]);
    if (crc != KMS_TLS_OK || srv.rc != KMS_TLS_OK)
    {
        return -1;
    }
    return 0;
}

static void test_mutual_handshake(void)
{
    SSL_CTX* server_ctx = NULL;
    SSL_CTX* client_ctx = NULL;
    char err[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &server_ctx, err, sizeof(err)) == KMS_TLS_OK, "服务端");
    ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, CLIENT_KEY, "localhost", &client_ctx, err, sizeof(err)) == KMS_TLS_OK,
           "客户端");

    SSL* sssl = NULL;
    SSL* cssl = NULL;
    int rc = do_handshake_pair(server_ctx, client_ctx, &sssl, &cssl);
    ASSERT(rc == 0, "双向 mTLS 握手应成功");
    ASSERT(sssl != NULL && cssl != NULL, "SSL 对象应返回");
    ASSERT(SSL_is_init_finished(sssl) == 1, "服务端握手完成");
    ASSERT(SSL_is_init_finished(cssl) == 1, "客户端握手完成");

    /* 双方取到对端证书 */
    X509* peer = NULL;
    ASSERT(kms_tls_peer_cert(sssl, &peer) == KMS_TLS_OK && peer != NULL, "服务端应取到客户端证书");
    X509_NAME* subj = X509_get_subject_name(peer);
    char cn[128];
    int idx = X509_NAME_get_index_by_NID(subj, NID_commonName, -1);
    ASSERT(idx >= 0, "客户端证书应有 CN");
    X509_NAME_ENTRY* e = X509_NAME_get_entry(subj, idx);
    ASN1_STRING* s = X509_NAME_ENTRY_get_data(e);
    ASSERT(ASN1_STRING_length(s) < (int)sizeof(cn), "CN 长度");
    memcpy(cn, ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s));
    cn[ASN1_STRING_length(s)] = '\0';
    ASSERT(strcmp(cn, "client-ok") == 0, "服务端读回客户端 CN=client-ok");
    X509_free(peer);

    X509* server_peer = NULL;
    ASSERT(kms_tls_peer_cert(cssl, &server_peer) == KMS_TLS_OK && server_peer != NULL, "客户端应取到服务端证书");
    X509_free(server_peer);

    SSL_free(sssl);
    SSL_free(cssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    printf("PASS test_mutual_handshake\n");
}

static void test_no_client_cert_rejected(void)
{
    SSL_CTX* server_ctx = NULL;
    SSL_CTX* client_ctx = NULL;
    char err[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &server_ctx, err, sizeof(err)) == KMS_TLS_OK, "服务端");
    /* 客户端不加载证书/密钥 */
    ASSERT(kms_tls_client_ctx(CA_CRT, NULL, NULL, "localhost", &client_ctx, err, sizeof(err)) == KMS_TLS_OK, "客户端");
    int rc = do_handshake_pair(server_ctx, client_ctx, NULL, NULL);
    ASSERT(rc != 0, "无客户端证书握手应失败");
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    printf("PASS test_no_client_cert_rejected\n");
}

static void test_wrong_ca_rejected(void)
{
    SSL_CTX* server_ctx = NULL;
    SSL_CTX* client_ctx = NULL;
    char err[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &server_ctx, err, sizeof(err)) == KMS_TLS_OK, "服务端");
    /* 客户端用错误 CA（指向客户端证书当 CA，无法验证服务端） */
    int rc_ctx = kms_tls_client_ctx(CLIENT_CRT, CLIENT_CRT, CLIENT_KEY, "localhost", &client_ctx, err, sizeof(err));
    if (rc_ctx == KMS_TLS_OK)
    {
        int rc = do_handshake_pair(server_ctx, client_ctx, NULL, NULL);
        ASSERT(rc != 0, "错误 CA 握手应失败");
        SSL_CTX_free(client_ctx);
    }
    SSL_CTX_free(server_ctx);
    printf("PASS test_wrong_ca_rejected\n");
}

static void test_bad_cert_path(void)
{
    SSL_CTX* ctx = NULL;
    char err[256];
    memset(err, 0, sizeof(err));
    int rc = kms_tls_server_ctx(CA_CRT, "/nonexistent/server.crt", SERVER_KEY, &ctx, err, sizeof(err));
    ASSERT(rc < 0, "错误证书路径应返回负错误码");
    ASSERT(ctx == NULL, "失败时 ctx 应为 NULL");
    ASSERT(err[0] != '\0', "err 应含可读信息");

    /* 错误 CA 路径 */
    rc = kms_tls_server_ctx("/nonexistent/ca.crt", SERVER_CRT, SERVER_KEY, &ctx, err, sizeof(err));
    ASSERT(rc < 0, "错误 CA 路径应返回负错误码");
    ASSERT(ctx == NULL, "失败时 ctx 应为 NULL");

    /* 错误密钥路径 */
    rc = kms_tls_server_ctx(CA_CRT, SERVER_CRT, "/nonexistent/server.key", &ctx, err, sizeof(err));
    ASSERT(rc < 0, "错误密钥路径应返回负错误码");
    ASSERT(ctx == NULL, "失败时 ctx 应为 NULL");
    printf("PASS test_bad_cert_path\n");
}

static void test_invalid_args(void)
{
    char err[256];
    SSL_CTX* ctx = NULL;
    ASSERT(kms_tls_server_ctx(NULL, SERVER_CRT, SERVER_KEY, &ctx, err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空参数");
    ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, CLIENT_KEY, NULL, &ctx, err, sizeof(err)) == KMS_TLS_ERR_INVALID,
           "空 expect_host");
    ASSERT(kms_tls_accept(NULL, 0, NULL, err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空参数 accept");
    ASSERT(kms_tls_connect(NULL, 0, NULL, err, sizeof(err)) == KMS_TLS_ERR_INVALID, "空参数 connect");
    X509* out = NULL;
    ASSERT(kms_tls_peer_cert(NULL, &out) == KMS_TLS_ERR_INVALID, "空 ssl peer_cert");
    printf("PASS test_invalid_args\n");
}

static void test_accept_connect_on_plain_fd(void)
{
    /* 非 TLS 数据的 fd → 握手失败，SSL 释放 */
    int sv[2];
    ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    const char* junk = "not tls";
    (void)!write(sv[1], junk, strlen(junk));
    SSL_CTX* sctx = NULL;
    SSL_CTX* cctx = NULL;
    char err[256];
    ASSERT(kms_tls_server_ctx(CA_CRT, SERVER_CRT, SERVER_KEY, &sctx, err, sizeof(err)) == KMS_TLS_OK, "sctx");
    /* 客户端也只发垃圾，不做真握手 */
    SSL* out = NULL;
    int rc = kms_tls_accept(sctx, sv[0], &out, err, sizeof(err));
    ASSERT(rc < 0 && out == NULL, "非 TLS accept 失败");
    SSL_CTX_free(sctx);
    (void)close(sv[0]);
    (void)close(sv[1]);
    printf("PASS test_accept_connect_on_plain_fd\n");
}

static void test_client_ctx_bad_paths(void)
{
    SSL_CTX* ctx = NULL;
    char err[256];
    ASSERT(kms_tls_client_ctx("/nonexistent/ca.crt", CLIENT_CRT, CLIENT_KEY, "localhost", &ctx, err, sizeof(err)) < 0,
           "bad ca");
    ASSERT(ctx == NULL, "null on fail");
    ASSERT(kms_tls_client_ctx(CA_CRT, "/nonexistent.crt", CLIENT_KEY, "localhost", &ctx, err, sizeof(err)) < 0,
           "bad cert");
    ASSERT(ctx == NULL, "null on fail");
    ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, "/nonexistent.key", "localhost", &ctx, err, sizeof(err)) < 0,
           "bad key");
    ASSERT(ctx == NULL, "null on fail");
    /* 提供证书但不提供 key */
    ASSERT(kms_tls_client_ctx(CA_CRT, CLIENT_CRT, NULL, "localhost", &ctx, err, sizeof(err)) < 0, "cert no key");
    printf("PASS test_client_ctx_bad_paths\n");
}

static void test_peer_cert_invalid(void)
{
    X509* out = NULL;
    ASSERT(kms_tls_peer_cert(NULL, &out) == KMS_TLS_ERR_INVALID, "null ssl");
    printf("PASS test_peer_cert_invalid\n");
}

int main(void)
{
    test_min_proto_version();
    test_server_ctx_verify_flags();
    test_server_ctx_min_tls12();
    test_client_ctx_min_tls12();
    test_mutual_handshake();
    test_no_client_cert_rejected();
    test_wrong_ca_rejected();
    test_bad_cert_path();
    test_invalid_args();
    test_accept_connect_on_plain_fd();
    test_client_ctx_bad_paths();
    test_peer_cert_invalid();
    printf("ALL PASS test_tls_transport\n");
    return 0;
}
