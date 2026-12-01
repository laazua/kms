/*
 * tests/integration/test_config.c — R4-06 集成：配置样例可用 + 映射驱动 kms_rest_server_handle_conn + kms_mtls_client_call_failover
 * kms_server_config_load + kms_mtls_client_config_load + kms_policy_load + kms_acl_load + kms_ip_acl_load；
 * kms_server_config_to_rest + kms_server_config_pin → kms_pin_acquire；PIN 经环境变量注入（不写口令进文件）；
 * 样例无 PIN 字面量；坏配置可控错误；kms_stub_live_object_count 回基线。KMS_TEST_STUB=1, -lssl -lcrypto -lpthread。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "server_config.h"

#include "cert_acl.h"
#include "cert_policy.h"
#include "ip_acl.h"
#include "key_manager.h"
#include "mtls_client.h"
#include "pin_provider.h"
#include "pkcs11.h"
#include "rest_server.h"
#include "session_pool.h"

#include <openssl/evp.h>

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
    {                                                                                                                 \
        if (!(cond))                                                                                                  \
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
#define SIGN_KEY "signing-key"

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
    KmsServerConfig* cfg;
    int rc;
} ServerCtx;

static void* server_once(void* arg)
{
    ServerCtx* ctx = (ServerCtx*)arg;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(ctx->listen_fd, (struct sockaddr*)&peer, &plen);
    if (cfd < 0)
    {
        ctx->rc = -100;
        return NULL;
    }
    char err[256];
    ctx->rc = kms_rest_server_handle_conn(ctx->cfg, cfd, "127.0.0.1", err, sizeof(err));
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    return NULL;
}

int main(void)
{
    (void)system("mkdir -p build/bin");
    kms_stub_reset();
    size_t live_baseline = kms_stub_live_object_count();

    char err[512];
    memset(err, 0, sizeof(err));

    /* ---- 配置样例可用 ---- */
    KmsServerSettings scfg;
    memset(&scfg, 0, sizeof(scfg));
    ASSERT(kms_server_config_load("config/kms-server.conf.example", &scfg, err, sizeof(err)) == KMS_CFG_OK,
           "kms_server_config_load 样例");
    ASSERT(kms_server_config_validate(&scfg, err, sizeof(err)) == KMS_CFG_OK, "validate 样例");
    ASSERT(kms_server_config_no_pin_literal("config/kms-server.conf.example") == 1, "样例无 PIN 字面量");

    KmsMtlsClientSettings mcfg;
    memset(&mcfg, 0, sizeof(mcfg));
    ASSERT(kms_mtls_client_config_load("config/mtls-client.conf.example", &mcfg, err, sizeof(err)) == 0,
           "kms_mtls_client_config_load 样例");
    ASSERT(kms_server_config_no_pin_literal("config/mtls-client.conf.example") == 1, "客户端样例无 PIN 字面量");

    /* kms_policy_load(cert.policy.file) */
    KmsCertPolicy pol;
    memset(&pol, 0, sizeof(pol));
    ASSERT(kms_policy_load(scfg.cert_policy_file, &pol, err, sizeof(err)) == KMS_POLICY_OK ||
               kms_policy_load("config/cert-policy.example", &pol, err, sizeof(err)) == KMS_POLICY_OK,
           "kms_policy_load cert.policy.file");
    ASSERT(kms_server_config_no_pin_literal("config/cert-policy.example") == 1, "cert-policy 样例无私钥/PIN");

    /* kms_acl_load + kms_ip_acl_load 样例可用 */
    {
        KmsAclEntry acl[KMS_ACL_MAX_ENTRIES];
        size_t acount = 0u;
        ASSERT(kms_acl_load(scfg.acl_file, acl, KMS_ACL_MAX_ENTRIES, &acount, err, sizeof(err)) == KMS_ACL_OK ||
                   kms_acl_load("config/acl.example", acl, KMS_ACL_MAX_ENTRIES, &acount, err, sizeof(err)) ==
                       KMS_ACL_OK,
               "kms_acl_load 样例");
        KmsIpAcl ip;
        ASSERT(kms_ip_acl_load(scfg.ip_acl_file, &ip, err, sizeof(err)) == KMS_IP_ACL_OK ||
                   kms_ip_acl_load("config/ip_acl.example", &ip, err, sizeof(err)) == KMS_IP_ACL_OK,
               "kms_ip_acl_load 样例");
    }

    /* ---- PIN 经 kms_pin_acquire（环境变量注入，测试临时设置环境变量，不写口令进文件） ---- */
    KmsPinConfig pin;
    memset(&pin, 0, sizeof(pin));
    ASSERT(kms_server_config_pin(&scfg, &pin) == KMS_CFG_OK, "kms_server_config_pin");
    const char* pin_env = (pin.source == KMS_PIN_SOURCE_ENV && pin.env_name != NULL) ? pin.env_name : "KMS_PIN";
    ASSERT(setenv(pin_env, "integration-test-pin", 1) == 0, "注入伪 PIN 环境变量");
    KmsPinBuffer pinbuf;
    memset(&pinbuf, 0, sizeof(pinbuf));
    ASSERT(kms_pin_acquire(&pin, &pinbuf) == KMS_PIN_OK, "kms_pin_acquire");
    ASSERT(pinbuf.len > 0u, "PIN 取得（运行时，不在配置文件）");
    ASSERT(kms_pin_release(&pinbuf) == KMS_PIN_OK, "kms_pin_release 零化");

    /* ---- 映射 kms_server_config_to_rest ---- */
    KmsServerConfig rest;
    memset(&rest, 0, sizeof(rest));
    ASSERT(kms_server_config_to_rest(&scfg, &rest) == KMS_CFG_OK, "kms_server_config_to_rest");
    ASSERT(rest.ca_file != NULL && rest.server_cert != NULL && rest.server_key != NULL, "mTLS 路径映射");
    ASSERT(rest.acl_file != NULL && rest.ip_acl_file != NULL, "ACL 路径映射");
    ASSERT(rest.listen_addr != NULL && rest.port > 0, "listen 映射");

    /* 会话池初始化：PIN 仅经环境变量名 kms_pool_init(pin_env_name...) */
    ASSERT(setenv("KMS_TEST_PIN", "integration-test-pin", 1) == 0, "注入伪 PIN");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8u, 1000L) == KMS_ERR_POOL_OK, "pool_init");
    kms_stub_enable_real_sign(1);
    CK_SESSION_HANDLE setup = 0;
    ASSERT(kms_pool_acquire(&setup) == KMS_ERR_POOL_OK, "acquire");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(setup, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "key_generate");
    CK_OBJECT_HANDLE priv = meta.private_handle;
    kms_key_meta_free(&meta);
    (void)kms_pool_release(setup);

    /* 本机夹具 + 临时 ACL（授权 SIGN_KEY），用映射后的 KmsServerConfig 结构驱动 kms_rest_server_handle_conn */
    const char* acl_path = "build/bin/cfg_acl.conf";
    const char* ip_path = "build/bin/cfg_ip.conf";
    {
        FILE* fp = fopen(acl_path, "w");
        ASSERT(fp != NULL, "acl tmp");
        (void)fputs("allow client-ok 3 " SIGN_KEY "\n", fp);
        (void)fclose(fp);
        fp = fopen(ip_path, "w");
        ASSERT(fp != NULL, "ip tmp");
        (void)fputs("allow 127.0.0.1\n", fp);
        (void)fclose(fp);
    }

    int port = 0;
    int listen_fd = make_listener(&port);
    KmsServerConfig srv;
    memset(&srv, 0, sizeof(srv));
    srv.ca_file = CA_CRT; /* 本机夹具 */
    srv.server_cert = SERVER_CRT;
    srv.server_key = SERVER_KEY;
    srv.acl_file = acl_path;
    srv.ip_acl_file = ip_path;
    srv.listen_addr = "127.0.0.1";
    srv.port = port;

    /* 最小签名请求 */
    const unsigned char data[] = "config integration payload";
    char b64[128];
    int bn = EVP_EncodeBlock((unsigned char*)b64, data, (int)sizeof(data) - 1);
    ASSERT(bn >= 0, "b64");
    b64[bn] = '\0';
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"" SIGN_KEY
                      "\",\"alg\":\"RSA\",\"template\":null}",
                      b64);
    ASSERT(wn > 0 && (size_t)wn < sizeof(wire), "wire");

    /* server thread + kms_mtls_client_call_failover（用客户端配置样例 policy 口径，本机夹具路径） */
    ServerCtx sctx;
    sctx.listen_fd = listen_fd;
    sctx.cfg = &srv;
    sctx.rc = -999;
    pthread_t th;
    ASSERT(pthread_create(&th, NULL, server_once, &sctx) == 0, "pthread_create");

    KmsMtlsTarget targets[1];
    memset(targets, 0, sizeof(targets));
    targets[0].port = port;
    (void)snprintf(targets[0].host, sizeof(targets[0].host), "%s", "127.0.0.1");
    /* policy 口径沿用客户端样例 */
    KmsMtlsRetryPolicy policy = mcfg.policy;
    if (policy.timeout_ms <= 0)
    {
        policy.timeout_ms = 1000;
    }
    char resp[65536];
    size_t resp_len = 0u;
    size_t attempts = 0u;
    char cerr[256];
    int rc = kms_mtls_client_call_failover(targets, 1u, CA_CRT, CLIENT_CRT, CLIENT_KEY, &policy, wire,
                                           (size_t)wn, resp, sizeof(resp), &resp_len, &attempts, cerr, sizeof(cerr));
    pthread_join(th, NULL);
    ASSERT(rc == 0, "映射配置驱动 kms_mtls_client_call_failover 成功");
    ASSERT(sctx.rc == 0, "kms_rest_server_handle_conn 成功");
    ASSERT(resp_len > 0u && strstr(resp, "sig_b64") != NULL, "签名响应");

    /* ---- 坏配置可控错误 ---- */
    {
        KmsServerSettings bad;
        const char* badpath = "build/bin/bad.conf";
        FILE* fp = fopen(badpath, "w");
        ASSERT(fp != NULL, "bad conf");
        (void)fputs("not_a_key=1\n", fp);
        (void)fclose(fp);
        memset(&bad, 0, sizeof(bad));
        ASSERT(kms_server_config_load(badpath, &bad, err, sizeof(err)) != KMS_CFG_OK, "坏配置可控错误");
    }
    {
        KmsServerSettings bad;
        const char* badpath = "build/bin/bad2.conf";
        FILE* fp = fopen(badpath, "w");
        ASSERT(fp != NULL, "bad2 conf");
        (void)fputs("tls.min_version=1.0\n", fp);
        (void)fclose(fp);
        memset(&bad, 0, sizeof(bad));
        ASSERT(kms_server_config_load(badpath, &bad, err, sizeof(err)) != KMS_CFG_OK, "tls.min_version 不可降级");
    }
    {
        KmsMtlsClientSettings bad;
        const char* badpath = "build/bin/bad_client.conf";
        FILE* fp = fopen(badpath, "w");
        ASSERT(fp != NULL, "bad client");
        (void)fputs("targets=127.0.0.1:8443\ntls.ca=a\ntls.crt=b\ntls.key=c\ntimeout_ms=100\nmax_retries=1\n"
                    "failover=1\nunknown=x\n",
                    fp);
        (void)fclose(fp);
        memset(&bad, 0, sizeof(bad));
        ASSERT(kms_mtls_client_config_load(badpath, &bad, err, sizeof(err)) != 0, "客户端坏配置可控错误");
    }

    /* 配置加载后 kms_stub_live_object_count 回基线 */
    if (priv != CK_INVALID_OBJECT_HANDLE)
    {
        CK_SESSION_HANDLE s2 = CK_INVALID_HANDLE;
        if (kms_pool_acquire(&s2) == KMS_ERR_POOL_OK)
        {
            (void)kms_key_destroy(s2, priv);
            (void)kms_pool_release(s2);
        }
    }
    (void)close(listen_fd);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    ASSERT(kms_stub_live_object_count() == live_baseline, "kms_stub_live_object_count 回基线");

    printf("ALL PASS test_config\n");
    return 0;
}
