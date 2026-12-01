/*
 * tests/integration/test_ip_acl.c — R4-03 IP 白名单集成测试
 *
 * 授权客户端证书 + 白名单源 IP 成功 → 非白名单源 IP 被拒（KMS_IP_ACL_ERR_DENIED 且 C_Sign 未增加）。
 * 源 IP 以 src_ip 字符串注入 kms_rest_server_handle_conn（配置模拟口径唯一，不依赖真实 IP 欺骗）；
 * 允许路径同时使用 loopback 监听地址 127.0.0.1 取真实对端地址。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "rest_server.h"

#include "ip_acl.h"
#include "key_manager.h"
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

#define SIGN_KEY "signing-key"
#define ACL_PATH "build/test_ip_acl_acl.conf"
#define IP_ACL_PATH "build/test_ip_acl_ip.conf"

static KmsServerConfig s_cfg;

typedef struct
{
    int listen_fd;
    const char* src_ip;
    int server_rc;
    size_t csign_before;
    size_t csign_after;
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
        return NULL;
    }
    /* 允许路径取真实对端地址（loopback 127.0.0.1）；src_ip 可由测试注入模拟非白名单源 */
    char real_peer[64];
    memset(real_peer, 0, sizeof(real_peer));
    if (inet_ntop(AF_INET, &peer.sin_addr, real_peer, sizeof(real_peer)) == NULL)
    {
        (void)snprintf(real_peer, sizeof(real_peer), "127.0.0.1");
    }
    const char* src = job->src_ip != NULL ? job->src_ip : real_peer;
    char err[256];
    job->csign_before = kms_stub_call_count("C_Sign");
    job->server_rc = kms_rest_server_handle_conn(&s_cfg, cfd, src, err, sizeof(err));
    job->csign_after = kms_stub_call_count("C_Sign");
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    return NULL;
}

static int run_once(int listen_fd, int port, const char* src_ip, const char* req_wire, size_t req_len, ServerJob* job)
{
    job->listen_fd = listen_fd;
    job->src_ip = src_ip;
    job->server_rc = -999;
    job->csign_before = 0u;
    job->csign_after = 0u;
    pthread_t th;
    ASSERT(pthread_create(&th, NULL, server_run, job) == 0, "pthread_create");
    char resp[65536];
    size_t resp_len = 0u;
    char err[256];
    int rc = kms_mtls_client_call("127.0.0.1", port, CA_CRT, CLIENT_CRT, CLIENT_KEY, req_wire, req_len, resp,
                                  sizeof(resp), &resp_len, err, sizeof(err));
    pthread_join(th, NULL);
    return rc;
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "integration-test-pin", 1) == 0, "注入伪 PIN");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8u, 1000L) == KMS_ERR_POOL_OK, "会话池初始化");
    kms_stub_enable_real_sign(1);

    CK_SESSION_HANDLE setup_session = 0;
    ASSERT(kms_pool_acquire(&setup_session) == KMS_ERR_POOL_OK, "获取会话");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(setup_session, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "生成密钥");
    kms_key_meta_free(&meta);
    (void)kms_pool_release(setup_session);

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

    /* 监听 */
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(listen_fd >= 0, "socket");
    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    ASSERT(bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) == 0, "bind");
    ASSERT(listen(listen_fd, 16) == 0, "listen");
    socklen_t alen = sizeof(addr);
    ASSERT(getsockname(listen_fd, (struct sockaddr*)&addr, &alen) == 0, "getsockname");
    int port = ntohs(addr.sin_port);
    s_cfg.port = port;

    /* 签名请求 */
    const unsigned char data[] = "ip acl payload";
    char b64[128];
    int bn = EVP_EncodeBlock((unsigned char*)b64, data, (int)sizeof(data) - 1);
    ASSERT(bn > 0 && (size_t)bn < sizeof(b64), "b64");
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"" SIGN_KEY "\"}", b64);
    ASSERT(wn > 0 && (size_t)wn < sizeof(wire), "wire");

    ServerJob job;
    memset(&job, 0, sizeof(job));

    /* ---- 白名单源 + 合法证书 → 0 ---- */
    size_t before = kms_stub_call_count("C_Sign");
    int rc = run_once(listen_fd, port, "127.0.0.1", wire, (size_t)wn, &job);
    ASSERT(rc == 0, "白名单源 + 合法证书应成功");
    ASSERT(job.server_rc == 0, "服务端应返回 0");
    ASSERT(job.csign_after == before + 1u || job.csign_after == job.csign_before + 1u, "C_Sign +1");
    printf("白名单源：server_rc=%d\n", job.server_rc);

    /* ---- 非白名单源 IP 被拒 ---- */
    before = kms_stub_call_count("C_Sign");
    rc = run_once(listen_fd, port, "192.0.2.10", wire, (size_t)wn, &job);
    ASSERT(job.server_rc == KMS_IP_ACL_ERR_DENIED, "非白名单源应返回 KMS_IP_ACL_ERR_DENIED");
    ASSERT(kms_stub_call_count("C_Sign") == before, "非白名单源 C_Sign 未增加");
    printf("非白名单源：server_rc=%d\n", job.server_rc);

    (void)close(listen_fd);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();

    printf("ALL PASS test_ip_acl\n");
    return 0;
}
