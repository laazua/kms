/*
 * tests/integration/test_failover.c — R4-04 集成 + R4-04~06 跨模块全流程（KMS_TEST_STUB=1, -lssl -lcrypto -lpthread）
 *
 * 本机两个 loopback mTLS 实例（kms_rest_server_handle_conn 端口 A/B，可控注入；无真实多进程/集群）：
 * kms_cluster 两实例；注入失败（kms_cluster_mark_down + 停 A listener / kms_mtls_client_inject_failures）
 * → kms_cluster_failover 返回 B → kms_mtls_client_call_failover(failover=1 首目标失效) 切 B → 签名→验签；
 * 无可用实例可控 + 不崩溃 + 不调用 C_Sign + 不泄漏；客户端超时/重试 + out_attempts；
 * 跨模块全流程：多实例失效→客户端故障转移→运维查询→审计脱敏→配置加载；
 * 性能：N=100 clock_gettime 两路径单次平均输出（阈值见契约）。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cluster.h"
#include "rest_server.h"

#include "audit_log.h"
#include "cert_acl.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "mtls_client.h"
#include "ops_endpoints.h"
#include "pkcs11.h"
#include "server_config.h"
#include "session_pool.h"
#include "tls_transport.h"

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
#define PERF_N 100

static KmsServerConfig s_cfg;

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
    job->server_rc = kms_rest_server_handle_conn(&s_cfg, cfd, job->src_ip, err, sizeof(err));
    (void)kms_pool_cleanup_thread();
    (void)close(cfd);
    job->done = 1;
    return NULL;
}

/* 持久 B 实例：循环 accept + handle，共处理 total 次 */
typedef struct
{
    int listen_fd;
    int total;
    volatile int done_count;
} PersistentServer;

static void* persistent_server_run(void* arg)
{
    PersistentServer* s = (PersistentServer*)arg;
    for (int i = 0; i < s->total; i++)
    {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(s->listen_fd, (struct sockaddr*)&peer, &plen);
        if (cfd < 0)
        {
            break;
        }
        char err[256];
        (void)kms_rest_server_handle_conn(&s_cfg, cfd, "127.0.0.1", err, sizeof(err));
        (void)close(cfd);
        s->done_count++;
    }
    (void)kms_pool_cleanup_thread();
    return NULL;
}

static void b64_encode(const unsigned char* in, size_t in_len, char* out, size_t cap)
{
    int n = EVP_EncodeBlock((unsigned char*)out, in, (int)in_len);
    ASSERT(n >= 0 && (size_t)n + 1u <= cap, "base64");
    out[n] = '\0';
}

static const char* find_key(const char* json, const char* key, char* valbuf, size_t cap)
{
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

static void verify_resp_signature(const char* resp, const unsigned char* data, size_t data_len)
{
    char sigb64[1024];
    ASSERT(find_key(resp, "sig_b64", sigb64, sizeof(sigb64)) != NULL, "响应应含 sig_b64");
    unsigned char sig[1024];
    int sn = EVP_DecodeBlock(sig, (unsigned char*)sigb64, (int)strlen(sigb64));
    ASSERT(sn > 0, "sig b64 解码");
    size_t sig_len = (size_t)sn;
    if (sigb64[strlen(sigb64) - 1u] == '=')
    {
        sig_len--;
    }
    if (strlen(sigb64) >= 2u && sigb64[strlen(sigb64) - 2u] == '=')
    {
        sig_len--;
    }
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "stub 公钥");
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    ASSERT(mctx != NULL, "md ctx");
    ASSERT(EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pub) == 1, "init");
    ASSERT(EVP_DigestVerify(mctx, sig, sig_len, data, data_len) == 1, "响应验签通过");
    EVP_MD_CTX_free(mctx);
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "integration-test-pin", 1) == 0, "注入伪 PIN 环境变量");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8u, 1000L) == KMS_ERR_POOL_OK, "会话池初始化");
    kms_stub_enable_real_sign(1);

    CK_SESSION_HANDLE setup = 0;
    ASSERT(kms_pool_acquire(&setup) == KMS_ERR_POOL_OK, "获取会话");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(setup, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "生成签名密钥");
    kms_key_meta_free(&meta);
    (void)kms_pool_release(setup);

    /* 独立网络区 + ACL + IP 白名单（两实例同口径；无私钥传递） */
    const char* ACL_PATH = "build/test_failover_acl.conf";
    const char* IP_ACL_PATH = "build/test_failover_ip_acl.conf";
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

    /* 两个独立 loopback mTLS 实例 A/B（各自独立 mTLS + 独立绑定；同一 HSM 池口径；无实例间密钥传递） */
    int listen_a = make_listener(&s_cfg.port);
    int port_a = s_cfg.port;
    int port_b;
    int listen_b = make_listener(&port_b);

    /* 签名请求 */
    const unsigned char data[] = "failover signed payload";
    char b64[128];
    b64_encode(data, sizeof(data) - 1u, b64, sizeof(b64));
    char wire[512];
    int wn = snprintf(wire, sizeof(wire),
                      "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"" SIGN_KEY
                      "\",\"alg\":\"RSA\",\"template\":null}",
                      b64);
    ASSERT(wn > 0 && (size_t)wn < sizeof(wire), "wire");
    size_t wire_len = (size_t)wn;

    /* ---- kms_cluster 两实例 ---- */
    KmsCluster cluster;
    ASSERT(kms_cluster_init(&cluster) == KMS_CLUSTER_OK, "cluster init");
    ASSERT(kms_cluster_add(&cluster, "127.0.0.1", port_a) == KMS_CLUSTER_OK, "add A");
    ASSERT(kms_cluster_add(&cluster, "127.0.0.1", port_b) == KMS_CLUSTER_OK, "add B");
    ASSERT(kms_cluster_healthy_count(&cluster) == 2u, "两实例 healthy");

    /* ---- 先验证两 loopback 实例均独立 mTLS 成功 ---- */
    {
        ServerJob job;
        memset(&job, 0, sizeof(job));
        job.listen_fd = listen_b;
        job.src_ip = "127.0.0.1";
        pthread_t th;
        ASSERT(pthread_create(&th, NULL, server_run, &job) == 0, "pthread B");
        char resp[65536];
        size_t resp_len = 0u;
        char cerr[256];
        int rc = kms_mtls_client_call("127.0.0.1", port_b, CA_CRT, CLIENT_CRT, CLIENT_KEY, wire, wire_len, resp,
                                      sizeof(resp), &resp_len, cerr, sizeof(cerr));
        pthread_join(th, NULL);
        ASSERT(rc == 0 && job.server_rc == 0, "实例 B 独立 mTLS 成功");
        verify_resp_signature(resp, data, sizeof(data) - 1u);
    }

    /* ---- 注入失败：实例 A 失效（kms_cluster_mark_down + 停 A listener）→ 切 B ---- */
    size_t live_baseline = kms_stub_live_object_count();
    (void)close(listen_a); /* 阻断 A listener（死端口） */
    ASSERT(kms_cluster_mark_down(&cluster, 0u) == KMS_CLUSTER_OK, "kms_cluster_mark_down(0)");
    KmsClusterInstance sel;
    memset(&sel, 0, sizeof(sel));
    ASSERT(kms_cluster_failover(&cluster, 0u, &sel) == KMS_CLUSTER_OK, "kms_cluster_failover(0)");
    ASSERT(sel.port == port_b, "failover 返回 B");

    /* 客户端 kms_mtls_client_call_failover：首目标失效 → 切 B → 签名→验签 */
    KmsMtlsTarget targets[2];
    memset(targets, 0, sizeof(targets));
    targets[0].port = port_a; /* 死端口 */
    (void)snprintf(targets[0].host, sizeof(targets[0].host), "%s", "127.0.0.1");
    targets[1].port = sel.port;
    (void)snprintf(targets[1].host, sizeof(targets[1].host), "%s", "127.0.0.1");
    KmsMtlsRetryPolicy policy;
    policy.timeout_ms = 200;
    policy.max_retries = 1;
    policy.failover = 1;

    PersistentServer bsrv;
    bsrv.listen_fd = listen_b;
    bsrv.total = 1;
    bsrv.done_count = 0;
    pthread_t bth;
    ASSERT(pthread_create(&bth, NULL, persistent_server_run, &bsrv) == 0, "pthread B persistent");

    int csign_before = kms_stub_call_count("C_Sign");
    char resp[65536];
    size_t resp_len = 0u;
    size_t attempts = 0u;
    char cerr[256];
    int rc = kms_mtls_client_call_failover(targets, 2u, CA_CRT, CLIENT_CRT, CLIENT_KEY, &policy, wire, wire_len, resp,
                                           sizeof(resp), &resp_len, &attempts, cerr, sizeof(cerr));
    pthread_join(bth, NULL);
    ASSERT(rc == 0, "故障转移切 B 签名成功");
    verify_resp_signature(resp, data, sizeof(data) - 1u);
    ASSERT(kms_stub_call_count("C_Sign") == csign_before + 1, "C_Sign 仅增加一次（B 上）");
    ASSERT(attempts >= 2u, "out_attempts 含失败尝试 + 成功");

    /* 无密钥材料传递 + 回基线 */
    ASSERT(kms_stub_live_object_count() == live_baseline, "SSL/会话/对象完整释放回基线");

    /* ---- 无可用实例：全部 mark_down / 全部目标失败 → 可控不崩溃不调用 C_Sign 不泄漏 ---- */
    ASSERT(kms_cluster_mark_down(&cluster, 1u) == KMS_CLUSTER_OK, "mark down B");
    memset(&sel, 0, sizeof(sel));
    ASSERT(kms_cluster_select(&cluster, &sel) == KMS_CLUSTER_ERR_UNAVAILABLE, "全部 mark_down UNAVAILABLE");
    ASSERT(kms_cluster_failover(&cluster, 1u, &sel) == KMS_CLUSTER_ERR_UNAVAILABLE, "全部失效 failover UNAVAILABLE");
    {
        csign_before = kms_stub_call_count("C_Sign");
        KmsMtlsTarget dead[2];
        memset(dead, 0, sizeof(dead));
        dead[0].port = 1; /* 死端口 */
        dead[1].port = 1;
        (void)snprintf(dead[0].host, sizeof(dead[0].host), "%s", "127.0.0.1");
        (void)snprintf(dead[1].host, sizeof(dead[1].host), "%s", "127.0.0.1");
        resp_len = 0u;
        attempts = 0u;
        rc = kms_mtls_client_call_failover(dead, 2u, CA_CRT, CLIENT_CRT, CLIENT_KEY, &policy, wire, wire_len, resp,
                                           sizeof(resp), &resp_len, &attempts, cerr, sizeof(cerr));
        ASSERT(rc == KMS_CLIENT_ERR_UNAVAILABLE, "全部目标失败 KMS_CLIENT_ERR_UNAVAILABLE");
        ASSERT(kms_stub_call_count("C_Sign") == csign_before, "无可用实例不调用 C_Sign");
        ASSERT(kms_stub_live_object_count() == live_baseline, "无可用实例不泄漏");
    }

    /* ---- 客户端超时/重试：小 timeout_ms + 注入失败 N 次 → max_retries 重试 + 故障转移成功 ---- */
    ASSERT(kms_cluster_mark_up(&cluster, 1u) == KMS_CLUSTER_OK, "mark up B");
    {
        KmsMtlsTarget t2[1];
        memset(t2, 0, sizeof(t2));
        t2[0].port = port_b;
        (void)snprintf(t2[0].host, sizeof(t2[0].host), "%s", "127.0.0.1");
        KmsMtlsRetryPolicy p2;
        p2.timeout_ms = 50;
        p2.max_retries = 2;
        p2.failover = 1;

        PersistentServer bs2;
        bs2.listen_fd = listen_b;
        bs2.total = 1;
        bs2.done_count = 0;
        pthread_t th2;
        ASSERT(pthread_create(&th2, NULL, persistent_server_run, &bs2) == 0, "pthread B retry");

        kms_mtls_client_inject_failures(1); /* 首次确定性失败；注入失败仍计入重试 */
        resp_len = 0u;
        attempts = 0u;
        csign_before = kms_stub_call_count("C_Sign");
        rc = kms_mtls_client_call_failover(t2, 1u, CA_CRT, CLIENT_CRT, CLIENT_KEY, &p2, wire, wire_len, resp,
                                           sizeof(resp), &resp_len, &attempts, cerr, sizeof(cerr));
        pthread_join(th2, NULL);
        kms_mtls_client_inject_failures(0); /* 恢复 */
        ASSERT(rc == 0, "重试后成功");
        ASSERT(attempts == 2u, "out_attempts 总尝试=2（1 注入失败 + 1 成功）");
        ASSERT(kms_stub_call_count("C_Sign") == csign_before + 1, "重试成功 C_Sign +1");
        ASSERT(kms_stub_live_object_count() == live_baseline, "注入失败仍释放资源");
    }

    /* ---- 跨模块全流程：多实例失效→客户端故障转移→运维查询→审计脱敏→配置加载 ---- */
    {
        /* 运维查询 */
        KmsOpsHealth h;
        ASSERT(kms_ops_health(&h) == KMS_OPS_OK, "kms_ops_health");
        ASSERT(h.ready == 1 && h.hsm_session_ok == 1, "运维健康");
        KmsOpsHsmSession hs;
        ASSERT(kms_ops_hsm_session_status(&hs) == KMS_OPS_OK, "kms_ops_hsm_session_status");
        ASSERT(hs.pool_initialized == 1, "pool_initialized");

        CK_SESSION_HANDLE osess = CK_INVALID_HANDLE;
        ASSERT(kms_pool_acquire(&osess) == KMS_ERR_POOL_OK, "ops acquire");
        KmsKeyMeta klist[8];
        memset(klist, 0, sizeof(klist));
        size_t kcount = 0u;
        ASSERT(kms_ops_key_list(osess, klist, 8u, &kcount) == KMS_OPS_OK, "kms_ops_key_list");
        ASSERT(kcount >= 1u, "密钥元数据");
        int found = 0;
        for (size_t i = 0u; i < kcount; i++)
        {
            if (strcmp(klist[i].label, SIGN_KEY) == 0)
            {
                found = 1;
            }
            kms_key_meta_free(&klist[i]);
        }
        ASSERT(found == 1, "含 signing-key 元数据");
        (void)kms_pool_release(osess);

        /* 审计脱敏 */
        KmsAuditLog alog;
        memset(&alog, 0, sizeof(alog));
        const char* apath = "build/test_failover_audit.log";
        ASSERT(kms_audit_log_open(&alog, apath) == KMS_AUDIT_OK, "audit open");
        KmsAuditEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_ms = 1ul;
        ev.event_code = 1;
        ev.op = KMS_SIGN_OP_SIGN;
        ev.result_code = 0;
        ev.session = (unsigned long)osess;
        ev.object_handle = 1ul;
        (void)snprintf(ev.key_id, sizeof(ev.key_id), "%s", SIGN_KEY);
        (void)snprintf(ev.event, sizeof(ev.event), "%s", "failover");
        ASSERT(kms_audit_log_write(&alog, &ev) == KMS_AUDIT_OK, "audit write");
        char abuf[8192];
        size_t ablen = 0u;
        ASSERT(kms_ops_audit_log(&alog, abuf, sizeof(abuf), &ablen) == KMS_OPS_OK, "kms_ops_audit_log");
        abuf[ablen] = '\0';
        ASSERT(kms_audit_line_is_clean(abuf) == 1, "审计脱敏 clean");
        /* 待签原文/签名位串不出现 */
        ASSERT(strstr(abuf, "failover signed payload") == NULL, "审计不含待签原文");
        ASSERT(strstr(abuf, "PIN=") == NULL && strstr(abuf, "private") == NULL, "审计无私钥/PIN");
        /* kms_stub_sign_input_log 只记长度 */
        {
            char siglog[1024];
            size_t sl = kms_stub_sign_input_log(siglog, sizeof(siglog));
            (void)sl;
            ASSERT(strstr(siglog, "failover signed payload") == NULL, "kms_stub_sign_input_log 只记长度");
        }
        ASSERT(kms_audit_log_close(&alog) == KMS_AUDIT_OK, "audit close");

        /* 配置加载：kms_server_config_load + kms_mtls_client_config_load */
        KmsServerSettings scfg;
        memset(&scfg, 0, sizeof(scfg));
        char cerr2[256];
        ASSERT(kms_server_config_load("config/kms-server.conf.example", &scfg, cerr2, sizeof(cerr2)) == KMS_CFG_OK,
               "kms_server_config_load 样例");
        KmsServerConfig rest;
        memset(&rest, 0, sizeof(rest));
        ASSERT(kms_server_config_to_rest(&scfg, &rest) == KMS_CFG_OK, "kms_server_config_to_rest");
        KmsPinConfig pin;
        memset(&pin, 0, sizeof(pin));
        ASSERT(kms_server_config_pin(&scfg, &pin) == KMS_CFG_OK, "kms_server_config_pin");
        KmsMtlsClientSettings mcfg;
        memset(&mcfg, 0, sizeof(mcfg));
        ASSERT(kms_mtls_client_config_load("config/mtls-client.conf.example", &mcfg, cerr2, sizeof(cerr2)) == 0,
               "kms_mtls_client_config_load 样例");
        /* 配置加载后 kms_stub_live_object_count 回基线 */
        ASSERT(kms_stub_live_object_count() == live_baseline, "配置加载后回基线");
    }

    /* ---- 性能：N=100 两路径单次平均 ---- */
    /* (a) 纯状态机 kms_cluster_mark_down + kms_cluster_failover + kms_cluster_select */
    {
        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            KmsCluster pc;
            (void)kms_cluster_init(&pc);
            (void)kms_cluster_add(&pc, "127.0.0.1", port_a);
            (void)kms_cluster_add(&pc, "127.0.0.1", port_b);
            (void)kms_cluster_mark_down(&pc, 0u);
            KmsClusterInstance out;
            (void)kms_cluster_failover(&pc, 0u, &out);
            (void)kms_cluster_select(&pc, &out);
        }
        double t1 = now_ms();
        double avg_a = (t1 - t0) / (double)PERF_N;
        printf("性能：N=%d 纯状态机 mark_down+failover+select 平均 %.6f ms/次（阈值 < 1 ms）\n", PERF_N, avg_a);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT(avg_a < 1.0, "纯状态机 < 1 ms");
#endif
    }
    /* (b) 客户端故障转移 kms_mtls_client_call_failover（首目标失效 + live B + mTLS + 签名 + 验签） */
    {
        KmsMtlsTarget pt[2];
        memset(pt, 0, sizeof(pt));
        pt[0].port = 1; /* 死首目标 */
        pt[1].port = port_b;
        (void)snprintf(pt[0].host, sizeof(pt[0].host), "%s", "127.0.0.1");
        (void)snprintf(pt[1].host, sizeof(pt[1].host), "%s", "127.0.0.1");
        KmsMtlsRetryPolicy pp;
        pp.timeout_ms = 200;
        pp.max_retries = 0;
        pp.failover = 1;

        PersistentServer ps;
        ps.listen_fd = listen_b;
        ps.total = PERF_N;
        ps.done_count = 0;
        pthread_t pth;
        ASSERT(pthread_create(&pth, NULL, persistent_server_run, &ps) == 0, "pthread perf B");

        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            char presp[65536];
            size_t plen = 0u;
            char perr[256];
            size_t patt = 0u;
            int prc = kms_mtls_client_call_failover(pt, 2u, CA_CRT, CLIENT_CRT, CLIENT_KEY, &pp, wire, wire_len,
                                                    presp, sizeof(presp), &plen, &patt, perr, sizeof(perr));
            ASSERT(prc == 0, "perf 故障转移成功");
        }
        double t1 = now_ms();
        pthread_join(pth, NULL);
        double avg_b = (t1 - t0) / (double)PERF_N;
        printf("性能：N=%d 客户端故障转移 kms_mtls_client_call_failover 平均 %.4f ms/次（阈值 < 20 ms）\n", PERF_N,
               avg_b);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT(avg_b < 20.0, "客户端故障转移 < 20 ms");
#endif
    }

    /* 资源回基线 */
    ASSERT(kms_stub_live_object_count() == live_baseline, "最终 kms_stub_live_object_count 回基线");
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    (void)close(listen_b);

    printf("ALL PASS test_failover\n");
    return 0;
}
