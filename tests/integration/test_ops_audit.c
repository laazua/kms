/*
 * tests/integration/test_ops_audit.c — R4-05 集成：健康→签名→运维查询全流程 + 审计实体输出 + 脱敏检查 + N=100 运维耗时
 * KMS_TEST_STUB=1, -lssl -lcrypto -lpthread。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "audit_log.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "ops_endpoints.h"
#include "pkcs11.h"
#include "session_pool.h"
#include "sign_request.h"

#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                 \
        if (!(cond))                                                                                                  \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define SIGN_KEY "signing-key"
#define PERF_N 100

/* C 扫描敏感串：私钥/PIN + 待签原文/签名位串不出现 */
static int scan_clean(const char* text, const char* plaintext, const char* sigb64)
{
    static const char* bad[] = {"PIN=",    "pin",   "private", "PRIVATE KEY", "BEGIN PRIVATE KEY",
                                "privateKey", "seed", "secret",  "password"};
    for (size_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++)
    {
        if (strstr(text, bad[i]) != NULL)
        {
            return 0;
        }
    }
    if (plaintext != NULL && strstr(text, plaintext) != NULL)
    {
        return 0;
    }
    if (sigb64 != NULL && sigb64[0] != '\0' && strstr(text, sigb64) != NULL)
    {
        return 0;
    }
    return 1;
}

static double now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(void)
{
    (void)system("mkdir -p build/bin");
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "integration-test-pin", 1) == 0, "注入伪 PIN");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8u, 1000L) == KMS_ERR_POOL_OK, "pool_init");
    kms_stub_enable_real_sign(1);

    size_t live_baseline = kms_stub_live_object_count();

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_OK, "acquire");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    CK_OBJECT_HANDLE priv_handle = CK_INVALID_OBJECT_HANDLE;
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "key_generate");
    priv_handle = meta.private_handle;
    kms_key_meta_free(&meta);

    /* ---- 健康 → 签名 → 运维查询全流程 ---- */
    KmsOpsHealth h;
    ASSERT(kms_ops_health(&h) == KMS_OPS_OK, "health");
    ASSERT(h.ready == 1 && h.hsm_session_ok == 1 && h.hsm_pool_initialized == 1, "ready");
    ASSERT(strcmp(h.status, "ok") == 0, "status ok");

    /* 签名（HSM 委托 C_Sign），记录待签原文 + 签名位串用于审计扫描 */
    const char* plaintext = "ops-audit-secret-plaintext-message";
    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = (const unsigned char*)plaintext;
    req.data_len = strlen(plaintext);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    (void)snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    KmsSignResponse resp;
    memset(&resp, 0, sizeof(resp));
    char serr[256];
    ASSERT(kms_sign_request_handle(session, NULL, &req, &resp, serr, sizeof(serr)) == KMS_SIGN_REQ_OK, "签名");
    ASSERT(resp.sig_len > 0u, "签名非空");
    /* 签名位串 base64 供扫描 */
    char sigb64[1024];
    int sn = EVP_EncodeBlock((unsigned char*)sigb64, resp.sig, (int)resp.sig_len);
    ASSERT(sn >= 0, "sig b64");
    sigb64[sn] = '\0';

    /* HSM 会话状态 */
    KmsOpsHsmSession hs;
    ASSERT(kms_ops_hsm_session_status(&hs) == KMS_OPS_OK, "session status");
    ASSERT(hs.pool_initialized == 1 && hs.session_ok == 1, "session ok");

    /* 密钥列表仅元数据+公钥 */
    KmsKeyMeta klist[8];
    memset(klist, 0, sizeof(klist));
    size_t kcount = 0u;
    int csign_before = kms_stub_call_count("C_Sign");
    ASSERT(kms_ops_key_list(session, klist, 8u, &kcount) == KMS_OPS_OK, "key_list");
    ASSERT(kms_stub_call_count("C_Sign") == csign_before, "key_list 不调用 C_Sign");
    ASSERT(kcount >= 1u, "key count");
    int found = 0;
    for (size_t i = 0u; i < kcount; i++)
    {
        if (strcmp(klist[i].label, SIGN_KEY) == 0)
        {
            found = 1;
        }
        kms_key_meta_free(&klist[i]);
    }
    ASSERT(found == 1, "含 signing-key");

    /* ---- 审计日志实体输出 + 脱敏 ---- */
    KmsAuditLog alog;
    memset(&alog, 0, sizeof(alog));
    const char* apath = "build/bin/ops_audit_integration.log";
    ASSERT(kms_audit_log_open(&alog, apath) == KMS_AUDIT_OK, "audit open");
    KmsAuditEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ms = 1733000000000ul;
    ev.event_code = 1;
    ev.op = KMS_SIGN_OP_SIGN;
    ev.result_code = KMS_SIGN_REQ_OK;
    ev.session = (unsigned long)session;
    ev.object_handle = 1ul;
    (void)snprintf(ev.key_id, sizeof(ev.key_id), "%s", SIGN_KEY);
    (void)snprintf(ev.event, sizeof(ev.event), "%s", "sign");
    ASSERT(kms_audit_log_write(&alog, &ev) == KMS_AUDIT_OK, "audit write");

    /* 注入脏字段被清洗 */
    KmsAuditEvent dirty = ev;
    dirty.event_code = 2;
    (void)snprintf(dirty.key_id, sizeof(dirty.key_id), "%s", "k\nPIN=x=1");
    (void)snprintf(dirty.event, sizeof(dirty.event), "%s", "sign\nsecret=zz");
    ASSERT(kms_audit_log_write(&alog, &dirty) == KMS_AUDIT_OK, "audit write dirty");

    /* 读盘实体输出 */
    char abuf[8192];
    size_t ablen = 0u;
    ASSERT(kms_ops_audit_log(&alog, abuf, sizeof(abuf), &ablen) == KMS_OPS_OK, "ops_audit_log");
    abuf[ablen] = '\0';
    printf("审计实体输出:\n%s", abuf);
    /* C 扫描敏感串 + 待签原文/签名位串不出现 */
    ASSERT(scan_clean(abuf, plaintext, sigb64) == 1, "审计脱敏 C 扫描");
    ASSERT(kms_audit_line_is_clean(abuf) == 1, "kms_audit_line_is_clean");
    /* 只含白名单字段 */
    ASSERT(strstr(abuf, "ts=") != NULL && strstr(abuf, "event=") != NULL && strstr(abuf, "op=") != NULL &&
               strstr(abuf, "result=") != NULL && strstr(abuf, "session=") != NULL && strstr(abuf, "object=") != NULL &&
               strstr(abuf, "key_id=") != NULL,
           "白名单字段");
    /* 审计脱敏通过率 = 100% */
    ASSERT(strstr(abuf, "PIN=x=1") == NULL && strstr(abuf, "secret=zz") == NULL, "注入脏字段被清洗");
    /* kms_stub_sign_input_log 只记长度 */
    {
        char siglog[1024];
        size_t sl = kms_stub_sign_input_log(siglog, sizeof(siglog));
        (void)sl;
        ASSERT(strstr(siglog, plaintext) == NULL, "kms_stub_sign_input_log 只记长度");
    }
    /* kms_mem_zeroize 用后零化 */
    {
        char tmp[64];
        memset(tmp, 'x', sizeof(tmp));
        kms_mem_zeroize(tmp, sizeof(tmp));
        int zero = 1;
        for (size_t i = 0u; i < sizeof(tmp); i++)
        {
            if (tmp[i] != '\0')
            {
                zero = 0;
            }
        }
        ASSERT(zero == 1, "kms_mem_zeroize 零化");
    }

    /* ---- HSM 会话状态：正常 / 耗尽 / 未初始化 ---- */
    /* 正常已验；未初始化在单测覆盖；这里再确认正常 */
    /* 运维接口拒绝路径不泄露 */
    {
        char buf[64];
        size_t blen = 0u;
        ASSERT(kms_ops_audit_log(NULL, buf, sizeof(buf), &blen) == KMS_OPS_ERR_INVALID, "拒绝路径");
        ASSERT(kms_ops_key_list(CK_INVALID_HANDLE, klist, 1u, &kcount) == KMS_OPS_ERR_INVALID, "拒绝路径 key_list");
        ASSERT(kms_ops_health(NULL) == KMS_OPS_ERR_INVALID, "拒绝路径 health");
        ASSERT(kms_ops_hsm_session_status(NULL) == KMS_OPS_ERR_INVALID, "拒绝路径 session");
    }

    /* ---- N=100 计时运维接口平均耗时 < 5 ms ---- */
    {
        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            KmsOpsHealth hh;
            (void)kms_ops_health(&hh);
        }
        double t1 = now_ms();
        printf("性能：N=%d kms_ops_health 平均 %.4f ms/次（阈值 < 5 ms）\n", PERF_N, (t1 - t0) / (double)PERF_N);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT((t1 - t0) / (double)PERF_N < 5.0, "kms_ops_health < 5 ms");
#endif
    }
    {
        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            KmsOpsHsmSession ss;
            (void)kms_ops_hsm_session_status(&ss);
        }
        double t1 = now_ms();
        printf("性能：N=%d kms_ops_hsm_session_status 平均 %.4f ms/次（阈值 < 5 ms）\n", PERF_N,
               (t1 - t0) / (double)PERF_N);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT((t1 - t0) / (double)PERF_N < 5.0, "kms_ops_hsm_session_status < 5 ms");
#endif
    }
    {
        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            KmsKeyMeta list[8];
            memset(list, 0, sizeof(list));
            size_t n = 0u;
            if (kms_ops_key_list(session, list, 8u, &n) == KMS_OPS_OK)
            {
                for (size_t j = 0u; j < n; j++)
                {
                    kms_key_meta_free(&list[j]);
                }
            }
        }
        double t1 = now_ms();
        printf("性能：N=%d kms_ops_key_list 平均 %.4f ms/次（阈值 < 5 ms）\n", PERF_N, (t1 - t0) / (double)PERF_N);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT((t1 - t0) / (double)PERF_N < 5.0, "kms_ops_key_list < 5 ms");
#endif
    }
    {
        double t0 = now_ms();
        for (int i = 0; i < PERF_N; i++)
        {
            char buf[4096];
            size_t blen = 0u;
            (void)kms_ops_audit_log(&alog, buf, sizeof(buf), &blen);
        }
        double t1 = now_ms();
        printf("性能：N=%d kms_ops_audit_log 平均 %.4f ms/次（阈值 < 5 ms）\n", PERF_N, (t1 - t0) / (double)PERF_N);
#ifndef KMS_NO_PERF_ASSERT
        ASSERT((t1 - t0) / (double)PERF_N < 5.0, "kms_ops_audit_log < 5 ms");
#endif
    }

    /* 清理：签名响应释放 + 会话 + 对象回基线 */
    kms_sign_response_free(&resp);
    kms_audit_log_close(&alog);
    if (priv_handle != CK_INVALID_OBJECT_HANDLE)
    {
        (void)kms_key_destroy(session, priv_handle);
    }
    (void)kms_pool_release(session);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    ASSERT(kms_stub_live_object_count() == live_baseline, "kms_stub_live_object_count 回基线");

    printf("ALL PASS test_ops_audit\n");
    return 0;
}
