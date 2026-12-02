#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * tests/unit/test_audit_log.c — R4-05 脱敏审计日志单元测试
 * 往返 / count / 字段白名单 / key_id+event 清洗 / 输出行仅白名单字段 / 敏感串检测 / IO 可控 / 缓冲零化。
 */
#include "audit_log.h"
#include "sign_request.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, (msg));                                             \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

static int line_has_only_whitelist_fields(const char* line)
{
    /* 固定单行格式：ts= event= op= result= session= object= key_id= serial= fp= subject_cn= crl_number= crl_stage= who= */
    return strncmp(line, "ts=", 3u) == 0 && strstr(line, " event=") != NULL && strstr(line, " op=") != NULL &&
           strstr(line, " result=") != NULL && strstr(line, " session=") != NULL && strstr(line, " object=") != NULL &&
           strstr(line, " key_id=") != NULL && strstr(line, " serial=") != NULL && strstr(line, " fp=") != NULL &&
           strstr(line, " subject_cn=") != NULL && strstr(line, " crl_number=") != NULL &&
           strstr(line, " crl_stage=") != NULL && strstr(line, " who=") != NULL && strstr(line, "pin") == NULL &&
           strstr(line, "PIN=") == NULL && strstr(line, "private") == NULL && strstr(line, "secret") == NULL &&
           strstr(line, "password") == NULL && strstr(line, "seed") == NULL;
}

int main(void)
{
    /* 契约常量 */
    CHECK(KMS_AUDIT_OK == 0 && KMS_AUDIT_ERR_INVALID == -1 && KMS_AUDIT_ERR_IO == -2 && KMS_AUDIT_ERR_NOMEM == -3,
          "KMS_AUDIT_* 错误码");
    CHECK(KMS_AUDIT_LINE_MAX == 1536u && KMS_AUDIT_PATH_MAX == 512u && KMS_AUDIT_EVENT_MAX == 32u, "KMS_AUDIT_* 尺寸");
    CHECK(KMS_SIGN_REQ_MAX_KEY_ID == 64u, "复用 KMS_SIGN_REQ_MAX_KEY_ID");

    const char* path = "build/bin/audit_test.log";
    (void)system("mkdir -p build/bin");

    /* open 参数校验 */
    KmsAuditLog log;
    memset(&log, 0, sizeof(log));
    CHECK(kms_audit_log_open(NULL, path) == KMS_AUDIT_ERR_INVALID, "open NULL log");
    CHECK(kms_audit_log_open(&log, NULL) == KMS_AUDIT_ERR_INVALID, "open NULL path");
    CHECK(kms_audit_log_open(&log, "") == KMS_AUDIT_ERR_INVALID, "open 空 path");

    /* IO 错误可控：打开不存在目录下文件 */
    CHECK(kms_audit_log_open(&log, "build/no_such_dir_xyz/a.log") == KMS_AUDIT_ERR_IO, "open 不存在目录 IO 错误");

    /* 打开截断创建 */
    CHECK(kms_audit_log_open(&log, path) == KMS_AUDIT_OK, "open 截断创建");
    CHECK(kms_audit_log_count(&log) == 0u, "count=0");
    CHECK(strcmp(log.path, path) == 0, "path 读回");

    /* 字段白名单 kms_audit_event_is_whitelisted */
    KmsAuditEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ms = 1733000000000ul;
    ev.event_code = 1;
    ev.op = KMS_SIGN_OP_SIGN;
    ev.result_code = 0;
    ev.session = 1ul;
    ev.object_handle = 2ul;
    (void)snprintf(ev.key_id, sizeof(ev.key_id), "%s", "signing-key-1");
    (void)snprintf(ev.event, sizeof(ev.event), "%s", "sign");
    CHECK(kms_audit_event_is_whitelisted(NULL) == 0, "whitelist NULL");
    CHECK(kms_audit_event_is_whitelisted(&ev) == 1, "干净事件 whitelisted");

    /* 注入脏字段：key_id/event 含 = 换行 非可打印 → 仍 whitelisted 前清洗；未清洗则不 whitelisted */
    {
        KmsAuditEvent dirty = ev;
        (void)snprintf(dirty.key_id, sizeof(dirty.key_id), "%s", "k\nPIN=x=1");
        CHECK(kms_audit_event_is_whitelisted(&dirty) == 0, "脏 key_id 不 whitelisted");
    }

    /* S6.1: 6101-6109 事件名白名单接受 + 非白名单拒绝 + 既有事件不回归 */
    {
        static const char* const s61_events[] = {
            "CERT_ISSUE",          "CERT_ISSUE_REGISTRY_FAIL", "CERT_QUERY",
            "CERT_LIST",           "REGISTRY_CORRUPT_TAIL",    "REGISTRY_WARNING",
            "CERT_REVOKE",         "CRL_PUBLISH",              "CRL_PUBLISH_RECOVERED",
        };
        KmsAuditEvent e2;
        size_t i;
        memset(&e2, 0, sizeof(e2));
        e2.op = 2;
        e2.result_code = 0;
        (void)snprintf(e2.key_id, sizeof(e2.key_id), "%s", "signing-key-1");
        for (i = 0u; i < sizeof(s61_events) / sizeof(s61_events[0]); ++i)
        {
            (void)snprintf(e2.event, sizeof(e2.event), "%s", s61_events[i]);
            CHECK(kms_audit_event_is_whitelisted(&e2) == 1, "S6.1 事件名应在白名单内");
        }

        /* 非白名单拒绝 */
        (void)snprintf(e2.event, sizeof(e2.event), "%s", "UNKNOWN_EVENT");
        CHECK(kms_audit_event_is_whitelisted(&e2) == 0, "非白名单事件应拒绝");
        (void)snprintf(e2.event, sizeof(e2.event), "%s", "cert_issue");
        CHECK(kms_audit_event_is_whitelisted(&e2) == 0, "非白名单大小写变体应拒绝");
        e2.event[0] = '\0';
        CHECK(kms_audit_event_is_whitelisted(&e2) == 0, "空事件名应拒绝");

        /* 既有事件不回归 */
        {
            static const char* const legacy[] = {"sign", "issue", "ops", "failover", "config"};
            for (i = 0u; i < sizeof(legacy) / sizeof(legacy[0]); ++i)
            {
                (void)snprintf(e2.event, sizeof(e2.event), "%s", legacy[i]);
                CHECK(kms_audit_event_is_whitelisted(&e2) == 1, "既有事件名应保持白名单兼容");
            }
        }
    }

    /* write 往返 */
    CHECK(kms_audit_log_write(NULL, &ev) == KMS_AUDIT_ERR_INVALID, "write NULL log");
    CHECK(kms_audit_log_write(&log, NULL) == KMS_AUDIT_ERR_INVALID, "write NULL ev");
    CHECK(kms_audit_log_write(&log, &ev) == KMS_AUDIT_OK, "write");
    CHECK(kms_audit_log_count(&log) == 1u, "count=1");

    /* 注入脏字段被清洗后输出仍 clean */
    {
        KmsAuditEvent dirty = ev;
        dirty.event_code = 2;
        (void)snprintf(dirty.key_id, sizeof(dirty.key_id), "%s", "k\nPIN=x=1");
        (void)snprintf(dirty.event, sizeof(dirty.event), "%s", "sign\nsecret=zz");
        CHECK(kms_audit_log_write(&log, &dirty) == KMS_AUDIT_OK, "write 脏字段被清洗");
        CHECK(kms_audit_log_count(&log) == 2u, "count=2");
    }

    char out[8192];
    size_t out_len = 0u;
    CHECK(kms_audit_log_read(NULL, out, sizeof(out), &out_len) == KMS_AUDIT_ERR_INVALID, "read NULL log");
    CHECK(kms_audit_log_read(&log, NULL, sizeof(out), &out_len) == KMS_AUDIT_ERR_INVALID, "read NULL out");
    CHECK(kms_audit_log_read(&log, out, sizeof(out), NULL) == KMS_AUDIT_ERR_INVALID, "read NULL out_len");
    CHECK(kms_audit_log_read(&log, out, sizeof(out), &out_len) == KMS_AUDIT_OK, "read");
    out[out_len] = '\0';

    /* 逐行：仅白名单字段 + clean */
    {
        char* save = NULL;
        char* line = strtok_r(out, "\n", &save);
        unsigned nlines = 0u;
        while (line != NULL)
        {
            CHECK(line_has_only_whitelist_fields(line), "输出行仅白名单字段");
            CHECK(kms_audit_line_is_clean(line) == 1, "输出行 clean");
            CHECK(strlen(line) < KMS_AUDIT_LINE_MAX, "单行 < LINE_MAX");
            nlines++;
            line = strtok_r(NULL, "\n", &save);
        }
        CHECK(nlines == 2u, "两行输出");
    }

    /* 第二行：清洗后不含 PIN/=注入/换行 */
    CHECK(strstr(out, "PIN=x=1") == NULL, "无 PIN=x=1 注入");
    CHECK(strstr(out, "secret=zz") == NULL, "无 secret 注入");
    CHECK(kms_audit_line_is_clean(out) == 1, "全输出 clean");

    /* key_id/event 清洗：去 =、换行、非可打印、限长 */
    {
        KmsAuditLog t2;
        const char* p2 = "build/bin/audit_test2.log";
        CHECK(kms_audit_log_open(&t2, p2) == KMS_AUDIT_OK, "open t2");
        KmsAuditEvent e2;
        memset(&e2, 0, sizeof(e2));
        e2.op = KMS_SIGN_OP_SIGN;
        e2.event_code = 3;
        e2.result_code = -1;
        /* key_id 超长 + 非可打印 + = + 换行 */
        char big[KMS_SIGN_REQ_MAX_KEY_ID];
        memset(big, 'A', sizeof(big) - 1u);
        big[sizeof(big) - 1u] = '\0';
        (void)snprintf(e2.key_id, sizeof(e2.key_id), "%s", big);
        size_t kl = strlen(e2.key_id);
        if (kl + 4u < sizeof(e2.key_id))
        {
            memcpy(e2.key_id + kl, "=\n\1", 3u);
            e2.key_id[kl + 3u] = '\0';
        }
        (void)snprintf(e2.event, sizeof(e2.event), "%s", "op=evil\nname");
        CHECK(kms_audit_log_write(&t2, &e2) == KMS_AUDIT_OK, "write 脏 e2");
        char obuf[8192];
        size_t olen = 0u;
        CHECK(kms_audit_log_read(&t2, obuf, sizeof(obuf), &olen) == KMS_AUDIT_OK, "read t2");
        obuf[olen] = '\0';
        CHECK(kms_audit_line_is_clean(obuf) == 1, "清洗后 clean");
        /* 每行字段不因注入增加 */
        CHECK(strstr(obuf, "\n\n") == NULL, "无空行注入");
        CHECK(kms_audit_log_close(&t2) == KMS_AUDIT_OK, "close t2");
    }

    /* kms_audit_line_is_clean 敏感串检测 */
    CHECK(kms_audit_line_is_clean(NULL) == 0, "clean NULL=0");
    CHECK(kms_audit_line_is_clean("ts=1 event=sign op=1 result=0 session=1 object=1 key_id=k") == 1, "干净行=1");
    CHECK(kms_audit_line_is_clean("PIN=1234") == 0, "PIN= 敏感");
    CHECK(kms_audit_line_is_clean("x pin x") == 0, "pin 敏感");
    CHECK(kms_audit_line_is_clean("x PIN x") == 0, "PIN 敏感");
    CHECK(kms_audit_line_is_clean("private key material") == 0, "private 敏感");
    CHECK(kms_audit_line_is_clean("PRIVATE KEY") == 0, "PRIVATE KEY 敏感");
    CHECK(kms_audit_line_is_clean("-----BEGIN PRIVATE KEY-----") == 0, "BEGIN PRIVATE KEY 敏感");
    CHECK(kms_audit_line_is_clean("privateKey") == 0, "privateKey 敏感");
    CHECK(kms_audit_line_is_clean("seed phrase") == 0, "seed 敏感");
    CHECK(kms_audit_line_is_clean("secret") == 0, "secret 敏感");
    CHECK(kms_audit_line_is_clean("password=xx") == 0, "password 敏感");
    /* 签名位串：长 base64/hex 串 */
    {
        char sig[160];
        memset(sig, 'A', sizeof(sig) - 1u);
        sig[sizeof(sig) - 1u] = '\0';
        char line[256];
        (void)snprintf(line, sizeof(line), "ts=1 event=sign key_id=k sig=%s", sig);
        CHECK(kms_audit_line_is_clean(line) == 0, "签名位串敏感");
    }

    /* close */
    CHECK(kms_audit_log_close(NULL) == KMS_AUDIT_ERR_INVALID, "close NULL");
    CHECK(kms_audit_log_close(&log) == KMS_AUDIT_OK, "close");
    CHECK(kms_audit_log_count(&log) == 2u, "close 后 count 保留");
    CHECK(log.path[0] == '\0', "close 清 path");

    /* close 后 write 失败可控 */
    CHECK(kms_audit_log_write(&log, &ev) == KMS_AUDIT_ERR_INVALID, "close 后 write 拒");

    printf("ALL PASS test_audit_log\n");
    return 0;
}
