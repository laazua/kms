#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * tests/unit/test_ops_endpoints.c — R4-05 运维接口单元测试（KMS_TEST_STUB=1, -lssl -lcrypto -lpthread）
 * health / hsm_session_status / key_list 仅元数据+公钥 / audit_log 透传脱敏 / 负例不崩溃 / 无私钥 / 回基线。
 */
#include "ops_endpoints.h"

#include "audit_log.h"
#include "key_manager.h"
#include "pkcs11.h"
#include "session_pool.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                 \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, (msg));                                             \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

static _Atomic int s_child_held = 0;
static _Atomic int s_child_release = 0;
static CK_SESSION_HANDLE s_child_sess = CK_INVALID_HANDLE;

static void* hold_session_fn(void* arg)
{
    (void)arg;
    CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
    if (kms_pool_acquire(&s) == KMS_ERR_POOL_OK)
    {
        s_child_sess = s;
        s_child_held = 1;
    }
    while (!s_child_release)
    {
    }
    if (s_child_sess != CK_INVALID_HANDLE)
    {
        (void)kms_pool_release(s_child_sess);
    }
    (void)kms_pool_cleanup_thread();
    return NULL;
}

static void pool_reset_init(size_t cap)
{
    kms_stub_reset();
    (void)setenv("KMS_TEST_PIN", "pool-test-pin", 1);
    (void)kms_pool_init("KMS_TEST_PIN", cap, 1000L);
}

int main(void)
{
    (void)system("mkdir -p build/bin");

    /* 契约常量 + KMS_KEY_META_PRIVATE_FIELD_COUNT == 0 */
    CHECK(KMS_OPS_OK == 0 && KMS_OPS_ERR_INVALID == -1 && KMS_OPS_ERR_UNAVAILABLE == -2 && KMS_OPS_ERR_NOMEM == -3,
          "KMS_OPS_* 错误码");
    CHECK(KMS_OPS_STATUS_MAX == 16u, "KMS_OPS_STATUS_MAX");
    CHECK(KMS_KEY_META_PRIVATE_FIELD_COUNT == 0, "KMS_KEY_META_PRIVATE_FIELD_COUNT == 0");
    CHECK(sizeof(KmsOpsHealth) <= 3u * sizeof(int) + KMS_OPS_STATUS_MAX + 8u, "KmsOpsHealth 无额外字段");
    CHECK(sizeof(KmsOpsHsmSession) == 4u * sizeof(int), "KmsOpsHsmSession 4 个 int");

    /* ---- kms_ops_hsm_session_status：未初始化 pool_initialized=0 ---- */
    {
        KmsOpsHsmSession st;
        memset(&st, 0xFF, sizeof(st));
        CHECK(kms_ops_hsm_session_status(NULL) == KMS_OPS_ERR_INVALID, "session_status NULL");
        CHECK(kms_ops_hsm_session_status(&st) == KMS_OPS_OK, "session_status 未初始化不崩溃");
        CHECK(st.pool_initialized == 0, "未初始化 pool_initialized=0");
        CHECK(st.session_ok == 0, "未初始化 session_ok=0");
        CHECK(st.last_pool_rc == KMS_ERR_POOL_NOT_INIT, "last_pool_rc=KMS_ERR_POOL_NOT_INIT");
    }

    /* ---- kms_ops_health：未初始化 → down/degraded 负例不崩溃 ---- */
    {
        KmsOpsHealth h;
        memset(&h, 0xFF, sizeof(h));
        CHECK(kms_ops_health(NULL) == KMS_OPS_ERR_INVALID, "health NULL");
        CHECK(kms_ops_health(&h) == KMS_OPS_OK, "health 未初始化不崩溃");
        CHECK(h.ready == 0, "未初始化 ready=0");
        CHECK(h.hsm_pool_initialized == 0, "未初始化 hsm_pool_initialized=0");
        CHECK(strcmp(h.status, "ok") != 0, "未初始化 status!=ok");
        CHECK(strcmp(h.status, "down") == 0 || strcmp(h.status, "degraded") == 0, "status down/degraded");
    }

    /* ---- 健康 stub：初始化池后 ready=1 session_ok=1 ---- */
    pool_reset_init(4u);
    {
        KmsOpsHsmSession st;
        CHECK(kms_ops_hsm_session_status(&st) == KMS_OPS_OK, "session_status");
        CHECK(st.pool_initialized == 1, "pool_initialized=1");
        CHECK(st.session_ok == 1, "健康 session_ok=1");
        CHECK(st.exhausted == 0, "exhausted=0");
        CHECK(st.last_pool_rc == KMS_ERR_POOL_OK, "last_pool_rc=0");

        KmsOpsHealth h;
        CHECK(kms_ops_health(&h) == KMS_OPS_OK, "health");
        CHECK(h.ready == 1, "健康 stub ready=1");
        CHECK(h.hsm_session_ok == 1, "hsm_session_ok=1");
        CHECK(h.hsm_pool_initialized == 1, "hsm_pool_initialized=1");
        CHECK(h.hsm_pool_exhausted == 0, "hsm_pool_exhausted=0");
        CHECK(strcmp(h.status, "ok") == 0, "status=ok");
        CHECK(strlen(h.status) < KMS_OPS_STATUS_MAX, "status 限长");
    }

    /* 探测不产生 C_Sign 副作用 */
    {
        int before = kms_stub_call_count("C_Sign");
        KmsOpsHealth h;
        KmsOpsHsmSession st;
        (void)kms_ops_health(&h);
        (void)kms_ops_hsm_session_status(&st);
        CHECK(kms_stub_call_count("C_Sign") == before, "ops 探测无 C_Sign 副作用");
    }

    /* ---- KMS_ERR_POOL_EXHAUSTED → exhausted=1（会话池容量 1 被另一线程占满） ---- */
    {
        (void)kms_pool_cleanup_thread();
        (void)kms_pool_finalize();
        pool_reset_init(1u);
        s_child_held = 0;
        s_child_release = 0;
        s_child_sess = CK_INVALID_HANDLE;
        pthread_t th;
        CHECK(pthread_create(&th, NULL, hold_session_fn, NULL) == 0, "创建占用线程");
        while (!s_child_held)
        {
        }
        KmsOpsHsmSession st;
        memset(&st, 0, sizeof(st));
        CHECK(kms_ops_hsm_session_status(&st) == KMS_OPS_OK, "exhausted 探测不崩溃");
        CHECK(st.pool_initialized == 1, "exhausted 时 pool_initialized=1");
        CHECK(st.exhausted == 1, "KMS_ERR_POOL_EXHAUSTED → exhausted=1");
        CHECK(st.last_pool_rc == KMS_ERR_POOL_EXHAUSTED, "last_pool_rc=KMS_ERR_POOL_EXHAUSTED");
        CHECK(st.session_ok == 0, "exhausted session_ok=0");
        s_child_release = 1;
        pthread_join(th, NULL);
        (void)kms_pool_cleanup_thread();
        (void)kms_pool_finalize();
    }

    /* ---- kms_ops_key_list：元数据+公钥，无私钥/PIN，复用 kms_key_find_by_label / kms_key_meta_free ---- */
    pool_reset_init(8u);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CHECK(kms_pool_acquire(&session) == KMS_ERR_POOL_OK, "acquire session");

    CK_OBJECT_HANDLE priv_handle = CK_INVALID_OBJECT_HANDLE;
    {
        KmsKeyMeta gen;
        memset(&gen, 0, sizeof(gen));
        CHECK(kms_key_generate(session, KMS_KEY_ALG_ECDSA, "ops-key", &gen) == KMS_KEY_OK, "key_generate");
        priv_handle = gen.private_handle;
        kms_key_meta_free(&gen);
    }

    /* 参数校验 */
    {
        size_t out_count = 999u;
        CHECK(kms_ops_key_list(CK_INVALID_HANDLE, NULL, 0u, &out_count) == KMS_OPS_ERR_INVALID, "key_list NULL");
        KmsKeyMeta dummy;
        memset(&dummy, 0, sizeof(dummy));
        CHECK(kms_ops_key_list(session, NULL, 4u, &out_count) == KMS_OPS_ERR_INVALID, "key_list NULL out");
        CHECK(kms_ops_key_list(session, &dummy, 4u, NULL) == KMS_OPS_ERR_INVALID, "key_list NULL count");
    }

    /* cap=0：截断为 0，不崩溃 */
    {
        KmsKeyMeta dummy;
        memset(&dummy, 0, sizeof(dummy));
        size_t out_count = 999u;
        CHECK(kms_ops_key_list(session, &dummy, 0u, &out_count) == KMS_OPS_OK, "cap=0");
        CHECK(out_count == 0u, "cap=0 out_count=0");
    }

    /* 正常列出：元数据+公钥字节 */
    {
        KmsKeyMeta list[8];
        memset(list, 0, sizeof(list));
        size_t out_count = 999u;
        int find_before = kms_stub_call_count("C_FindObjectsInit");
        int sign_before = kms_stub_call_count("C_Sign");
        CHECK(kms_ops_key_list(session, list, 8u, &out_count) == KMS_OPS_OK, "key_list");
        CHECK(out_count >= 1u, "至少一个 key");
        CHECK(kms_stub_call_count("C_FindObjectsInit") > find_before, "使用 C_FindObjectsInit");
        CHECK(kms_stub_call_count("C_FindObjectsFinal") > 0, "使用 C_FindObjectsFinal");
        CHECK(kms_stub_call_count("C_Sign") == sign_before, "key_list 不调用 C_Sign");
        int found_ops_key = 0;
        int saw_public_bytes = 0;
        for (size_t i = 0u; i < out_count; i++)
        {
            CHECK(list[i].label[0] != '\0', "label");
            if (strcmp(list[i].label, "ops-key") == 0)
            {
                found_ops_key = 1;
            }
            if (list[i].public_len > 0u)
            {
                CHECK(list[i].public_bytes != NULL, "公钥字节输出");
                saw_public_bytes = 1;
            }
            CHECK(list[i].algorithm == KMS_KEY_ALG_RSA || list[i].algorithm == KMS_KEY_ALG_ECDSA, "algorithm");
            CHECK(list[i].disabled == 0 || list[i].disabled == 1, "disabled");
        }
        CHECK(found_ops_key == 1, "含 ops-key");
        CHECK(saw_public_bytes == 1, "输出公钥字节（仅来自公钥对象）");
        /* 不读取私钥 CKA_VALUE / CKA_PRIVATE_EXPONENT；不调用 kms_key_export_private_attempt：
           stub 私钥敏感属性返回 CKR_ATTRIBUTE_SENSITIVE，整体成功即证明未读私钥材料 */
        for (size_t i = 0u; i < out_count; i++)
        {
            kms_key_meta_free(&list[i]);
        }
        CHECK(list[0].public_bytes == NULL && list[0].public_len == 0u, "kms_key_meta_free 释放公钥缓冲");
    }

    /* cap 截断：cap=1 不越界 */
    {
        KmsKeyMeta list[1];
        memset(list, 0, sizeof(list));
        size_t out_count = 999u;
        CHECK(kms_ops_key_list(session, list, 1u, &out_count) == KMS_OPS_OK, "cap 截断");
        CHECK(out_count <= 1u, "out_count<=cap");
        kms_key_meta_free(&list[0]);
    }

    /* CK_RV 注入负例可控 + 不泄漏 */
    {
        kms_stub_set_rv("C_FindObjects", CKR_GENERAL_ERROR);
        KmsKeyMeta list[4];
        memset(list, 0, sizeof(list));
        size_t out_count = 7u;
        int rc = kms_ops_key_list(session, list, 4u, &out_count);
        kms_stub_set_rv("C_FindObjects", CKR_OK);
        CHECK(rc != KMS_OPS_OK, "C_FindObjects CKR_GENERAL_ERROR → 负码");
        CHECK(out_count == 0u, "失败 out_count=0");
    }
    {
        kms_stub_set_rv("C_FindObjectsInit", CKR_GENERAL_ERROR);
        KmsKeyMeta list[4];
        memset(list, 0, sizeof(list));
        size_t out_count = 7u;
        int rc = kms_ops_key_list(session, list, 4u, &out_count);
        kms_stub_set_rv("C_FindObjectsInit", CKR_OK);
        CHECK(rc != KMS_OPS_OK, "C_FindObjectsInit CKR_GENERAL_ERROR → 负码");
    }
    {
        kms_stub_set_attr_rv(CKA_LABEL, CKR_GENERAL_ERROR);
        KmsKeyMeta list[4];
        memset(list, 0, sizeof(list));
        size_t out_count = 7u;
        int rc = kms_ops_key_list(session, list, 4u, &out_count);
        kms_stub_set_attr_rv(CKA_LABEL, CKR_OK);
        CHECK(rc != KMS_OPS_OK, "C_GetAttributeValue CKR_GENERAL_ERROR → 负码");
    }

    /* kms_ops_audit_log 透传脱敏 */
    {
        KmsAuditLog alog;
        memset(&alog, 0, sizeof(alog));
        CHECK(kms_audit_log_open(&alog, "build/bin/ops_audit.log") == KMS_AUDIT_OK, "audit open");
        KmsAuditEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_ms = 1ul;
        ev.event_code = 1;
        ev.op = 1;
        ev.result_code = 0;
        ev.session = 1ul;
        ev.object_handle = 2ul;
        (void)snprintf(ev.key_id, sizeof(ev.key_id), "%s", "ops-key");
        (void)snprintf(ev.event, sizeof(ev.event), "%s", "ops");
        CHECK(kms_audit_log_write(&alog, &ev) == KMS_AUDIT_OK, "audit write");
        char buf[4096];
        size_t blen = 0u;
        CHECK(kms_ops_audit_log(NULL, buf, sizeof(buf), &blen) == KMS_OPS_ERR_INVALID, "ops_audit NULL log");
        CHECK(kms_ops_audit_log(&alog, NULL, sizeof(buf), &blen) == KMS_OPS_ERR_INVALID, "ops_audit NULL out");
        CHECK(kms_ops_audit_log(&alog, buf, sizeof(buf), NULL) == KMS_OPS_ERR_INVALID, "ops_audit NULL len");
        CHECK(kms_ops_audit_log(&alog, buf, sizeof(buf), &blen) == KMS_OPS_OK, "ops_audit_log");
        buf[blen] = '\0';
        CHECK(kms_audit_line_is_clean(buf) == 1, "ops_audit 透传脱敏 clean");
        CHECK(strstr(buf, "PIN=") == NULL && strstr(buf, "private") == NULL && strstr(buf, "secret") == NULL,
              "ops_audit 无私钥/PIN");
        CHECK(kms_audit_log_close(&alog) == KMS_AUDIT_OK, "audit close");
    }

    /* 清理密钥对后 kms_stub_live_object_count 回基线 */
    if (priv_handle != CK_INVALID_OBJECT_HANDLE)
    {
        CHECK(kms_key_destroy(session, priv_handle) == KMS_KEY_OK, "key_destroy");
    }
    (void)kms_pool_release(session);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    CHECK(kms_stub_live_object_count() == 0u, "kms_stub_live_object_count 回基线");

    printf("ALL PASS test_ops_endpoints\n");
    return 0;
}
