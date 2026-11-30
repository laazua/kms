/*
 * tests/unit/test_session_pool.c — K2-02 会话池单元测试（真实 C 断言）
 *
 * 覆盖：初始化/登录/获取/归还/复用、打开与登录失败清理、超时清理、耗尽错误码、
 * PIN 缺失时 C_Finalize 清理，以及 N=10000 获取+归还性能基线。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pkcs11.h"
#include "session_pool.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

static void pool_reset(void)
{
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "pool-test-pin", 1) == 0, "注入伪 PIN 环境变量");
}

static void test_pool_lifecycle(void)
{
    pool_reset();
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 50) == 0, "会话池初始化应成功");
    CK_SESSION_HANDLE first = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&first) == 0, "获取会话应成功");
    ASSERT(first != CK_INVALID_HANDLE, "会话句柄应有效");
    ASSERT(kms_stub_open_handle_count() == 1, "首次获取应打开一个会话");
    ASSERT(kms_pool_release(first) == 0, "归还会话应成功");

    CK_SESSION_HANDLE again = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&again) == 0, "同线程再次获取应成功");
    ASSERT(again == first, "thread-local 会话应复用同一句柄");
    ASSERT(kms_stub_call_count("C_OpenSession") == 1, "复用会话不得重复调用 C_OpenSession");
    ASSERT(kms_stub_call_count("C_Login") == 1, "同一会话只登录一次");

    ASSERT(kms_pool_cleanup_thread() == 0, "线程退出清理应成功");
    ASSERT(kms_stub_open_handle_count() == 0, "清理后无未关闭会话");
    ASSERT(kms_pool_finalize() == 0, "C_Finalize 应成功");
    ASSERT(kms_stub_call_count("C_Finalize") == 1, "C_Finalize 应被调用一次");
    printf("PASS test_pool_lifecycle\n");
}

static void test_pool_login_failure_cleanup(void)
{
    pool_reset();
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 50) == 0, "初始化前置条件");
    kms_stub_inject(CKR_OK, CKR_PIN_INCORRECT, CKR_OK, CKR_OK, CKR_OK);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_FAIL, "C_Login 失败应返回 KMS_ERR_POOL_FAIL");
    ASSERT(session == CK_INVALID_HANDLE, "失败路径不得返回会话句柄");
    ASSERT(kms_stub_call_count("C_CloseSession") == 1, "登录失败必须执行 C_CloseSession 清理");
    ASSERT(kms_stub_open_handle_count() == 0, "登录失败后无句柄泄漏");
    ASSERT(kms_pool_finalize() == 0, "清理后 finalize 成功");
    printf("PASS test_pool_login_failure_cleanup\n");
}

static void test_pool_open_failure(void)
{
    pool_reset();
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 50) == 0, "初始化前置条件");
    kms_stub_inject(CKR_OK, CKR_OK, CKR_GENERAL_ERROR, CKR_OK, CKR_OK);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_FAIL, "C_OpenSession 失败应返回 KMS_ERR_POOL_FAIL");
    ASSERT(kms_stub_call_count("C_Login") == 0, "打开失败不得继续登录");
    ASSERT(kms_stub_call_count("C_CloseSession") == 0, "打开失败无需关闭无效句柄");
    ASSERT(kms_stub_open_handle_count() == 0, "打开失败无句柄泄漏");
    ASSERT(kms_pool_finalize() == 0, "清理后 finalize 成功");
    printf("PASS test_pool_open_failure\n");
}

static void test_pool_timeout_cleanup(void)
{
    pool_reset();
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 5) == 0, "初始化前置条件（超时 5ms）");
    kms_stub_set_open_delay_ms(30);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_TIMEOUT, "超时应返回 KMS_ERR_POOL_TIMEOUT");
    ASSERT(session == CK_INVALID_HANDLE, "超时路径不得返回会话句柄");
    ASSERT(kms_stub_call_count("C_CloseSession") == 1, "超时必须关闭已打开会话");
    ASSERT(kms_stub_open_handle_count() == 0, "超时后无句柄泄漏");
    ASSERT(kms_pool_finalize() == 0, "清理后 finalize 成功");
    printf("PASS test_pool_timeout_cleanup\n");
}

static CK_SESSION_HANDLE g_held_session = CK_INVALID_HANDLE;
static volatile int g_held_ready = 0;

static void* hold_session(void* arg)
{
    (void)arg;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    if (kms_pool_acquire(&session) == 0)
    {
        g_held_session = session;
        g_held_ready = 1;
        struct timespec ts = {0, 200 * 1000000L};
        (void)nanosleep(&ts, NULL);
        (void)kms_pool_release(session);
        (void)kms_pool_cleanup_thread();
    }
    return NULL;
}

static void wait_until_held(void)
{
    struct timespec ts = {0, 1000000L};
    for (int i = 0; i < 2000 && g_held_ready == 0; ++i)
    {
        (void)nanosleep(&ts, NULL);
    }
    ASSERT(g_held_ready == 1, "工作线程应先获取会话");
    ASSERT(g_held_session != CK_INVALID_HANDLE, "工作线程应持有有效会话");
}

static void test_pool_exhausted(void)
{
    pool_reset();
    g_held_ready = 0;
    g_held_session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_init("KMS_TEST_PIN", 1, 50) == 0, "容量 1 的会话池初始化成功");
    pthread_t worker;
    ASSERT(pthread_create(&worker, NULL, hold_session, NULL) == 0, "创建占用会话的线程");
    wait_until_held();

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_EXHAUSTED, "耗尽应返回 KMS_ERR_POOL_EXHAUSTED");
    ASSERT(session == CK_INVALID_HANDLE, "耗尽路径不得返回会话句柄");
    ASSERT(pthread_join(worker, NULL) == 0, "工作线程应正常退出");
    ASSERT(kms_stub_open_handle_count() == 0, "耗尽路径无句柄泄漏");
    ASSERT(kms_pool_finalize() == 0, "清理后 finalize 成功");
    printf("PASS test_pool_exhausted\n");
}

static void test_pool_missing_pin_finalizes(void)
{
    pool_reset();
    ASSERT(unsetenv("KMS_TEST_PIN") == 0, "移除 PIN 环境变量");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4, 50) == KMS_ERR_POOL_FAIL, "缺 PIN 初始化应失败");
    ASSERT(kms_stub_call_count("C_Initialize") == 1, "初始化失败前已调用 C_Initialize");
    ASSERT(kms_stub_call_count("C_Finalize") == 1, "初始化失败路径必须调用 C_Finalize 清理");
    printf("PASS test_pool_missing_pin_finalizes\n");
}

static void test_pool_perf_10000(void)
{
    pool_reset();
    ASSERT(kms_pool_init("KMS_TEST_PIN", 16, 50) == 0, "性能测试初始化成功");
    struct timespec start;
    struct timespec end;
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "读取起始单调时钟");
    for (int i = 0; i < 10000; ++i)
    {
        CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
        ASSERT(kms_pool_acquire(&session) == 0, "性能测试获取成功");
        ASSERT(kms_pool_release(session) == 0, "性能测试归还成功");
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "读取结束单调时钟");
    double elapsed_ns = (double)(end.tv_sec - start.tv_sec) * 1000000000.0 + (double)(end.tv_nsec - start.tv_nsec);
    double avg_ms = elapsed_ns / 10000000000.0;
    printf("性能：10000 次获取+归还平均 %.6f ms/次（stub mock，基线 < 1 ms）\n", avg_ms);
    ASSERT(avg_ms < 1.0, "平均耗时应低于 1 ms/次");
    ASSERT(kms_pool_cleanup_thread() == 0, "性能测试线程清理");
    ASSERT(kms_pool_finalize() == 0, "性能测试 finalize");
    printf("PASS test_pool_perf_10000\n");
}

int main(void)
{
    test_pool_lifecycle();
    test_pool_login_failure_cleanup();
    test_pool_open_failure();
    test_pool_timeout_cleanup();
    test_pool_exhausted();
    test_pool_missing_pin_finalizes();
    test_pool_perf_10000();
    printf("test_session_pool 全部通过\n");
    return 0;
}
