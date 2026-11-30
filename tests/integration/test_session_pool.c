/*
 * tests/integration/test_session_pool.c — K2-02 会话池并发集成测试（真实 C 断言）
 *
 * 覆盖：4 线程并发「获取 → 归还」、各线程句柄唯一且无重复分配、耗尽错误码、
 * 清理后会话全部关闭无泄漏。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pkcs11.h"
#include "session_pool.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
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

#define WORKER_COUNT 4

static CK_SESSION_HANDLE g_handles[WORKER_COUNT];

static void* worker(void* arg)
{
    long index = *(const long*)arg;
    for (int i = 0; i < 100; ++i)
    {
        CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
        ASSERT(kms_pool_acquire(&session) == 0, "并发获取会话应成功");
        ASSERT(session != CK_INVALID_HANDLE, "并发会话句柄应有效");
        if (i == 0)
        {
            g_handles[index] = session;
        }
        ASSERT(kms_pool_release(session) == 0, "并发归还会话应成功");
    }
    ASSERT(kms_pool_cleanup_thread() == 0, "线程退出前应关闭本线程会话");
    return NULL;
}

static void test_concurrent_acquire_release(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "integration-pin", 1) == 0, "注入伪 PIN 环境变量");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 8, 50) == 0, "会话池初始化成功");

    pthread_t threads[WORKER_COUNT];
    long indexes[WORKER_COUNT];
    for (long i = 0; i < WORKER_COUNT; ++i)
    {
        indexes[i] = i;
        g_handles[i] = CK_INVALID_HANDLE;
        ASSERT(pthread_create(&threads[i], NULL, worker, &indexes[i]) == 0, "创建工作线程");
    }
    for (int i = 0; i < WORKER_COUNT; ++i)
    {
        ASSERT(pthread_join(threads[i], NULL) == 0, "等待工作线程结束");
    }

    for (int i = 0; i < WORKER_COUNT; ++i)
    {
        ASSERT(g_handles[i] != CK_INVALID_HANDLE, "每个线程都应获取到会话句柄");
        for (int j = i + 1; j < WORKER_COUNT; ++j)
        {
            ASSERT(g_handles[i] != g_handles[j], "不同线程不得获得重复会话句柄");
        }
    }
    ASSERT(kms_stub_call_count("C_OpenSession") == WORKER_COUNT, "每线程恰好打开一个会话");
    ASSERT(kms_stub_call_count("C_Login") == WORKER_COUNT, "每线程恰好登录一次");
    ASSERT(kms_stub_call_count("C_CloseSession") == WORKER_COUNT, "每线程恰好关闭一个会话");
    ASSERT(kms_stub_open_handle_count() == 0, "并发清理后不应有未关闭会话");
    ASSERT(kms_pool_finalize() == 0, "C_Finalize 应成功");
    ASSERT(kms_stub_call_count("C_Finalize") == 1, "C_Finalize 应被调用一次");
    printf("PASS test_concurrent_acquire_release（%d 线程）\n", WORKER_COUNT);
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

static void test_exhaustion_and_cleanup(void)
{
    kms_stub_reset();
    g_held_ready = 0;
    g_held_session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_init("KMS_TEST_PIN", 1, 50) == 0, "容量 1 的会话池初始化成功");

    pthread_t holder;
    ASSERT(pthread_create(&holder, NULL, hold_session, NULL) == 0, "创建占用会话的线程");
    struct timespec ts = {0, 1000000L};
    for (int i = 0; i < 2000 && g_held_ready == 0; ++i)
    {
        (void)nanosleep(&ts, NULL);
    }
    ASSERT(g_held_ready == 1 && g_held_session != CK_INVALID_HANDLE, "占用线程应先获取会话");

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_EXHAUSTED, "耗尽应返回 KMS_ERR_POOL_EXHAUSTED");
    ASSERT(session == CK_INVALID_HANDLE, "耗尽路径不得返回会话句柄");
    ASSERT(pthread_join(holder, NULL) == 0, "占用线程应正常退出");
    ASSERT(kms_stub_open_handle_count() == 0, "耗尽与清理后无句柄泄漏");
    ASSERT(kms_pool_finalize() == 0, "C_Finalize 应成功");
    ASSERT(kms_stub_open_handle_count() == 0, "finalize 后无句柄泄漏");
    printf("PASS test_exhaustion_and_cleanup\n");
}

int main(void)
{
    test_concurrent_acquire_release();
    test_exhaustion_and_cleanup();
    printf("test_session_pool 集成测试全部通过\n");
    return 0;
}
