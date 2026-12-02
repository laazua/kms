/*
 * src/session_pool.c — 会话池实现（K2-02）
 *
 * mutex 只保护池元数据，所有 PKCS#11 调用均在锁外；错误路径执行 C_CloseSession /
 * C_Finalize 清理。PIN 副本用后显式清零，源码无 PIN 字面量。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "session_pool.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define KMS_POOL_PIN_BUF_CAP 256u

static pthread_mutex_t s_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static int s_initialized = 0;
static size_t s_capacity = 0u;
static size_t s_open_count = 0u;
static size_t s_in_use = 0u;
static size_t s_idle = 0u;
static int s_exhausted = 0;
static long s_timeout_ms = 0L;
static char* s_pin = NULL;
static size_t s_pin_len = 0u;

static _Thread_local CK_SESSION_HANDLE t_session = CK_INVALID_HANDLE;
static _Thread_local int t_busy = 0;

static long pool_elapsed_ms(const struct timespec* start, const struct timespec* end)
{
    return (long)((end->tv_sec - start->tv_sec) * 1000L + (end->tv_nsec - start->tv_nsec) / 1000000L);
}

static void pool_release_reservation(void)
{
    pthread_mutex_lock(&s_pool_lock);
    if (s_open_count > 0u)
    {
        --s_open_count;
    }
    pthread_mutex_unlock(&s_pool_lock);
}

int kms_pool_init(const char* pin_env_name, size_t max_sessions, long timeout_ms)
{
    if (pin_env_name == NULL || max_sessions == 0u || timeout_ms < 0L)
    {
        return KMS_ERR_POOL_INVALID;
    }

    pthread_mutex_lock(&s_pool_lock);
    int already = s_initialized;
    pthread_mutex_unlock(&s_pool_lock);
    if (already)
    {
        return KMS_ERR_POOL_FAIL;
    }

    if (kms_pkcs11_initialize() != 0)
    {
        return KMS_ERR_POOL_FAIL;
    }

    char pin_buf[KMS_POOL_PIN_BUF_CAP];
    size_t pin_len = 0u;
    if (kms_pkcs11_read_pin_env(pin_env_name, pin_buf, sizeof(pin_buf), &pin_len) != 0)
    {
        (void)kms_pkcs11_finalize();
        kms_pkcs11_zeroize(pin_buf, sizeof(pin_buf));
        return KMS_ERR_POOL_FAIL;
    }

    char* pin_copy = (char*)malloc(pin_len + 1u);
    if (pin_copy == NULL)
    {
        (void)kms_pkcs11_finalize();
        kms_pkcs11_zeroize(pin_buf, sizeof(pin_buf));
        return KMS_ERR_POOL_FAIL;
    }
    memcpy(pin_copy, pin_buf, pin_len + 1u);
    kms_pkcs11_zeroize(pin_buf, sizeof(pin_buf));

    pthread_mutex_lock(&s_pool_lock);
    if (s_initialized)
    {
        pthread_mutex_unlock(&s_pool_lock);
        (void)kms_pkcs11_finalize();
        kms_pkcs11_zeroize(pin_copy, pin_len + 1u);
        free(pin_copy);
        return KMS_ERR_POOL_FAIL;
    }
    s_pin = pin_copy;
    s_pin_len = pin_len;
    s_capacity = max_sessions;
    s_timeout_ms = timeout_ms;
    s_open_count = 0u;
    s_in_use = 0u;
    s_idle = 0u;
    s_exhausted = 0;
    s_initialized = 1;
    pthread_mutex_unlock(&s_pool_lock);
    return 0;
}

int kms_pool_acquire(CK_SESSION_HANDLE* out_session)
{
    if (out_session == NULL)
    {
        return KMS_ERR_POOL_INVALID;
    }
    *out_session = CK_INVALID_HANDLE;

    pthread_mutex_lock(&s_pool_lock);
    if (!s_initialized)
    {
        pthread_mutex_unlock(&s_pool_lock);
        return KMS_ERR_POOL_NOT_INIT;
    }
    long timeout_ms = s_timeout_ms;
    if (t_session != CK_INVALID_HANDLE)
    {
        t_busy = 1;
        if (s_idle > 0u)
        {
            --s_idle;
        }
        ++s_in_use;
        CK_SESSION_HANDLE reused = t_session;
        pthread_mutex_unlock(&s_pool_lock);
        *out_session = reused;
        return 0;
    }
    if (s_open_count >= s_capacity)
    {
        s_exhausted = 1;
        pthread_mutex_unlock(&s_pool_lock);
        return KMS_ERR_POOL_EXHAUSTED;
    }
    ++s_open_count; /* 预留名额，防止并发线程重复分配 */

    char pin_copy[KMS_POOL_PIN_BUF_CAP];
    size_t pin_len = 0u;
    if (s_pin == NULL || s_pin_len == 0u || s_pin_len >= sizeof(pin_copy))
    {
        --s_open_count;
        pthread_mutex_unlock(&s_pool_lock);
        return KMS_ERR_POOL_FAIL;
    }
    memcpy(pin_copy, s_pin, s_pin_len + 1u);
    pin_len = s_pin_len;
    pthread_mutex_unlock(&s_pool_lock);

    struct timespec start;
    struct timespec end;
    (void)clock_gettime(CLOCK_MONOTONIC, &start);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    int orc = kms_pkcs11_open_session(&session);
    if (orc != 0)
    {
        fprintf(stderr, "kms_pool_acquire: C_OpenSession 失败 rc=%d\n", orc);
        kms_pkcs11_zeroize(pin_copy, sizeof(pin_copy));
        pool_release_reservation();
        return KMS_ERR_POOL_FAIL;
    }
    (void)clock_gettime(CLOCK_MONOTONIC, &end);

    if (pool_elapsed_ms(&start, &end) > timeout_ms)
    {
        (void)kms_pkcs11_close_session(session);
        kms_pkcs11_zeroize(pin_copy, sizeof(pin_copy));
        pool_release_reservation();
        return KMS_ERR_POOL_TIMEOUT;
    }

    int lrc = kms_pkcs11_login(session, (const unsigned char*)pin_copy, pin_len);
    if (lrc != 0)
    {
        fprintf(stderr, "kms_pool_acquire: C_Login 失败 rc=%d\n", lrc);
        (void)kms_pkcs11_close_session(session);
        kms_pkcs11_zeroize(pin_copy, sizeof(pin_copy));
        pool_release_reservation();
        return KMS_ERR_POOL_FAIL;
    }
    kms_pkcs11_zeroize(pin_copy, sizeof(pin_copy));

    pthread_mutex_lock(&s_pool_lock);
    t_session = session;
    t_busy = 1;
    ++s_in_use;
    pthread_mutex_unlock(&s_pool_lock);
    *out_session = session;
    return 0;
}

int kms_pool_release(CK_SESSION_HANDLE session)
{
    pthread_mutex_lock(&s_pool_lock);
    if (!s_initialized || session == CK_INVALID_HANDLE || session != t_session || !t_busy)
    {
        pthread_mutex_unlock(&s_pool_lock);
        return KMS_ERR_POOL_INVALID;
    }
    t_busy = 0;
    if (s_in_use > 0u)
    {
        --s_in_use;
    }
    ++s_idle;
    pthread_mutex_unlock(&s_pool_lock);
    return 0;
}

int kms_pool_cleanup_thread(void)
{
    pthread_mutex_lock(&s_pool_lock);
    CK_SESSION_HANDLE session = t_session;
    int busy = t_busy;
    t_session = CK_INVALID_HANDLE;
    t_busy = 0;
    if (session != CK_INVALID_HANDLE)
    {
        if (busy && s_in_use > 0u)
        {
            --s_in_use;
        }
        else if (!busy && s_idle > 0u)
        {
            --s_idle;
        }
        if (s_open_count > 0u)
        {
            --s_open_count;
        }
    }
    pthread_mutex_unlock(&s_pool_lock);

    if (session == CK_INVALID_HANDLE)
    {
        return 0;
    }
    return kms_pkcs11_close_session(session);
}

int kms_pool_finalize(void)
{
    pthread_mutex_lock(&s_pool_lock);
    int was_initialized = s_initialized;
    char* pin = s_pin;
    size_t pin_len = s_pin_len;
    s_initialized = 0;
    s_pin = NULL;
    s_pin_len = 0u;
    s_capacity = 0u;
    s_open_count = 0u;
    s_in_use = 0u;
    s_idle = 0u;
    s_exhausted = 0;
    pthread_mutex_unlock(&s_pool_lock);

    if (!was_initialized)
    {
        return 0;
    }
    int rc = kms_pkcs11_finalize();
    if (pin != NULL)
    {
        kms_pkcs11_zeroize(pin, pin_len);
        free(pin);
    }
    return rc == 0 ? 0 : KMS_ERR_POOL_FAIL;
}
