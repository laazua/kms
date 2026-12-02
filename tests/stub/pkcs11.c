/*
 * tests/stub/pkcs11.c — 仅测试用、非生产适配（实现）
 *
 * 提供可控 CK_RV 注入、敏感属性拒绝注入、预置密码学输出、调用序列记录、
 * 对象句柄/未销毁对象计数，供 C 单元测试断言 CK_RV 逐条检查与错误路径清理。
 * 生产构建不得链接本文件。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pkcs11.h"

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define STUB_MAX_OBJECTS 32u
#define STUB_MAX_OUTPUT 256u
#define STUB_ATTR_RV_COUNT 16u
#define STUB_LOG_CAP 4096u
#define STUB_RV_AT_COUNT 8u
#define STUB_MAX_BINDINGS 8u
#define STUB_SETATTR_LOG_CAP 2048u
#define STUB_SIGN_INPUT_LOG_CAP 2048u

typedef struct StubObject
{
    int used;
    CK_OBJECT_HANDLE handle;
    CK_OBJECT_CLASS object_class;
    CK_KEY_TYPE key_type;
    unsigned char label[CKA_STUB_LABEL_MAX];
    size_t label_len;
    CK_BBOOL sensitive;
    CK_BBOOL extractable;
    CK_BBOOL disabled;
} StubObject;

static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;

static CK_RV s_init_rv = CKR_OK;
static CK_RV s_login_rv = CKR_OK;
static CK_RV s_open_rv = CKR_OK;
static CK_RV s_close_rv = CKR_OK;
static CK_RV s_finalize_rv = CKR_OK;
static CK_RV s_generate_rv = CKR_OK;
static CK_RV s_getattr_rv = CKR_OK;
static CK_RV s_setattr_rv = CKR_OK;
static CK_RV s_destroy_rv = CKR_OK;
static CK_RV s_sign_rv = CKR_OK;
static CK_RV s_decrypt_rv = CKR_OK;
static CK_RV s_find_init_rv = CKR_OK;
static CK_RV s_find_rv = CKR_OK;
static CK_RV s_find_final_rv = CKR_OK;
static CK_RV s_attr_rv[STUB_ATTR_RV_COUNT];

static long s_open_delay_ms = 0;
static CK_KEY_TYPE s_forced_key_type = 0UL;
static CK_OBJECT_HANDLE s_find_result = CK_INVALID_OBJECT_HANDLE;

static size_t s_init_calls = 0u;
static size_t s_login_calls = 0u;
static size_t s_open_calls = 0u;
static size_t s_close_calls = 0u;
static size_t s_finalize_calls = 0u;
static size_t s_generate_calls = 0u;
static size_t s_getattr_calls = 0u;
static size_t s_setattr_calls = 0u;
static size_t s_destroy_calls = 0u;
static size_t s_sign_calls = 0u;
static size_t s_decrypt_calls = 0u;
static size_t s_find_init_calls = 0u;
static size_t s_find_calls = 0u;
static size_t s_find_final_calls = 0u;
static size_t s_open_handles = 0u;
static CK_SESSION_HANDLE s_next_handle = 0;

static StubObject s_objects[STUB_MAX_OBJECTS];
static CK_OBJECT_HANDLE s_next_object = CK_INVALID_OBJECT_HANDLE;

static unsigned char s_sign_bytes[STUB_MAX_OUTPUT];
static size_t s_sign_len = 0u;
static unsigned char s_decrypt_bytes[STUB_MAX_OUTPUT];
static size_t s_decrypt_len = 0u;
static unsigned char s_public_bytes[STUB_MAX_OUTPUT];
static size_t s_public_len = 0u;

static unsigned char s_find_label[CKA_STUB_LABEL_MAX];
static size_t s_find_label_len = 0u;
static CK_OBJECT_CLASS s_find_class = 0UL;

static char s_log[STUB_LOG_CAP];
static char s_setattr_log[STUB_SETATTR_LOG_CAP];
static char s_sign_input_log[STUB_SIGN_INPUT_LOG_CAP];
static size_t s_sign_input_count = 0u;

/* 按调用点注入：fn 的第 nth 次调用返回 rv */
typedef struct StubRvAt
{
    const char* fn;
    int nth;
    CK_RV rv;
} StubRvAt;
static StubRvAt s_rv_at[STUB_RV_AT_COUNT];

/* 模拟 SignInit 的会话-私钥绑定 */
typedef struct StubSignBinding
{
    int used;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE key;
} StubSignBinding;
static StubSignBinding s_bindings[STUB_MAX_BINDINGS];
static size_t s_sign_reject_count = 0u;

/* 仅测试用：固定 RSA 测试私钥只存在于 stub 内，模拟 HSM 内私钥；公钥可公开读回。 */
static EVP_PKEY* s_test_privkey = NULL;
static EVP_PKEY* s_test_pubkey = NULL;
static int s_test_key_atexit = 0;
static int s_real_sign = 0;
static int s_sign_output_explicit = 0;

/* 调用方须持有 s_lock */
static CK_RV stub_effective_rv(const char* fn, int call_no, CK_RV global_rv)
{
    for (size_t i = 0u; i < STUB_RV_AT_COUNT; ++i)
    {
        if (s_rv_at[i].fn != NULL && s_rv_at[i].nth == call_no && strcmp(s_rv_at[i].fn, fn) == 0)
        {
            return s_rv_at[i].rv;
        }
    }
    return global_rv;
}

/* 调用方须持有 s_lock */
static StubSignBinding* stub_find_binding(CK_SESSION_HANDLE session)
{
    for (size_t i = 0u; i < STUB_MAX_BINDINGS; ++i)
    {
        if (s_bindings[i].used && s_bindings[i].session == session)
        {
            return &s_bindings[i];
        }
    }
    return NULL;
}

/* 调用方须持有 s_lock */
static void stub_log_setattr(CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE type, CK_BBOOL value)
{
    char buf[96];
    size_t used = strlen(s_setattr_log);
    (void)snprintf(buf, sizeof(buf), "h=%lu,t=%lu,v=%u", object, type, (unsigned int)value);
    size_t len = strlen(buf);
    if (used + len + 2u < sizeof(s_setattr_log))
    {
        if (used > 0u)
        {
            s_setattr_log[used++] = ';';
        }
        memcpy(s_setattr_log + used, buf, len);
        s_setattr_log[used + len] = '\0';
    }
}

/* 调用方须持有 s_lock */
static void stub_log_call(const char* name)
{
    size_t used = strlen(s_log);
    size_t len = strlen(name);
    if (used + len + 2u < sizeof(s_log))
    {
        if (used > 0u)
        {
            s_log[used++] = ',';
        }
        memcpy(s_log + used, name, len);
        s_log[used + len] = '\0';
    }
}

/* 调用方须持有 s_lock：只记会话/长度，不记录待签原文与签名位串 */
static void stub_log_sign_input(CK_SESSION_HANDLE session, CK_ULONG in_len, CK_ULONG out_len)
{
    char buf[96];
    size_t used = strlen(s_sign_input_log);
    (void)snprintf(buf, sizeof(buf), "sess=%lu,in=%lu,out=%lu", session, in_len, out_len);
    size_t len = strlen(buf);
    if (used + len + 2u < sizeof(s_sign_input_log))
    {
        if (used > 0u)
        {
            s_sign_input_log[used++] = ';';
        }
        memcpy(s_sign_input_log + used, buf, len);
        s_sign_input_log[used + len] = '\0';
    }
    ++s_sign_input_count;
}

/* 调用方须持有 s_lock */
static StubObject* stub_find_object(CK_OBJECT_HANDLE handle)
{
    for (size_t i = 0u; i < STUB_MAX_OBJECTS; ++i)
    {
        if (s_objects[i].used && s_objects[i].handle == handle)
        {
            return &s_objects[i];
        }
    }
    return NULL;
}

/* 调用方须持有 s_lock */
static const CK_ATTRIBUTE* stub_find_attr(const CK_ATTRIBUTE* tmpl, CK_ULONG count, CK_ATTRIBUTE_TYPE type)
{
    if (tmpl == NULL)
    {
        return NULL;
    }
    for (CK_ULONG i = 0u; i < count; ++i)
    {
        if (tmpl[i].type == type)
        {
            return &tmpl[i];
        }
    }
    return NULL;
}

/* 调用方须持有 s_lock：分配一个对象槽位 */
static StubObject* stub_alloc_object(CK_OBJECT_CLASS object_class, CK_KEY_TYPE key_type, const CK_ATTRIBUTE* label,
                                     const CK_ATTRIBUTE* sensitive, const CK_ATTRIBUTE* extractable)
{
    StubObject* obj = NULL;
    for (size_t i = 0u; i < STUB_MAX_OBJECTS; ++i)
    {
        if (!s_objects[i].used)
        {
            obj = &s_objects[i];
            break;
        }
    }
    if (obj == NULL)
    {
        return NULL;
    }
    memset(obj, 0, sizeof(*obj));
    obj->used = 1;
    obj->handle = ++s_next_object;
    obj->object_class = object_class;
    obj->key_type = key_type;
    obj->sensitive = CK_TRUE;
    obj->extractable = CK_FALSE;
    obj->disabled = CK_FALSE;
    if (label != NULL && label->pValue != NULL)
    {
        size_t len = label->ulValueLen;
        if (len >= sizeof(obj->label))
        {
            len = sizeof(obj->label) - 1u;
        }
        memcpy(obj->label, label->pValue, len);
        obj->label[len] = '\0';
        obj->label_len = len;
    }
    if (sensitive != NULL && sensitive->pValue != NULL)
    {
        obj->sensitive = *(const CK_BBOOL*)sensitive->pValue;
    }
    if (extractable != NULL && extractable->pValue != NULL)
    {
        obj->extractable = *(const CK_BBOOL*)extractable->pValue;
    }
    return obj;
}

/* 调用方须持有 s_lock：把一个值写入属性缓冲，返回所需长度 */
static CK_ULONG stub_write_attr(CK_VOID_PTR p_value, CK_ULONG value_len, const void* src, size_t src_len)
{
    if (p_value == NULL)
    {
        return (CK_ULONG)src_len;
    }
    size_t copied = src_len;
    if (copied > (size_t)value_len)
    {
        copied = (size_t)value_len;
    }
    if (copied > 0u)
    {
        memcpy(p_value, src, copied);
    }
    return (CK_ULONG)src_len;
}

static void stub_delay(long delay_ms)
{
    struct timespec ts;
    if (delay_ms <= 0)
    {
        return;
    }
    ts.tv_sec = delay_ms / 1000L;
    ts.tv_nsec = (delay_ms % 1000L) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

/* 仅测试用：进程退出时释放固定测试密钥，避免 ASan/UBSan 报告泄漏。 */
static void stub_free_test_key(void)
{
    EVP_PKEY_free(s_test_privkey);
    EVP_PKEY_free(s_test_pubkey);
    s_test_privkey = NULL;
    s_test_pubkey = NULL;
}

/* 调用方须持有 s_lock；生成一次固定测试密钥并导出仅含公钥的副本。 */
static EVP_PKEY* stub_ensure_test_key(void)
{
    if (s_test_privkey != NULL)
    {
        return s_test_privkey;
    }
    s_test_privkey = EVP_RSA_gen(2048); /* 仅测试用固定测试密钥，不硬编码私钥字节 */
    if (s_test_privkey == NULL)
    {
        return NULL;
    }
    unsigned char* der = NULL;
    int len = i2d_PUBKEY(s_test_privkey, &der);
    if (len > 0 && der != NULL)
    {
        const unsigned char* cursor = der;
        s_test_pubkey = d2i_PUBKEY(NULL, &cursor, (long)len);
    }
    OPENSSL_free(der);
    if (s_test_pubkey == NULL)
    {
        EVP_PKEY_free(s_test_privkey);
        s_test_privkey = NULL;
        return NULL;
    }
    if (s_test_key_atexit == 0)
    {
        (void)atexit(stub_free_test_key);
        s_test_key_atexit = 1;
    }
    return s_test_privkey;
}

int kms_stub_get_attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, CK_ATTRIBUTE_TYPE type)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    StubObject* obj = stub_find_object(handle);
    int value = -1;
    if (obj != NULL && (type == CKA_SENSITIVE || type == CKA_EXTRACTABLE))
    {
        value = (type == CKA_SENSITIVE ? obj->sensitive : obj->extractable) == CK_TRUE ? 1 : 0;
    }
    pthread_mutex_unlock(&s_lock);
    return value;
}

EVP_PKEY* kms_stub_get_test_pubkey(void)
{
    pthread_mutex_lock(&s_lock);
    (void)stub_ensure_test_key();
    EVP_PKEY* key = s_test_pubkey;
    pthread_mutex_unlock(&s_lock);
    return key;
}

void kms_stub_enable_real_sign(int enable)
{
    pthread_mutex_lock(&s_lock);
    s_real_sign = enable != 0;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_reset(void)
{
    pthread_mutex_lock(&s_lock);
    s_init_rv = CKR_OK;
    s_login_rv = CKR_OK;
    s_open_rv = CKR_OK;
    s_close_rv = CKR_OK;
    s_finalize_rv = CKR_OK;
    s_generate_rv = CKR_OK;
    s_getattr_rv = CKR_OK;
    s_setattr_rv = CKR_OK;
    s_destroy_rv = CKR_OK;
    s_sign_rv = CKR_OK;
    s_decrypt_rv = CKR_OK;
    s_find_init_rv = CKR_OK;
    s_find_rv = CKR_OK;
    s_find_final_rv = CKR_OK;
    for (size_t i = 0u; i < STUB_ATTR_RV_COUNT; ++i)
    {
        s_attr_rv[i] = CKR_OK;
    }
    s_attr_rv[CKA_VALUE] = CKR_ATTRIBUTE_SENSITIVE;
    s_attr_rv[CKA_PRIVATE_EXPONENT] = CKR_ATTRIBUTE_SENSITIVE;
    s_open_delay_ms = 0;
    s_forced_key_type = 0UL;
    s_find_result = CK_INVALID_OBJECT_HANDLE;
    s_init_calls = 0u;
    s_login_calls = 0u;
    s_open_calls = 0u;
    s_close_calls = 0u;
    s_finalize_calls = 0u;
    s_generate_calls = 0u;
    s_getattr_calls = 0u;
    s_setattr_calls = 0u;
    s_destroy_calls = 0u;
    s_sign_calls = 0u;
    s_decrypt_calls = 0u;
    s_find_init_calls = 0u;
    s_find_calls = 0u;
    s_find_final_calls = 0u;
    s_open_handles = 0u;
    s_next_handle = 0;
    memset(s_objects, 0, sizeof(s_objects));
    s_next_object = CK_INVALID_OBJECT_HANDLE;
    memset(s_sign_bytes, 0x11, sizeof(s_sign_bytes));
    s_sign_len = 64u;
    memset(s_decrypt_bytes, 0x22, sizeof(s_decrypt_bytes));
    s_decrypt_len = 32u;
    memset(s_public_bytes, 0x5a, sizeof(s_public_bytes));
    s_public_len = 48u;
    memset(s_find_label, 0, sizeof(s_find_label));
    s_find_label_len = 0u;
    s_find_class = 0UL;
    s_log[0] = '\0';
    s_setattr_log[0] = '\0';
    s_sign_input_log[0] = '\0';
    s_sign_input_count = 0u;
    memset(s_rv_at, 0, sizeof(s_rv_at));
    memset(s_bindings, 0, sizeof(s_bindings));
    s_sign_reject_count = 0u;
    stub_free_test_key();
    s_real_sign = 0;
    s_sign_output_explicit = 0;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_inject(CK_RV initialize_rv, CK_RV login_rv, CK_RV open_rv, CK_RV close_rv, CK_RV finalize_rv)
{
    pthread_mutex_lock(&s_lock);
    s_init_rv = initialize_rv;
    s_login_rv = login_rv;
    s_open_rv = open_rv;
    s_close_rv = close_rv;
    s_finalize_rv = finalize_rv;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_rv_at(const char* fn_name, int nth, CK_RV rv)
{
    if (fn_name == NULL)
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    if (nth <= 0)
    {
        for (size_t i = 0u; i < STUB_RV_AT_COUNT; ++i)
        {
            if (s_rv_at[i].fn != NULL && strcmp(s_rv_at[i].fn, fn_name) == 0)
            {
                memset(&s_rv_at[i], 0, sizeof(s_rv_at[i]));
            }
        }
    }
    else
    {
        size_t slot = STUB_RV_AT_COUNT;
        for (size_t i = 0u; i < STUB_RV_AT_COUNT; ++i)
        {
            if (s_rv_at[i].fn != NULL && strcmp(s_rv_at[i].fn, fn_name) == 0)
            {
                slot = i;
                break;
            }
            if (s_rv_at[i].fn == NULL && slot == STUB_RV_AT_COUNT)
            {
                slot = i;
            }
        }
        if (slot < STUB_RV_AT_COUNT)
        {
            s_rv_at[slot].fn = fn_name;
            s_rv_at[slot].nth = nth;
            s_rv_at[slot].rv = rv;
        }
    }
    pthread_mutex_unlock(&s_lock);
}

int kms_stub_object_disabled(CK_OBJECT_HANDLE handle)
{
    pthread_mutex_lock(&s_lock);
    StubObject* obj = stub_find_object(handle);
    int disabled = obj == NULL ? -1 : (obj->disabled == CK_TRUE ? 1 : 0);
    pthread_mutex_unlock(&s_lock);
    return disabled;
}

/* 调用方须持有 s_lock */
static void stub_bind_locked(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle)
{
    StubSignBinding* binding = stub_find_binding(session);
    if (binding == NULL)
    {
        for (size_t i = 0u; i < STUB_MAX_BINDINGS; ++i)
        {
            if (!s_bindings[i].used)
            {
                binding = &s_bindings[i];
                break;
            }
        }
    }
    if (binding != NULL)
    {
        binding->used = 1;
        binding->session = session;
        binding->key = handle;
    }
}

void kms_stub_bind_sign_key(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle)
{
    pthread_mutex_lock(&s_lock);
    stub_bind_locked(session, handle);
    pthread_mutex_unlock(&s_lock);
}

size_t kms_stub_sign_reject_count(void)
{
    pthread_mutex_lock(&s_lock);
    size_t count = s_sign_reject_count;
    pthread_mutex_unlock(&s_lock);
    return count;
}

size_t kms_stub_sign_input_count(void)
{
    pthread_mutex_lock(&s_lock);
    size_t count = s_sign_input_count;
    pthread_mutex_unlock(&s_lock);
    return count;
}

size_t kms_stub_sign_input_log(char* out, size_t cap)
{
    pthread_mutex_lock(&s_lock);
    size_t len = strlen(s_sign_input_log);
    if (cap > 0u)
    {
        size_t copied = len < cap - 1u ? len : cap - 1u;
        memcpy(out, s_sign_input_log, copied);
        out[copied] = '\0';
    }
    pthread_mutex_unlock(&s_lock);
    return len;
}

size_t kms_stub_setattr_log(char* out, size_t cap)
{
    pthread_mutex_lock(&s_lock);
    size_t len = strlen(s_setattr_log);
    if (cap > 0u)
    {
        size_t copied = len < cap - 1u ? len : cap - 1u;
        memcpy(out, s_setattr_log, copied);
        out[copied] = '\0';
    }
    pthread_mutex_unlock(&s_lock);
    return len;
}

void kms_stub_set_open_delay_ms(long delay_ms)
{
    pthread_mutex_lock(&s_lock);
    s_open_delay_ms = delay_ms;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_rv(const char* fn_name, CK_RV rv)
{
    if (fn_name == NULL)
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    if (strcmp(fn_name, "C_GenerateKeyPair") == 0)
    {
        s_generate_rv = rv;
    }
    else if (strcmp(fn_name, "C_GetAttributeValue") == 0)
    {
        s_getattr_rv = rv;
    }
    else if (strcmp(fn_name, "C_SetAttributeValue") == 0)
    {
        s_setattr_rv = rv;
    }
    else if (strcmp(fn_name, "C_DestroyObject") == 0)
    {
        s_destroy_rv = rv;
    }
    else if (strcmp(fn_name, "C_Sign") == 0)
    {
        s_sign_rv = rv;
    }
    else if (strcmp(fn_name, "C_Decrypt") == 0)
    {
        s_decrypt_rv = rv;
    }
    else if (strcmp(fn_name, "C_FindObjectsInit") == 0)
    {
        s_find_init_rv = rv;
    }
    else if (strcmp(fn_name, "C_FindObjects") == 0)
    {
        s_find_rv = rv;
    }
    else if (strcmp(fn_name, "C_FindObjectsFinal") == 0)
    {
        s_find_final_rv = rv;
    }
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_attr_rv(CK_ATTRIBUTE_TYPE type, CK_RV rv)
{
    if (type >= STUB_ATTR_RV_COUNT)
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    s_attr_rv[type] = rv;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_sign_output(const unsigned char* bytes, size_t len)
{
    if (bytes == NULL || len > sizeof(s_sign_bytes))
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    memcpy(s_sign_bytes, bytes, len);
    s_sign_len = len;
    s_sign_output_explicit = 1;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_decrypt_output(const unsigned char* bytes, size_t len)
{
    if (bytes == NULL || len > sizeof(s_decrypt_bytes))
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    memcpy(s_decrypt_bytes, bytes, len);
    s_decrypt_len = len;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_public_bytes(const unsigned char* bytes, size_t len)
{
    if (bytes == NULL || len > sizeof(s_public_bytes))
    {
        return;
    }
    pthread_mutex_lock(&s_lock);
    memcpy(s_public_bytes, bytes, len);
    s_public_len = len;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_inject_generate_key_type(CK_KEY_TYPE key_type)
{
    pthread_mutex_lock(&s_lock);
    s_forced_key_type = key_type;
    pthread_mutex_unlock(&s_lock);
}

void kms_stub_set_find_result(CK_OBJECT_HANDLE handle)
{
    pthread_mutex_lock(&s_lock);
    s_find_result = handle;
    pthread_mutex_unlock(&s_lock);
}

CK_RV C_Initialize(CK_VOID_PTR p_init_args)
{
    (void)p_init_args;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_Initialize");
    s_init_calls++;
    CK_RV rv = s_init_rv;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_Finalize(CK_VOID_PTR p_reserved)
{
    (void)p_reserved;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_Finalize");
    s_finalize_calls++;
    CK_RV rv = s_finalize_rv;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount)
{
    (void)tokenPresent;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_GetSlotList");
    pthread_mutex_unlock(&s_lock);
    if (pulCount == NULL)
    {
        return CKR_GENERAL_ERROR;
    }
    if (pSlotList == NULL)
    {
        *pulCount = 1u;
        return CKR_OK;
    }
    if (*pulCount < 1u)
    {
        *pulCount = 1u;
        return CKR_BUFFER_TOO_SMALL;
    }
    pSlotList[0] = 0u;
    *pulCount = 1u;
    return CKR_OK;
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
    (void)slotID;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_GetTokenInfo");
    pthread_mutex_unlock(&s_lock);
    if (pInfo == NULL)
    {
        return CKR_GENERAL_ERROR;
    }
    memset(pInfo, 0, sizeof(*pInfo));
    /* 默认 label 为空；测试可按需扩展。 */
    return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slot_id, CK_FLAGS flags, CK_VOID_PTR p_application, void* notify,
                    CK_SESSION_HANDLE* out_session)
{
    (void)slot_id;
    (void)flags;
    (void)p_application;
    (void)notify;

    pthread_mutex_lock(&s_lock);
    long delay = s_open_delay_ms;
    pthread_mutex_unlock(&s_lock);
    stub_delay(delay);

    pthread_mutex_lock(&s_lock);
    stub_log_call("C_OpenSession");
    s_open_calls++;
    CK_RV rv = s_open_rv;
    if (rv == CKR_OK && out_session != NULL)
    {
        *out_session = ++s_next_handle;
        s_open_handles++;
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE session)
{
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_CloseSession");
    s_close_calls++;
    if (session != CK_INVALID_HANDLE && s_open_handles > 0u)
    {
        s_open_handles--;
    }
    CK_RV rv = s_close_rv;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_Login(CK_SESSION_HANDLE session, CK_USER_TYPE user_type, CK_BYTE_PTR pin, CK_ULONG pin_len)
{
    (void)session;
    (void)user_type;
    (void)pin;
    (void)pin_len;

    pthread_mutex_lock(&s_lock);
    stub_log_call("C_Login");
    s_login_calls++;
    CK_RV rv = s_login_rv;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE session, CK_MECHANISM_PTR p_mechanism, CK_ATTRIBUTE_PTR p_public_template,
                        CK_ULONG public_count, CK_ATTRIBUTE_PTR p_private_template, CK_ULONG private_count,
                        CK_OBJECT_HANDLE_PTR p_public_key, CK_OBJECT_HANDLE_PTR p_private_key)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_GenerateKeyPair");
    s_generate_calls++;
    CK_RV rv = stub_effective_rv("C_GenerateKeyPair", (int)s_generate_calls, s_generate_rv);
    if (rv != CKR_OK || p_public_key == NULL || p_private_key == NULL || p_mechanism == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return rv == CKR_OK ? CKR_GENERAL_ERROR : rv;
    }

    CK_KEY_TYPE key_type = CKK_RSA;
    if (p_mechanism->mechanism == CKM_ECDSA)
    {
        key_type = CKK_EC;
    }
    if (s_forced_key_type != 0UL)
    {
        key_type = s_forced_key_type;
    }

    const CK_ATTRIBUTE* label = stub_find_attr(p_public_template, public_count, CKA_LABEL);
    const CK_ATTRIBUTE* sensitive = stub_find_attr(p_private_template, private_count, CKA_SENSITIVE);
    const CK_ATTRIBUTE* extractable = stub_find_attr(p_private_template, private_count, CKA_EXTRACTABLE);
    StubObject* public_obj = stub_alloc_object(CKO_PUBLIC_KEY, key_type, label, NULL, NULL);
    StubObject* private_obj = stub_alloc_object(CKO_PRIVATE_KEY, key_type, label, sensitive, extractable);
    if (public_obj == NULL || private_obj == NULL)
    {
        rv = CKR_GENERAL_ERROR;
    }
    else
    {
        *p_public_key = public_obj->handle;
        *p_private_key = private_obj->handle;
        /* 模拟 HSM 会话在生成后绑定新私钥（等价 C_SignInit） */
        stub_bind_locked(session, private_obj->handle);
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_GetAttributeValue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR p_template,
                          CK_ULONG count)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_GetAttributeValue");
    s_getattr_calls++;
    CK_RV rv = stub_effective_rv("C_GetAttributeValue", (int)s_getattr_calls, s_getattr_rv);
    if (rv != CKR_OK || p_template == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return rv == CKR_OK ? CKR_GENERAL_ERROR : rv;
    }
    StubObject* obj = stub_find_object(object);
    if (obj == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return CKR_OBJECT_HANDLE_INVALID;
    }
    for (CK_ULONG i = 0u; i < count; ++i)
    {
        CK_ATTRIBUTE* attr = &p_template[i];
        if (attr->type < STUB_ATTR_RV_COUNT && s_attr_rv[attr->type] != CKR_OK)
        {
            /* 公钥的 CKA_VALUE 是公开材料，不受敏感属性拒绝注入影响 */
            if (attr->type == CKA_VALUE && obj->object_class == CKO_PUBLIC_KEY)
            {
                attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, s_public_bytes, s_public_len);
                continue;
            }
            rv = s_attr_rv[attr->type];
            break;
        }
        switch (attr->type)
        {
        case CKA_CLASS:
            attr->ulValueLen =
                stub_write_attr(attr->pValue, attr->ulValueLen, &obj->object_class, sizeof(obj->object_class));
            break;
        case CKA_KEY_TYPE:
            attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, &obj->key_type, sizeof(obj->key_type));
            break;
        case CKA_LABEL:
            attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, obj->label, obj->label_len);
            break;
        case CKA_SENSITIVE:
            attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, &obj->sensitive, sizeof(obj->sensitive));
            break;
        case CKA_EXTRACTABLE:
            attr->ulValueLen =
                stub_write_attr(attr->pValue, attr->ulValueLen, &obj->extractable, sizeof(obj->extractable));
            break;
        case CKA_DISABLED:
            attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, &obj->disabled, sizeof(obj->disabled));
            break;
        case CKA_VALUE:
            if (obj->object_class == CKO_PUBLIC_KEY)
            {
                attr->ulValueLen = stub_write_attr(attr->pValue, attr->ulValueLen, s_public_bytes, s_public_len);
            }
            else
            {
                rv = CKR_ATTRIBUTE_SENSITIVE;
            }
            break;
        case CKA_PRIVATE_EXPONENT:
            rv = CKR_ATTRIBUTE_SENSITIVE;
            break;
        default:
            rv = CKR_ATTRIBUTE_TYPE_INVALID;
            break;
        }
        if (rv != CKR_OK)
        {
            break;
        }
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_SetAttributeValue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR p_template,
                          CK_ULONG count)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_SetAttributeValue");
    s_setattr_calls++;
    CK_RV rv = stub_effective_rv("C_SetAttributeValue", (int)s_setattr_calls, s_setattr_rv);
    if (rv != CKR_OK || p_template == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return rv == CKR_OK ? CKR_GENERAL_ERROR : rv;
    }
    StubObject* obj = stub_find_object(object);
    if (obj == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return CKR_OBJECT_HANDLE_INVALID;
    }
    for (CK_ULONG i = 0u; i < count; ++i)
    {
        if (p_template[i].type != CKA_DISABLED || p_template[i].pValue == NULL)
        {
            rv = CKR_ATTRIBUTE_TYPE_INVALID;
            break;
        }
        obj->disabled = *(const CK_BBOOL*)p_template[i].pValue;
        stub_log_setattr(object, p_template[i].type, obj->disabled);
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_DestroyObject(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_DestroyObject");
    s_destroy_calls++;
    CK_RV rv = stub_effective_rv("C_DestroyObject", (int)s_destroy_calls, s_destroy_rv);
    if (rv != CKR_OK)
    {
        pthread_mutex_unlock(&s_lock);
        return rv;
    }
    for (size_t i = 0u; i < STUB_MAX_OBJECTS; ++i)
    {
        if (s_objects[i].used && s_objects[i].handle == object)
        {
            memset(&s_objects[i], 0, sizeof(s_objects[i]));
            pthread_mutex_unlock(&s_lock);
            return CKR_OK;
        }
    }
    pthread_mutex_unlock(&s_lock);
    return CKR_OBJECT_HANDLE_INVALID;
}

CK_RV C_SignInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    (void)pMechanism;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_SignInit");
    /* 仅对真实存在的私钥对象建立绑定；测试用的伪句柄不绑定 */
    StubObject* obj = stub_find_object(hKey);
    if (obj != NULL && obj->object_class == CKO_PRIVATE_KEY)
    {
        stub_bind_locked(session, hKey);
    }
    pthread_mutex_unlock(&s_lock);
    return CKR_OK;
}

CK_RV C_Sign(CK_SESSION_HANDLE session, CK_BYTE_PTR p_data, CK_ULONG data_len, CK_BYTE_PTR p_signature,
             CK_ULONG_PTR p_signature_len)
{
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_Sign");
    s_sign_calls++;
    CK_RV rv = stub_effective_rv("C_Sign", (int)s_sign_calls, s_sign_rv);
    /* 模拟 SignInit 绑定：绑定句柄被禁用或已销毁时拒绝签名 */
    StubSignBinding* binding = stub_find_binding(session);
    if (rv == CKR_OK && binding != NULL)
    {
        StubObject* key_obj = stub_find_object(binding->key);
        if (key_obj == NULL || key_obj->object_class != CKO_PRIVATE_KEY || key_obj->disabled == CK_TRUE)
        {
            rv = CKR_KEY_HANDLE_INVALID;
            s_sign_reject_count++;
            stub_log_call("C_Sign(rejected)");
        }
    }
    if (rv == CKR_OK && s_real_sign && s_sign_output_explicit == 0)
    {
        /* 仅测试用：stub 内固定测试私钥对 DigestInfo 做真实 RSA 签名，使验签可测 */
        EVP_PKEY* key = stub_ensure_test_key();
        if (key == NULL || p_signature_len == NULL)
        {
            rv = CKR_GENERAL_ERROR;
        }
        else
        {
            CK_ULONG need = (CK_ULONG)EVP_PKEY_get_size(key);
            if (p_signature == NULL)
            {
                *p_signature_len = need;
            }
            else if (*p_signature_len < need)
            {
                rv = CKR_BUFFER_TOO_SMALL;
                *p_signature_len = need;
            }
            else
            {
                EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, NULL);
                size_t sig_len = (size_t)*p_signature_len;
                if (ctx == NULL || EVP_PKEY_sign_init(ctx) <= 0 ||
                    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0 ||
                    EVP_PKEY_sign(ctx, p_signature, &sig_len, p_data, (size_t)data_len) <= 0)
                {
                    rv = CKR_GENERAL_ERROR;
                }
                else
                {
                    *p_signature_len = (CK_ULONG)sig_len;
                }
                EVP_PKEY_CTX_free(ctx);
            }
        }
    }
    else if (rv == CKR_OK && p_signature_len != NULL)
    {
        CK_ULONG need = (CK_ULONG)s_sign_len;
        if (p_signature == NULL)
        {
            *p_signature_len = need;
        }
        else if (*p_signature_len < need)
        {
            rv = CKR_BUFFER_TOO_SMALL;
            *p_signature_len = need;
        }
        else
        {
            memcpy(p_signature, s_sign_bytes, s_sign_len);
            *p_signature_len = (CK_ULONG)s_sign_len;
        }
    }
    if (rv == CKR_OK && p_signature != NULL && p_signature_len != NULL)
    {
        stub_log_sign_input(session, data_len, *p_signature_len);
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_DecryptInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    (void)session;
    (void)pMechanism;
    (void)hKey;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_DecryptInit");
    pthread_mutex_unlock(&s_lock);
    return CKR_OK;
}

CK_RV C_Decrypt(CK_SESSION_HANDLE session, CK_BYTE_PTR p_encrypted, CK_ULONG encrypted_len, CK_BYTE_PTR p_data,
                CK_ULONG_PTR p_data_len)
{
    (void)session;
    (void)p_encrypted;
    (void)encrypted_len;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_Decrypt");
    s_decrypt_calls++;
    CK_RV rv = s_decrypt_rv;
    if (rv == CKR_OK && p_data_len != NULL)
    {
        CK_ULONG need = (CK_ULONG)s_decrypt_len;
        if (p_data == NULL)
        {
            *p_data_len = need;
        }
        else if (*p_data_len < need)
        {
            rv = CKR_BUFFER_TOO_SMALL;
            *p_data_len = need;
        }
        else
        {
            memcpy(p_data, s_decrypt_bytes, s_decrypt_len);
            *p_data_len = (CK_ULONG)s_decrypt_len;
        }
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR p_template, CK_ULONG count)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_FindObjectsInit");
    s_find_init_calls++;
    CK_RV rv = s_find_init_rv;
    memset(s_find_label, 0, sizeof(s_find_label));
    s_find_label_len = 0u;
    s_find_class = 0UL;
    if (rv == CKR_OK && p_template != NULL)
    {
        const CK_ATTRIBUTE* label = stub_find_attr(p_template, count, CKA_LABEL);
        const CK_ATTRIBUTE* object_class = stub_find_attr(p_template, count, CKA_CLASS);
        if (label != NULL && label->pValue != NULL)
        {
            size_t len = label->ulValueLen;
            if (len >= sizeof(s_find_label))
            {
                len = sizeof(s_find_label) - 1u;
            }
            memcpy(s_find_label, label->pValue, len);
            s_find_label[len] = '\0';
            s_find_label_len = len;
        }
        if (object_class != NULL && object_class->pValue != NULL)
        {
            s_find_class = *(const CK_OBJECT_CLASS*)object_class->pValue;
        }
    }
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_FindObjects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR p_object, CK_ULONG max_count, CK_ULONG_PTR p_count)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_FindObjects");
    s_find_calls++;
    CK_RV rv = s_find_rv;
    if (rv != CKR_OK || p_object == NULL || p_count == NULL)
    {
        pthread_mutex_unlock(&s_lock);
        return rv == CKR_OK ? CKR_GENERAL_ERROR : rv;
    }
    CK_ULONG found = 0u;
    if (s_find_result != CK_INVALID_OBJECT_HANDLE && max_count > 0u)
    {
        StubObject* forced = stub_find_object(s_find_result);
        if (forced != NULL && !forced->disabled)
        {
            p_object[found++] = s_find_result;
        }
    }
    else
    {
        for (size_t i = 0u; i < STUB_MAX_OBJECTS && found < max_count; ++i)
        {
            StubObject* obj = &s_objects[i];
            if (!obj->used || obj->disabled)
            {
                continue;
            }
            if (s_find_label_len > 0u &&
                (obj->label_len != s_find_label_len || memcmp(obj->label, s_find_label, s_find_label_len) != 0))
            {
                continue;
            }
            if (s_find_class != 0UL && obj->object_class != s_find_class)
            {
                continue;
            }
            p_object[found++] = obj->handle;
        }
    }
    *p_count = found;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE session)
{
    (void)session;
    pthread_mutex_lock(&s_lock);
    stub_log_call("C_FindObjectsFinal");
    s_find_final_calls++;
    CK_RV rv = s_find_final_rv;
    memset(s_find_label, 0, sizeof(s_find_label));
    s_find_label_len = 0u;
    s_find_class = 0UL;
    pthread_mutex_unlock(&s_lock);
    return rv;
}

int kms_stub_call_count(const char* fn_name)
{
    pthread_mutex_lock(&s_lock);
    int count = 0;
    if (strcmp(fn_name, "C_Initialize") == 0)
    {
        count = (int)s_init_calls;
    }
    else if (strcmp(fn_name, "C_Finalize") == 0)
    {
        count = (int)s_finalize_calls;
    }
    else if (strcmp(fn_name, "C_OpenSession") == 0)
    {
        count = (int)s_open_calls;
    }
    else if (strcmp(fn_name, "C_CloseSession") == 0)
    {
        count = (int)s_close_calls;
    }
    else if (strcmp(fn_name, "C_Login") == 0)
    {
        count = (int)s_login_calls;
    }
    else if (strcmp(fn_name, "C_GenerateKeyPair") == 0)
    {
        count = (int)s_generate_calls;
    }
    else if (strcmp(fn_name, "C_GetAttributeValue") == 0)
    {
        count = (int)s_getattr_calls;
    }
    else if (strcmp(fn_name, "C_SetAttributeValue") == 0)
    {
        count = (int)s_setattr_calls;
    }
    else if (strcmp(fn_name, "C_DestroyObject") == 0)
    {
        count = (int)s_destroy_calls;
    }
    else if (strcmp(fn_name, "C_Sign") == 0)
    {
        count = (int)s_sign_calls;
    }
    else if (strcmp(fn_name, "C_Decrypt") == 0)
    {
        count = (int)s_decrypt_calls;
    }
    else if (strcmp(fn_name, "C_FindObjectsInit") == 0)
    {
        count = (int)s_find_init_calls;
    }
    else if (strcmp(fn_name, "C_FindObjects") == 0)
    {
        count = (int)s_find_calls;
    }
    else if (strcmp(fn_name, "C_FindObjectsFinal") == 0)
    {
        count = (int)s_find_final_calls;
    }
    pthread_mutex_unlock(&s_lock);
    return count;
}

size_t kms_stub_call_log(char* out, size_t cap)
{
    pthread_mutex_lock(&s_lock);
    size_t len = strlen(s_log);
    if (cap > 0u)
    {
        size_t copied = len < cap - 1u ? len : cap - 1u;
        memcpy(out, s_log, copied);
        out[copied] = '\0';
    }
    pthread_mutex_unlock(&s_lock);
    return len;
}

size_t kms_stub_open_handle_count(void)
{
    pthread_mutex_lock(&s_lock);
    size_t count = s_open_handles;
    pthread_mutex_unlock(&s_lock);
    return count;
}

size_t kms_stub_object_handle_count(void)
{
    pthread_mutex_lock(&s_lock);
    size_t count = (size_t)s_next_object;
    pthread_mutex_unlock(&s_lock);
    return count;
}

size_t kms_stub_live_object_count(void)
{
    pthread_mutex_lock(&s_lock);
    size_t count = 0u;
    for (size_t i = 0u; i < STUB_MAX_OBJECTS; ++i)
    {
        if (s_objects[i].used)
        {
            ++count;
        }
    }
    pthread_mutex_unlock(&s_lock);
    return count;
}
