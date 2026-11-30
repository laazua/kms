/*
 * src/mem_guard.c — 密钥相关临时材料的内存锁定与零化实现（K2-07）
 *
 * 先校验指针与长度，再 mlock 锁定；用后显式零化并 munlock。零化复用 S2.1
 * 的 kms_pkcs11_zeroize（volatile 逐字节写），不重复造实现。
 */
#include "mem_guard.h"

#include "pkcs11_adapter.h"

#include <string.h>
#include <sys/mman.h>

static int s_inject_lock_failure = 0;

void kms_mem_inject_lock_failure(int inject)
{
    s_inject_lock_failure = inject != 0;
}

void kms_mem_zeroize(void* buf, size_t len)
{
    kms_pkcs11_zeroize(buf, len);
}

int kms_mem_lock(void* buf, size_t len)
{
    if (buf == NULL || len == 0u)
    {
        return KMS_MEM_ERR_INVALID;
    }
    if (s_inject_lock_failure)
    {
        return KMS_MEM_ERR_LOCK;
    }
    if (mlock(buf, len) != 0)
    {
        return KMS_MEM_ERR_LOCK;
    }
    return KMS_MEM_OK;
}

int kms_mem_unlock_zero(void* buf, size_t len)
{
    if (buf == NULL || len == 0u)
    {
        return KMS_MEM_ERR_INVALID;
    }
    kms_mem_zeroize(buf, len);
    if (munlock(buf, len) != 0)
    {
        return KMS_MEM_ERR_LOCK;
    }
    return KMS_MEM_OK;
}

int kms_mem_copy_locked(void* dst, size_t dst_cap, const void* src, size_t src_len)
{
    if (dst == NULL || src == NULL || dst_cap == 0u)
    {
        return KMS_MEM_ERR_INVALID;
    }
    if (src_len > dst_cap)
    {
        return KMS_MEM_ERR_RANGE;
    }
    if (src_len == 0u)
    {
        return KMS_MEM_OK;
    }
    if (kms_mem_lock(dst, src_len) != KMS_MEM_OK)
    {
        return KMS_MEM_ERR_LOCK;
    }
    memcpy(dst, src, src_len);
    return KMS_MEM_OK;
}
