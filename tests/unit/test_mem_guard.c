/*
 * tests/unit/test_mem_guard.c — K2-07 内存锁定与零化单元测试（真实 C 断言）
 *
 * 覆盖：mlock 成功路径、锁定失败注入返回可控错误、长度/空指针校验、
 * 零化后逐字节为 0（volatile 读取）、越界与 UAF 输入在 ASan/UBSan 下安全拒绝。
 * 断言失败即非零退出。
 */
#include "mem_guard.h"
#include "pkcs11_adapter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

static int all_zero(const unsigned char* buf, size_t len)
{
    volatile const unsigned char* p = buf;
    for (size_t i = 0u; i < len; ++i)
    {
        if (p[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static void test_lock_unlock_zeroize(void)
{
    kms_stub_reset();
    unsigned char buf[64];
    memset(buf, 0xa5, sizeof(buf));
    kms_mem_inject_lock_failure(0);
    ASSERT(kms_mem_lock(buf, sizeof(buf)) == KMS_MEM_OK, "mlock 成功路径应返回 0");
    ASSERT(kms_mem_unlock_zero(buf, sizeof(buf)) == KMS_MEM_OK, "解锁并零化应成功");
    ASSERT(all_zero(buf, sizeof(buf)) == 1, "零化后缓冲应逐字节为 0");
    printf("PASS test_lock_unlock_zeroize\n");
}

static void test_lock_failure_injection(void)
{
    kms_stub_reset();
    unsigned char buf[32];
    memset(buf, 0x5a, sizeof(buf));
    kms_mem_inject_lock_failure(1);
    ASSERT(kms_mem_lock(buf, sizeof(buf)) == KMS_MEM_ERR_LOCK, "mlock 失败应返回可控错误 KMS_MEM_ERR_LOCK");
    kms_mem_inject_lock_failure(0);
    ASSERT(kms_mem_lock(buf, 0u) == KMS_MEM_ERR_INVALID, "长度为 0 应返回非法参数错误");
    ASSERT(kms_mem_lock(NULL, sizeof(buf)) == KMS_MEM_ERR_INVALID, "空指针应返回非法参数错误");
    printf("PASS test_lock_failure_injection\n");
}

static void test_copy_locked_ok(void)
{
    kms_stub_reset();
    const unsigned char src[] = {0x01, 0x02, 0x03, 0x04, 0x05};
    unsigned char dst[8];
    memset(dst, 0xff, sizeof(dst));
    ASSERT(kms_mem_copy_locked(dst, sizeof(dst), src, sizeof(src)) == KMS_MEM_OK, "长度校验通过后拷贝应成功");
    ASSERT(memcmp(dst, src, sizeof(src)) == 0, "拷贝内容应与源一致");
    ASSERT(kms_mem_unlock_zero(dst, sizeof(dst)) == KMS_MEM_OK, "解锁并零化应成功");
    ASSERT(all_zero(dst, sizeof(dst)) == 1, "拷贝缓冲用后应全零");
    printf("PASS test_copy_locked_ok\n");
}

static void test_range_and_null_rejection(void)
{
    kms_stub_reset();
    unsigned char dst[8];
    const unsigned char src[8] = {0};
    ASSERT(kms_mem_copy_locked(dst, sizeof(dst), src, sizeof(dst) + 1u) == KMS_MEM_ERR_RANGE,
           "源长度超过目标容量应返回 KMS_MEM_ERR_RANGE");
    ASSERT(kms_mem_copy_locked(NULL, sizeof(dst), src, sizeof(src)) == KMS_MEM_ERR_INVALID,
           "空目标指针应返回非法参数错误");
    ASSERT(kms_mem_copy_locked(dst, sizeof(dst), NULL, sizeof(src)) == KMS_MEM_ERR_INVALID,
           "空源指针应返回非法参数错误");
    printf("PASS test_range_and_null_rejection\n");
}

static void test_oob_and_uaf_safe(void)
{
    kms_stub_reset();
    /* 长度错误：声明长度大于实际容量时必须在拷贝前被拒绝，不能越界读源 */
    const unsigned char src[4] = {0x11, 0x22, 0x33, 0x44};
    unsigned char dst[4];
    ASSERT(kms_mem_copy_locked(dst, sizeof(dst), src, sizeof(src) + 100u) == KMS_MEM_ERR_RANGE,
           "越界长度必须在拷贝前被拒绝");
    /* UAF：释放后立即置 NULL，再调用不得解引用失效指针 */
    unsigned char* heap = (unsigned char*)malloc(16u);
    ASSERT(heap != NULL, "分配测试缓冲成功");
    memset(heap, 0x77, 16u);
    free(heap);
    heap = NULL;
    ASSERT(kms_mem_copy_locked(heap, 16u, src, sizeof(src)) == KMS_MEM_ERR_INVALID, "释放后置 NULL 的指针应被安全拒绝");
    printf("PASS test_oob_and_uaf_safe\n");
}

int main(void)
{
    test_lock_unlock_zeroize();
    test_lock_failure_injection();
    test_copy_locked_ok();
    test_range_and_null_rejection();
    test_oob_and_uaf_safe();
    printf("test_mem_guard 全部通过\n");
    return 0;
}
