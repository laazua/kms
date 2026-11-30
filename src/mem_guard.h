/*
 * src/mem_guard.h — 密钥相关临时材料的内存锁定与零化（K2-07）
 *
 * 密钥相关临时材料（PIN 副本、临时缓冲、会话材料）先 mlock 锁定，用后显式零化并 munlock。
 * 零化复用 S2.1 的 kms_pkcs11_zeroize，不重复造实现。所有长度先校验再拷贝，
 * 防止越界、长度计算错误与释放后使用。
 */
#ifndef KMS_MEM_GUARD_H_
#define KMS_MEM_GUARD_H_

#include <stddef.h>

#define KMS_MEM_OK 0
#define KMS_MEM_ERR_INVALID (-1)
#define KMS_MEM_ERR_RANGE (-2)
#define KMS_MEM_ERR_LOCK (-3)

/**
 * 锁定缓冲区，防止被换出到磁盘。buf 非空且 len > 0 时才调用 mlock。
 * @return 成功 0；参数非法 KMS_MEM_ERR_INVALID；mlock 失败 KMS_MEM_ERR_LOCK
 */
int kms_mem_lock(void* buf, size_t len);

/** 先零化再解锁；参数非法返回 KMS_MEM_ERR_INVALID，否则返回 mlock/munlock 结果。 */
int kms_mem_unlock_zero(void* buf, size_t len);

/**
 * 长度校验后把 src 拷贝到已锁定的 dst：检查空指针、容量与 src_len <= dst_cap。
 * @return 成功 0；非法参数 KMS_MEM_ERR_INVALID；容量不足 KMS_MEM_ERR_RANGE
 */
int kms_mem_copy_locked(void* dst, size_t dst_cap, const void* src, size_t src_len);

/** 显式零化，复用 pkcs11_adapter 的 volatile 写循环。 */
void kms_mem_zeroize(void* buf, size_t len);

/**
 * 仅测试注入：令下一次 kms_mem_lock 返回 KMS_MEM_ERR_LOCK，用于覆盖锁定失败路径。
 * 生产构建不调用此接口；注入开关保持到再次置 0。
 */
void kms_mem_inject_lock_failure(int inject);

#endif /* KMS_MEM_GUARD_H_ */
