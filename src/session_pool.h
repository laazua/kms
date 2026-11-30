/*
 * src/session_pool.h — 会话池（K2-02）
 *
 * 线程语义（契约验收项 9）：
 *   1. 会话粒度为「每线程一个会话」：句柄保存在线程本地存储（TLS）中，线程内获取/归还
 *      复用同一会话，减少 C_OpenSession / C_CloseSession 频次；会话句柄不跨线程移交。
 *   2. pthread_mutex_t 仅保护池元数据（空闲/占用计数、耗尽标志、已打开计数、PIN 缓冲）；
 *      在本实现中「空闲链」退化为每线程 TLS 的 idle 状态，不存在跨线程空闲会话队列。
 *   3. 所有 PKCS#11 调用（C_Initialize / C_Login / C_OpenSession / C_CloseSession /
 *      C_Finalize）均在锁外执行，避免长持锁。
 *   4. 线程退出前必须调用 kms_pool_cleanup_thread() 关闭本线程会话；主线程在所有工作线程
 *      退出后调用 kms_pool_finalize()。耗尽返回 KMS_ERR_POOL_EXHAUSTED，不崩溃。
 */
#ifndef KMS_SESSION_POOL_H_
#define KMS_SESSION_POOL_H_

#include "pkcs11_adapter.h"

#include <stddef.h>

#define KMS_ERR_POOL_OK 0
#define KMS_ERR_POOL_FAIL (-1)
#define KMS_ERR_POOL_EXHAUSTED (-2)
#define KMS_ERR_POOL_TIMEOUT (-3)
#define KMS_ERR_POOL_INVALID (-4)
#define KMS_ERR_POOL_NOT_INIT (-5)

/**
 * 初始化 PKCS#11 库并读取 PIN（仅经环境变量，绝不硬编码）。
 * @param pin_env_name PIN 环境变量名
 * @param max_sessions 允许同时打开的最大会话数，0 为非法
 * @param timeout_ms   单次 C_OpenSession 允许的最大耗时，超出则返回超时错误
 */
int kms_pool_init(const char* pin_env_name, size_t max_sessions, long timeout_ms);

/**
 * 获取调用线程的会话：TLS 已有会话则复用，否则打开并登录新会话。
 * PKCS#11 调用在锁外执行；耗尽返回 KMS_ERR_POOL_EXHAUSTED，超时返回 KMS_ERR_POOL_TIMEOUT。
 */
int kms_pool_acquire(CK_SESSION_HANDLE* out_session);

/** 归还当前线程会话：仅翻转 TLS idle/占用状态，不调用 PKCS#11。 */
int kms_pool_release(CK_SESSION_HANDLE session);

/** 线程退出前调用：关闭本线程会话（锁外调用 C_CloseSession）。 */
int kms_pool_cleanup_thread(void);

/** 调用 C_Finalize 并清零/释放 PIN 缓冲；调用前应确保各线程已清理。 */
int kms_pool_finalize(void);

#endif /* KMS_SESSION_POOL_H_ */
