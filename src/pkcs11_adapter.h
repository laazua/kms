/*
 * src/pkcs11_adapter.h — 厂商 PKCS#11 适配层（K2-01）
 *
 * 生产构建只包含厂商 PKCS#11 头文件（目录由 Makefile 的 PKCS11_INC 指定），
 * 绝不包含 tests/stub/pkcs11.h。仅在 KMS_TEST_STUB=1 的测试构建中切换为 stub 头。
 * 本 sprint 不提供任何密钥导出/对象接口：私钥永不导出 HSM。
 */
#ifndef KMS_PKCS11_ADAPTER_H_
#define KMS_PKCS11_ADAPTER_H_

#if defined(KMS_TEST_STUB)
/* 仅测试用 stub，非生产适配 */
#include "pkcs11.h"
#else
/* 生产：厂商头文件，可由 KMS_PKCS11_VENDOR_HEADER 覆盖（如 cryptoki.h） */
#ifndef KMS_PKCS11_VENDOR_HEADER
#define KMS_PKCS11_VENDOR_HEADER "pkcs11.h"
#endif
#include KMS_PKCS11_VENDOR_HEADER
#endif

/* PKCS#11 v3.0 属性兼容：部分厂商 v2.x 头文件未定义 CKA_DISABLED */
#ifndef CKA_DISABLED
#define CKA_DISABLED ((CK_ATTRIBUTE_TYPE)0x00000230UL)
#endif

/* 厂商方言开关：编译期选择会话标志与 C_Initialize 兼容性策略 */
#if defined(KMS_PKCS11_VENDOR_A)
#define KMS_PKCS11_SESSION_FLAGS (CKF_SERIAL_SESSION | CKF_RW_SESSION)
#define KMS_PKCS11_TOLERATE_ALREADY_INIT 1
#define KMS_PKCS11_LOGIN_USER_TYPE CKU_USER
#elif defined(KMS_PKCS11_VENDOR_B)
/* 厂商 B 仅支持只读串行会话，但同样容忍重复初始化 */
#define KMS_PKCS11_SESSION_FLAGS (CKF_SERIAL_SESSION)
#define KMS_PKCS11_TOLERATE_ALREADY_INIT 1
#define KMS_PKCS11_LOGIN_USER_TYPE CKU_USER
#else
#define KMS_PKCS11_SESSION_FLAGS (CKF_SERIAL_SESSION | CKF_RW_SESSION)
#define KMS_PKCS11_TOLERATE_ALREADY_INIT 0
#define KMS_PKCS11_LOGIN_USER_TYPE CKU_USER
#endif

/* 适配层错误码（负值表示失败） */
#define KMS_ERR_PKCS11 (-10)
#define KMS_ERR_INVALID_ARG (-11)
#define KMS_ERR_PIN_ENV (-12)

/** 设置会话使用的 slot；默认 0。 */
int kms_pkcs11_set_slot(CK_SLOT_ID slot);

/** 按 token label 查找已初始化 token 所在 slot 并设置；未找到返回 KMS_ERR_PKCS11。 */
int kms_pkcs11_resolve_slot_by_token_label(const char* token_label);

/** 调用 C_Initialize；成功返回 0，CK_RV 失败返回 KMS_ERR_PKCS11。 */
int kms_pkcs11_initialize(void);

/** 调用 C_Finalize；逐条检查 CK_RV。 */
int kms_pkcs11_finalize(void);

/**
 * 调用 C_OpenSession；成功时输出有效句柄并返回 0，失败时句柄置 CK_INVALID_HANDLE。
 * @param out_session 输出参数，接收会话句柄
 */
int kms_pkcs11_open_session(CK_SESSION_HANDLE* out_session);

/** 调用 C_CloseSession；无效句柄返回 KMS_ERR_INVALID_ARG。 */
int kms_pkcs11_close_session(CK_SESSION_HANDLE session);

/**
 * 调用 C_Login（用户类型由方言宏决定）；逐条检查 CK_RV。
 * @param pin PIN 缓冲区，调用方负责用后显式清零
 */
int kms_pkcs11_login(CK_SESSION_HANDLE session, const unsigned char* pin, size_t pin_len);

/**
 * 从环境变量读取 PIN 到调用方缓冲（不含硬编码字面量）。
 * @return 成功返回 0；缺失或过长返回 KMS_ERR_PIN_ENV
 */
int kms_pkcs11_read_pin_env(const char* env_name, char* buf, size_t buf_cap, size_t* out_len);

/** 显式清零敏感缓冲区，防止编译器优化掉 memset。 */
void kms_pkcs11_zeroize(void* buf, size_t len);

#endif /* KMS_PKCS11_ADAPTER_H_ */
