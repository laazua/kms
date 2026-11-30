/*
 * src/key_manager.h — HSM 内密钥生成、属性校验、检索/禁用/销毁与不可导出（K2-03/04/06）
 *
 * 私钥永不导出 HSM：本模块只向应用返回元数据（句柄、标签、算法、密钥类型、
 * 公钥字节），不设任何私钥材料入参/出参。所有 PKCS#11 调用逐条检查 CK_RV，
 * 错误路径销毁已创建对象并零化临时缓冲。
 */
#ifndef KMS_KEY_MANAGER_H_
#define KMS_KEY_MANAGER_H_

#include "pkcs11_adapter.h"

#include <stddef.h>

#ifndef CK_INVALID_OBJECT_HANDLE
#define CK_INVALID_OBJECT_HANDLE ((CK_OBJECT_HANDLE)0UL)
#endif

#define KMS_KEY_OK 0
#define KMS_KEY_ERR_INVALID (-1)
#define KMS_KEY_ERR_PKCS11 (-2)
#define KMS_KEY_ERR_ATTR (-3)
#define KMS_KEY_ERR_NOT_FOUND (-4)
#define KMS_KEY_ERR_DISABLED (-5)
#define KMS_KEY_ERR_EXPORT_DENIED (-6)
#define KMS_KEY_ERR_NO_MEM (-7)

#define KMS_KEY_ALG_RSA 1
#define KMS_KEY_ALG_ECDSA 2

#define KMS_KEY_LABEL_MAX 64u
#define KMS_KEY_PUBLIC_MAX 256u

/* 元数据中不含任何私钥字段：仅句柄、标签、算法、密钥类型与公钥字节。 */
typedef struct KmsKeyMeta
{
    CK_OBJECT_HANDLE private_handle;
    CK_OBJECT_HANDLE public_handle;
    int algorithm;
    CK_KEY_TYPE key_type;
    char label[KMS_KEY_LABEL_MAX];
    unsigned char* public_bytes; /* 调用方用 kms_key_meta_free 释放 */
    size_t public_len;
    int disabled;
} KmsKeyMeta;

/* 元数据私有材料字段数量恒为 0，供 C 断言核对接口未暴露私钥。 */
#define KMS_KEY_META_PRIVATE_FIELD_COUNT 0

/** 在 HSM 内生成密钥对，读回校验 CKA_SENSITIVE=true / CKA_EXTRACTABLE=false。 */
int kms_key_generate(CK_SESSION_HANDLE session, int algorithm, const char* label, KmsKeyMeta* out_meta);

/** 按标签检索（跳过已禁用对象），输出仅元数据。 */
int kms_key_find_by_label(CK_SESSION_HANDLE session, const char* label, KmsKeyMeta* out_meta);

/** 按句柄检索，禁用对象仍可读回元数据并标记 disabled。 */
int kms_key_find_by_handle(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, KmsKeyMeta* out_meta);

/** 通过 C_SetAttributeValue 将 CKA_DISABLED 置为 CK_TRUE。 */
int kms_key_disable(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle);

/** 销毁私钥对象与其关联的公钥对象。 */
int kms_key_destroy(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle);

/**
 * 尝试读取 CKA_VALUE / CKA_PRIVATE_EXPONENT：HSM 必须拒绝，输出缓冲保持全零。
 * @return 恒为 KMS_KEY_ERR_EXPORT_DENIED（包括 HSM 意外返回明文的情况）
 */
int kms_key_export_private_attempt(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, unsigned char* out, size_t cap);

/** 释放元数据中的公钥缓冲并清零指针/长度。 */
void kms_key_meta_free(KmsKeyMeta* meta);

#endif /* KMS_KEY_MANAGER_H_ */
