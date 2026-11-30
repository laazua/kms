/*
 * src/key_rotation.h — 子 CA 密钥轮转（K2-09）
 *
 * 生成新密钥 → 旧密钥停用 → 新密钥生效（新句柄签名验证）；任一 PKCS#11 调用失败
 * 时回退到旧密钥仍可用、无残留对象的状态。复用 key_manager 的生成/检索/禁用/销毁
 * 与 crypto_ops 的签名委托，不自行操作私钥材料；对外只返回元数据与结果码。
 */
#ifndef KMS_KEY_ROTATION_H_
#define KMS_KEY_ROTATION_H_

#include "key_manager.h"
#include "pkcs11_adapter.h"

#define KMS_ROTATE_OK 0
#define KMS_ROTATE_ERR_INVALID (-1)
#define KMS_ROTATE_ERR_PKCS11 (-2)
#define KMS_ROTATE_ERR_OLD_UNAVAILABLE (-3)
#define KMS_ROTATE_ERR_ATTR (-4)
#define KMS_ROTATE_ERR_ROLLBACK (-5)

/* 轮转结果：只有句柄、标签与状态，不含任何私钥材料字段 */
typedef struct KmsRotationResult
{
    CK_OBJECT_HANDLE old_private_handle;
    CK_OBJECT_HANDLE new_private_handle;
    char old_label[KMS_KEY_LABEL_MAX];
    char new_label[KMS_KEY_LABEL_MAX];
    int old_disabled;
    int new_active;
} KmsRotationResult;

/**
 * 轮转子 CA 密钥：生成 new_label 新密钥、停用 old_label 旧密钥、验证新句柄可签名。
 * @param session    已登录的会话（所有权归调用方，本模块不关闭会话/不调用 C_Finalize）
 * @param algorithm  KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA
 * @param old_label  当前生效的旧密钥标签
 * @param new_label  新密钥标签
 * @param out_result 输出结果元数据（不含私钥材料）
 * @return 成功 KMS_ROTATE_OK；失败为负错误码，且旧密钥恢复可用、新对象已清理
 */
int kms_key_rotate(CK_SESSION_HANDLE session, int algorithm, const char* old_label, const char* new_label,
                   KmsRotationResult* out_result);

/** 释放结果中的临时缓冲（当前为栈内字段，接口保留以便统一生命周期管理）。 */
void kms_rotation_result_free(KmsRotationResult* result);

#endif /* KMS_KEY_ROTATION_H_ */
