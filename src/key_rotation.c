/*
 * src/key_rotation.c — 子 CA 密钥轮转实现（K2-09）
 *
 * 流程：检索旧密钥 → 生成新密钥（key_manager 强制属性读回）→ 停用旧密钥 →
 * 用新句柄签名验证生效。任一 CK_RV 失败时恢复旧密钥可用状态并销毁新对象。
 * 会话所有权归调用方：本模块不打开/关闭会话，不调用 C_Finalize；私钥材料
 * 始终留在 HSM，本模块只传递对象句柄与元数据。
 */
#include "key_rotation.h"

#include "crypto_ops.h"
#include "mem_guard.h"
#include "pkcs11.h"

#include <stdio.h>
#include <string.h>

/* 新密钥生效验证用的固定数据（非密钥/PIN 材料） */
static const unsigned char s_activation_data[8u] = {0x52, 0x4f, 0x54, 0x41, 0x54, 0x49, 0x4f, 0x4e};

static int rotation_map_key_error(int key_rc)
{
    if (key_rc == KMS_KEY_ERR_ATTR)
    {
        return KMS_ROTATE_ERR_ATTR;
    }
    if (key_rc == KMS_KEY_ERR_INVALID)
    {
        return KMS_ROTATE_ERR_INVALID;
    }
    return KMS_ROTATE_ERR_PKCS11;
}

/* 回退：把已停用的旧密钥恢复为可用；C_SetAttributeValue 的 CK_RV 逐条检查 */
static int rotation_enable_old(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE old_handle)
{
    CK_BBOOL disabled = CK_FALSE;
    CK_ATTRIBUTE attr = {CKA_DISABLED, &disabled, sizeof(disabled)};
    CK_RV rv = C_SetAttributeValue(session, old_handle, &attr, 1u);
    return rv == CKR_OK ? KMS_ROTATE_OK : KMS_ROTATE_ERR_ROLLBACK;
}

/* 失败回退：先恢复旧密钥，再销毁新密钥；返回清理是否完整 */
static int rotation_rollback(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE old_handle, CK_OBJECT_HANDLE new_handle,
                             int old_was_disabled)
{
    int rollback_rc = KMS_ROTATE_OK;
    if (old_was_disabled && rotation_enable_old(session, old_handle) != KMS_ROTATE_OK)
    {
        rollback_rc = KMS_ROTATE_ERR_ROLLBACK;
    }
    if (new_handle != CK_INVALID_OBJECT_HANDLE && kms_key_destroy(session, new_handle) != KMS_KEY_OK)
    {
        rollback_rc = KMS_ROTATE_ERR_ROLLBACK;
    }
    return rollback_rc;
}

int kms_key_rotate(CK_SESSION_HANDLE session, int algorithm, const char* old_label, const char* new_label,
                   KmsRotationResult* out_result)
{
    if (session == CK_INVALID_HANDLE || old_label == NULL || new_label == NULL || out_result == NULL ||
        old_label[0] == '\0' || new_label[0] == '\0' || strlen(old_label) >= KMS_KEY_LABEL_MAX ||
        strlen(new_label) >= KMS_KEY_LABEL_MAX || strcmp(old_label, new_label) == 0)
    {
        return KMS_ROTATE_ERR_INVALID;
    }
    memset(out_result, 0, sizeof(*out_result));

    KmsKeyMeta old_meta;
    memset(&old_meta, 0, sizeof(old_meta));
    int rc = kms_key_find_by_label(session, old_label, &old_meta);
    if (rc != KMS_KEY_OK)
    {
        kms_key_meta_free(&old_meta);
        return rc == KMS_KEY_ERR_NOT_FOUND ? KMS_ROTATE_ERR_OLD_UNAVAILABLE : rotation_map_key_error(rc);
    }
    if (old_meta.disabled != 0)
    {
        kms_key_meta_free(&old_meta);
        return KMS_ROTATE_ERR_OLD_UNAVAILABLE;
    }
    CK_OBJECT_HANDLE old_handle = old_meta.private_handle;
    kms_key_meta_free(&old_meta);

    KmsKeyMeta new_meta;
    memset(&new_meta, 0, sizeof(new_meta));
    rc = kms_key_generate(session, algorithm, new_label, &new_meta);
    if (rc != KMS_KEY_OK)
    {
        kms_key_meta_free(&new_meta);
        return rotation_map_key_error(rc);
    }
    CK_OBJECT_HANDLE new_handle = new_meta.private_handle;
    kms_key_meta_free(&new_meta);

    /* 失败注入点一：旧密钥停用失败，新密钥尚未生效 */
    rc = kms_key_disable(session, old_handle);
    if (rc != KMS_KEY_OK)
    {
        int cleanup_rc = rotation_rollback(session, old_handle, new_handle, 0);
        return cleanup_rc != KMS_ROTATE_OK ? cleanup_rc : rotation_map_key_error(rc);
    }

    /* 失败注入点二：旧密钥已停用，新句柄签名验证失败 */
    unsigned char signature[KMS_KEY_PUBLIC_MAX];
    size_t signature_len = 0u;
    memset(signature, 0, sizeof(signature));
    rc = kms_crypto_sign(session, new_handle, s_activation_data, sizeof(s_activation_data), signature,
                         sizeof(signature), &signature_len);
    kms_mem_zeroize(signature, sizeof(signature));
    if (rc != KMS_CRYPTO_OK)
    {
        int cleanup_rc = rotation_rollback(session, old_handle, new_handle, 1);
        return cleanup_rc != KMS_ROTATE_OK ? cleanup_rc : KMS_ROTATE_ERR_PKCS11;
    }

    out_result->old_private_handle = old_handle;
    out_result->new_private_handle = new_handle;
    (void)snprintf(out_result->old_label, sizeof(out_result->old_label), "%s", old_label);
    (void)snprintf(out_result->new_label, sizeof(out_result->new_label), "%s", new_label);
    out_result->old_disabled = 1;
    out_result->new_active = 1;
    return KMS_ROTATE_OK;
}

void kms_rotation_result_free(KmsRotationResult* result)
{
    if (result == NULL)
    {
        return;
    }
    kms_mem_zeroize(result, sizeof(*result));
}
