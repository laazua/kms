/*
 * src/key_manager.c — HSM 内密钥生成、属性校验、检索/禁用/销毁实现（K2-03/04/06）
 *
 * 私钥永不离开 HSM：对外只返回元数据与公钥字节。每个 PKCS#11 调用逐条检查 CK_RV，
 * 任何失败都销毁已创建对象、零化临时缓冲并返回统一错误码。
 */
#include "key_manager.h"

#include "pkcs11.h"

#include <stdlib.h>
#include <string.h>

#define KMS_KEY_LOAD_OK 0
#define KMS_KEY_LOAD_PKCS11 (-1)
#define KMS_KEY_LOAD_NOT_FOUND (-2)

static int key_algorithm_to_key_type(int algorithm, CK_KEY_TYPE* out_key_type, CK_MECHANISM_TYPE* out_mechanism)
{
    if (algorithm == KMS_KEY_ALG_RSA)
    {
        *out_key_type = CKK_RSA;
        *out_mechanism = CKM_RSA_PKCS;
        return KMS_KEY_OK;
    }
    if (algorithm == KMS_KEY_ALG_ECDSA)
    {
        *out_key_type = CKK_EC;
        *out_mechanism = CKM_ECDSA;
        return KMS_KEY_OK;
    }
    return KMS_KEY_ERR_INVALID;
}

/* 销毁密钥对的两个对象；忽略单个 CK_RV，调用方按统一错误码返回 */
static void key_cleanup_pair(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE public_key, CK_OBJECT_HANDLE private_key)
{
    if (private_key != CK_INVALID_OBJECT_HANDLE)
    {
        (void)C_DestroyObject(session, private_key);
    }
    if (public_key != CK_INVALID_OBJECT_HANDLE && public_key != private_key)
    {
        (void)C_DestroyObject(session, public_key);
    }
}

/* 读回私钥元数据并取回关联公钥字节；不接触任何私钥材料 */
static int key_load_meta(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE private_key, KmsKeyMeta* out_meta)
{
    CK_KEY_TYPE key_type = 0UL;
    char label[KMS_KEY_LABEL_MAX];
    CK_BBOOL disabled = CK_FALSE;
    memset(label, 0, sizeof(label));
    CK_ATTRIBUTE attrs[3] = {{CKA_KEY_TYPE, &key_type, sizeof(key_type)},
                             {CKA_LABEL, label, (CK_ULONG)(sizeof(label) - 1u)},
                             {CKA_DISABLED, &disabled, sizeof(disabled)}};
    CK_RV rv = C_GetAttributeValue(session, private_key, attrs, 3u);
    if (rv == CKR_ATTRIBUTE_TYPE_INVALID)
    {
        /* SoftHSM 等 v2.x 可能不支持 CKA_DISABLED，降级为不读取该属性 */
        disabled = CK_FALSE;
        CK_ATTRIBUTE attrs2[2] = {{CKA_KEY_TYPE, &key_type, sizeof(key_type)},
                                  {CKA_LABEL, label, (CK_ULONG)(sizeof(label) - 1u)}};
        rv = C_GetAttributeValue(session, private_key, attrs2, 2u);
    }
    if (rv == CKR_OBJECT_HANDLE_INVALID || rv == CKR_KEY_HANDLE_INVALID)
    {
        return KMS_KEY_LOAD_NOT_FOUND;
    }
    if (rv != CKR_OK)
    {
        return KMS_KEY_LOAD_PKCS11;
    }

    out_meta->private_handle = private_key;
    out_meta->key_type = key_type;
    out_meta->algorithm = (key_type == CKK_EC) ? KMS_KEY_ALG_ECDSA : KMS_KEY_ALG_RSA;
    memcpy(out_meta->label, label, sizeof(out_meta->label));
    out_meta->label[KMS_KEY_LABEL_MAX - 1u] = '\0';
    out_meta->disabled = disabled == CK_TRUE ? 1 : 0;
    out_meta->public_handle = CK_INVALID_OBJECT_HANDLE;
    out_meta->public_bytes = NULL;
    out_meta->public_len = 0u;

    size_t label_len = strlen(label);
    CK_OBJECT_CLASS public_class = CKO_PUBLIC_KEY;
    CK_ATTRIBUTE find_attrs[2] = {{CKA_LABEL, label, (CK_ULONG)label_len},
                                  {CKA_CLASS, &public_class, sizeof(public_class)}};
    rv = C_FindObjectsInit(session, find_attrs, 2u);
    if (rv != CKR_OK)
    {
        return KMS_KEY_LOAD_PKCS11;
    }
    CK_OBJECT_HANDLE candidates[8];
    CK_ULONG count = 0u;
    rv = C_FindObjects(session, candidates, 8u, &count);
    if (rv != CKR_OK)
    {
        (void)C_FindObjectsFinal(session);
        return KMS_KEY_LOAD_PKCS11;
    }
    rv = C_FindObjectsFinal(session);
    if (rv != CKR_OK)
    {
        return KMS_KEY_LOAD_PKCS11;
    }
    if (count == 0u)
    {
        return KMS_KEY_LOAD_OK;
    }

    CK_OBJECT_HANDLE public_key = candidates[0];
    CK_ATTRIBUTE_TYPE pub_val_type = CKA_VALUE;
    CK_ATTRIBUTE len_attr = {CKA_VALUE, NULL, 0u};
    rv = C_GetAttributeValue(session, public_key, &len_attr, 1u);
    if (rv == CKR_ATTRIBUTE_TYPE_INVALID)
    {
        /* 真实 HSM 的 RSA/EC 公钥通常无 CKA_VALUE，按密钥类型回退 */
        if (out_meta->key_type == CKK_RSA)
        {
            pub_val_type = CKA_MODULUS;
        }
        else if (out_meta->key_type == CKK_EC)
        {
            pub_val_type = CKA_EC_POINT;
        }
#ifdef CKK_ECDSA
        else if (out_meta->key_type == CKK_ECDSA)
        {
            pub_val_type = CKA_EC_POINT;
        }
#endif
        else
        {
            return KMS_KEY_LOAD_PKCS11;
        }
        len_attr.type = pub_val_type;
        len_attr.pValue = NULL;
        len_attr.ulValueLen = 0u;
        rv = C_GetAttributeValue(session, public_key, &len_attr, 1u);
    }
    if (rv != CKR_OK)
    {
        return KMS_KEY_LOAD_PKCS11;
    }
    size_t public_len = (size_t)len_attr.ulValueLen;
    if (public_len == 0u || public_len > KMS_KEY_PUBLIC_MAX)
    {
        return KMS_KEY_LOAD_PKCS11;
    }
    unsigned char* public_bytes = (unsigned char*)malloc(public_len);
    if (public_bytes == NULL)
    {
        return KMS_KEY_LOAD_PKCS11;
    }
    CK_ATTRIBUTE value_attr = {pub_val_type, public_bytes, (CK_ULONG)public_len};
    rv = C_GetAttributeValue(session, public_key, &value_attr, 1u);
    if (rv != CKR_OK)
    {
        free(public_bytes);
        return KMS_KEY_LOAD_PKCS11;
    }
    out_meta->public_handle = public_key;
    out_meta->public_bytes = public_bytes;
    out_meta->public_len = public_len;
    return KMS_KEY_LOAD_OK;
}

static int key_load_public_error(int load_rc)
{
    return load_rc == KMS_KEY_LOAD_NOT_FOUND ? KMS_KEY_ERR_NOT_FOUND : KMS_KEY_ERR_PKCS11;
}

int kms_key_generate(CK_SESSION_HANDLE session, int algorithm, const char* label, KmsKeyMeta* out_meta)
{
    if (session == CK_INVALID_HANDLE || out_meta == NULL || label == NULL || label[0] == '\0' ||
        strlen(label) >= KMS_KEY_LABEL_MAX)
    {
        return KMS_KEY_ERR_INVALID;
    }
    CK_KEY_TYPE key_type = 0UL;
    CK_MECHANISM_TYPE mechanism = 0UL;
    if (key_algorithm_to_key_type(algorithm, &key_type, &mechanism) != KMS_KEY_OK)
    {
        return KMS_KEY_ERR_INVALID;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    CK_OBJECT_CLASS public_class = CKO_PUBLIC_KEY;
    CK_OBJECT_CLASS private_class = CKO_PRIVATE_KEY;
    CK_BBOOL token = CK_TRUE;
    CK_BBOOL sensitive = CK_TRUE;
    CK_BBOOL extractable = CK_FALSE;
    CK_MECHANISM mech = {mechanism, NULL, 0u};
    CK_ATTRIBUTE public_template[] = {{CKA_CLASS, &public_class, sizeof(public_class)},
                                      {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
                                      {CKA_LABEL, (void*)label, (CK_ULONG)strlen(label)},
                                      {CKA_TOKEN, &token, sizeof(token)}};
    CK_ATTRIBUTE private_template[] = {
        {CKA_CLASS, &private_class, sizeof(private_class)}, {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
        {CKA_LABEL, (void*)label, (CK_ULONG)strlen(label)}, {CKA_TOKEN, &token, sizeof(token)},
        {CKA_SENSITIVE, &sensitive, sizeof(sensitive)},     {CKA_EXTRACTABLE, &extractable, sizeof(extractable)}};
    CK_OBJECT_HANDLE public_key = CK_INVALID_OBJECT_HANDLE;
    CK_OBJECT_HANDLE private_key = CK_INVALID_OBJECT_HANDLE;
    CK_RV rv = C_GenerateKeyPair(session, &mech, public_template,
                                 (CK_ULONG)(sizeof(public_template) / sizeof(public_template[0])), private_template,
                                 (CK_ULONG)(sizeof(private_template) / sizeof(private_template[0])), &public_key,
                                 &private_key);
    if (rv != CKR_OK)
    {
        return KMS_KEY_ERR_PKCS11;
    }

    char readback_label[KMS_KEY_LABEL_MAX];
    CK_BBOOL readback_sensitive = CK_FALSE;
    CK_BBOOL readback_extractable = CK_TRUE;
    CK_KEY_TYPE readback_type = 0UL;
    memset(readback_label, 0, sizeof(readback_label));
    CK_ATTRIBUTE readback[] = {{CKA_SENSITIVE, &readback_sensitive, sizeof(readback_sensitive)},
                               {CKA_EXTRACTABLE, &readback_extractable, sizeof(readback_extractable)},
                               {CKA_KEY_TYPE, &readback_type, sizeof(readback_type)},
                               {CKA_LABEL, readback_label, (CK_ULONG)(sizeof(readback_label) - 1u)}};
    rv = C_GetAttributeValue(session, private_key, readback, 4u);
    if (rv != CKR_OK)
    {
        key_cleanup_pair(session, public_key, private_key);
        kms_pkcs11_zeroize(readback_label, sizeof(readback_label));
        return KMS_KEY_ERR_PKCS11;
    }
    if (readback_sensitive != CK_TRUE || readback_extractable != CK_FALSE || readback_type != key_type ||
        strncmp(readback_label, label, KMS_KEY_LABEL_MAX) != 0)
    {
        key_cleanup_pair(session, public_key, private_key);
        kms_pkcs11_zeroize(readback_label, sizeof(readback_label));
        return KMS_KEY_ERR_ATTR;
    }
    kms_pkcs11_zeroize(readback_label, sizeof(readback_label));

    int load_rc = key_load_meta(session, private_key, out_meta);
    if (load_rc != KMS_KEY_LOAD_OK)
    {
        key_cleanup_pair(session, public_key, private_key);
        kms_key_meta_free(out_meta);
        return key_load_public_error(load_rc);
    }
    return KMS_KEY_OK;
}

int kms_key_find_by_label(CK_SESSION_HANDLE session, const char* label, KmsKeyMeta* out_meta)
{
    if (session == CK_INVALID_HANDLE || label == NULL || out_meta == NULL)
    {
        return KMS_KEY_ERR_INVALID;
    }
    memset(out_meta, 0, sizeof(*out_meta));
    CK_OBJECT_CLASS private_class = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE find_attrs[2] = {{CKA_LABEL, (void*)label, (CK_ULONG)strlen(label)},
                                  {CKA_CLASS, &private_class, sizeof(private_class)}};
    CK_RV rv = C_FindObjectsInit(session, find_attrs, 2u);
    if (rv != CKR_OK)
    {
        return KMS_KEY_ERR_PKCS11;
    }
    CK_OBJECT_HANDLE candidates[8];
    CK_ULONG count = 0u;
    rv = C_FindObjects(session, candidates, 8u, &count);
    if (rv != CKR_OK)
    {
        (void)C_FindObjectsFinal(session);
        return KMS_KEY_ERR_PKCS11;
    }
    rv = C_FindObjectsFinal(session);
    if (rv != CKR_OK)
    {
        return KMS_KEY_ERR_PKCS11;
    }
    if (count == 0u)
    {
        return KMS_KEY_ERR_NOT_FOUND;
    }
    int load_rc = key_load_meta(session, candidates[0], out_meta);
    if (load_rc != KMS_KEY_LOAD_OK)
    {
        kms_key_meta_free(out_meta);
        return key_load_public_error(load_rc);
    }
    return KMS_KEY_OK;
}

int kms_key_find_by_handle(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, KmsKeyMeta* out_meta)
{
    if (session == CK_INVALID_HANDLE || handle == CK_INVALID_OBJECT_HANDLE || out_meta == NULL)
    {
        return KMS_KEY_ERR_INVALID;
    }
    memset(out_meta, 0, sizeof(*out_meta));
    int load_rc = key_load_meta(session, handle, out_meta);
    if (load_rc != KMS_KEY_LOAD_OK)
    {
        kms_key_meta_free(out_meta);
        return key_load_public_error(load_rc);
    }
    return KMS_KEY_OK;
}

int kms_key_disable(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle)
{
    if (session == CK_INVALID_HANDLE || handle == CK_INVALID_OBJECT_HANDLE)
    {
        return KMS_KEY_ERR_INVALID;
    }
    CK_BBOOL disabled = CK_TRUE;
    CK_ATTRIBUTE attr = {CKA_DISABLED, &disabled, sizeof(disabled)};
    CK_RV rv = C_SetAttributeValue(session, handle, &attr, 1u);
    if (rv == CKR_OBJECT_HANDLE_INVALID || rv == CKR_KEY_HANDLE_INVALID)
    {
        return KMS_KEY_ERR_NOT_FOUND;
    }
    return rv == CKR_OK ? KMS_KEY_OK : KMS_KEY_ERR_PKCS11;
}

int kms_key_destroy(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle)
{
    if (session == CK_INVALID_HANDLE || handle == CK_INVALID_OBJECT_HANDLE)
    {
        return KMS_KEY_ERR_INVALID;
    }
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    int load_rc = key_load_meta(session, handle, &meta);
    if (load_rc != KMS_KEY_LOAD_OK)
    {
        kms_key_meta_free(&meta);
        return key_load_public_error(load_rc);
    }
    CK_OBJECT_HANDLE public_key = meta.public_handle;
    kms_key_meta_free(&meta);

    CK_RV private_rv = C_DestroyObject(session, handle);
    CK_RV public_rv = CKR_OK;
    if (public_key != CK_INVALID_OBJECT_HANDLE && public_key != handle)
    {
        public_rv = C_DestroyObject(session, public_key);
    }
    if (private_rv != CKR_OK || public_rv != CKR_OK)
    {
        return KMS_KEY_ERR_PKCS11;
    }
    return KMS_KEY_OK;
}

int kms_key_export_private_attempt(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, unsigned char* out, size_t cap)
{
    if (out != NULL && cap > 0u)
    {
        kms_pkcs11_zeroize(out, cap);
    }
    if (out == NULL || cap == 0u)
    {
        return KMS_KEY_ERR_EXPORT_DENIED;
    }
    CK_BBOOL probe = CK_FALSE;
    CK_ATTRIBUTE attrs[2] = {{CKA_VALUE, &probe, sizeof(probe)}, {CKA_PRIVATE_EXPONENT, &probe, sizeof(probe)}};
    (void)C_GetAttributeValue(session, handle, attrs, 2u);
    /* 无论 HSM 返回敏感错误还是意外返回明文，都不把任何字节留给应用 */
    kms_pkcs11_zeroize(out, cap);
    return KMS_KEY_ERR_EXPORT_DENIED;
}

void kms_key_meta_free(KmsKeyMeta* meta)
{
    if (meta == NULL)
    {
        return;
    }
    if (meta->public_bytes != NULL)
    {
        kms_pkcs11_zeroize(meta->public_bytes, meta->public_len);
        free(meta->public_bytes);
        meta->public_bytes = NULL;
    }
    meta->public_len = 0u;
}
