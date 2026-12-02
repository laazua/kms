/*
 * src/crl_issuer.c — C3-06 CRL 生成与 HSM 签名委托实现
 *
 * 全部 X.509/CRL 结构由 OpenSSL X509_CRL / X509_REVOKED / X509V3_EXT 构造编码，
 * 不手写 ASN.1/DER。生成 TBS 后签名唯一经 kms_p11_signer_sign → kms_crypto_sign →
 * C_Sign 在 HSM 内完成；应用只持会话/私钥句柄与公开 CRL。
 */
#include "crl_issuer.h"

#include "mem_guard.h"
#include "openssl_p11_signer.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string.h>

#define KMS_CRL_SIG_CAP 512u

/*
 * 仅含公开 SubjectPublicKeyInfo 的算法占位公钥（RSA / EC 各一），不含任何私钥材料。
 * 用途仅为让 OpenSSL 在 X509_CRL_INFO 内写入与 key_algorithm 一致的签名算法标识：
 * X509_CRL_sign 因无私钥返回失败（返回码与错误队列均忽略），不产生签名字节；
 * 最终签名唯一经 C_Sign 在 HSM 内完成并写回。
 */
static const unsigned char s_alg_pub_rsa[] = {
    0x30, 0x5c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4b,
    0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0xbf, 0x6c, 0x69, 0x38, 0xbf, 0x67, 0x0e, 0xe7, 0x4f, 0xed, 0x6a, 0xbb, 0x12,
    0xd8, 0x78, 0x7a, 0x8e, 0x9e, 0x99, 0x19, 0xba, 0x1c, 0xc8, 0x08, 0x53, 0xbe, 0xc5, 0xc0, 0x7a, 0x8f, 0x9c, 0xc2,
    0x77, 0x2b, 0x36, 0x7e, 0x54, 0xf6, 0x8d, 0xb5, 0xd1, 0xaf, 0xa6, 0xce, 0x07, 0x0b, 0x13, 0x68, 0xb4, 0xb6, 0xd0,
    0x51, 0x57, 0xef, 0x86, 0x9f, 0x59, 0xa1, 0x3c, 0x3b, 0xf0, 0xb7, 0xf4, 0x87, 0x02, 0x03, 0x01, 0x00, 0x01};

static const unsigned char s_alg_pub_ec[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xd8, 0xf6, 0xaf, 0x26, 0xec, 0x34, 0xd0, 0x00, 0x00, 0x7e, 0x54,
    0x18, 0x74, 0x16, 0x98, 0x70, 0x9c, 0x42, 0xd7, 0xf8, 0x9d, 0x7e, 0xea, 0x98, 0x9a, 0x06, 0xd8, 0x4e, 0x64, 0x1d,
    0x2e, 0xf0, 0xb3, 0x41, 0xe7, 0x23, 0x29, 0x03, 0x1b, 0x15, 0x5b, 0x67, 0xfb, 0x9b, 0x4f, 0xef, 0xe7, 0x7a, 0x5e,
    0xa8, 0x3d, 0xe3, 0x40, 0xcd, 0x31, 0x0a, 0xc0, 0x48, 0xe0, 0x9e, 0x64, 0x36, 0x59, 0x09};

static int s_sig_zeroized = -1;

static int all_zero(const unsigned char* buf, size_t len)
{
    volatile const unsigned char* cursor = buf;
    for (size_t i = 0u; i < len; ++i)
    {
        if (cursor[i] != 0U)
        {
            return 0;
        }
    }
    return 1;
}

static int set_signature_algorithm(X509_CRL* crl, int key_algorithm)
{
    const unsigned char* der = key_algorithm == KMS_KEY_ALG_ECDSA ? s_alg_pub_ec : s_alg_pub_rsa;
    size_t der_len = key_algorithm == KMS_KEY_ALG_ECDSA ? sizeof(s_alg_pub_ec) : sizeof(s_alg_pub_rsa);
    const unsigned char* cursor = der;
    EVP_PKEY* placeholder = d2i_PUBKEY(NULL, &cursor, (long)der_len);
    if (placeholder == NULL)
    {
        return 0;
    }
    (void)X509_CRL_sign(crl, placeholder, EVP_sha256());
    EVP_PKEY_free(placeholder);
    ERR_clear_error();
    return X509_CRL_get_signature_nid(crl) != NID_undef ? 1 : 0;
}

static int add_revoked_entry(X509_CRL* crl, const KmsRevokedEntry* entry)
{
    X509_REVOKED* revoked = X509_REVOKED_new();
    if (revoked == NULL)
    {
        return 0;
    }
    ASN1_INTEGER* serial = ASN1_INTEGER_new();
    if (serial == NULL || ASN1_INTEGER_set(serial, entry->serial) != 1 ||
        X509_REVOKED_set_serialNumber(revoked, serial) != 1)
    {
        ASN1_INTEGER_free(serial);
        X509_REVOKED_free(revoked);
        return 0;
    }
    ASN1_INTEGER_free(serial);

    ASN1_TIME* when = ASN1_TIME_new();
    if (when == NULL || entry->revocation_time == NULL || ASN1_TIME_set_string(when, entry->revocation_time) != 1 ||
        X509_REVOKED_set_revocationDate(revoked, when) != 1)
    {
        ASN1_TIME_free(when);
        X509_REVOKED_free(revoked);
        return 0;
    }
    ASN1_TIME_free(when);

    if (entry->reason_code != -1)
    {
        ASN1_ENUMERATED* reason = ASN1_ENUMERATED_new();
        if (reason == NULL || ASN1_ENUMERATED_set(reason, (long)entry->reason_code) != 1)
        {
            ASN1_ENUMERATED_free(reason);
            X509_REVOKED_free(revoked);
            return 0;
        }
        X509_EXTENSION* ext = X509V3_EXT_i2d(NID_crl_reason, 0, reason);
        ASN1_ENUMERATED_free(reason);
        if (ext == NULL || X509_REVOKED_add_ext(revoked, ext, -1) != 1)
        {
            X509_EXTENSION_free(ext);
            X509_REVOKED_free(revoked);
            return 0;
        }
        X509_EXTENSION_free(ext);
    }

    if (X509_CRL_add0_revoked(crl, revoked) != 1)
    {
        X509_REVOKED_free(revoked);
        return 0;
    }
    return 1;
}

static int add_crl_number_u64(X509_CRL* crl, uint64_t number)
{
    ASN1_INTEGER* value = ASN1_INTEGER_new();
    if (value == NULL)
    {
        return 0;
    }
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    if (ASN1_INTEGER_set_uint64(value, number) != 1)
    {
        ASN1_INTEGER_free(value);
        return 0;
    }
#else
    {
        BIGNUM* bn = BN_new();
        if (bn == NULL || BN_set_word(bn, (BN_ULONG)number) != 1)
        {
            BN_free(bn);
            ASN1_INTEGER_free(value);
            return 0;
        }
        if (BN_to_ASN1_INTEGER(bn, value) == NULL)
        {
            BN_free(bn);
            ASN1_INTEGER_free(value);
            return 0;
        }
        BN_free(bn);
    }
#endif
    X509_EXTENSION* ext = X509V3_EXT_i2d(NID_crl_number, 0, value);
    ASN1_INTEGER_free(value);
    if (ext == NULL || X509_CRL_add_ext(crl, ext, -1) != 1)
    {
        X509_EXTENSION_free(ext);
        return 0;
    }
    X509_EXTENSION_free(ext);
    return 1;
}

static int add_crl_number(X509_CRL* crl, long number)
{
    if (number < 0L)
    {
        return 0;
    }
    return add_crl_number_u64(crl, (uint64_t)number);
}

static int serial_hex_to_asn1(const char* serial_hex, ASN1_INTEGER** out)
{
    if (serial_hex == NULL || serial_hex[0] == '\0' || out == NULL)
    {
        return 0;
    }
    size_t n = strlen(serial_hex);
    if (n < 1u || n > 64u)
    {
        return 0;
    }
    if (serial_hex[0] == '0' && (serial_hex[1] == 'x' || serial_hex[1] == 'X'))
    {
        return 0;
    }
    for (size_t i = 0u; i < n; ++i)
    {
        char c = serial_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
        {
            return 0;
        }
    }
    BIGNUM* bn = NULL;
    if (BN_hex2bn(&bn, serial_hex) == 0 || bn == NULL)
    {
        BN_free(bn);
        return 0;
    }
    ASN1_INTEGER* ai = BN_to_ASN1_INTEGER(bn, NULL);
    BN_free(bn);
    if (ai == NULL)
    {
        return 0;
    }
    *out = ai;
    return 1;
}

static int add_revoked_entry_v2(X509_CRL* crl, const KmsRevokedEntryV2* entry)
{
    X509_REVOKED* revoked = X509_REVOKED_new();
    if (revoked == NULL)
    {
        return 0;
    }
    ASN1_INTEGER* serial = NULL;
    if (!serial_hex_to_asn1(entry->serial_hex, &serial) || X509_REVOKED_set_serialNumber(revoked, serial) != 1)
    {
        ASN1_INTEGER_free(serial);
        X509_REVOKED_free(revoked);
        return 0;
    }
    ASN1_INTEGER_free(serial);

    ASN1_TIME* when = ASN1_TIME_new();
    if (when == NULL || entry->revocation_time == NULL || ASN1_TIME_set_string(when, entry->revocation_time) != 1 ||
        X509_REVOKED_set_revocationDate(revoked, when) != 1)
    {
        ASN1_TIME_free(when);
        X509_REVOKED_free(revoked);
        return 0;
    }
    ASN1_TIME_free(when);

    if (entry->reason_code != -1)
    {
        ASN1_ENUMERATED* reason = ASN1_ENUMERATED_new();
        if (reason == NULL || ASN1_ENUMERATED_set(reason, (long)entry->reason_code) != 1)
        {
            ASN1_ENUMERATED_free(reason);
            X509_REVOKED_free(revoked);
            return 0;
        }
        X509_EXTENSION* ext = X509V3_EXT_i2d(NID_crl_reason, 0, reason);
        ASN1_ENUMERATED_free(reason);
        if (ext == NULL || X509_REVOKED_add_ext(revoked, ext, -1) != 1)
        {
            X509_EXTENSION_free(ext);
            X509_REVOKED_free(revoked);
            return 0;
        }
        X509_EXTENSION_free(ext);
    }

    if (X509_CRL_add0_revoked(crl, revoked) != 1)
    {
        X509_REVOKED_free(revoked);
        return 0;
    }
    return 1;
}

int kms_crl_issue_v2(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsCrlParamsV2* params,
                     const KmsRevokedEntryV2* revoked, size_t revoked_count, X509_CRL** out_crl)
{
    s_sig_zeroized = -1;
    if (out_crl == NULL)
    {
        return KMS_CRL_ERR_INVALID;
    }
    *out_crl = NULL;
    if (session == CK_INVALID_HANDLE || ca_private_key == CK_INVALID_OBJECT_HANDLE || params == NULL ||
        params->issuer_cn == NULL || params->issuer_cn[0] == '\0' || params->validity_days <= 0 ||
        (params->key_algorithm != KMS_KEY_ALG_RSA && params->key_algorithm != KMS_KEY_ALG_ECDSA) ||
        (revoked == NULL && revoked_count > 0u))
    {
        return KMS_CRL_ERR_INVALID;
    }
    for (size_t i = 0u; i < revoked_count; ++i)
    {
        if (revoked[i].serial_hex == NULL || revoked[i].serial_hex[0] == '\0')
        {
            return KMS_CRL_ERR_INVALID;
        }
        size_t sl = strlen(revoked[i].serial_hex);
        if (sl < 1u || sl > 64u)
        {
            return KMS_CRL_ERR_INVALID;
        }
        if (revoked[i].serial_hex[0] == '0' &&
            (revoked[i].serial_hex[1] == 'x' || revoked[i].serial_hex[1] == 'X'))
        {
            return KMS_CRL_ERR_INVALID;
        }
        for (size_t k = 0u; k < sl; ++k)
        {
            char c = revoked[i].serial_hex[k];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            {
                return KMS_CRL_ERR_INVALID;
            }
        }
        if (revoked[i].revocation_time == NULL || revoked[i].revocation_time[0] == '\0')
        {
            return KMS_CRL_ERR_INVALID;
        }
    }

    X509_CRL* crl = X509_CRL_new();
    if (crl == NULL)
    {
        return KMS_CRL_ERR_ALLOC;
    }
    int rc = KMS_CRL_ERR_EXT;
    X509_NAME* name = NULL;
    ASN1_TIME* this_update = NULL;
    ASN1_TIME* next_update = NULL;
    unsigned char signature[KMS_CRL_SIG_CAP];
    memset(signature, 0, sizeof(signature));
    int signature_locked = 0;

    name = X509_NAME_new();
    if (name == NULL ||
        X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)params->issuer_cn,
                                   (int)strlen(params->issuer_cn), -1, 0) != 1 ||
        X509_CRL_set_version(crl, X509_CRL_VERSION_2) != 1 || X509_CRL_set_issuer_name(crl, name) != 1)
    {
        goto fail;
    }
    X509_NAME_free(name);
    name = NULL;

    this_update = X509_gmtime_adj(NULL, 0L);
    next_update = X509_gmtime_adj(NULL, (long)params->validity_days * 86400L);
    if (this_update == NULL || next_update == NULL || X509_CRL_set1_lastUpdate(crl, this_update) != 1 ||
        X509_CRL_set1_nextUpdate(crl, next_update) != 1)
    {
        rc = KMS_CRL_ERR_ALLOC;
        goto fail;
    }
    ASN1_TIME_free(this_update);
    this_update = NULL;
    ASN1_TIME_free(next_update);
    next_update = NULL;

    for (size_t i = 0u; i < revoked_count; ++i)
    {
        if (!add_revoked_entry_v2(crl, &revoked[i]))
        {
            goto fail;
        }
    }
    if (!add_crl_number_u64(crl, params->crl_number) || !set_signature_algorithm(crl, params->key_algorithm))
    {
        goto fail;
    }
    (void)X509_CRL_sort(crl);

    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_CRL_tbs(crl, &tbs);
    if (tbs_len <= 0)
    {
        goto fail;
    }
    if (kms_mem_lock(signature, sizeof(signature)) != KMS_MEM_OK)
    {
        OPENSSL_free(tbs);
        rc = KMS_CRL_ERR_ALLOC;
        goto fail;
    }
    signature_locked = 1;

    size_t signature_len = 0u;
    int sign_rc = kms_p11_signer_sign(session, ca_private_key, tbs, (size_t)tbs_len, params->key_algorithm, NID_sha256,
                                      signature, sizeof(signature), &signature_len);
    OPENSSL_free(tbs);
    if (sign_rc != KMS_SIGNER_OK)
    {
        rc = sign_rc == KMS_SIGNER_ERR_BUF ? KMS_CRL_ERR_BUF
                                           : (sign_rc == KMS_SIGNER_ERR_PKCS11 ? KMS_CRL_ERR_PKCS11 : KMS_CRL_ERR_SIGN);
        goto fail;
    }

    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_CRL_get0_signature(crl, &out_sig, &out_alg);
    (void)out_alg;
    ASN1_BIT_STRING* mutable_sig = (ASN1_BIT_STRING*)out_sig;
    if (mutable_sig == NULL || ASN1_BIT_STRING_set(mutable_sig, signature, (int)signature_len) != 1)
    {
        goto fail;
    }
    mutable_sig->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    (void)kms_mem_unlock_zero(signature, sizeof(signature));
    signature_locked = 0;
    s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;

    *out_crl = crl;
    return KMS_CRL_OK;

fail:
    if (signature_locked != 0)
    {
        (void)kms_mem_unlock_zero(signature, sizeof(signature));
        s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
    }
    X509_NAME_free(name);
    ASN1_TIME_free(this_update);
    ASN1_TIME_free(next_update);
    X509_CRL_free(crl);
    return rc;
}

int kms_crl_issue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsCrlParams* params,
                  const KmsRevokedEntry* revoked, size_t revoked_count, X509_CRL** out_crl)
{
    s_sig_zeroized = -1;
    if (out_crl == NULL)
    {
        return KMS_CRL_ERR_INVALID;
    }
    *out_crl = NULL;
    if (session == CK_INVALID_HANDLE || ca_private_key == CK_INVALID_OBJECT_HANDLE || params == NULL ||
        params->issuer_cn == NULL || params->issuer_cn[0] == '\0' || params->crl_number < 0L ||
        params->validity_days <= 0 ||
        (params->key_algorithm != KMS_KEY_ALG_RSA && params->key_algorithm != KMS_KEY_ALG_ECDSA) ||
        (revoked == NULL && revoked_count > 0u))
    {
        return KMS_CRL_ERR_INVALID;
    }

    X509_CRL* crl = X509_CRL_new();
    if (crl == NULL)
    {
        return KMS_CRL_ERR_ALLOC;
    }
    int rc = KMS_CRL_ERR_EXT;
    X509_NAME* name = NULL;
    ASN1_TIME* this_update = NULL;
    ASN1_TIME* next_update = NULL;
    unsigned char signature[KMS_CRL_SIG_CAP];
    memset(signature, 0, sizeof(signature));
    int signature_locked = 0;

    name = X509_NAME_new();
    if (name == NULL ||
        X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)params->issuer_cn,
                                   (int)strlen(params->issuer_cn), -1, 0) != 1 ||
        X509_CRL_set_version(crl, X509_CRL_VERSION_2) != 1 || X509_CRL_set_issuer_name(crl, name) != 1)
    {
        goto fail;
    }
    X509_NAME_free(name);
    name = NULL;

    this_update = X509_gmtime_adj(NULL, 0L);
    next_update = X509_gmtime_adj(NULL, (long)params->validity_days * 86400L);
    if (this_update == NULL || next_update == NULL || X509_CRL_set1_lastUpdate(crl, this_update) != 1 ||
        X509_CRL_set1_nextUpdate(crl, next_update) != 1)
    {
        rc = KMS_CRL_ERR_ALLOC;
        goto fail;
    }
    ASN1_TIME_free(this_update);
    this_update = NULL;
    ASN1_TIME_free(next_update);
    next_update = NULL;

    for (size_t i = 0u; i < revoked_count; ++i)
    {
        if (!add_revoked_entry(crl, &revoked[i]))
        {
            goto fail;
        }
    }
    if (!add_crl_number(crl, params->crl_number) || !set_signature_algorithm(crl, params->key_algorithm))
    {
        goto fail;
    }
    (void)X509_CRL_sort(crl);

    unsigned char* tbs = NULL;
    int tbs_len = i2d_re_X509_CRL_tbs(crl, &tbs);
    if (tbs_len <= 0)
    {
        goto fail;
    }
    if (kms_mem_lock(signature, sizeof(signature)) != KMS_MEM_OK)
    {
        OPENSSL_free(tbs);
        rc = KMS_CRL_ERR_ALLOC;
        goto fail;
    }
    signature_locked = 1;

    size_t signature_len = 0u;
    int sign_rc = kms_p11_signer_sign(session, ca_private_key, tbs, (size_t)tbs_len, params->key_algorithm, NID_sha256,
                                      signature, sizeof(signature), &signature_len);
    OPENSSL_free(tbs);
    if (sign_rc != KMS_SIGNER_OK)
    {
        rc = sign_rc == KMS_SIGNER_ERR_BUF ? KMS_CRL_ERR_BUF
                                           : (sign_rc == KMS_SIGNER_ERR_PKCS11 ? KMS_CRL_ERR_PKCS11 : KMS_CRL_ERR_SIGN);
        goto fail;
    }

    const ASN1_BIT_STRING* out_sig = NULL;
    const X509_ALGOR* out_alg = NULL;
    X509_CRL_get0_signature(crl, &out_sig, &out_alg);
    (void)out_alg;
    ASN1_BIT_STRING* mutable_sig = (ASN1_BIT_STRING*)out_sig;
    if (mutable_sig == NULL || ASN1_BIT_STRING_set(mutable_sig, signature, (int)signature_len) != 1)
    {
        goto fail;
    }
    /* 显式置 bits-left 标志且低三位未用位为 0，避免 DER 写入随机未用位数。 */
    mutable_sig->flags = (long)ASN1_STRING_FLAG_BITS_LEFT;
    (void)kms_mem_unlock_zero(signature, sizeof(signature));
    signature_locked = 0;
    s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;

    *out_crl = crl;
    return KMS_CRL_OK;

fail:
    if (signature_locked != 0)
    {
        (void)kms_mem_unlock_zero(signature, sizeof(signature));
        s_sig_zeroized = all_zero(signature, sizeof(signature)) ? 1 : 0;
    }
    X509_NAME_free(name);
    ASN1_TIME_free(this_update);
    ASN1_TIME_free(next_update);
    X509_CRL_free(crl);
    return rc;
}

int kms_crl_export_der(const X509_CRL* crl, unsigned char* out, size_t cap, size_t* out_len)
{
    if (crl == NULL || out == NULL || cap == 0u || out_len == NULL)
    {
        return KMS_CRL_ERR_INVALID;
    }
    int len = i2d_X509_CRL(crl, NULL);
    if (len <= 0)
    {
        return KMS_CRL_ERR_EXT;
    }
    if ((size_t)len > cap)
    {
        return KMS_CRL_ERR_BUF;
    }
    unsigned char* cursor = out;
    if (i2d_X509_CRL(crl, &cursor) != len)
    {
        return KMS_CRL_ERR_EXT;
    }
    *out_len = (size_t)len;
    return KMS_CRL_OK;
}

int kms_crl_export_pem(const X509_CRL* crl, char* out, size_t cap, size_t* out_len)
{
    if (crl == NULL || out == NULL || cap == 0u || out_len == NULL)
    {
        return KMS_CRL_ERR_INVALID;
    }
    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
    {
        return KMS_CRL_ERR_ALLOC;
    }
    if (PEM_write_bio_X509_CRL(bio, (X509_CRL*)crl) != 1)
    {
        BIO_free(bio);
        return KMS_CRL_ERR_EXT;
    }
    char* data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || data == NULL)
    {
        BIO_free(bio);
        return KMS_CRL_ERR_EXT;
    }
    if ((size_t)len > cap)
    {
        BIO_free(bio);
        return KMS_CRL_ERR_BUF;
    }
    memcpy(out, data, (size_t)len);
    *out_len = (size_t)len;
    BIO_free(bio);
    return KMS_CRL_OK;
}

int kms_crl_sig_buffer_zeroized(void)
{
    return s_sig_zeroized;
}
