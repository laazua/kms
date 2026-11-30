/*
 * src/openssl_p11_signer.c — C3-05 OpenSSL ↔ PKCS#11 签名委托桥接实现
 *
 * OpenSSL 只计算摘要（RSA 另按 PKCS#1 v1.5 封装 DigestInfo），签名唯一经
 * kms_crypto_sign → C_Sign 在 HSM 内完成。摘要与 DigestInfo 缓冲先锁定、用后零化，
 * 并以 volatile 逐字节回读确认。不接收、不缓存、不导出任何私钥字节。
 */
#include "openssl_p11_signer.h"

#include "crypto_ops.h"
#include "mem_guard.h"

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <string.h>

static int s_buffers_zeroized = -1;

static int map_sign_result(int rc)
{
    switch (rc)
    {
    case KMS_CRYPTO_OK:
        return KMS_SIGNER_OK;
    case KMS_CRYPTO_ERR_BUF:
        return KMS_SIGNER_ERR_BUF;
    case KMS_CRYPTO_ERR_INVALID:
        return KMS_SIGNER_ERR_INVALID;
    default:
        return KMS_SIGNER_ERR_PKCS11;
    }
}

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

int kms_p11_signer_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, const unsigned char* data, size_t data_len,
                        int key_algorithm, int digest_nid, unsigned char* out_sig, size_t sig_cap, size_t* out_len)
{
    s_buffers_zeroized = -1;
    if (session == CK_INVALID_HANDLE || key == CK_INVALID_OBJECT_HANDLE || data == NULL || data_len == 0u ||
        out_sig == NULL || sig_cap == 0u || out_len == NULL ||
        (key_algorithm != KMS_KEY_ALG_RSA && key_algorithm != KMS_KEY_ALG_ECDSA))
    {
        return KMS_SIGNER_ERR_INVALID;
    }
    const EVP_MD* md = EVP_get_digestbynid(digest_nid);
    if (md == NULL)
    {
        return KMS_SIGNER_ERR_DIGEST;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned char dinfo[192u];
    memset(digest, 0, sizeof(digest));
    memset(dinfo, 0, sizeof(dinfo));
    if (kms_mem_lock(digest, sizeof(digest)) != KMS_MEM_OK)
    {
        return KMS_SIGNER_ERR_MEM;
    }

    int result = KMS_SIGNER_ERR_DIGEST;
    int dinfo_locked = 0;
    X509_SIG* si = NULL;
    const unsigned char* payload = digest;
    size_t payload_len = 0u;
    unsigned int digest_len = 0u;

    if (EVP_Digest(data, data_len, digest, &digest_len, md, NULL) != 1)
    {
        goto done;
    }
    payload_len = (size_t)digest_len;
    if (key_algorithm == KMS_KEY_ALG_RSA)
    {
        si = X509_SIG_new();
        if (si == NULL)
        {
            result = KMS_SIGNER_ERR_MEM;
            goto done;
        }
        X509_ALGOR* alg = NULL;
        ASN1_OCTET_STRING* octets = NULL;
        X509_SIG_getm(si, &alg, &octets);
        if (alg == NULL || octets == NULL || X509_ALGOR_set0(alg, OBJ_nid2obj(digest_nid), V_ASN1_NULL, NULL) != 1 ||
            ASN1_OCTET_STRING_set(octets, digest, (int)digest_len) != 1)
        {
            goto done;
        }
        int encoded = i2d_X509_SIG(si, NULL);
        if (encoded <= 0 || (size_t)encoded > sizeof(dinfo))
        {
            result = KMS_SIGNER_ERR_BUF;
            goto done;
        }
        if (kms_mem_lock(dinfo, sizeof(dinfo)) != KMS_MEM_OK)
        {
            result = KMS_SIGNER_ERR_MEM;
            goto done;
        }
        dinfo_locked = 1;
        unsigned char* cursor = dinfo;
        int written = i2d_X509_SIG(si, &cursor);
        if (written != encoded)
        {
            result = KMS_SIGNER_ERR_DIGEST;
            goto done;
        }
        payload = dinfo;
        payload_len = (size_t)written;
    }

    result = map_sign_result(kms_crypto_sign(session, key, payload, payload_len, out_sig, sig_cap, out_len));

done:
    if (si != NULL)
    {
        X509_SIG_free(si);
    }
    if (dinfo_locked != 0)
    {
        (void)kms_mem_unlock_zero(dinfo, sizeof(dinfo));
    }
    (void)kms_mem_unlock_zero(digest, sizeof(digest));
    s_buffers_zeroized = all_zero(digest, sizeof(digest)) && all_zero(dinfo, sizeof(dinfo)) ? 1 : 0;
    return result;
}

int kms_signer_buffers_zeroized(void)
{
    return s_buffers_zeroized;
}
