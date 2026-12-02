/*
 * src/crl_issuer.h — C3-06 CRL 生成与 HSM 保护密钥签名接口
 *
 * 入参只含公开参数、吊销条目与 HSM 私钥句柄，不设任何私钥材料入参/出参。
 * X.509/CRL 结构由 OpenSSL X509_CRL 构造，签名经 openssl_p11_signer → crypto_ops
 * 的 kms_crypto_sign → C_Sign 在 HSM 内完成，应用只持句柄与公开 CRL。
 */
#ifndef KMS_CRL_ISSUER_H_
#define KMS_CRL_ISSUER_H_

#include "pkcs11_adapter.h"

#include <openssl/x509.h>

#include <stddef.h>
#include <stdint.h>

#define KMS_CRL_OK 0
#define KMS_CRL_ERR_INVALID (-1)
#define KMS_CRL_ERR_ALLOC (-2)
#define KMS_CRL_ERR_EXT (-3)
#define KMS_CRL_ERR_PKCS11 (-4)
#define KMS_CRL_ERR_BUF (-5)
#define KMS_CRL_ERR_SIGN (-6)

typedef struct KmsCrlParams
{
    const char* issuer_cn; /* 签发者 CN（公开材料） */
    long crl_number;       /* CRL Number 扩展值 */
    int validity_days;     /* nextUpdate = thisUpdate + validity_days，须 > 0 */
    int key_algorithm;     /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
} KmsCrlParams;

typedef struct KmsRevokedEntry
{
    long serial;                 /* 吊销证书序列号 */
    const char* revocation_time; /* OpenSSL 可解析的 ASN.1 时间字符串 */
    int reason_code;             /* -1 表示不写 CRLReason 扩展 */
} KmsRevokedEntry;

typedef struct KmsCrlParamsV2
{
    const char* issuer_cn; /* 同 v1 */
    uint64_t crl_number;   /* CRL Number，0..UINT64_MAX */
    int validity_days;     /* 同 v1，须 > 0 */
    int key_algorithm;     /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
} KmsCrlParamsV2;

typedef struct KmsRevokedEntryV2
{
    const char* serial_hex;      /* 证书 serial，hex [0-9a-fA-F]，长度 1-64，不带 0x 前缀 */
    const char* revocation_time; /* 同 v1，OpenSSL 可解析的 ASN.1 时间字符串 */
    int reason_code;             /* 同 v1：-1 表示不写 CRLReason 扩展 */
} KmsRevokedEntryV2;

/** 用 HSM 私钥句柄签发 CRL；输出 X509_CRL 由调用方 X509_CRL_free 释放。 */
int kms_crl_issue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsCrlParams* params,
                  const KmsRevokedEntry* revoked, size_t revoked_count, X509_CRL** out_crl);

/* 与 kms_crl_issue 行为/错误码语义一致；支持 hex serial 与 uint64_t crl_number。 */
int kms_crl_issue_v2(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsCrlParamsV2* params,
                     const KmsRevokedEntryV2* revoked, size_t revoked_count, X509_CRL** out_crl);

/** 公开材料导出：DER / PEM，失败返回负错误码。 */
int kms_crl_export_der(const X509_CRL* crl, unsigned char* out, size_t cap, size_t* out_len);
int kms_crl_export_pem(const X509_CRL* crl, char* out, size_t cap, size_t* out_len);

/** 仅测试用：最近一次签名的临时缓冲是否已 volatile 回读为全零。 */
int kms_crl_sig_buffer_zeroized(void);

#endif /* KMS_CRL_ISSUER_H_ */
