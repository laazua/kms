/*
 * src/cert_issuer.h — C3-03/C3-04 终端证书与子 CA 证书签发接口
 *
 * 用 OpenSSL X509 / X509V3_EXT 构造证书结构，Subject / SAN / KeyUsage / BasicConstraints
 * 来自 KmsCsrView；CRLDistributionPoints 来自策略的 crl.uri 键（不从 CSR 视图取）。
 * 入参只包含公开材料与 HSM 私钥句柄，不设任何私钥材料入参/出参。
 * 结构签名经 openssl_p11_signer 委托 HSM 的 C_Sign，应用只持句柄与公开证书。
 */
#ifndef KMS_CERT_ISSUER_H_
#define KMS_CERT_ISSUER_H_

#include "cert_policy.h"
#include "csr_parser.h"
#include "key_manager.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stddef.h>

#define KMS_ISSUE_OK 0
#define KMS_ISSUE_ERR_INVALID (-1)
#define KMS_ISSUE_ERR_POLICY (-2)
#define KMS_ISSUE_ERR_ALLOC (-3)
#define KMS_ISSUE_ERR_EXT (-4)
#define KMS_ISSUE_ERR_PKCS11 (-5)
#define KMS_ISSUE_ERR_BUF (-6)
#define KMS_ISSUE_ERR_SIGN (-7)

typedef struct KmsIssueParams
{
    const KmsCsrView* csr;       /* Subject / SAN / KeyUsage / BasicConstraints 来源 */
    const KmsCertPolicy* policy; /* 提供唯一 crl.uri 来源 */
    EVP_PKEY* subject_pubkey;    /* 仅公钥，来自 CSR 的 SubjectPublicKeyInfo */
    const char* issuer_cn;       /* 签发者 CN（公开材料） */
    long serial;                 /* 正整数序列号 */
    int validity_days;           /* 有效期天数，> 0 */
    int pathlen;                 /* 子 CA pathLenConstraint，-1 表示不设置 */
    int key_algorithm;           /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
} KmsIssueParams;

/** 用 HSM 子 CA 私钥句柄签发终端证书（CA:FALSE），输出 X509 由调用方 X509_free 释放。 */
int kms_cert_issue_terminal(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsIssueParams* params,
                            X509** out_cert);

/** 用 HSM 子 CA 私钥句柄签发子 CA 证书（CA:TRUE + pathLen）。 */
int kms_cert_issue_subca(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const KmsIssueParams* params,
                         X509** out_cert);

/** 公开材料导出：DER / PEM，失败返回负错误码。 */
int kms_cert_export_der(const X509* cert, unsigned char* out, size_t cap, size_t* out_len);
int kms_cert_export_pem(const X509* cert, char* out, size_t cap, size_t* out_len);

/** 仅测试用：最近一次签发的签名临时缓冲是否已 volatile 回读为全零。 */
int kms_cert_sig_buffer_zeroized(void);

#endif /* KMS_CERT_ISSUER_H_ */
