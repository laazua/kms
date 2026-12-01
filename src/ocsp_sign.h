/*
 * src/ocsp_sign.h — C3-07 OCSP 响应签名接口签名定义（仅接口，无 .c、无实现）
 *
 * 仅接口签名定义、供阶段 4/5 实现 OCSP 响应器时接入；本 sprint 不实现 OCSP 服务、
 * 不产生响应字节、不链接符号。返回值沿用 src/openssl_p11_signer.h 的 KMS_SIGNER_*；
 * key_algorithm 沿用 KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA，digest_nid 如 NID_sha256。
 * 入参只含公开摘要与 HSM 私钥句柄，不设任何私钥材料入参/出参。
 */
#ifndef KMS_OCSP_SIGN_H_
#define KMS_OCSP_SIGN_H_

#include "key_manager.h"

#include <stddef.h>

/**
 * 阶段 4/5 预留：用 HSM 私钥句柄对 OCSP 响应的待签字节签名。
 * 实现时必须经 openssl_p11_signer → crypto_ops 的 kms_crypto_sign → C_Sign 委托 HSM。
 */
int kms_ocsp_sign_response(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key, const unsigned char* tbs,
                           size_t tbs_len, int key_algorithm, int digest_nid, unsigned char* out_sig, size_t sig_cap,
                           size_t* out_len);

#endif /* KMS_OCSP_SIGN_H_ */
