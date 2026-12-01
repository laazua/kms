/*
 * src/cert_acl.h — R4-02 基于客户端证书 Subject CN 的访问控制
 *
 * 简单行格式：allow <subject_cn> <ops> <key_id,...>
 *   ops 为十进制位掩码，位 1<<(op-1) 对应 KMS_SIGN_OP_*；
 * 仅对表中明确授权的操作与密钥标识放行；未授权/不在表/字段异常一律 KMS_ACL_ERR_DENIED。
 * 用 X509_get_subject_name + X509_NAME_get_index_by_NID(NID_commonName) 取 CN。
 */
#ifndef KMS_CERT_ACL_H_
#define KMS_CERT_ACL_H_

#include "sign_request.h"

#include <openssl/x509.h>

#include <stddef.h>

#define KMS_ACL_OK 0
#define KMS_ACL_ERR_DENIED (-1)
#define KMS_ACL_ERR_INVALID (-2)
#define KMS_ACL_ERR_ALLOC (-3)
#define KMS_ACL_SUBJECT_MAX 128
#define KMS_ACL_MAX_ENTRIES 64
#define KMS_ACL_MAX_KEY_IDS 16

typedef struct KmsAclEntry
{
    char subject_cn[KMS_ACL_SUBJECT_MAX];
    unsigned int allowed_ops; /* 位 1<<(op-1) */
    char key_ids[KMS_ACL_MAX_KEY_IDS][KMS_SIGN_REQ_MAX_KEY_ID];
    size_t key_id_count;
} KmsAclEntry;

int kms_acl_load(const char* acl_file, KmsAclEntry* out, size_t cap, size_t* out_count, char* err, size_t err_cap);
int kms_acl_authorize(const KmsAclEntry* entries, size_t count, X509* peer_cert, int op, const char* key_id);

#endif /* KMS_CERT_ACL_H_ */
