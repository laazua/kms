/*
 * src/ip_acl.h — R4-03 访问源 IP/网段白名单
 *
 * 简单行格式：allow <IPv4 点分十进制或 CIDR>；命中返回 KMS_IP_ACL_OK，
 * 未命中返回 KMS_IP_ACL_ERR_DENIED；非法格式返回 KMS_IP_ACL_ERR_INVALID。
 */
#ifndef KMS_IP_ACL_H_
#define KMS_IP_ACL_H_

#include <stddef.h>

#define KMS_IP_ACL_OK 0
#define KMS_IP_ACL_ERR_DENIED (-1)
#define KMS_IP_ACL_ERR_INVALID (-2)
#define KMS_IP_ACL_ERR_ALLOC (-3)
#define KMS_IP_ACL_MAX_RULES 64
#define KMS_IP_STR_MAX 64

typedef struct KmsIpAcl
{
    char rules[KMS_IP_ACL_MAX_RULES][KMS_IP_STR_MAX];
    size_t count;
} KmsIpAcl;

int kms_ip_acl_load(const char* path, KmsIpAcl* out, char* err, size_t err_cap);
int kms_ip_acl_check(const KmsIpAcl* acl, const char* src_ip);

#endif /* KMS_IP_ACL_H_ */
