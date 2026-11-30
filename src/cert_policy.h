/*
 * src/cert_policy.h — C3-02 证书策略加载与校验公共接口
 *
 * 从键值式策略文件加载 Subject / SAN / KeyUsage / BasicConstraints 规则，对 csr_parser
 * 产出的结构化视图做策略判定。接口不接收私钥材料，不产生证书或签名（签发归 S3.2）。
 */
#ifndef KMS_CERT_POLICY_H_
#define KMS_CERT_POLICY_H_

#include "csr_parser.h"

#include <stddef.h>

/* 校验返回码：0 通过，负数可控错误 */
#define KMS_POLICY_OK 0
#define KMS_POLICY_ERR_INVALID (-1)
#define KMS_POLICY_ERR_IO (-2)
#define KMS_POLICY_ERR_FORMAT (-3)
#define KMS_POLICY_ERR_VIOLATION (-4)
#define KMS_POLICY_ERR_NOMEM (-5)

#define KMS_POLICY_MAX_ENTRIES 16u
#define KMS_POLICY_KEY_MAX 48u
#define KMS_POLICY_VALUE_MAX 512u

typedef struct
{
    char key[KMS_POLICY_MAX_ENTRIES][KMS_POLICY_KEY_MAX];
    char value[KMS_POLICY_MAX_ENTRIES][KMS_POLICY_VALUE_MAX];
    size_t count;
} KmsCertPolicy;

/**
 * 加载键值式策略文件（# 开头为注释，key=value 逐行）。文件路径由调用方给出，
 * 源码不硬编码任何策略值。
 * @return KMS_POLICY_OK / KMS_POLICY_ERR_INVALID / KMS_POLICY_ERR_IO / KMS_POLICY_ERR_FORMAT
 */
int kms_policy_load(const char* path, KmsCertPolicy* out, char* err, size_t err_cap);

/**
 * 按策略校验 CSR 视图：Subject 允许列表、SAN 类型与 DNS 后缀/IP、KeyUsage 必需/禁止位、
 * BasicConstraints CA 与 pathLen 上限。违规时 err 写入指明字段与原因的可读信息。
 * @return KMS_POLICY_OK 通过；KMS_POLICY_ERR_VIOLATION 拒绝；其他为参数/配置错误
 */
int kms_policy_validate(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap);

#endif /* KMS_CERT_POLICY_H_ */
