/*
 * src/server_config.h — R4-06 配置集中管理
 *
 * 键值式配置（# 注释、key=value 逐行）；固定键口径；未知键拒绝；非法值拒绝；
 * 源码不硬编码任何值；不含任何 PIN 字面量键；PIN 本身只经 pin_provider（环境变量/受控文件/外部代理）运行时取得；
 * 配置只写 pin.source=env|file + pin.env + pin.file。不改 rest_server / pin_provider 接口；不新造第二套构建变量。
 */
#ifndef KMS_SERVER_CONFIG_H_
#define KMS_SERVER_CONFIG_H_

#include "pin_provider.h"
#include "rest_server.h"

#include <stddef.h>

#define KMS_CFG_OK 0
#define KMS_CFG_ERR_INVALID (-1)
#define KMS_CFG_ERR_IO (-2)
#define KMS_CFG_ERR_FORMAT (-3)
#define KMS_CFG_ERR_NOMEM (-4)
#define KMS_CFG_STR_MAX 512u

/* 键值式配置；源码不硬编码任何值；不含任何 PIN 字面量键 */
typedef struct KmsServerSettings
{
    /* R4-06 HSM（生产 PKCS11_INC/PKCS11_LIB 对应；本机无厂商库列环境验证项） */
    char pkcs11_lib[KMS_CFG_STR_MAX];         /* HSM 库路径 pkcs11.lib */
    char pkcs11_token_label[KMS_CFG_STR_MAX]; /* 令牌标签 pkcs11.token_label */
    char key_label[KMS_CFG_STR_MAX];          /* 密钥标签 key.label（kms_key_find_by_label） */
    char cert_policy_file[KMS_CFG_STR_MAX];   /* 证书策略文件 cert.policy.file（kms_policy_load） */
    /* R4-06 mTLS 证书路径（沿用 S4.1 键名） */
    char tls_ca_file[KMS_CFG_STR_MAX];   /* tls.ca */
    char tls_cert_file[KMS_CFG_STR_MAX]; /* tls.crt */
    char tls_key_file[KMS_CFG_STR_MAX];  /* tls.key */
    int tls_min_version;                 /* tls.min_version=1.2 → TLS1_2_VERSION 恒为下限，不可降级 */
    /* R4-03 沿用 */
    char listen_addr[KMS_CFG_STR_MAX];
    int port;
    char network_zone[KMS_CFG_STR_MAX];
    char acl_file[KMS_CFG_STR_MAX];
    char ip_acl_file[KMS_CFG_STR_MAX];
    /* R4-06 PIN 获取方式（PIN 本身绝不入配置） */
    int pin_source;                      /* pin.source=env|file → KMS_PIN_SOURCE_ENV/FILE（AGENT 经 API 注入，不经配置文件） */
    char pin_env_name[KMS_CFG_STR_MAX];  /* pin.env：环境变量名（值由部署环境注入，本文件不含口令） */
    char pin_file_path[KMS_CFG_STR_MAX]; /* pin.file：受控文件路径（非口令内容） */
    /* S6.1 新增 */
    char cert_registry_path[KMS_CFG_STR_MAX]; /* 默认 data/cert-registry.jsonl */
    char crl_output_path[KMS_CFG_STR_MAX];    /* 默认 data/kms.crl.der，S6.1 仅校验/存储 */
    int crl_validity_seconds;                 /* 默认 86400，范围 3600-2592000 */
    int cert_list_default_limit;              /* 默认 50，范围 1-100 */
    int cert_list_max_limit;                  /* 配置若存在必须等于 100，否则拒绝加载 */
} KmsServerSettings;

int kms_server_config_load(const char* path, KmsServerSettings* out, char* err, size_t err_cap);
int kms_server_config_validate(const KmsServerSettings* cfg, char* err, size_t err_cap); /* 必填非空；tls.min_version=1.2 不可降级；无 PIN 字面量；不打开被引用文件 */
int kms_server_config_to_rest(const KmsServerSettings* in, KmsServerConfig* out);       /* 复用 rest_server，不改其接口 */
int kms_server_config_pin(const KmsServerSettings* in, KmsPinConfig* out);               /* 复用 pin_provider，不取 PIN */
int kms_server_config_no_pin_literal(const char* path); /* 仅测试用：文件无 pin 值字面量；未知 pin 值键被拒；1 干净，0 发现，<0 错误 */

#endif /* KMS_SERVER_CONFIG_H_ */
