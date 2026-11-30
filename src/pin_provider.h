/*
 * src/pin_provider.h — PIN 获取配置（K2-10）
 *
 * 按配置选择来源：环境变量 / 受控文件 / 外部代理。源码无任何 PIN 字面量，
 * 伪 PIN 只由调用方注入。PIN 缓冲经 mem_guard 锁定，调用方用后必须显式释放零化。
 */
#ifndef KMS_PIN_PROVIDER_H_
#define KMS_PIN_PROVIDER_H_

#include <stddef.h>

#define KMS_PIN_OK 0
#define KMS_PIN_ERR_INVALID (-1)
#define KMS_PIN_ERR_CONFIG (-2)
#define KMS_PIN_ERR_SOURCE (-3)
#define KMS_PIN_ERR_TOO_LONG (-4)
#define KMS_PIN_ERR_NOT_FOUND (-5)
#define KMS_PIN_ERR_LOCK (-6)
#define KMS_PIN_ERR_IO (-7)

#define KMS_PIN_SOURCE_ENV 1
#define KMS_PIN_SOURCE_FILE 2
#define KMS_PIN_SOURCE_AGENT 3
#define KMS_PIN_MAX_LEN 128u

/**
 * 外部代理回调：把 PIN 写入 buf（不含硬编码），输出长度到 out_len。
 * @return 成功 0，失败为负数
 */
typedef int (*KmsPinAgentCb)(unsigned char* buf, size_t cap, size_t* out_len, void* ctx);

typedef struct KmsPinConfig
{
    int source;             /* KMS_PIN_SOURCE_ENV / FILE / AGENT */
    const char* env_name;   /* ENV 来源必填 */
    const char* file_path;  /* FILE 来源必填 */
    KmsPinAgentCb agent_cb; /* AGENT 来源必填 */
    void* agent_ctx;        /* AGENT 来源透传给回调 */
} KmsPinConfig;

typedef struct KmsPinBuffer
{
    unsigned char bytes[KMS_PIN_MAX_LEN];
    size_t len;
    int locked;
} KmsPinBuffer;

/**
 * 按配置来源读取 PIN 到已锁定缓冲（只输出缓冲与长度）。
 * 缺失、过长、来源禁用或读取失败均返回可控负错误码，不崩溃。
 */
int kms_pin_acquire(const KmsPinConfig* config, KmsPinBuffer* out_pin);

/** 用后显式零化并解锁，返回 KMS_PIN_OK 或内存错误码。 */
int kms_pin_release(KmsPinBuffer* pin);

#endif /* KMS_PIN_PROVIDER_H_ */
