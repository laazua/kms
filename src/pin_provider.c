/*
 * src/pin_provider.c — PIN 获取配置实现（K2-10）
 *
 * 三种来源均由配置显式选择：环境变量经 getenv 读取（与 kms_pkcs11_read_pin_env
 * 同口径，但不硬编码任何 PIN）、受控文件由配置路径读取、外部代理由注入回调提供。
 * PIN 缓冲先 mlock 锁定再写入，用后由 kms_pin_release 显式零化并解锁。
 */
#include "pin_provider.h"

#include "mem_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 把已读取的 PIN 拷入锁定缓冲；长度先校验，避免越界 */
static int pin_copy_locked(KmsPinBuffer* out_pin, const unsigned char* value, size_t len)
{
    if (len == 0u)
    {
        return KMS_PIN_ERR_NOT_FOUND;
    }
    if (len > KMS_PIN_MAX_LEN)
    {
        return KMS_PIN_ERR_TOO_LONG;
    }
    if (kms_mem_lock(out_pin->bytes, KMS_PIN_MAX_LEN) != KMS_MEM_OK)
    {
        return KMS_PIN_ERR_LOCK;
    }
    memcpy(out_pin->bytes, value, len);
    out_pin->len = len;
    out_pin->locked = 1;
    return KMS_PIN_OK;
}

static int pin_acquire_env(const KmsPinConfig* config, KmsPinBuffer* out_pin)
{
    if (config->env_name == NULL || config->env_name[0] == '\0')
    {
        return KMS_PIN_ERR_CONFIG;
    }
    const char* value = getenv(config->env_name);
    if (value == NULL || value[0] == '\0')
    {
        return KMS_PIN_ERR_NOT_FOUND;
    }
    return pin_copy_locked(out_pin, (const unsigned char*)value, strlen(value));
}

static int pin_acquire_file(const KmsPinConfig* config, KmsPinBuffer* out_pin)
{
    if (config->file_path == NULL || config->file_path[0] == '\0')
    {
        return KMS_PIN_ERR_CONFIG;
    }
    FILE* fp = fopen(config->file_path, "rb");
    if (fp == NULL)
    {
        return KMS_PIN_ERR_IO;
    }
    if (kms_mem_lock(out_pin->bytes, KMS_PIN_MAX_LEN) != KMS_MEM_OK)
    {
        (void)fclose(fp);
        return KMS_PIN_ERR_LOCK;
    }
    size_t len = fread(out_pin->bytes, 1u, KMS_PIN_MAX_LEN, fp);
    int read_error = ferror(fp);
    /* 仅在流未处于 EOF/错误态时再读一字节，判断是否超长 */
    int extra = (read_error || feof(fp)) ? EOF : fgetc(fp);
    (void)fclose(fp);
    if (read_error)
    {
        (void)kms_mem_unlock_zero(out_pin->bytes, KMS_PIN_MAX_LEN);
        return KMS_PIN_ERR_IO;
    }
    if (extra != EOF || len > KMS_PIN_MAX_LEN)
    {
        (void)kms_mem_unlock_zero(out_pin->bytes, KMS_PIN_MAX_LEN);
        return KMS_PIN_ERR_TOO_LONG;
    }
    /* 受控文件允许一个行尾换行，读取后不保留 */
    if (len > 0u && out_pin->bytes[len - 1u] == '\n')
    {
        --len;
        if (len > 0u && out_pin->bytes[len - 1u] == '\r')
        {
            --len;
        }
    }
    if (len == 0u)
    {
        (void)kms_mem_unlock_zero(out_pin->bytes, KMS_PIN_MAX_LEN);
        return KMS_PIN_ERR_NOT_FOUND;
    }
    out_pin->len = len;
    out_pin->locked = 1;
    return KMS_PIN_OK;
}

static int pin_acquire_agent(const KmsPinConfig* config, KmsPinBuffer* out_pin)
{
    if (config->agent_cb == NULL)
    {
        return KMS_PIN_ERR_CONFIG;
    }
    if (kms_mem_lock(out_pin->bytes, KMS_PIN_MAX_LEN) != KMS_MEM_OK)
    {
        return KMS_PIN_ERR_LOCK;
    }
    size_t len = 0u;
    int rc = config->agent_cb(out_pin->bytes, KMS_PIN_MAX_LEN, &len, config->agent_ctx);
    if (rc != 0)
    {
        (void)kms_mem_unlock_zero(out_pin->bytes, KMS_PIN_MAX_LEN);
        return KMS_PIN_ERR_SOURCE;
    }
    if (len == 0u || len > KMS_PIN_MAX_LEN)
    {
        (void)kms_mem_unlock_zero(out_pin->bytes, KMS_PIN_MAX_LEN);
        return len == 0u ? KMS_PIN_ERR_NOT_FOUND : KMS_PIN_ERR_TOO_LONG;
    }
    out_pin->len = len;
    out_pin->locked = 1;
    return KMS_PIN_OK;
}

int kms_pin_acquire(const KmsPinConfig* config, KmsPinBuffer* out_pin)
{
    if (config == NULL || out_pin == NULL || out_pin->locked != 0)
    {
        return KMS_PIN_ERR_INVALID;
    }
    memset(out_pin->bytes, 0, sizeof(out_pin->bytes));
    out_pin->len = 0u;
    switch (config->source)
    {
    case KMS_PIN_SOURCE_ENV:
        return pin_acquire_env(config, out_pin);
    case KMS_PIN_SOURCE_FILE:
        return pin_acquire_file(config, out_pin);
    case KMS_PIN_SOURCE_AGENT:
        return pin_acquire_agent(config, out_pin);
    default:
        return KMS_PIN_ERR_CONFIG;
    }
}

int kms_pin_release(KmsPinBuffer* pin)
{
    if (pin == NULL || pin->locked == 0)
    {
        return KMS_PIN_ERR_INVALID;
    }
    int rc = kms_mem_unlock_zero(pin->bytes, KMS_PIN_MAX_LEN);
    pin->len = 0u;
    pin->locked = 0;
    return rc == KMS_MEM_OK ? KMS_PIN_OK : KMS_PIN_ERR_LOCK;
}
