/*
 * src/audit_log.c — R4-05 脱敏审计日志实现。
 *
 * 固定单行白名单输出；key_id/event 清洗；敏感串扫描；敏感缓冲 kms_mem_zeroize；IO 错误可控；不触碰私钥/PIN。
 */
#include "audit_log.h"

#include <stdio.h>
#include <string.h>

/* 敏感子串（小写匹配，大小写不敏感）：命中即不 clean */
static const char* const SENSITIVE_TOKENS[] = {
    "pin=",   "pin",     "private",     "secret", "password", "seed",
    "begin private key", "private key", /* privateKey 由小写化后匹配 privatekey */
    "privatekey",
};

/* 签名位串/私钥 base64 启发式：长 base64/hex 串（>=64 字符）视为不 clean */
#define SIG_RUN_MIN 64u

static int is_base64_char(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
}

static int has_long_base64_run(const char* line)
{
    size_t run = 0u;
    for (const unsigned char* p = (const unsigned char*)line; *p != '\0'; p++)
    {
        if (is_base64_char(*p))
        {
            run++;
            if (run >= SIG_RUN_MIN)
            {
                return 1;
            }
        }
        else
        {
            run = 0u;
        }
    }
    return 0;
}

/* 大小写不敏感子串搜索 */
static int contains_ci(const char* hay, const char* needle)
{
    size_t nl = strlen(needle);
    if (nl == 0u)
    {
        return 1;
    }
    for (const char* p = hay; *p != '\0'; p++)
    {
        size_t i = 0u;
        while (i < nl)
        {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z')
            {
                a = (char)(a - 'A' + 'a');
            }
            if (b >= 'A' && b <= 'Z')
            {
                b = (char)(b - 'A' + 'a');
            }
            if (a != b || a == '\0')
            {
                break;
            }
            i++;
        }
        if (i == nl)
        {
            return 1;
        }
    }
    return 0;
}

int kms_audit_line_is_clean(const char* line)
{
    if (line == NULL)
    {
        return 0;
    }
    for (size_t i = 0u; i < sizeof(SENSITIVE_TOKENS) / sizeof(SENSITIVE_TOKENS[0]); i++)
    {
        if (contains_ci(line, SENSITIVE_TOKENS[i]))
        {
            return 0;
        }
    }
    if (has_long_base64_run(line))
    {
        return 0;
    }
    return 1;
}

/* 字段清洗：仅可打印 ASCII，去 '='，无换行，限长；敏感子串移除；输出 NUL 结尾 */
static void sanitize_field(char* dst, size_t dst_cap, const char* src, size_t src_max)
{
    if (dst == NULL || dst_cap == 0u)
    {
        return;
    }
    size_t out = 0u;
    if (src != NULL)
    {
        for (size_t i = 0u; i < src_max && src[i] != '\0'; i++)
        {
            unsigned char c = (unsigned char)src[i];
            if (c < 0x20u || c > 0x7Eu)
            {
                continue; /* 去非可打印 + 换行 */
            }
            if (c == '=')
            {
                continue; /* 去 = 防字段注入 */
            }
            if (out + 1u < dst_cap)
            {
                dst[out++] = (char)c;
            }
        }
    }
    dst[out] = '\0';
    /* 敏感串移除：若含敏感 token，整体清空（保守，宁可丢字段不泄漏） */
    for (size_t i = 0u; i < sizeof(SENSITIVE_TOKENS) / sizeof(SENSITIVE_TOKENS[0]); i++)
    {
        if (contains_ci(dst, SENSITIVE_TOKENS[i]))
        {
            kms_mem_zeroize(dst, dst_cap);
            dst[0] = '\0';
            return;
        }
    }
}

/* 检查字符串在数组内有 NUL 终止 */
static int field_terminated(const char* s, size_t cap)
{
    return memchr(s, '\0', cap) != NULL;
}

int kms_audit_event_is_whitelisted(const KmsAuditEvent* ev)
{
    if (ev == NULL)
    {
        return 0;
    }
    if (!field_terminated(ev->key_id, KMS_SIGN_REQ_MAX_KEY_ID) || !field_terminated(ev->event, KMS_AUDIT_EVENT_MAX))
    {
        return 0;
    }
    /* 敏感串 / 注入字符 → 不 whitelisted（需先清洗再写入） */
    if (!kms_audit_line_is_clean(ev->key_id) || !kms_audit_line_is_clean(ev->event))
    {
        return 0;
    }
    /* key_id/event 不含 '=' / 换行 */
    if (strchr(ev->key_id, '=') != NULL || strchr(ev->key_id, '\n') != NULL || strchr(ev->key_id, '\r') != NULL)
    {
        return 0;
    }
    if (strchr(ev->event, '=') != NULL || strchr(ev->event, '\n') != NULL || strchr(ev->event, '\r') != NULL)
    {
        return 0;
    }
    return 1;
}

int kms_audit_log_open(KmsAuditLog* log, const char* path)
{
    if (log == NULL || path == NULL || path[0] == '\0')
    {
        return KMS_AUDIT_ERR_INVALID;
    }
    size_t plen = strlen(path);
    if (plen >= KMS_AUDIT_PATH_MAX)
    {
        return KMS_AUDIT_ERR_INVALID;
    }
    /* 截断创建 */
    FILE* fp = fopen(path, "w");
    if (fp == NULL)
    {
        return KMS_AUDIT_ERR_IO;
    }
    if (fclose(fp) != 0)
    {
        return KMS_AUDIT_ERR_IO;
    }
    memset(log->path, 0, sizeof(log->path));
    memcpy(log->path, path, plen);
    log->count = 0u;
    return KMS_AUDIT_OK;
}

int kms_audit_log_write(KmsAuditLog* log, const KmsAuditEvent* ev)
{
    if (log == NULL || ev == NULL || log->path[0] == '\0')
    {
        return KMS_AUDIT_ERR_INVALID;
    }
    /* 白名单 + 清洗：不可信输入先清洗，输出仍 clean */
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID];
    char event[KMS_AUDIT_EVENT_MAX];
    memset(key_id, 0, sizeof(key_id));
    memset(event, 0, sizeof(event));
    sanitize_field(key_id, sizeof(key_id), ev->key_id, KMS_SIGN_REQ_MAX_KEY_ID - 1u);
    sanitize_field(event, sizeof(event), ev->event, KMS_AUDIT_EVENT_MAX - 1u);

    char line[KMS_AUDIT_LINE_MAX];
    int n = snprintf(line, sizeof(line), "ts=%lu event=%s op=%d result=%d session=%lu object=%lu key_id=%s\n",
                     ev->timestamp_ms, event, ev->op, ev->result_code, ev->session, ev->object_handle, key_id);
    if (n <= 0 || (size_t)n >= sizeof(line))
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_INVALID;
    }
    /* 输出行检查：必须 clean */
    if (kms_audit_line_is_clean(line) != 1)
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_INVALID;
    }
    FILE* fp = fopen(log->path, "a");
    if (fp == NULL)
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_IO;
    }
    size_t wrote = fwrite(line, 1u, (size_t)n, fp);
    int close_rc = fclose(fp);
    kms_mem_zeroize(line, sizeof(line));
    kms_mem_zeroize(key_id, sizeof(key_id));
    kms_mem_zeroize(event, sizeof(event));
    if (wrote != (size_t)n || close_rc != 0)
    {
        return KMS_AUDIT_ERR_IO;
    }
    log->count++;
    return KMS_AUDIT_OK;
}

int kms_audit_log_read(const KmsAuditLog* log, char* out, size_t cap, size_t* out_len)
{
    if (log == NULL || out == NULL || out_len == NULL || cap == 0u || log->path[0] == '\0')
    {
        return KMS_AUDIT_ERR_INVALID;
    }
    *out_len = 0u;
    FILE* fp = fopen(log->path, "r");
    if (fp == NULL)
    {
        return KMS_AUDIT_ERR_IO;
    }
    size_t total = 0u;
    size_t r;
    /* 留 1 字节给 NUL；读回脱敏内容 */
    while (total + 1u < cap && (r = fread(out + total, 1u, cap - 1u - total, fp)) > 0u)
    {
        total += r;
    }
    if (ferror(fp))
    {
        (void)fclose(fp);
        kms_mem_zeroize(out, cap);
        return KMS_AUDIT_ERR_IO;
    }
    (void)fclose(fp);
    out[total] = '\0';
    *out_len = total;
    return KMS_AUDIT_OK;
}

int kms_audit_log_close(KmsAuditLog* log)
{
    if (log == NULL)
    {
        return KMS_AUDIT_ERR_INVALID;
    }
    kms_mem_zeroize(log->path, sizeof(log->path));
    /* count 保留供查询；path 清空防再写 */
    return KMS_AUDIT_OK;
}

size_t kms_audit_log_count(const KmsAuditLog* log)
{
    if (log == NULL)
    {
        return 0u;
    }
    return log->count;
}
