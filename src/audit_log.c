/*
 * src/audit_log.c — R4-05/S6.1 脱敏审计日志实现。
 *
 * 固定单行白名单输出；key_id/event/serial/fp/subject_cn 清洗；敏感串扫描；
 * 敏感缓冲 kms_mem_zeroize；IO 错误可控；不触碰私钥/PIN。
 * S6.1: 追加 serial/fp/subject_cn 字段，LINE_MAX 1024，事件码 6101-6109。
 */
#include "audit_log.h"

#include <stdio.h>
#include <string.h>

static const char* const SENSITIVE_TOKENS[] = {
    "pin=",      "pin",         "private", "secret", "password", "seed",
    "begin private key", "private key", "privatekey",
};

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
                continue;
            }
            if (c == '=')
            {
                continue;
            }
            if (out + 1u < dst_cap)
            {
                dst[out++] = (char)c;
            }
        }
    }
    dst[out] = '\0';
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

static int is_hex_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int sanitize_hex_field(char* dst, size_t dst_cap, const char* src, size_t max_len, int must_len64)
{
    if (dst == NULL || dst_cap == 0u)
    {
        return 0;
    }
    dst[0] = '\0';
    if (src == NULL || src[0] == '\0')
    {
        return 1; /* 空允许 */
    }
    size_t n = 0u;
    for (size_t i = 0u; src[i] != '\0'; ++i)
    {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c > 0x7Eu || c == '=' || c == '\n' || c == '\r')
        {
            return 0;
        }
        if (!is_hex_char((char)c))
        {
            return 0;
        }
        ++n;
        if (n > max_len)
        {
            return 0;
        }
    }
    if (must_len64 && n != 64u)
    {
        return 0;
    }
    if (n + 1u > dst_cap)
    {
        return 0;
    }
    for (size_t i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
    dst[n] = '\0';
    return 1;
}

static int field_terminated(const char* s, size_t cap)
{
    return memchr(s, '\0', cap) != NULL;
}

static int is_clean_stage_char(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '=' ||
           c == '.' || c == '-';
}

int kms_audit_event_is_whitelisted(const KmsAuditEvent* ev)
{
    static const char* const WHITELIST[] = {
        /* S6.1/S6.2 事件（spec-6 §171 / sprint-6.1/6.2） */
        "CERT_ISSUE",
        "CERT_ISSUE_REGISTRY_FAIL",
        "CERT_QUERY",
        "CERT_LIST",
        "REGISTRY_CORRUPT_TAIL",
        "REGISTRY_WARNING",
        "CERT_REVOKE",
        "CRL_PUBLISH",
        "CRL_PUBLISH_RECOVERED",
        /* 既有兼容事件 */
        "sign",
        "issue",
        "ops",
        "failover",
        "config",
    };
    if (ev == NULL)
    {
        return 0;
    }
    if (!field_terminated(ev->key_id, KMS_SIGN_REQ_MAX_KEY_ID) || !field_terminated(ev->event, KMS_AUDIT_EVENT_MAX))
    {
        return 0;
    }
    if (!field_terminated(ev->serial, sizeof(ev->serial)) ||
        !field_terminated(ev->fingerprint_sha256, sizeof(ev->fingerprint_sha256)) ||
        !field_terminated(ev->subject_cn, sizeof(ev->subject_cn)) || !field_terminated(ev->crl_stage, sizeof(ev->crl_stage)) ||
        !field_terminated(ev->who, sizeof(ev->who)))
    {
        return 0;
    }
    if (!kms_audit_line_is_clean(ev->key_id) || !kms_audit_line_is_clean(ev->event) ||
        !kms_audit_line_is_clean(ev->subject_cn) || !kms_audit_line_is_clean(ev->who))
    {
        return 0;
    }
    if (strchr(ev->key_id, '=') != NULL || strchr(ev->key_id, '\n') != NULL || strchr(ev->key_id, '\r') != NULL)
    {
        return 0;
    }
    if (strchr(ev->event, '=') != NULL || strchr(ev->event, '\n') != NULL || strchr(ev->event, '\r') != NULL)
    {
        return 0;
    }
    if (strchr(ev->subject_cn, '=') != NULL || strchr(ev->subject_cn, '\n') != NULL || strchr(ev->subject_cn, '\r') != NULL)
    {
        return 0;
    }
    if (strchr(ev->who, '=') != NULL || strchr(ev->who, '\n') != NULL || strchr(ev->who, '\r') != NULL)
    {
        return 0;
    }
    /* crl_stage: empty or allowed chars only */
    for (size_t i = 0u; ev->crl_stage[i] != '\0'; ++i)
    {
        if (i >= sizeof(ev->crl_stage) - 1u)
        {
            return 0;
        }
        unsigned char c = (unsigned char)ev->crl_stage[i];
        if (c < 0x20u || c > 0x7Eu || !is_clean_stage_char((char)c))
        {
            return 0;
        }
    }
    /* serial/fp: 空或合法 hex */
    {
        char tmp[65];
        if (!sanitize_hex_field(tmp, sizeof(tmp), ev->serial, 64u, 0))
        {
            return 0;
        }
        if (!sanitize_hex_field(tmp, sizeof(tmp), ev->fingerprint_sha256, 64u, 0))
        {
            return 0;
        }
        /* fp 若非空必须 64 */
        if (ev->fingerprint_sha256[0] != '\0' && strlen(ev->fingerprint_sha256) != 64u)
        {
            return 0;
        }
    }
    /* 事件名必须在白名单内（字段已清洁） */
    {
        size_t i;
        for (i = 0u; i < sizeof(WHITELIST) / sizeof(WHITELIST[0]); ++i)
        {
            if (strcmp(ev->event, WHITELIST[i]) == 0)
            {
                return 1;
            }
        }
    }
    return 0;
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
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID];
    char event[KMS_AUDIT_EVENT_MAX];
    char serial[65];
    char fp[65];
    char subject_cn[257];
    char crl_stage[32];
    char who[257];
    memset(key_id, 0, sizeof(key_id));
    memset(event, 0, sizeof(event));
    memset(serial, 0, sizeof(serial));
    memset(fp, 0, sizeof(fp));
    memset(subject_cn, 0, sizeof(subject_cn));
    memset(crl_stage, 0, sizeof(crl_stage));
    memset(who, 0, sizeof(who));
    sanitize_field(key_id, sizeof(key_id), ev->key_id, KMS_SIGN_REQ_MAX_KEY_ID - 1u);
    sanitize_field(event, sizeof(event), ev->event, KMS_AUDIT_EVENT_MAX - 1u);
    sanitize_field(subject_cn, sizeof(subject_cn), ev->subject_cn, 256u);
    sanitize_field(who, sizeof(who), ev->who, 256u);
    /* crl_stage: only allowed chars */
    {
        size_t o = 0u;
        for (size_t i = 0u; i < sizeof(ev->crl_stage) && ev->crl_stage[i] != '\0'; ++i)
        {
            char c = ev->crl_stage[i];
            if (is_clean_stage_char(c) && o + 1u < sizeof(crl_stage))
            {
                crl_stage[o++] = c;
            }
        }
        crl_stage[o] = '\0';
    }
    if (!sanitize_hex_field(serial, sizeof(serial), ev->serial, 64u, 0))
    {
        kms_mem_zeroize(serial, sizeof(serial));
        kms_mem_zeroize(key_id, sizeof(key_id));
        kms_mem_zeroize(event, sizeof(event));
        kms_mem_zeroize(subject_cn, sizeof(subject_cn));
        kms_mem_zeroize(who, sizeof(who));
        kms_mem_zeroize(crl_stage, sizeof(crl_stage));
        return KMS_AUDIT_ERR_INVALID;
    }
    if (!sanitize_hex_field(fp, sizeof(fp), ev->fingerprint_sha256, 64u, 0))
    {
        kms_mem_zeroize(fp, sizeof(fp));
        kms_mem_zeroize(serial, sizeof(serial));
        kms_mem_zeroize(key_id, sizeof(key_id));
        kms_mem_zeroize(event, sizeof(event));
        kms_mem_zeroize(subject_cn, sizeof(subject_cn));
        kms_mem_zeroize(who, sizeof(who));
        kms_mem_zeroize(crl_stage, sizeof(crl_stage));
        return KMS_AUDIT_ERR_INVALID;
    }
    if (fp[0] != '\0' && strlen(fp) != 64u)
    {
        kms_mem_zeroize(fp, sizeof(fp));
        kms_mem_zeroize(serial, sizeof(serial));
        kms_mem_zeroize(key_id, sizeof(key_id));
        kms_mem_zeroize(event, sizeof(event));
        kms_mem_zeroize(subject_cn, sizeof(subject_cn));
        kms_mem_zeroize(who, sizeof(who));
        kms_mem_zeroize(crl_stage, sizeof(crl_stage));
        return KMS_AUDIT_ERR_INVALID;
    }

    char line[KMS_AUDIT_LINE_MAX];
    int n = snprintf(line, sizeof(line),
                     "ts=%lu event=%s op=%d result=%d session=%lu object=%lu key_id=%s serial=%s fp=%s subject_cn=%s crl_number=%lu crl_stage=%s who=%s\n",
                     ev->timestamp_ms, event, ev->op, ev->result_code, ev->session, ev->object_handle, key_id, serial, fp,
                     subject_cn, ev->crl_number, crl_stage, who);
    if (n <= 0 || (size_t)n >= sizeof(line))
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_INVALID;
    }
    if (kms_audit_line_is_clean(line) != 1)
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_INVALID;
    }
    FILE* fpw = fopen(log->path, "a");
    if (fpw == NULL)
    {
        kms_mem_zeroize(line, sizeof(line));
        return KMS_AUDIT_ERR_IO;
    }
    size_t wrote = fwrite(line, 1u, (size_t)n, fpw);
    int close_rc = fclose(fpw);
    kms_mem_zeroize(line, sizeof(line));
    kms_mem_zeroize(key_id, sizeof(key_id));
    kms_mem_zeroize(event, sizeof(event));
    kms_mem_zeroize(serial, sizeof(serial));
    kms_mem_zeroize(fp, sizeof(fp));
    kms_mem_zeroize(subject_cn, sizeof(subject_cn));
    kms_mem_zeroize(crl_stage, sizeof(crl_stage));
    kms_mem_zeroize(who, sizeof(who));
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
