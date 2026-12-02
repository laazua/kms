/*
 * src/server_config.c — R4-06 配置集中管理实现。固定键口径；未知键拒；非法值拒；无 PIN 字面量；
 * PIN 本身只经 pin_provider 运行时取得；不改 rest_server / pin_provider 接口；不打开被引用文件（validate）。
 */
#include "server_config.h"

#include <openssl/ssl.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 固定键口径（唯一，不留二选一） */
static const char* const KNOWN_KEYS[] = {
    "pkcs11.lib",
    "pkcs11.token_label",
    "key.label",
    "cert.policy.file",
    "tls.ca",
    "tls.crt",
    "tls.key",
    "tls.min_version",
    "listen_addr",
    "port",
    "network_zone",
    "acl.file",
    "ip_acl.file",
    "pin.source",
    "pin.env",
    "pin.file",
    "cert_registry_path",
    "crl_output_path",
    "crl_validity_seconds",
    "cert_list_default_limit",
    "cert_list_max_limit",
};
#define KNOWN_KEY_COUNT (sizeof(KNOWN_KEYS) / sizeof(KNOWN_KEYS[0]))

/* 含口令的键名（小写匹配）：未知 pin 值键被拒；不含 pin.source/pin.env/pin.file */
static const char* const PIN_LITERAL_KEYS[] = {"pin",       "pin.value", "pin.literal", "pin.passphrase",
                                               "pin.pwd",   "pin.password", "password", "secret"};

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

static char* trim(char* s)
{
    while (isspace((unsigned char)*s))
    {
        s++;
    }
    char* end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
    {
        *--end = '\0';
    }
    return s;
}

static int key_known(const char* key)
{
    for (size_t i = 0u; i < KNOWN_KEY_COUNT; i++)
    {
        if (strcmp(key, KNOWN_KEYS[i]) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static void lower_copy(char* dst, size_t cap, const char* src)
{
    size_t i = 0u;
    for (; src[i] != '\0' && i + 1u < cap; i++)
    {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

static int is_pin_literal_key(const char* key)
{
    char lk[128];
    lower_copy(lk, sizeof(lk), key);
    for (size_t i = 0u; i < sizeof(PIN_LITERAL_KEYS) / sizeof(PIN_LITERAL_KEYS[0]); i++)
    {
        if (strcmp(lk, PIN_LITERAL_KEYS[i]) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static int copy_value(char* dst, size_t cap, const char* val)
{
    size_t len = strlen(val);
    if (len >= cap)
    {
        return -1;
    }
    memcpy(dst, val, len + 1u);
    return 0;
}

/* 严格十进制正整数 → port 1..65535 */
static int parse_port(const char* val, int* out)
{
    if (val[0] == '\0')
    {
        return -1;
    }
    long v = 0;
    for (const char* p = val; *p != '\0'; p++)
    {
        if (!isdigit((unsigned char)*p))
        {
            return -1;
        }
        v = v * 10 + (*p - '0');
        if (v > 65535)
        {
            return -1;
        }
    }
    if (v < 1)
    {
        return -1;
    }
    *out = (int)v;
    return 0;
}

int kms_server_config_load(const char* path, KmsServerSettings* out, char* err, size_t err_cap)
{
    if (path == NULL || path[0] == '\0' || out == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CFG_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->tls_min_version = 0;
    out->port = 0;
    (void)snprintf(out->cert_registry_path, sizeof(out->cert_registry_path), "%s", "data/cert-registry.jsonl");
    (void)snprintf(out->crl_output_path, sizeof(out->crl_output_path), "%s", "data/kms.crl.der");
    out->crl_validity_seconds = 86400;
    out->cert_list_default_limit = 50;
    out->cert_list_max_limit = 100;

    FILE* fp = fopen(path, "r");
    if (fp == NULL)
    {
        set_err(err, err_cap, "open failed");
        return KMS_CFG_ERR_IO;
    }

    char line[4096];
    unsigned lineno = 0u;
    int rc = KMS_CFG_OK;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        lineno++;
        /* 去 CR/LF */
        size_t L = strlen(line);
        while (L > 0u && (line[L - 1u] == '\n' || line[L - 1u] == '\r'))
        {
            line[--L] = '\0';
        }
        char* s = trim(line);
        if (s[0] == '\0' || s[0] == '#')
        {
            continue; /* 空行 + # 注释 */
        }
        char* eq = strchr(s, '=');
        if (eq == NULL)
        {
            set_err(err, err_cap, "missing '='");
            rc = KMS_CFG_ERR_FORMAT;
            break;
        }
        *eq = '\0';
        char* key = trim(s);
        char* val = trim(eq + 1u);
        /* 行内注释：value 后 # ... 去除 */
        char* hash = strchr(val, '#');
        if (hash != NULL)
        {
            *hash = '\0';
            val = trim(val);
        }

        /* PIN 字面量键拒 + 未知键拒 */
        if (is_pin_literal_key(key))
        {
            set_err(err, err_cap, "pin literal key rejected");
            rc = KMS_CFG_ERR_FORMAT;
            break;
        }
        if (!key_known(key))
        {
            set_err(err, err_cap, "unknown key");
            rc = KMS_CFG_ERR_FORMAT;
            break;
        }

        if (strcmp(key, "pkcs11.lib") == 0)
        {
            rc = copy_value(out->pkcs11_lib, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "pkcs11.token_label") == 0)
        {
            rc = copy_value(out->pkcs11_token_label, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "key.label") == 0)
        {
            rc = copy_value(out->key_label, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "cert.policy.file") == 0)
        {
            rc = copy_value(out->cert_policy_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "tls.ca") == 0)
        {
            rc = copy_value(out->tls_ca_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "tls.crt") == 0)
        {
            rc = copy_value(out->tls_cert_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "tls.key") == 0)
        {
            rc = copy_value(out->tls_key_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "tls.min_version") == 0)
        {
            if (strcmp(val, "1.2") != 0)
            {
                set_err(err, err_cap, "tls.min_version must be 1.2");
                rc = KMS_CFG_ERR_FORMAT;
            }
            else
            {
                out->tls_min_version = TLS1_2_VERSION; /* 恒为下限，不可降级 */
            }
        }
        else if (strcmp(key, "listen_addr") == 0)
        {
            rc = copy_value(out->listen_addr, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "port") == 0)
        {
            if (parse_port(val, &out->port) != 0)
            {
                set_err(err, err_cap, "port invalid");
                rc = KMS_CFG_ERR_FORMAT;
            }
        }
        else if (strcmp(key, "network_zone") == 0)
        {
            rc = copy_value(out->network_zone, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "acl.file") == 0)
        {
            rc = copy_value(out->acl_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "ip_acl.file") == 0)
        {
            rc = copy_value(out->ip_acl_file, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "pin.source") == 0)
        {
            if (strcmp(val, "env") == 0)
            {
                out->pin_source = KMS_PIN_SOURCE_ENV;
            }
            else if (strcmp(val, "file") == 0)
            {
                out->pin_source = KMS_PIN_SOURCE_FILE;
            }
            else
            {
                set_err(err, err_cap, "pin.source must be env|file");
                rc = KMS_CFG_ERR_FORMAT;
            }
        }
        else if (strcmp(key, "pin.env") == 0)
        {
            rc = copy_value(out->pin_env_name, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "pin.file") == 0)
        {
            rc = copy_value(out->pin_file_path, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "cert_registry_path") == 0)
        {
            rc = copy_value(out->cert_registry_path, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "crl_output_path") == 0)
        {
            rc = copy_value(out->crl_output_path, KMS_CFG_STR_MAX, val) == 0 ? rc : KMS_CFG_ERR_FORMAT;
        }
        else if (strcmp(key, "crl_validity_seconds") == 0)
        {
            char* endp = NULL;
            long v = strtol(val, &endp, 10);
            if (endp == val || *endp != '\0' || v < 3600L || v > 2592000L)
            {
                set_err(err, err_cap, "crl_validity_seconds invalid");
                rc = KMS_CFG_ERR_FORMAT;
            }
            else
            {
                out->crl_validity_seconds = (int)v;
            }
        }
        else if (strcmp(key, "cert_list_default_limit") == 0)
        {
            char* endp = NULL;
            long v = strtol(val, &endp, 10);
            if (endp == val || *endp != '\0' || v < 1L || v > 100L)
            {
                set_err(err, err_cap, "cert_list_default_limit invalid");
                rc = KMS_CFG_ERR_FORMAT;
            }
            else
            {
                out->cert_list_default_limit = (int)v;
            }
        }
        else if (strcmp(key, "cert_list_max_limit") == 0)
        {
            char* endp = NULL;
            long v = strtol(val, &endp, 10);
            if (endp == val || *endp != '\0' || v != 100L)
            {
                set_err(err, err_cap, "cert_list_max_limit must be 100");
                rc = KMS_CFG_ERR_FORMAT;
            }
            else
            {
                out->cert_list_max_limit = (int)v;
            }
        }
        if (rc != KMS_CFG_OK)
        {
            break;
        }
    }
    if (ferror(fp))
    {
        rc = KMS_CFG_ERR_IO;
    }
    (void)fclose(fp);
    (void)lineno;
    if (rc != KMS_CFG_OK)
    {
        return rc;
    }
    return KMS_CFG_OK;
}

int kms_server_config_validate(const KmsServerSettings* cfg, char* err, size_t err_cap)
{
    if (cfg == NULL)
    {
        set_err(err, err_cap, "null cfg");
        return KMS_CFG_ERR_INVALID;
    }
    /* 必填键非空 */
    const struct
    {
        const char* name;
        const char* value;
    } required[] = {{"pkcs11.lib", cfg->pkcs11_lib},       {"pkcs11.token_label", cfg->pkcs11_token_label},
                    {"key.label", cfg->key_label},         {"cert.policy.file", cfg->cert_policy_file},
                    {"tls.ca", cfg->tls_ca_file},          {"tls.crt", cfg->tls_cert_file},
                    {"tls.key", cfg->tls_key_file},        {"listen_addr", cfg->listen_addr},
                    {"network_zone", cfg->network_zone},   {"acl.file", cfg->acl_file},
                    {"ip_acl.file", cfg->ip_acl_file}};
    for (size_t i = 0u; i < sizeof(required) / sizeof(required[0]); i++)
    {
        if (required[i].value[0] == '\0')
        {
            set_err(err, err_cap, required[i].name);
            return KMS_CFG_ERR_FORMAT;
        }
    }
    if (cfg->port <= 0 || cfg->port > 65535)
    {
        set_err(err, err_cap, "port");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->tls_min_version != TLS1_2_VERSION)
    {
        set_err(err, err_cap, "tls.min_version=1.2");
        return KMS_CFG_ERR_FORMAT;
    }
    /* S6.1 */
    if (cfg->cert_registry_path[0] == '\0')
    {
        set_err(err, err_cap, "cert_registry_path");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->crl_output_path[0] == '\0')
    {
        set_err(err, err_cap, "crl_output_path");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->crl_validity_seconds < 3600 || cfg->crl_validity_seconds > 2592000)
    {
        set_err(err, err_cap, "crl_validity_seconds");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->cert_list_default_limit < 1 || cfg->cert_list_default_limit > 100)
    {
        set_err(err, err_cap, "cert_list_default_limit");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->cert_list_max_limit != 100)
    {
        set_err(err, err_cap, "cert_list_max_limit");
        return KMS_CFG_ERR_FORMAT;
    }
    /* pin.source + pin.env|pin.file；PIN 本身不入配置 */
    if (cfg->pin_source != KMS_PIN_SOURCE_ENV && cfg->pin_source != KMS_PIN_SOURCE_FILE)
    {
        set_err(err, err_cap, "pin.source");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->pin_source == KMS_PIN_SOURCE_ENV && cfg->pin_env_name[0] == '\0')
    {
        set_err(err, err_cap, "pin.env");
        return KMS_CFG_ERR_FORMAT;
    }
    if (cfg->pin_source == KMS_PIN_SOURCE_FILE && cfg->pin_file_path[0] == '\0')
    {
        set_err(err, err_cap, "pin.file");
        return KMS_CFG_ERR_FORMAT;
    }
    return KMS_CFG_OK;
}

int kms_server_config_to_rest(const KmsServerSettings* in, KmsServerConfig* out)
{
    if (in == NULL || out == NULL)
    {
        return KMS_CFG_ERR_INVALID;
    }
    out->ca_file = in->tls_ca_file;
    out->server_cert = in->tls_cert_file;
    out->server_key = in->tls_key_file;
    out->acl_file = in->acl_file;
    out->ip_acl_file = in->ip_acl_file;
    out->listen_addr = in->listen_addr;
    out->port = in->port;
    out->cert_registry_path = in->cert_registry_path;
    out->audit_log_path = NULL;
    out->cert_list_default_limit = in->cert_list_default_limit;
    out->cert_list_max_limit = in->cert_list_max_limit;
    out->crl_output_path = in->crl_output_path;
    out->crl_validity_seconds = in->crl_validity_seconds;
    out->ca_key_id = in->key_label;
    out->crl_issuer_cn = NULL;
    return KMS_CFG_OK;
}

int kms_server_config_pin(const KmsServerSettings* in, KmsPinConfig* out)
{
    if (in == NULL || out == NULL)
    {
        return KMS_CFG_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    if (in->pin_source == KMS_PIN_SOURCE_ENV)
    {
        out->source = KMS_PIN_SOURCE_ENV;
        out->env_name = in->pin_env_name;
    }
    else if (in->pin_source == KMS_PIN_SOURCE_FILE)
    {
        out->source = KMS_PIN_SOURCE_FILE;
        out->file_path = in->pin_file_path;
    }
    else
    {
        return KMS_CFG_ERR_FORMAT;
    }
    out->agent_cb = NULL; /* 不注入 agent；不取 PIN */
    out->agent_ctx = NULL;
    return KMS_CFG_OK;
}

int kms_server_config_no_pin_literal(const char* path)
{
    if (path == NULL || path[0] == '\0')
    {
        return -1;
    }
    FILE* fp = fopen(path, "r");
    if (fp == NULL)
    {
        return -1;
    }
    char line[4096];
    int clean = 1;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        size_t L = strlen(line);
        while (L > 0u && (line[L - 1u] == '\n' || line[L - 1u] == '\r'))
        {
            line[--L] = '\0';
        }
        char* s = trim(line);
        if (s[0] == '\0' || s[0] == '#')
        {
            continue;
        }
        char* eq = strchr(s, '=');
        char keybuf[256];
        if (eq != NULL)
        {
            size_t kl = (size_t)(eq - s);
            if (kl >= sizeof(keybuf))
            {
                kl = sizeof(keybuf) - 1u;
            }
            memcpy(keybuf, s, kl);
            keybuf[kl] = '\0';
        }
        else
        {
            (void)snprintf(keybuf, sizeof(keybuf), "%s", s);
        }
        char* key = trim(keybuf);
        if (is_pin_literal_key(key))
        {
            clean = 0;
            break;
        }
    }
    (void)fclose(fp);
    return clean;
}
