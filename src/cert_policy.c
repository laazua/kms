/*
 * src/cert_policy.c — C3-02 证书策略加载与校验实现
 *
 * 键值式策略文件在加载时做格式与长度校验；校验阶段只处理 csr_parser 已校验过的公开字段，
 * 违规返回统一错误码并给出指明字段与原因的可读信息。不接触私钥、不签发证书。
 */
#include "cert_policy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_error(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        snprintf(err, err_cap, "%s", msg);
    }
}

static char* trim(char* text)
{
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')
    {
        ++text;
    }
    char* end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
    {
        --end;
    }
    *end = '\0';
    return text;
}

static const char* find_value(const KmsCertPolicy* policy, const char* key)
{
    for (size_t i = 0u; i < policy->count; ++i)
    {
        if (strcmp(policy->key[i], key) == 0)
        {
            return policy->value[i];
        }
    }
    return NULL;
}

/* 从逗号分隔串中取下一项（跳过空项并去两端空白），返回 0 表示遍历结束。 */
static int next_csv_token(const char** cursor, char* out, size_t cap)
{
    while (*cursor != NULL && **cursor != '\0')
    {
        const char* start = *cursor;
        const char* comma = strchr(start, ',');
        size_t len = (comma == NULL) ? strlen(start) : (size_t)(comma - start);
        *cursor = (comma == NULL) ? NULL : comma + 1;
        while (len > 0u && isspace((unsigned char)*start) != 0)
        {
            ++start;
            --len;
        }
        while (len > 0u && isspace((unsigned char)start[len - 1u]) != 0)
        {
            --len;
        }
        if (len > 0u && len < cap)
        {
            memcpy(out, start, len);
            out[len] = '\0';
            return 1;
        }
    }
    return 0;
}

static int csv_contains(const char* csv, const char* token)
{
    const char* cursor = csv;
    char item[KMS_POLICY_VALUE_MAX];
    while (next_csv_token(&cursor, item, sizeof(item)) != 0)
    {
        if (strcmp(item, token) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static int char_equal_nocase(unsigned char a, unsigned char b)
{
    return tolower(a) == tolower(b);
}

static int equal_nocase(const char* lhs, size_t len, const char* rhs)
{
    if (strlen(rhs) != len)
    {
        return 0;
    }
    for (size_t i = 0u; i < len; ++i)
    {
        if (!char_equal_nocase((unsigned char)lhs[i], (unsigned char)rhs[i]))
        {
            return 0;
        }
    }
    return 1;
}

static int suffix_allowed(const char* csv, const char* value)
{
    size_t value_len = strlen(value);
    const char* cursor = csv;
    char item[KMS_POLICY_VALUE_MAX];
    while (next_csv_token(&cursor, item, sizeof(item)) != 0)
    {
        size_t item_len = strlen(item);
        if (item_len == 0u || item_len > value_len)
        {
            continue;
        }
        if (equal_nocase(value, value_len, item))
        {
            return 1;
        }
        if (value_len > item_len && value[value_len - item_len - 1u] == '.' &&
            equal_nocase(value + (value_len - item_len), item_len, item))
        {
            return 1;
        }
    }
    return 0;
}

static unsigned int ku_bit(const char* name)
{
    static const struct
    {
        const char* name;
        unsigned int bit;
    } table[] = {{"digitalSignature", KMS_KU_DIGITAL_SIGNATURE},
                 {"nonRepudiation", KMS_KU_NON_REPUDIATION},
                 {"keyEncipherment", KMS_KU_KEY_ENCIPHERMENT},
                 {"dataEncipherment", KMS_KU_DATA_ENCIPHERMENT},
                 {"keyAgreement", KMS_KU_KEY_AGREEMENT},
                 {"keyCertSign", KMS_KU_KEY_CERT_SIGN},
                 {"cRLSign", KMS_KU_CRL_SIGN},
                 {"encipherOnly", KMS_KU_ENCIPHER_ONLY},
                 {"decipherOnly", KMS_KU_DECIPHER_ONLY}};
    for (size_t i = 0u; i < sizeof(table) / sizeof(table[0]); ++i)
    {
        if (strcmp(table[i].name, name) == 0)
        {
            return table[i].bit;
        }
    }
    return 0u;
}

static int validate_subject(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap)
{
    static const char* keys[] = {"subject.allowed_c", "subject.allowed_o", "subject.allowed_ou", "subject.allowed_cn"};
    static const char* labels[] = {"C", "O", "OU", "CN"};
    for (size_t i = 0u; i < csr->field_count; ++i)
    {
        const KmsCsrField* field = &csr->fields[i];
        size_t index;
        switch (field->type)
        {
        case KMS_CSR_FIELD_SUBJECT_C:
            index = 0u;
            break;
        case KMS_CSR_FIELD_SUBJECT_O:
            index = 1u;
            break;
        case KMS_CSR_FIELD_SUBJECT_OU:
            index = 2u;
            break;
        case KMS_CSR_FIELD_SUBJECT_CN:
            index = 3u;
            break;
        default:
            continue;
        }
        const char* allowed = find_value(policy, keys[index]);
        if (allowed == NULL)
        {
            continue;
        }
        char value[KMS_CSR_MAX_VALUE + 1u];
        memcpy(value, field->value, field->len);
        value[field->len] = '\0';
        if (csv_contains(allowed, value) == 0)
        {
            snprintf(err, err_cap, "Subject.%s not in allowed list: %s", labels[index], value);
            return KMS_POLICY_ERR_VIOLATION;
        }
    }
    return KMS_POLICY_OK;
}

static int validate_san_dns(const KmsCertPolicy* policy, const KmsCsrField* field, char* err, size_t err_cap)
{
    const char* suffixes = find_value(policy, "san.allowed_dns_suffix");
    if (suffixes == NULL)
    {
        return KMS_POLICY_OK;
    }
    char value[KMS_CSR_MAX_VALUE + 1u];
    memcpy(value, field->value, field->len);
    value[field->len] = '\0';
    if (suffix_allowed(suffixes, value) == 0)
    {
        snprintf(err, err_cap, "SubjectAltName.DNS suffix not allowed: %s", value);
        return KMS_POLICY_ERR_VIOLATION;
    }
    return KMS_POLICY_OK;
}

static int validate_san_ip(const KmsCertPolicy* policy, const KmsCsrField* field, char* err, size_t err_cap)
{
    const char* allowed_ip = find_value(policy, "san.allowed_ip");
    if (allowed_ip == NULL || field->len != 4u)
    {
        return KMS_POLICY_OK; /* IPv6 类型判定仍生效，地址白名单不在本 sprint 范围 */
    }
    char value[32];
    snprintf(value, sizeof(value), "%u.%u.%u.%u", field->value[0], field->value[1], field->value[2], field->value[3]);
    if (csv_contains(allowed_ip, value) == 0)
    {
        snprintf(err, err_cap, "SubjectAltName.IP not allowed: %s", value);
        return KMS_POLICY_ERR_VIOLATION;
    }
    return KMS_POLICY_OK;
}

static int validate_san(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap)
{
    const char* allowed_types = find_value(policy, "san.allowed_types");
    for (size_t i = 0u; i < csr->field_count; ++i)
    {
        const KmsCsrField* field = &csr->fields[i];
        const char* label;
        switch (field->type)
        {
        case KMS_CSR_FIELD_SAN_DNS:
            label = "DNS";
            break;
        case KMS_CSR_FIELD_SAN_IP:
            label = "IP";
            break;
        case KMS_CSR_FIELD_SAN_EMAIL:
            label = "EMAIL";
            break;
        case KMS_CSR_FIELD_SAN_URI:
            label = "URI";
            break;
        default:
            continue;
        }
        if (allowed_types != NULL && csv_contains(allowed_types, label) == 0)
        {
            snprintf(err, err_cap, "SubjectAltName type not allowed: %s", label);
            return KMS_POLICY_ERR_VIOLATION;
        }
        int rc = KMS_POLICY_OK;
        if (field->type == KMS_CSR_FIELD_SAN_DNS)
        {
            rc = validate_san_dns(policy, field, err, err_cap);
        }
        else if (field->type == KMS_CSR_FIELD_SAN_IP)
        {
            rc = validate_san_ip(policy, field, err, err_cap);
        }
        if (rc != KMS_POLICY_OK)
        {
            return rc;
        }
    }
    return KMS_POLICY_OK;
}

static int validate_ku_list(const char* csv, unsigned int bits, int forbid, char* err, size_t err_cap)
{
    const char* cursor = csv;
    char name[KMS_POLICY_VALUE_MAX];
    while (next_csv_token(&cursor, name, sizeof(name)) != 0)
    {
        unsigned int bit = ku_bit(name);
        if (bit == 0u)
        {
            snprintf(err, err_cap, "KeyUsage policy name unknown: %s", name);
            return KMS_POLICY_ERR_FORMAT;
        }
        if (forbid && (bits & bit) != 0u)
        {
            snprintf(err, err_cap, "KeyUsage forbidden bit set: %s", name);
            return KMS_POLICY_ERR_VIOLATION;
        }
        if (!forbid && (bits & bit) == 0u)
        {
            snprintf(err, err_cap, "KeyUsage required bit missing: %s", name);
            return KMS_POLICY_ERR_VIOLATION;
        }
    }
    return KMS_POLICY_OK;
}

static int validate_key_usage(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap)
{
    const char* forbidden = find_value(policy, "ku.forbidden");
    if (forbidden != NULL)
    {
        int rc = validate_ku_list(forbidden, csr->key_usage, 1, err, err_cap);
        if (rc != KMS_POLICY_OK)
        {
            return rc;
        }
    }
    const char* required = find_value(policy, "ku.required");
    if (required != NULL)
    {
        return validate_ku_list(required, csr->key_usage, 0, err, err_cap);
    }
    return KMS_POLICY_OK;
}

static int validate_basic_constraints(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap)
{
    const char* ca_allowed = find_value(policy, "bc.ca_allowed");
    if (ca_allowed != NULL)
    {
        if (strcmp(ca_allowed, "false") == 0 && csr->basic_ca == 1)
        {
            snprintf(err, err_cap, "BasicConstraints.CA not allowed: TRUE");
            return KMS_POLICY_ERR_VIOLATION;
        }
        if (strcmp(ca_allowed, "true") == 0 && csr->basic_ca == 0)
        {
            snprintf(err, err_cap, "BasicConstraints.CA required: TRUE");
            return KMS_POLICY_ERR_VIOLATION;
        }
    }
    const char* max_text = find_value(policy, "bc.pathlen_max");
    if (max_text != NULL && csr->basic_pathlen >= 0)
    {
        char* end = NULL;
        long max = strtol(max_text, &end, 10);
        if (end == max_text || *end != '\0')
        {
            snprintf(err, err_cap, "BasicConstraints.pathLen policy value invalid: %s", max_text);
            return KMS_POLICY_ERR_FORMAT;
        }
        if ((long)csr->basic_pathlen > max)
        {
            snprintf(err, err_cap, "BasicConstraints.pathLen exceeds max: %d > %ld", csr->basic_pathlen, max);
            return KMS_POLICY_ERR_VIOLATION;
        }
    }
    return KMS_POLICY_OK;
}

int kms_policy_load(const char* path, KmsCertPolicy* out, char* err, size_t err_cap)
{
    if (path == NULL || out == NULL || err == NULL || err_cap == 0u)
    {
        return KMS_POLICY_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    err[0] = '\0';
    FILE* fp = fopen(path, "r");
    if (fp == NULL)
    {
        set_error(err, err_cap, "策略文件不可读");
        return KMS_POLICY_ERR_IO;
    }

    char line[1024];
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        if (strchr(line, '\n') == NULL && ferror(fp) == 0 && feof(fp) == 0)
        {
            fclose(fp);
            set_error(err, err_cap, "策略行超长");
            return KMS_POLICY_ERR_FORMAT;
        }
        char* content = trim(line);
        if (*content == '\0' || *content == '#')
        {
            continue;
        }
        char* equal = strchr(content, '=');
        if (equal == NULL)
        {
            fclose(fp);
            set_error(err, err_cap, "策略行不是 key=value 格式");
            return KMS_POLICY_ERR_FORMAT;
        }
        *equal = '\0';
        char* key = trim(content);
        char* value = trim(equal + 1);
        if (*key == '\0' || strlen(key) >= KMS_POLICY_KEY_MAX || strlen(value) >= KMS_POLICY_VALUE_MAX ||
            out->count >= KMS_POLICY_MAX_ENTRIES)
        {
            fclose(fp);
            set_error(err, err_cap, "策略键/值非法或条目过多");
            return KMS_POLICY_ERR_FORMAT;
        }
        snprintf(out->key[out->count], KMS_POLICY_KEY_MAX, "%s", key);
        snprintf(out->value[out->count], KMS_POLICY_VALUE_MAX, "%s", value);
        out->count++;
    }
    int read_failed = ferror(fp) != 0;
    fclose(fp);
    if (read_failed || out->count == 0u)
    {
        set_error(err, err_cap, "策略文件读取失败或为空");
        return read_failed ? KMS_POLICY_ERR_IO : KMS_POLICY_ERR_FORMAT;
    }
    return KMS_POLICY_OK;
}

int kms_policy_validate(const KmsCertPolicy* policy, const KmsCsrView* csr, char* err, size_t err_cap)
{
    if (policy == NULL || csr == NULL || err == NULL || err_cap == 0u)
    {
        return KMS_POLICY_ERR_INVALID;
    }
    err[0] = '\0';
    int rc = validate_subject(policy, csr, err, err_cap);
    if (rc == KMS_POLICY_OK)
    {
        rc = validate_san(policy, csr, err, err_cap);
    }
    if (rc == KMS_POLICY_OK)
    {
        rc = validate_key_usage(policy, csr, err, err_cap);
    }
    if (rc == KMS_POLICY_OK)
    {
        rc = validate_basic_constraints(policy, csr, err, err_cap);
    }
    return rc;
}
