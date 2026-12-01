/*
 * src/ip_acl.c — R4-03 IPv4/CIDR 白名单实现
 *
 * 行格式 `allow <IPv4 点分十进制或 CIDR>`；# 开头为注释；非法行拒绝加载。
 * IPv4 严格解析（4 段 0-255 十进制，无前导空白/符号）；CIDR 前缀 0-32；
 * 空表/非法源/非 IPv4 源一律 KMS_IP_ACL_ERR_DENIED。
 */
#include "ip_acl.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

/* 严格解析 IPv4 点分十进制 → 主机序 uint32；非法返回 -1。 */
static int parse_ipv4(const char* s, unsigned long* out)
{
    if (s == NULL || s[0] == '\0')
    {
        return -1;
    }
    unsigned long addr = 0UL;
    const char* p = s;
    for (int part = 0; part < 4; ++part)
    {
        if (!isdigit((unsigned char)*p))
        {
            return -1;
        }
        unsigned long val = 0UL;
        int digits = 0;
        while (isdigit((unsigned char)*p))
        {
            val = val * 10u + (unsigned long)(*p - '0');
            if (val > 255u)
            {
                return -1;
            }
            ++digits;
            ++p;
            if (digits > 3)
            {
                return -1;
            }
        }
        addr = (addr << 8) | val;
        if (part < 3)
        {
            if (*p != '.')
            {
                return -1;
            }
            ++p;
        }
    }
    if (*p != '\0')
    {
        return -1;
    }
    *out = addr;
    return 0;
}

/* 解析 CIDR 前缀；非法返回 -1。 */
static int parse_prefix(const char* s, int* out_prefix)
{
    if (s == NULL || s[0] == '\0')
    {
        return -1;
    }
    int val = 0;
    int digits = 0;
    const char* p = s;
    while (isdigit((unsigned char)*p))
    {
        val = val * 10 + (*p - '0');
        ++digits;
        ++p;
        if (val > 32 || digits > 2)
        {
            return -1;
        }
    }
    if (*p != '\0' || digits == 0)
    {
        return -1;
    }
    *out_prefix = val;
    return 0;
}

/* 解析规则字符串 IP[/prefix]；输出网络地址与前缀。 */
static int parse_rule(const char* rule, unsigned long* out_net, int* out_prefix)
{
    char buf[KMS_IP_STR_MAX];
    size_t rlen = strlen(rule);
    if (rlen == 0u || rlen >= sizeof(buf))
    {
        return -1;
    }
    memcpy(buf, rule, rlen + 1u);

    char* slash = strchr(buf, '/');
    int prefix = 32;
    if (slash != NULL)
    {
        *slash = '\0';
        if (parse_prefix(slash + 1, &prefix) != 0)
        {
            return -1;
        }
    }
    unsigned long addr = 0UL;
    if (parse_ipv4(buf, &addr) != 0)
    {
        return -1;
    }
    unsigned long mask = prefix == 0 ? 0UL : (prefix == 32 ? 0xFFFFFFFFUL : (0xFFFFFFFFUL << (32 - prefix)));
    unsigned long net = addr & mask;
    *out_net = net;
    *out_prefix = prefix;
    return 0;
}

int kms_ip_acl_load(const char* path, KmsIpAcl* out, char* err, size_t err_cap)
{
    if (path == NULL || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_IP_ACL_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    FILE* fp = fopen(path, "r");
    if (fp == NULL)
    {
        set_err(err, err_cap, "打开 IP ACL 文件失败");
        return KMS_IP_ACL_ERR_INVALID;
    }

    char line[4096];
    int rc = KMS_IP_ACL_OK;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        /* 去除行尾换行 */
        size_t llen = strlen(line);
        while (llen > 0u && (line[llen - 1u] == '\n' || line[llen - 1u] == '\r'))
        {
            line[--llen] = '\0';
        }
        /* 去除前导空白 */
        char* p = line;
        while (*p == ' ' || *p == '\t')
        {
            ++p;
        }
        /* 跳过空行与注释 */
        if (*p == '\0' || *p == '#')
        {
            continue;
        }
        /* 解析 allow <rule>；行尾不允许多余字段 */
        if (strncmp(p, "allow", 5u) != 0 || (p[5] != ' ' && p[5] != '\t'))
        {
            rc = KMS_IP_ACL_ERR_INVALID;
            set_err(err, err_cap, "非法行：仅支持 allow <IPv4|CIDR>");
            break;
        }
        char* rule = p + 5;
        while (*rule == ' ' || *rule == '\t')
        {
            ++rule;
        }
        /* 规则后不允许多余非空白字段 */
        size_t rlen = strlen(rule);
        while (rlen > 0u && (rule[rlen - 1u] == ' ' || rule[rlen - 1u] == '\t'))
        {
            rule[--rlen] = '\0';
        }
        if (rlen == 0u || rlen >= KMS_IP_STR_MAX)
        {
            rc = KMS_IP_ACL_ERR_INVALID;
            set_err(err, err_cap, "非法规则");
            break;
        }
        for (size_t i = 0u; i < rlen; ++i)
        {
            if (rule[i] == ' ' || rule[i] == '\t')
            {
                rc = KMS_IP_ACL_ERR_INVALID;
                set_err(err, err_cap, "规则后多余字段");
                goto done;
            }
        }
        /* 校验规则本身可解析 */
        unsigned long net = 0UL;
        int prefix = 32;
        if (parse_rule(rule, &net, &prefix) != 0)
        {
            rc = KMS_IP_ACL_ERR_INVALID;
            set_err(err, err_cap, "非法 IPv4/CIDR");
            break;
        }
        if (out->count >= KMS_IP_ACL_MAX_RULES)
        {
            rc = KMS_IP_ACL_ERR_INVALID;
            set_err(err, err_cap, "规则数超限");
            break;
        }
        memcpy(out->rules[out->count], rule, rlen + 1u);
        out->count++;
    }

done:
    (void)fclose(fp);
    if (rc != KMS_IP_ACL_OK)
    {
        out->count = 0u;
    }
    return rc;
}

int kms_ip_acl_check(const KmsIpAcl* acl, const char* src_ip)
{
    if (acl == NULL || src_ip == NULL || acl->count == 0u)
    {
        return KMS_IP_ACL_ERR_DENIED;
    }
    unsigned long src = 0UL;
    if (parse_ipv4(src_ip, &src) != 0)
    {
        return KMS_IP_ACL_ERR_DENIED;
    }
    for (size_t i = 0u; i < acl->count; ++i)
    {
        unsigned long net = 0UL;
        int prefix = 32;
        if (parse_rule(acl->rules[i], &net, &prefix) != 0)
        {
            continue; /* 已加载的规则应合法；异常规则不放行 */
        }
        unsigned long mask = prefix == 0 ? 0UL : (prefix == 32 ? 0xFFFFFFFFUL : (0xFFFFFFFFUL << (32 - prefix)));
        if ((src & mask) == net)
        {
            return KMS_IP_ACL_OK;
        }
    }
    return KMS_IP_ACL_ERR_DENIED;
}
