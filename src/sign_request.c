#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * src/sign_request.c — R4-01 REST 签名请求解析与 HSM 委托签名/签发实现
 *
 * wire 格式为固定字段子集的小 JSON（op/digest/data_b64/key_id/alg/template），不引入第三方 JSON。
 * data_b64 用 OpenSSL EVP_DecodeBlock 解码；未知字段（尤其私钥类字段）一律拒绝。
 * op=SIGN 经 openssl_p11_signer → kms_crypto_sign → C_Sign 委托 HSM；
 * op=ISSUE 用 kms_key_find_by_label 取句柄，复用 kms_cert_issue_terminal + kms_cert_export_der。
 * 请求缓冲与响应临时量经 mem_guard 锁定并用后零化；长度先校验再拷贝；无私钥材料入参/出参。
 */
#include "sign_request.h"

#include "audit_log.h"
#include "cert_issuer.h"
#include "cert_policy.h"
#include "cert_registry.h"
#include "crl_publish.h"
#include "csr_parser.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "openssl_p11_signer.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define KMS_SIG_CAP 8192u
#define KMS_CERT_DER_CAP 8192u
/* wire 长度上限：1MB data + base64 膨胀 + 字段余量 */
#define KMS_WIRE_MAX (KMS_SIGN_REQ_MAX_DATA + (KMS_SIGN_REQ_MAX_DATA / 3u) + 8192u)

static int s_last_zeroized = -1;

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

static void now_utc_iso8601(char out[32])
{
    time_t now = time(NULL);
    struct tm g;
    memset(&g, 0, sizeof(g));
    if (gmtime_r(&now, &g) != NULL)
    {
        char tmp[64];
        int n = snprintf(tmp, sizeof(tmp), "%04d-%02d-%02dT%02d:%02d:%02dZ", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday,
                         g.tm_hour, g.tm_min, g.tm_sec);
        if (n > 0 && n < (int)sizeof(tmp))
        {
            (void)snprintf(out, 32u, "%.31s", tmp);
        }
        else
        {
            (void)snprintf(out, 32u, "1970-01-01T00:00:00Z");
        }
    }
    else
    {
        (void)snprintf(out, 32u, "1970-01-01T00:00:00Z");
    }
}

/* ---------------- 极简 JSON 解析器（仅支持所需子集，不引入第三方） ---------------- */

typedef struct
{
    const char* s;
    size_t len;
    size_t pos;
} JsonCursor;

static void json_skip_ws(JsonCursor* j)
{
    while (j->pos < j->len &&
           (j->s[j->pos] == ' ' || j->s[j->pos] == '\t' || j->s[j->pos] == '\n' || j->s[j->pos] == '\r'))
    {
        ++j->pos;
    }
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

/* 解析 JSON 字符串；输出到 out（可为 NULL 仅校验）；返回 0 成功。 */
static int json_parse_string(JsonCursor* j, char* out, size_t out_cap, size_t* out_len)
{
    json_skip_ws(j);
    if (j->pos >= j->len || j->s[j->pos] != '"')
    {
        return -1;
    }
    ++j->pos;
    size_t o = 0u;
    while (j->pos < j->len)
    {
        char c = j->s[j->pos++];
        if (c == '"')
        {
            if (out != NULL)
            {
                if (o >= out_cap)
                {
                    return -1;
                }
                out[o] = '\0';
            }
            if (out_len != NULL)
            {
                *out_len = o;
            }
            return 0;
        }
        if ((unsigned char)c < 0x20u)
        {
            return -1; /* 控制字符非法 */
        }
        if (c == '\\')
        {
            if (j->pos >= j->len)
            {
                return -1;
            }
            char esc = j->s[j->pos++];
            char decoded;
            switch (esc)
            {
            case '"':
                decoded = '"';
                break;
            case '\\':
                decoded = '\\';
                break;
            case '/':
                decoded = '/';
                break;
            case 'b':
                decoded = '\b';
                break;
            case 'f':
                decoded = '\f';
                break;
            case 'n':
                decoded = '\n';
                break;
            case 'r':
                decoded = '\r';
                break;
            case 't':
                decoded = '\t';
                break;
            case 'u':
            {
                if (j->pos + 4u > j->len)
                {
                    return -1;
                }
                int v0 = hexval((unsigned char)j->s[j->pos]);
                int v1 = hexval((unsigned char)j->s[j->pos + 1u]);
                int v2 = hexval((unsigned char)j->s[j->pos + 2u]);
                int v3 = hexval((unsigned char)j->s[j->pos + 3u]);
                if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0)
                {
                    return -1;
                }
                unsigned int cp = (unsigned int)((v0 << 12) | (v1 << 8) | (v2 << 4) | v3);
                j->pos += 4u;
                /* 仅输出 ASCII 范围；非 ASCII 码点拒绝（字段均为 ASCII 口径） */
                if (cp > 0x7Fu)
                {
                    return -1;
                }
                decoded = (char)cp;
                break;
            }
            default:
                return -1;
            }
            c = decoded;
        }
        if (out != NULL)
        {
            if (o + 1u >= out_cap)
            {
                return -1;
            }
            out[o] = c;
        }
        ++o;
    }
    return -1;
}

/* 跳过一个 JSON 值；返回 0 成功。 */
static int json_skip_value(JsonCursor* j)
{
    json_skip_ws(j);
    if (j->pos >= j->len)
    {
        return -1;
    }
    char c = j->s[j->pos];
    if (c == '"')
    {
        return json_parse_string(j, NULL, 0u, NULL);
    }
    if (c == '{')
    {
        ++j->pos;
        json_skip_ws(j);
        if (j->pos < j->len && j->s[j->pos] == '}')
        {
            ++j->pos;
            return 0;
        }
        for (;;)
        {
            if (json_parse_string(j, NULL, 0u, NULL) != 0)
            {
                return -1;
            }
            json_skip_ws(j);
            if (j->pos >= j->len || j->s[j->pos] != ':')
            {
                return -1;
            }
            ++j->pos;
            if (json_skip_value(j) != 0)
            {
                return -1;
            }
            json_skip_ws(j);
            if (j->pos >= j->len)
            {
                return -1;
            }
            if (j->s[j->pos] == ',')
            {
                ++j->pos;
                continue;
            }
            if (j->s[j->pos] == '}')
            {
                ++j->pos;
                return 0;
            }
            return -1;
        }
    }
    if (c == '[')
    {
        ++j->pos;
        json_skip_ws(j);
        if (j->pos < j->len && j->s[j->pos] == ']')
        {
            ++j->pos;
            return 0;
        }
        for (;;)
        {
            if (json_skip_value(j) != 0)
            {
                return -1;
            }
            json_skip_ws(j);
            if (j->pos >= j->len)
            {
                return -1;
            }
            if (j->s[j->pos] == ',')
            {
                ++j->pos;
                continue;
            }
            if (j->s[j->pos] == ']')
            {
                ++j->pos;
                return 0;
            }
            return -1;
        }
    }
    /* number / true / false / null */
    if (c == 't')
    {
        if (j->pos + 4u > j->len || memcmp(j->s + j->pos, "true", 4u) != 0)
        {
            return -1;
        }
        j->pos += 4u;
        return 0;
    }
    if (c == 'f')
    {
        if (j->pos + 5u > j->len || memcmp(j->s + j->pos, "false", 5u) != 0)
        {
            return -1;
        }
        j->pos += 5u;
        return 0;
    }
    if (c == 'n')
    {
        if (j->pos + 4u > j->len || memcmp(j->s + j->pos, "null", 4u) != 0)
        {
            return -1;
        }
        j->pos += 4u;
        return 0;
    }
    /* number */
    size_t start = j->pos;
    if (j->pos < j->len && (j->s[j->pos] == '-' || j->s[j->pos] == '+'))
    {
        ++j->pos;
    }
    int any = 0;
    while (j->pos < j->len && (isdigit((unsigned char)j->s[j->pos]) || j->s[j->pos] == '.' || j->s[j->pos] == 'e' ||
                               j->s[j->pos] == 'E' || j->s[j->pos] == '-' || j->s[j->pos] == '+'))
    {
        ++j->pos;
        any = 1;
    }
    if (!any || j->pos == start)
    {
        return -1;
    }
    return 0;
}

/* 解析整数；返回 0 成功。 */
static int json_parse_int(JsonCursor* j, long* out)
{
    json_skip_ws(j);
    size_t start = j->pos;
    if (j->pos < j->len && j->s[j->pos] == '-')
    {
        ++j->pos;
    }
    int any = 0;
    long val = 0;
    int neg = 0;
    if (start < j->len && j->s[start] == '-')
    {
        neg = 1;
    }
    while (j->pos < j->len && isdigit((unsigned char)j->s[j->pos]))
    {
        val = val * 10 + (j->s[j->pos] - '0');
        ++j->pos;
        any = 1;
        if (val > 1000000000L)
        {
            return -1;
        }
    }
    if (!any)
    {
        return -1;
    }
    *out = neg ? -val : val;
    return 0;
}

/* ---------------- 私钥字段检测 ---------------- */

static int ascii_contains_ci(const char* haystack, size_t hlen, const char* needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0u || hlen < nlen)
    {
        return 0;
    }
    for (size_t i = 0u; i + nlen <= hlen; ++i)
    {
        size_t k = 0u;
        while (k < nlen)
        {
            int a = tolower((unsigned char)haystack[i + k]);
            int b = tolower((unsigned char)needle[k]);
            if (a != b)
            {
                break;
            }
            ++k;
        }
        if (k == nlen)
        {
            return 1;
        }
    }
    return 0;
}

static const char* const PRIVATE_MARKERS[] = {"privatekey",
                                              "private_key",
                                              "private-key",
                                              "private key",
                                              "\"private\"",
                                              "\"pin\"",
                                              "\"seed\"",
                                              "\"secret\"",
                                              "\"passwd\"",
                                              "\"password\"",
                                              "pkcs8",
                                              "begin private key",
                                              "private exponent",
                                              "private_exponent",
                                              "key_material",
                                              "key_bytes",
                                              "\"private_key_der\"",
                                              "\"private_key_pem\""};

int kms_sign_wire_no_private_field(const char* wire, size_t len)
{
    if (wire == NULL || len == 0u)
    {
        return 0;
    }
    /* 保守拒绝：命中任一私钥类标记即视为含私钥材料 */
    for (size_t i = 0u; i < sizeof(PRIVATE_MARKERS) / sizeof(PRIVATE_MARKERS[0]); ++i)
    {
        if (ascii_contains_ci(wire, len, PRIVATE_MARKERS[i]))
        {
            return 0;
        }
    }
    return 1;
}

/* ---------------- base64 解码（OpenSSL EVP_DecodeBlock） ---------------- */

static int b64_decode(const char* in, size_t in_len, unsigned char** out, size_t* out_len)
{
    if (in == NULL || out == NULL || out_len == NULL)
    {
        return -1;
    }
    /* 去除空白后要求长度为 4 的倍数 */
    char* clean = (char*)malloc(in_len + 1u);
    if (clean == NULL)
    {
        return -1;
    }
    size_t clen = 0u;
    for (size_t i = 0u; i < in_len; ++i)
    {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f')
        {
            continue;
        }
        clean[clen++] = (char)c;
    }
    clean[clen] = '\0';
    if (clen == 0u || (clen % 4u) != 0u)
    {
        free(clean);
        return -1;
    }
    /* 校验 base64 字母表与 padding 位置 */
    for (size_t i = 0u; i < clen; ++i)
    {
        unsigned char c = (unsigned char)clean[i];
        int alnum = isalnum(c) || c == '+' || c == '/';
        int pad = c == '=';
        if (!alnum && !pad)
        {
            free(clean);
            return -1;
        }
        if (pad)
        {
            /* padding 仅允许在末尾两位 */
            if (i + 2u < clen || (i + 1u == clen - 1u && clean[clen - 1u] != '='))
            {
                free(clean);
                return -1;
            }
        }
    }
    size_t out_cap = (clen / 4u) * 3u + 3u;
    unsigned char* buf = (unsigned char*)malloc(out_cap);
    if (buf == NULL)
    {
        free(clean);
        return -1;
    }
    int n = EVP_DecodeBlock(buf, (const unsigned char*)clean, (int)clen);
    if (n < 0)
    {
        free(clean);
        free(buf);
        return -1;
    }
    size_t olen = (size_t)n;
    if (clen >= 1u && clean[clen - 1u] == '=')
    {
        olen--;
    }
    if (clen >= 2u && clean[clen - 2u] == '=')
    {
        olen--;
    }
    /* 锁定输出缓冲；锁定失败则拒绝（不输出未锁定的敏感缓冲） */
    /* 注意：data 为公开待签材料，仍按契约 mem_guard 锁定并用后零化 */
    *out = buf;
    *out_len = olen;
    free(clean);
    return 0;
}

/* ---------------- 摘要/算法映射 ---------------- */

static int digest_name_to_nid(const char* name)
{
    if (name == NULL || name[0] == '\0')
    {
        return NID_sha256;
    }
    int nid = OBJ_sn2nid(name);
    if (nid == NID_undef)
    {
        nid = OBJ_ln2nid(name);
    }
    if (nid == NID_undef)
    {
        /* 兼容常见大写名 */
        if (strcasecmp(name, "SHA256") == 0 || strcasecmp(name, "SHA-256") == 0)
        {
            return NID_sha256;
        }
        if (strcasecmp(name, "SHA384") == 0 || strcasecmp(name, "SHA-384") == 0)
        {
            return NID_sha384;
        }
        if (strcasecmp(name, "SHA512") == 0 || strcasecmp(name, "SHA-512") == 0)
        {
            return NID_sha512;
        }
        if (strcasecmp(name, "SHA1") == 0 || strcasecmp(name, "SHA-1") == 0)
        {
            return NID_sha1;
        }
        return NID_undef;
    }
    if (EVP_get_digestbynid(nid) == NULL)
    {
        return NID_undef;
    }
    return nid;
}

static int key_alg_from_string(const char* name, int* out)
{
    if (name == NULL || name[0] == '\0')
    {
        return -1;
    }
    if (strcasecmp(name, "RSA") == 0 || strcmp(name, "1") == 0)
    {
        *out = KMS_KEY_ALG_RSA;
        return 0;
    }
    if (strcasecmp(name, "ECDSA") == 0 || strcasecmp(name, "EC") == 0 || strcmp(name, "2") == 0)
    {
        *out = KMS_KEY_ALG_ECDSA;
        return 0;
    }
    return -1;
}

/* ---------------- 私钥类字段名 ---------------- */

static int key_is_private_field(const char* key)
{
    /* 大小写不敏感匹配私钥类字段名；未知字段另行拒绝 */
    static const char* const names[] = {
        "privatekey",
        "private_key",
        "private-key",
        "private",
        "pin",
        "seed",
        "secret",
        "passwd",
        "password",
        "pkcs8",
        "d",
        "p",
        "q",
        "dp",
        "dq",
        "qinv",
        "key_material",
        "key_bytes",
        "private_exponent",
        "key",
        "secret_key",
        "secretkey",
    };
    for (size_t i = 0u; i < sizeof(names) / sizeof(names[0]); ++i)
    {
        if (strcasecmp(key, names[i]) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static int is_hex_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_hex_string(const char* s, size_t min_len, size_t max_len)
{
    if (s == NULL)
    {
        return 0;
    }
    size_t n = strlen(s);
    if (n < min_len || n > max_len)
    {
        return 0;
    }
    for (size_t i = 0u; i < n; ++i)
    {
        if (!is_hex_char(s[i]))
        {
            return 0;
        }
    }
    return 1;
}

/* ---------------- kms_sign_request_parse ---------------- */

static int parse_inner(const char* wire, size_t len, KmsSignRequest* out, char* err, size_t err_cap)
{

    if (len == 0u)
    {
        set_err(err, err_cap, "空请求");
        return KMS_SIGN_REQ_ERR_PARSE;
    }
    if (len > KMS_WIRE_MAX)
    {
        set_err(err, err_cap, "请求过长");
        return KMS_SIGN_REQ_ERR_RANGE;
    }

    JsonCursor j = {wire, len, 0u};
    json_skip_ws(&j);
    if (j.pos >= j.len || j.s[j.pos] != '{')
    {
        set_err(err, err_cap, "请求必须为 JSON 对象");
        return KMS_SIGN_REQ_ERR_PARSE;
    }
    ++j.pos;
    json_skip_ws(&j);

    int have_op = 0;
    int have_data = 0;
    int have_key = 0;
    int have_digest = 0;
    int have_alg = 0;
    int have_template = 0;
    int have_limit = 0;
    int have_offset = 0;

    if (j.pos < j.len && j.s[j.pos] == '}')
    {
        ++j.pos;
        set_err(err, err_cap, "空对象");
        return KMS_SIGN_REQ_ERR_PARSE;
    }

    for (;;)
    {
        char key[128];
        json_skip_ws(&j);
        if (json_parse_string(&j, key, sizeof(key), NULL) != 0)
        {
            set_err(err, err_cap, "非法字段名");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
        json_skip_ws(&j);
        if (j.pos >= j.len || j.s[j.pos] != ':')
        {
            set_err(err, err_cap, "缺 ':'");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
        ++j.pos;

        /* 私钥类字段一律拒绝 */
        if (key_is_private_field(key))
        {
            set_err(err, err_cap, "禁止私钥类字段");
            return KMS_SIGN_REQ_ERR_DENIED;
        }

        if (strcmp(key, "op") == 0)
        {
            long v;
            if (json_parse_int(&j, &v) != 0)
            {
                set_err(err, err_cap, "op 类型非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (v < KMS_SIGN_OP_SIGN || v > KMS_SIGN_OP_CRL_GET)
            {
                set_err(err, err_cap, "op 非法");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            out->op = (int)v;
            have_op = 1;
        }
        else if (strcmp(key, "digest") == 0)
        {
            have_digest = 1;
            json_skip_ws(&j);
            if (j.pos < j.len && j.s[j.pos] == '"')
            {
                char dname[64];
                if (json_parse_string(&j, dname, sizeof(dname), NULL) != 0)
                {
                    set_err(err, err_cap, "digest 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                int nid = digest_name_to_nid(dname);
                if (nid == NID_undef)
                {
                    set_err(err, err_cap, "digest 不支持");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                out->digest_nid = nid;
            }
            else
            {
                long v;
                if (json_parse_int(&j, &v) != 0)
                {
                    set_err(err, err_cap, "digest 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                if (EVP_get_digestbynid((int)v) == NULL)
                {
                    set_err(err, err_cap, "digest 不支持");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                out->digest_nid = (int)v;
            }
        }
        else if (strcmp(key, "data_b64") == 0)
        {
            char* b64 = NULL;
            size_t b64_len = 0u;
            /* 捕获字符串值再解码：先取原始字符串 */
            json_skip_ws(&j);
            if (j.pos >= j.len || j.s[j.pos] != '"')
            {
                set_err(err, err_cap, "data_b64 必须为字符串");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            /* 找到字符串结束以估长度；json_parse_string 输出到动态缓冲 */
            /* 先用 skip 取 span */
            size_t save = j.pos;
            if (json_parse_string(&j, NULL, 0u, NULL) != 0)
            {
                set_err(err, err_cap, "data_b64 字符串非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            size_t raw_span = j.pos - save;
            /* 重新解析输出 */
            JsonCursor j2 = {j.s + save, raw_span, 0u};
            /* 估长度：span 内去引号与转义后的最大长度 */
            size_t maxlen = raw_span + 1u;
            b64 = (char*)malloc(maxlen);
            if (b64 == NULL)
            {
                set_err(err, err_cap, "内存不足");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            int ps = json_parse_string(&j2, b64, maxlen, &b64_len);
            if (ps != 0)
            {
                free(b64);
                set_err(err, err_cap, "data_b64 字符串非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            /* 超长预检：b64 文本长度上限 */
            if (b64_len > ((KMS_SIGN_REQ_MAX_DATA + 2u) / 3u) * 4u + 8u)
            {
                free(b64);
                set_err(err, err_cap, "data 超长");
                return KMS_SIGN_REQ_ERR_RANGE;
            }
            unsigned char* decoded = NULL;
            size_t decoded_len = 0u;
            int drc = b64_decode(b64, b64_len, &decoded, &decoded_len);
            free(b64);
            if (drc != 0 || decoded == NULL)
            {
                set_err(err, err_cap, "data_b64 解码失败");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (decoded_len == 0u)
            {
                free(decoded);
                set_err(err, err_cap, "data 为空");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (decoded_len > KMS_SIGN_REQ_MAX_DATA)
            {
                kms_mem_zeroize(decoded, decoded_len);
                free(decoded);
                set_err(err, err_cap, "data 超过 KMS_SIGN_REQ_MAX_DATA");
                return KMS_SIGN_REQ_ERR_RANGE;
            }
            /* mem_guard 锁定 */
            if (kms_mem_lock(decoded, decoded_len) != KMS_MEM_OK)
            {
                kms_mem_zeroize(decoded, decoded_len);
                free(decoded);
                set_err(err, err_cap, "内存锁定失败");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            out->data = decoded;
            out->data_len = decoded_len;
            have_data = 1;
        }
        else if (strcmp(key, "key_id") == 0)
        {
            char kid[KMS_SIGN_REQ_MAX_KEY_ID + 8u];
            size_t klen = 0u;
            if (json_parse_string(&j, kid, sizeof(kid), &klen) != 0)
            {
                set_err(err, err_cap, "key_id 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (klen == 0u)
            {
                set_err(err, err_cap, "key_id 为空");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            if (klen >= KMS_SIGN_REQ_MAX_KEY_ID)
            {
                set_err(err, err_cap, "key_id 超长");
                return KMS_SIGN_REQ_ERR_RANGE;
            }
            memcpy(out->key_id, kid, klen + 1u);
            have_key = 1;
        }
        else if (strcmp(key, "alg") == 0)
        {
            have_alg = 1;
            json_skip_ws(&j);
            if (j.pos < j.len && j.s[j.pos] == '"')
            {
                char aname[32];
                if (json_parse_string(&j, aname, sizeof(aname), NULL) != 0)
                {
                    set_err(err, err_cap, "alg 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                int ka;
                if (key_alg_from_string(aname, &ka) != 0)
                {
                    set_err(err, err_cap, "alg 不支持");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                out->key_algorithm = ka;
            }
            else
            {
                long v;
                if (json_parse_int(&j, &v) != 0)
                {
                    set_err(err, err_cap, "alg 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                if (v != KMS_KEY_ALG_RSA && v != KMS_KEY_ALG_ECDSA)
                {
                    set_err(err, err_cap, "alg 不支持");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                out->key_algorithm = (int)v;
            }
        }
        else if (strcmp(key, "template") == 0)
        {
            have_template = 1;
            json_skip_ws(&j);
            size_t start = j.pos;
            if (j.pos < j.len && j.s[j.pos] == 'n')
            {
                /* null */
                if (j.pos + 4u > j.len || memcmp(j.s + j.pos, "null", 4u) != 0)
                {
                    set_err(err, err_cap, "template 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                j.pos += 4u;
                out->template_json = NULL;
            }
            else if (j.pos < j.len && j.s[j.pos] == '"')
            {
                /* template 以字符串承载 JSON */
                char* tstr = NULL;
                size_t tlen = 0u;
                size_t save = j.pos;
                if (json_parse_string(&j, NULL, 0u, NULL) != 0)
                {
                    set_err(err, err_cap, "template 字符串非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                size_t span = j.pos - save;
                JsonCursor j2 = {j.s + save, span, 0u};
                size_t maxlen = span + 1u;
                tstr = (char*)malloc(maxlen);
                if (tstr == NULL)
                {
                    set_err(err, err_cap, "内存不足");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                if (json_parse_string(&j2, tstr, maxlen, &tlen) != 0)
                {
                    free(tstr);
                    set_err(err, err_cap, "template 字符串非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                /* 内层 template 也检查私钥类字段 */
                if (!kms_sign_wire_no_private_field(tstr, tlen))
                {
                    free(tstr);
                    set_err(err, err_cap, "template 禁止私钥类字段");
                    return KMS_SIGN_REQ_ERR_DENIED;
                }
                out->template_json = tstr;
            }
            else
            {
                /* template 为嵌套对象：复制原始 JSON 文本 */
                JsonCursor probe = j;
                if (json_skip_value(&probe) != 0)
                {
                    set_err(err, err_cap, "template 非法");
                    return KMS_SIGN_REQ_ERR_PARSE;
                }
                size_t end = probe.pos;
                size_t tlen = end - start;
                char* tcopy = (char*)malloc(tlen + 1u);
                if (tcopy == NULL)
                {
                    set_err(err, err_cap, "内存不足");
                    return KMS_SIGN_REQ_ERR_INVALID;
                }
                memcpy(tcopy, j.s + start, tlen);
                tcopy[tlen] = '\0';
                j.pos = end;
                /* 内层 template 检查私钥类字段 */
                if (!kms_sign_wire_no_private_field(tcopy, tlen))
                {
                    free(tcopy);
                    set_err(err, err_cap, "template 禁止私钥类字段");
                    return KMS_SIGN_REQ_ERR_DENIED;
                }
                out->template_json = tcopy;
            }
        }
        else if (strcmp(key, "serial") == 0)
        {
            char sval[KMS_SIGN_REQ_SERIAL_MAX + 8u];
            size_t slen = 0u;
            if (json_parse_string(&j, sval, sizeof(sval), &slen) != 0)
            {
                set_err(err, err_cap, "serial 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (!is_hex_string(sval, 1u, KMS_SIGN_REQ_SERIAL_MAX))
            {
                set_err(err, err_cap, "serial 格式非法");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            memcpy(out->serial, sval, slen + 1u);
            out->has_serial = 1;
        }
        else if (strcmp(key, "fingerprint_sha256") == 0)
        {
            char fval[KMS_SIGN_REQ_FPR_HEX_LEN + 8u];
            size_t flen = 0u;
            if (json_parse_string(&j, fval, sizeof(fval), &flen) != 0)
            {
                set_err(err, err_cap, "fingerprint_sha256 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            if (!is_hex_string(fval, KMS_SIGN_REQ_FPR_HEX_LEN, KMS_SIGN_REQ_FPR_HEX_LEN))
            {
                set_err(err, err_cap, "fingerprint_sha256 格式非法");
                return KMS_SIGN_REQ_ERR_INVALID;
            }
            memcpy(out->fingerprint_sha256, fval, flen + 1u);
            out->has_fingerprint = 1;
        }
        else if (strcmp(key, "limit") == 0)
        {
            have_limit = 1;
            long v;
            if (json_parse_int(&j, &v) != 0)
            {
                set_err(err, err_cap, "limit 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            out->limit = (int)v;
        }
        else if (strcmp(key, "offset") == 0)
        {
            have_offset = 1;
            long v;
            if (json_parse_int(&j, &v) != 0)
            {
                set_err(err, err_cap, "offset 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            out->offset = (int)v;
        }
        else if (strcmp(key, "reason") == 0)
        {
            long v;
            if (json_parse_int(&j, &v) != 0)
            {
                set_err(err, err_cap, "reason 非法");
                return KMS_SIGN_REQ_ERR_PARSE;
            }
            out->revoke_reason = (int)v;
            out->has_revoke_reason = 1;
        }
        else
        {
            /* 未知字段一律拒绝 */
            set_err(err, err_cap, "未知字段");
            return KMS_SIGN_REQ_ERR_PARSE;
        }

        json_skip_ws(&j);
        if (j.pos >= j.len)
        {
            set_err(err, err_cap, "截断");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
        if (j.s[j.pos] == ',')
        {
            ++j.pos;
            continue;
        }
        if (j.s[j.pos] == '}')
        {
            ++j.pos;
            break;
        }
        set_err(err, err_cap, "非法分隔");
        return KMS_SIGN_REQ_ERR_PARSE;
    }

    /* 尾部不允许多余内容 */
    json_skip_ws(&j);
    if (j.pos != j.len)
    {
        set_err(err, err_cap, "尾部多余内容");
        return KMS_SIGN_REQ_ERR_PARSE;
    }

    if (!have_op)
    {
        set_err(err, err_cap, "缺 op");
        return KMS_SIGN_REQ_ERR_PARSE;
    }

    if (out->op == KMS_SIGN_OP_SIGN || out->op == KMS_SIGN_OP_ISSUE)
    {
        if (!have_data)
        {
            set_err(err, err_cap, "缺 data_b64");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
        if (!have_key)
        {
            set_err(err, err_cap, "缺 key_id");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
    }
    else if (out->op == KMS_SIGN_OP_CERT_QUERY)
    {
        if (out->has_serial == out->has_fingerprint)
        {
            /* 同时为空或同时提供 */
            set_err(err, err_cap, "serial 与 fingerprint_sha256 必须恰好提供一个");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
    }
    else if (out->op == KMS_SIGN_OP_CERT_LIST)
    {
        /* limit/offset 默认值由 parse 设为 0,0？我们用 -1 表示未设置更好；但结构体已初始化。
         * 这里：若未在 wire 中出现，保持默认 50/0。我们在 parse 初始化时设默认。 */
        if (out->limit <= 0 || out->limit > 100)
        {
            set_err(err, err_cap, "limit 非法");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        if (out->offset < 0)
        {
            set_err(err, err_cap, "offset 非法");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
    }
    else if (out->op == KMS_SIGN_OP_CERT_REVOKE)
    {
        if (!out->has_serial || !out->has_revoke_reason)
        {
            set_err(err, err_cap, "serial/reason 缺失");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        if (out->revoke_reason < 0 || out->revoke_reason > 6)
        {
            set_err(err, err_cap, "reason 非法");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        /* 白名单：op, serial, reason */
        if (have_data || have_key || out->has_fingerprint || have_digest || have_alg || have_template || have_limit ||
            have_offset)
        {
            set_err(err, err_cap, "未知字段");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
    }
    else if (out->op == KMS_SIGN_OP_CRL_PUBLISH || out->op == KMS_SIGN_OP_CRL_GET)
    {
        /* only op */
        if (have_data || have_key || out->has_serial || out->has_fingerprint || out->has_revoke_reason || have_digest ||
            have_alg || have_template || have_limit || have_offset)
        {
            set_err(err, err_cap, "未知字段");
            return KMS_SIGN_REQ_ERR_PARSE;
        }
    }
    else
    {
        set_err(err, err_cap, "op 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }

    return KMS_SIGN_REQ_OK;
}

int kms_sign_request_parse(const char* wire, size_t len, KmsSignRequest* out, char* err, size_t err_cap)
{
    if (wire == NULL || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->digest_nid = NID_sha256;
    out->key_algorithm = KMS_KEY_ALG_RSA;
    out->limit = 50;
    out->offset = 0;

    int rc = parse_inner(wire, len, out, err, err_cap);
    if (rc != KMS_SIGN_REQ_OK)
    {
        kms_sign_request_free(out);
    }
    return rc;
}

void kms_sign_request_free(KmsSignRequest* req)
{
    if (req == NULL)
    {
        return;
    }
    if (req->data != NULL && req->data_len > 0u)
    {
        void* p = (void*)req->data;
        size_t dlen = req->data_len;
        (void)kms_mem_unlock_zero(p, dlen);
        /* volatile 逐字节回读确认零化 */
        volatile const unsigned char* v = (volatile const unsigned char*)p;
        int zeroed = 1;
        for (size_t i = 0u; i < dlen; ++i)
        {
            if (v[i] != 0u)
            {
                zeroed = 0;
                break;
            }
        }
        s_last_zeroized = zeroed;
        free(p);
    }
    else
    {
        s_last_zeroized = 1;
    }
    req->data = NULL;
    req->data_len = 0u;
    if (req->template_json != NULL)
    {
        void* t = (void*)req->template_json;
        size_t tl = strlen(req->template_json);
        kms_mem_zeroize(t, tl); /* 零化后释放；template 非私钥材料，未单独 mlock */
        free(t);
        req->template_json = NULL;
    }
}

int kms_sign_request_last_buffer_zeroized(void)
{
    return s_last_zeroized;
}

/* ---------------- op=ISSUE 模板参数（KmsIssueParams 公开标量子集） ---------------- */

#define KMS_TPL_DEFAULT_CRL_URI "http://127.0.0.1/crl.pem"
#define KMS_TPL_DEFAULT_ISSUER_CN "KMS Sub CA"

static int tpl_find_scalar(const char* tpl, const char* key, char* out, size_t cap)
{
    if (tpl == NULL || out == NULL || cap == 0u)
    {
        return -1;
    }
    JsonCursor j = {tpl, strlen(tpl), 0u};
    json_skip_ws(&j);
    if (j.pos >= j.len || j.s[j.pos] != '{')
    {
        return -1;
    }
    ++j.pos;
    json_skip_ws(&j);
    if (j.pos < j.len && j.s[j.pos] == '}')
    {
        return -1;
    }
    for (;;)
    {
        char k[128];
        json_skip_ws(&j);
        if (json_parse_string(&j, k, sizeof(k), NULL) != 0)
        {
            return -1;
        }
        json_skip_ws(&j);
        if (j.pos >= j.len || j.s[j.pos] != ':')
        {
            return -1;
        }
        ++j.pos;
        json_skip_ws(&j);
        if (strcmp(k, key) == 0)
        {
            /* 字符串或数字标量 */
            if (j.pos < j.len && j.s[j.pos] == '"')
            {
                return json_parse_string(&j, out, cap, NULL) == 0 ? 0 : -1;
            }
            /* 数字：取原始 token */
            size_t start = j.pos;
            while (j.pos < j.len && (isdigit((unsigned char)j.s[j.pos]) || j.s[j.pos] == '-' || j.s[j.pos] == '+'))
            {
                ++j.pos;
            }
            size_t tl = j.pos - start;
            if (tl == 0u || tl >= cap)
            {
                return -1;
            }
            memcpy(out, j.s + start, tl);
            out[tl] = '\0';
            return 0;
        }
        if (json_skip_value(&j) != 0)
        {
            return -1;
        }
        json_skip_ws(&j);
        if (j.pos >= j.len)
        {
            return -1;
        }
        if (j.s[j.pos] == ',')
        {
            ++j.pos;
            continue;
        }
        if (j.s[j.pos] == '}')
        {
            return -1;
        }
        return -1;
    }
}

/* CSR（DER 或 PEM）解析 + 提取 SubjectPublicKeyInfo。 */
static int parse_csr(const unsigned char* data, size_t len, KmsCsrView* view, EVP_PKEY** out_key)
{
    memset(view, 0, sizeof(*view));
    *out_key = NULL;

    int ok = 0;
    char csr_err[256];
    /* 先 DER */
    if (kms_csr_parse(data, len, KMS_CSR_FORMAT_DER, view, csr_err, sizeof(csr_err)) == KMS_CSR_OK)
    {
        ok = 1;
    }
    else
    {
        memset(view, 0, sizeof(*view));
        if (kms_csr_parse(data, len, KMS_CSR_FORMAT_PEM, view, csr_err, sizeof(csr_err)) == KMS_CSR_OK)
        {
            ok = 1;
        }
    }
    if (!ok)
    {
        return -1;
    }

    /* 提取主体公钥（公开材料） */
    X509_REQ* req = NULL;
    const unsigned char* p = data;
    req = d2i_X509_REQ(NULL, &p, (long)len);
    if (req == NULL)
    {
        BIO* bio = BIO_new_mem_buf(data, (int)len);
        if (bio != NULL)
        {
            req = PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL);
            BIO_free(bio);
        }
    }
    if (req == NULL)
    {
        return -1;
    }
    EVP_PKEY* key = X509_REQ_get_pubkey(req);
    X509_REQ_free(req);
    if (key == NULL)
    {
        return -1;
    }
    *out_key = key;
    return 0;
}

static char* b64_encode_alloc(const unsigned char* data, size_t len)
{
    if (data == NULL || len == 0u)
    {
        char* empty = (char*)malloc(1u);
        if (empty != NULL)
        {
            empty[0] = '\0';
        }
        return empty;
    }
    size_t cap = ((len + 2u) / 3u) * 4u + 1u;
    char* out = (char*)malloc(cap);
    if (out == NULL)
    {
        return NULL;
    }
    int n = EVP_EncodeBlock((unsigned char*)out, data, (int)len);
    if (n < 0)
    {
        free(out);
        return NULL;
    }
    out[n] = '\0';
    return out;
}

static void hex_encode_lower(const unsigned char* in, size_t len, char* out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    if (out == NULL || cap == 0u)
    {
        return;
    }
    size_t need = len * 2u + 1u;
    if (cap < need)
    {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0u; i < len; ++i)
    {
        out[i * 2u] = hex[(in[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = hex[in[i] & 0xFu];
    }
    out[len * 2u] = '\0';
}

static int sha256_hex(const unsigned char* data, size_t len, char out_hex[65])
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0u;
    if (EVP_Digest(data, len, md, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32u)
    {
        kms_mem_zeroize(md, sizeof(md));
        return -1;
    }
    hex_encode_lower(md, 32u, out_hex, 65u);
    kms_mem_zeroize(md, sizeof(md));
    return 0;
}

static void asn1_time_to_iso8601(const ASN1_TIME* t, char* out, size_t cap)
{
    if (out == NULL || cap == 0u)
    {
        return;
    }
    out[0] = '\0';
    if (t == NULL)
    {
        return;
    }
    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
    {
        return;
    }
    if (ASN1_TIME_print(bio, t) != 1)
    {
        BIO_free(bio);
        return;
    }
    char buf[64];
    int n = BIO_read(bio, buf, (int)sizeof(buf) - 1);
    BIO_free(bio);
    if (n <= 0)
    {
        return;
    }
    buf[n] = '\0';
    /* ASN1_TIME_print 典型格式 "MMM DD HH:MM:SS YYYY GMT"；转换为 YYYY-MM-DDTHH:MM:SSZ */
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    char mon[4] = {0};
    if (sscanf(buf, "%3s %d %d:%d:%d %d", mon, &tmv.tm_mday, &tmv.tm_hour, &tmv.tm_min, &tmv.tm_sec, &tmv.tm_year) == 6)
    {
        static const char* months = "JanFebMarAprMayJunJulAugSepOctNovDec";
        const char* p = strstr(months, mon);
        if (p != NULL && ((p - months) % 3) == 0)
        {
            tmv.tm_mon = (int)((p - months) / 3);
            (void)snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ", tmv.tm_year, tmv.tm_mon + 1, tmv.tm_mday,
                           tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
            return;
        }
    }
    /* 回退：直接复制可打印内容（截断） */
    (void)snprintf(out, cap, "%s", buf);
}

static void x509_name_cn(const X509_NAME* name, char* out, size_t cap)
{
    if (out == NULL || cap == 0u)
    {
        return;
    }
    out[0] = '\0';
    if (name == NULL)
    {
        return;
    }
    int idx = X509_NAME_get_index_by_NID((X509_NAME*)name, NID_commonName, -1);
    if (idx < 0)
    {
        return;
    }
    X509_NAME_ENTRY* e = X509_NAME_get_entry((X509_NAME*)name, idx);
    if (e == NULL)
    {
        return;
    }
    ASN1_STRING* d = X509_NAME_ENTRY_get_data(e);
    if (d == NULL)
    {
        return;
    }
    unsigned char* utf8 = NULL;
    int n = ASN1_STRING_to_UTF8(&utf8, d);
    if (n < 0 || utf8 == NULL)
    {
        return;
    }
    size_t cpy = (size_t)n;
    if (cpy >= cap)
    {
        cpy = cap - 1u;
    }
    memcpy(out, utf8, cpy);
    out[cpy] = '\0';
    OPENSSL_free(utf8);
}

static int cert_record_from_x509(const X509* cert, const unsigned char* der, size_t der_len, const char* key_id,
                                 KmsCertRecord* out)
{
    if (cert == NULL || der == NULL || der_len == 0u || out == NULL)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->revoke_reason = -1;

    const ASN1_INTEGER* sn = X509_get0_serialNumber(cert);
    if (sn != NULL)
    {
        BIGNUM* bn = ASN1_INTEGER_to_BN(sn, NULL);
        if (bn != NULL)
        {
            char* hex = BN_bn2hex(bn);
            if (hex != NULL)
            {
                /* BN_bn2hex 产生大写；转小写并截断到 64 */
                size_t hlen = strlen(hex);
                if (hlen > KMS_CERT_REG_SERIAL_HEX_MAX)
                {
                    hlen = KMS_CERT_REG_SERIAL_HEX_MAX;
                }
                for (size_t i = 0u; i < hlen; ++i)
                {
                    char c = hex[i];
                    if (c >= 'A' && c <= 'F')
                    {
                        c = (char)(c - 'A' + 'a');
                    }
                    out->serial[i] = c;
                }
                out->serial[hlen] = '\0';
                OPENSSL_free(hex);
            }
            BN_free(bn);
        }
    }
    if (out->serial[0] == '\0')
    {
        /* 回退：用指纹前缀不行 - serial 必须来自证书。失败。 */
        return -1;
    }

    x509_name_cn(X509_get_subject_name(cert), out->subject_cn, sizeof(out->subject_cn));
    x509_name_cn(X509_get_issuer_name(cert), out->issuer_cn, sizeof(out->issuer_cn));
    asn1_time_to_iso8601(X509_get0_notBefore(cert), out->not_before, sizeof(out->not_before));
    asn1_time_to_iso8601(X509_get0_notAfter(cert), out->not_after, sizeof(out->not_after));
    if (sha256_hex(der, der_len, out->fingerprint_sha256) != 0)
    {
        return -1;
    }
    out->cert_der_b64 = b64_encode_alloc(der, der_len);
    if (out->cert_der_b64 == NULL)
    {
        return -1;
    }
    out->cert_der_b64_len = strlen(out->cert_der_b64);
    (void)snprintf(out->status, sizeof(out->status), "active");
    out->revoked_at[0] = '\0';
    out->revoke_reason = -1;
    if (key_id != NULL)
    {
        (void)snprintf(out->key_id, sizeof(out->key_id), "%s", key_id);
    }
    /* issued_at = now UTC */
    {
        time_t now = time(NULL);
        struct tm g;
        memset(&g, 0, sizeof(g));
        if (gmtime_r(&now, &g) != NULL)
        {
            char tmp[64];
            int tn = snprintf(tmp, sizeof(tmp), "%04d-%02d-%02dT%02d:%02d:%02dZ", g.tm_year + 1900, g.tm_mon + 1,
                              g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec);
            if (tn > 0 && (size_t)tn < sizeof(out->issued_at))
            {
                memcpy(out->issued_at, tmp, (size_t)tn + 1u);
            }
        }
    }
    return 0;
}

static char* json_escape_alloc(const char* s)
{
    if (s == NULL)
    {
        s = "";
    }
    size_t n = strlen(s);
    size_t cap = n * 6u + 1u;
    char* out = (char*)malloc(cap);
    if (out == NULL)
    {
        return NULL;
    }
    size_t o = 0u;
    for (size_t i = 0u; i < n; ++i)
    {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
        {
            out[o++] = '\\';
            out[o++] = (char)c;
        }
        else if (c == '\n')
        {
            out[o++] = '\\';
            out[o++] = 'n';
        }
        else if (c == '\r')
        {
            out[o++] = '\\';
            out[o++] = 'r';
        }
        else if (c == '\t')
        {
            out[o++] = '\\';
            out[o++] = 't';
        }
        else if (c < 0x20u)
        {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", (unsigned)c);
        }
        else
        {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return out;
}

static char* build_query_json(const KmsCertRecord* r)
{
    if (r == NULL)
    {
        return NULL;
    }
    char* serial = json_escape_alloc(r->serial);
    char* subject = json_escape_alloc(r->subject_cn);
    char* issuer = json_escape_alloc(r->issuer_cn);
    char* nb = json_escape_alloc(r->not_before);
    char* na = json_escape_alloc(r->not_after);
    char* fp = json_escape_alloc(r->fingerprint_sha256);
    char* b64 = json_escape_alloc(r->cert_der_b64 != NULL ? r->cert_der_b64 : "");
    char* st = json_escape_alloc(r->status);
    char* ra = json_escape_alloc(r->revoked_at);
    char* kid = json_escape_alloc(r->key_id);
    char* ia = json_escape_alloc(r->issued_at);
    char* out = NULL;
    if (!serial || !subject || !issuer || !nb || !na || !fp || !b64 || !st || !ra || !kid || !ia)
    {
        goto done;
    }
    size_t cap = strlen(b64) + 1024u;
    out = (char*)malloc(cap);
    if (out != NULL)
    {
        (void)snprintf(out, cap,
                       "{\"ok\":1,\"op\":3,\"item\":{\"serial\":\"%s\",\"subject_cn\":\"%s\",\"issuer_cn\":\"%s\","
                       "\"not_before\":\"%s\",\"not_after\":\"%s\",\"fingerprint_sha256\":\"%s\","
                       "\"cert_der_b64\":\"%s\",\"status\":\"%s\",\"revoked_at\":\"%s\",\"revoke_reason\":%d,"
                       "\"key_id\":\"%s\",\"issued_at\":\"%s\"}}",
                       serial, subject, issuer, nb, na, fp, b64, st, ra, r->revoke_reason, kid, ia);
    }
done:
    free(serial);
    free(subject);
    free(issuer);
    free(nb);
    free(na);
    free(fp);
    free(b64);
    free(st);
    free(ra);
    free(kid);
    free(ia);
    return out;
}

static char* build_list_json(const KmsCertRecord* items, size_t count, size_t total, int offset, int limit)
{
    /* 估算大小：每项约 512 字节 + 头尾 */
    size_t cap = 256u + count * 768u;
    char* out = (char*)malloc(cap);
    if (out == NULL)
    {
        return NULL;
    }
    int n = snprintf(out, cap, "{\"ok\":1,\"op\":4,\"total_count\":%zu,\"offset\":%d,\"limit\":%d,\"items\":[",
                     total, offset, limit);
    if (n < 0)
    {
        free(out);
        return NULL;
    }
    size_t pos = (size_t)n;
    for (size_t i = 0u; i < count; ++i)
    {
        const KmsCertRecord* r = &items[i];
        char* serial = json_escape_alloc(r->serial);
        char* subject = json_escape_alloc(r->subject_cn);
        char* issuer = json_escape_alloc(r->issuer_cn);
        char* nb = json_escape_alloc(r->not_before);
        char* na = json_escape_alloc(r->not_after);
        char* fp = json_escape_alloc(r->fingerprint_sha256);
        char* st = json_escape_alloc(r->status);
        char* ra = json_escape_alloc(r->revoked_at);
        char* kid = json_escape_alloc(r->key_id);
        char* ia = json_escape_alloc(r->issued_at);
        if (!serial || !subject || !issuer || !nb || !na || !fp || !st || !ra || !kid || !ia)
        {
            free(serial);
            free(subject);
            free(issuer);
            free(nb);
            free(na);
            free(fp);
            free(st);
            free(ra);
            free(kid);
            free(ia);
            free(out);
            return NULL;
        }
        char item[2048];
        int m = snprintf(item, sizeof(item),
                         "%s{\"serial\":\"%s\",\"subject_cn\":\"%s\",\"issuer_cn\":\"%s\",\"not_before\":\"%s\","
                         "\"not_after\":\"%s\",\"fingerprint_sha256\":\"%s\",\"status\":\"%s\",\"revoked_at\":\"%s\","
                         "\"revoke_reason\":%d,\"key_id\":\"%s\",\"issued_at\":\"%s\"}",
                         (i > 0u ? "," : ""), serial, subject, issuer, nb, na, fp, st, ra, r->revoke_reason, kid, ia);
        free(serial);
        free(subject);
        free(issuer);
        free(nb);
        free(na);
        free(fp);
        free(st);
        free(ra);
        free(kid);
        free(ia);
        if (m < 0)
        {
            free(out);
            return NULL;
        }
        size_t need = pos + (size_t)m + 3u;
        if (need > cap)
        {
            size_t ncap = cap * 2u;
            while (ncap < need)
            {
                ncap *= 2u;
            }
            char* tmp = (char*)realloc(out, ncap);
            if (tmp == NULL)
            {
                free(out);
                return NULL;
            }
            out = tmp;
            cap = ncap;
        }
        memcpy(out + pos, item, (size_t)m);
        pos += (size_t)m;
    }
    if (pos + 3u > cap)
    {
        char* tmp = (char*)realloc(out, pos + 3u);
        if (tmp == NULL)
        {
            free(out);
            return NULL;
        }
        out = tmp;
        cap = pos + 3u;
    }
    out[pos++] = ']';
    out[pos++] = '}';
    out[pos] = '\0';
    return out;
}

/* ---------------- kms_sign_request_handle ---------------- */

int kms_sign_request_handle_ctx(const KmsSignDispatchCtx* ctx, const KmsSignRequest* req, KmsSignResponse* out,
                                char* err, size_t err_cap)
{
    CK_SESSION_HANDLE session = (ctx != NULL) ? ctx->session : CK_INVALID_HANDLE;
    KmsCertRegistry* registry = (ctx != NULL) ? ctx->registry : NULL;
    if (req == NULL || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    /* op 5-7: S6.2 实现 */
    if (req->op == KMS_SIGN_OP_CERT_REVOKE)
    {
        if (registry == NULL)
        {
            set_err(err, err_cap, "registry 为空");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        if (!req->has_serial || !req->has_revoke_reason)
        {
            set_err(err, err_cap, "invalid");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        char revoked_at[32];
        revoked_at[0] = '\0';
        int rrc = kms_cert_registry_revoke(registry, req->serial, req->revoke_reason, NULL, err, err_cap);
        if (rrc == KMS_CERT_REG_OK)
        {
            /* fetch record for revoked_at/status in response? we need revoked_at; easiest to query */
            KmsCertRecord rec;
            memset(&rec, 0, sizeof(rec));
            if (kms_cert_registry_query(registry, req->serial, NULL, &rec, err, err_cap) == KMS_CERT_REG_OK)
            {
                (void)snprintf(revoked_at, sizeof(revoked_at), "%s", rec.revoked_at);
            }
            else
            {
                now_utc_iso8601(revoked_at);
            }
            kms_cert_record_free(&rec);
            size_t cap = 256u;
            out->json_body = (char*)malloc(cap);
            if (out->json_body == NULL)
            {
                set_err(err, err_cap, "oom");
                return KMS_SIGN_REQ_ERR_SIGN;
            }
            (void)snprintf(out->json_body, cap,
                           "{\"ok\":1,\"op\":5,\"serial\":\"%s\",\"status\":\"revoked\",\"revoked_at\":\"%s\",\"revoke_reason\":%d}",
                           req->serial, revoked_at, req->revoke_reason);
            out->json_body_len = strlen(out->json_body);
            return KMS_SIGN_REQ_OK;
        }
        if (rrc == KMS_CERT_REG_ERR_NOT_FOUND)
        {
            set_err(err, err_cap, "not_found");
            return KMS_SIGN_REQ_ERR_NOT_FOUND;
        }
        if (rrc == KMS_CERT_REG_ERR_ALREADY_REVOKED)
        {
            set_err(err, err_cap, "cert_already_revoked");
            return KMS_SIGN_REQ_ERR_ALREADY_REVOKED;
        }
        if (rrc == KMS_CERT_REG_ERR_NOT_ACTIVE)
        {
            set_err(err, err_cap, "cert_not_active");
            return KMS_SIGN_REQ_ERR_NOT_ACTIVE;
        }
        if (rrc == KMS_CERT_REG_ERR_INVALID)
        {
            set_err(err, err_cap, "invalid");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        if (rrc == KMS_CERT_REG_ERR_FULL)
        {
            set_err(err, err_cap, "registry_full");
            return KMS_SIGN_REQ_ERR_REGISTRY_FULL;
        }
        if (rrc == KMS_CERT_REG_ERR_CORRUPT)
        {
            set_err(err, err_cap, "registry_corrupt");
            return KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT;
        }
        set_err(err, err_cap, "revoke failed");
        return KMS_SIGN_REQ_ERR_SIGN;
    }
    if (req->op == KMS_SIGN_OP_CRL_PUBLISH)
    {
        if (ctx == NULL || ctx->registry == NULL || ctx->cert_registry_path == NULL || ctx->cert_registry_path[0] == '\0' ||
            ctx->crl_output_path == NULL || ctx->crl_output_path[0] == '\0' || ctx->crl_validity_seconds < 3600 ||
            ctx->crl_validity_seconds > 2592000 || ctx->ca_key_id == NULL || ctx->ca_key_id[0] == '\0' ||
            ctx->session == CK_INVALID_HANDLE)
        {
            set_err(err, err_cap, "invalid");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        KmsKeyMeta meta;
        memset(&meta, 0, sizeof(meta));
        int krc = kms_key_find_by_label(ctx->session, ctx->ca_key_id, &meta);
        if (krc != KMS_KEY_OK)
        {
            set_err(err, err_cap, "pkcs11");
            return KMS_SIGN_REQ_ERR_PKCS11;
        }
        if (meta.algorithm != KMS_KEY_ALG_RSA && meta.algorithm != KMS_KEY_ALG_ECDSA)
        {
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "invalid");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        uint64_t crl_number = 0u;
        const char* issuer = (ctx->issuer_cn != NULL && ctx->issuer_cn[0] != '\0') ? ctx->issuer_cn : "KMS Sub CA";
        int prc = kms_crl_publish(ctx->registry, ctx->cert_registry_path, ctx->crl_output_path, ctx->crl_validity_seconds,
                                  ctx->session, meta.private_handle, meta.algorithm, issuer, &crl_number, err, err_cap);
        kms_key_meta_free(&meta);
        if (prc == KMS_CRL_PUB_OK)
        {
            /* read back state for this_update/next_update/stale */
            KmsCrlState st;
            char serr[128];
            int src2 = kms_crl_state_read(ctx->cert_registry_path, &st, serr, sizeof(serr));
            const char* tu = (src2 == KMS_CRL_PUB_OK) ? st.last_this_update : "";
            const char* nu = (src2 == KMS_CRL_PUB_OK) ? st.last_next_update : "";
            int stale = (src2 == KMS_CRL_PUB_OK) ? st.stale : 0;
            size_t cap = 256u;
            out->json_body = (char*)malloc(cap);
            if (out->json_body == NULL)
            {
                set_err(err, err_cap, "oom");
                return KMS_SIGN_REQ_ERR_SIGN;
            }
            (void)snprintf(out->json_body, cap,
                           "{\"ok\":1,\"op\":6,\"crl_number\":%llu,\"this_update\":\"%s\",\"next_update\":\"%s\",\"stale\":%s}",
                           (unsigned long long)crl_number, tu, nu, stale ? "true" : "false");
            out->json_body_len = strlen(out->json_body);
            return KMS_SIGN_REQ_OK;
        }
        if (prc == KMS_CRL_PUB_ERR_TOO_LARGE)
        {
            set_err(err, err_cap, "crl_too_large");
            return KMS_SIGN_REQ_ERR_CRL_TOO_LARGE;
        }
        if (prc == KMS_CRL_PUB_ERR_STATE)
        {
            set_err(err, err_cap, "crl_state_write");
            return KMS_SIGN_REQ_ERR_CRL_STATE;
        }
        set_err(err, err_cap, "crl_publish_failed");
        return KMS_SIGN_REQ_ERR_CRL_PUBLISH;
    }
    if (req->op == KMS_SIGN_OP_CRL_GET)
    {
        if (ctx == NULL || ctx->crl_output_path == NULL || ctx->crl_output_path[0] == '\0')
        {
            set_err(err, err_cap, "invalid");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        size_t der_len = 0u;
        int grc = kms_crl_read_published(ctx->crl_output_path, NULL, 0u, &der_len, err, err_cap);
        if (grc == KMS_CRL_PUB_ERR_NOT_FOUND)
        {
            set_err(err, err_cap, "not_found");
            return KMS_SIGN_REQ_ERR_NOT_FOUND;
        }
        if (grc != KMS_CRL_PUB_OK)
        {
            set_err(err, err_cap, "crl read failed");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        unsigned char* der = (unsigned char*)malloc(der_len > 0u ? der_len : 1u);
        if (der == NULL)
        {
            set_err(err, err_cap, "oom");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        grc = kms_crl_read_published(ctx->crl_output_path, der, der_len, &der_len, err, err_cap);
        if (grc != KMS_CRL_PUB_OK)
        {
            free(der);
            if (grc == KMS_CRL_PUB_ERR_NOT_FOUND)
            {
                set_err(err, err_cap, "not_found");
                return KMS_SIGN_REQ_ERR_NOT_FOUND;
            }
            set_err(err, err_cap, "crl read failed");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        /* base64 encode */
        size_t b64_cap = ((der_len + 2u) / 3u) * 4u + 1u;
        char* b64 = (char*)malloc(b64_cap);
        if (b64 == NULL)
        {
            free(der);
            set_err(err, err_cap, "oom");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        int bn = EVP_EncodeBlock((unsigned char*)b64, der, (int)der_len);
        if (bn < 0)
        {
            free(b64);
            free(der);
            set_err(err, err_cap, "b64 failed");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        b64[bn] = '\0';
        size_t jcap = (size_t)bn + 64u;
        out->json_body = (char*)malloc(jcap);
        if (out->json_body == NULL)
        {
            free(b64);
            free(der);
            set_err(err, err_cap, "oom");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        (void)snprintf(out->json_body, jcap, "{\"ok\":1,\"crl_der_b64\":\"%s\"}", b64);
        out->json_body_len = strlen(out->json_body);
        out->cert_der = der;
        out->cert_der_len = der_len;
        free(b64);
        return KMS_SIGN_REQ_OK;
    }

    /* registry 要求：op 2/3/4 必须非 NULL */
    if ((req->op == KMS_SIGN_OP_ISSUE || req->op == KMS_SIGN_OP_CERT_QUERY || req->op == KMS_SIGN_OP_CERT_LIST) &&
        registry == NULL)
    {
        set_err(err, err_cap, "registry 为空");
        return KMS_SIGN_REQ_ERR_INVALID;
    }

    if (req->op == KMS_SIGN_OP_CERT_QUERY)
    {
        if (req->has_serial == req->has_fingerprint)
        {
            set_err(err, err_cap, "serial 与 fingerprint_sha256 必须恰好提供一个");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        KmsCertRecord rec;
        memset(&rec, 0, sizeof(rec));
        const char* qserial = req->has_serial ? req->serial : NULL;
        const char* qfp = req->has_fingerprint ? req->fingerprint_sha256 : NULL;
        int qrc = kms_cert_registry_query(registry, qserial, qfp, &rec, err, err_cap);
        if (qrc == KMS_CERT_REG_OK)
        {
            out->json_body = build_query_json(&rec);
            if (out->json_body == NULL)
            {
                kms_cert_record_free(&rec);
                set_err(err, err_cap, "响应构造失败");
                return KMS_SIGN_REQ_ERR_SIGN;
            }
            out->json_body_len = strlen(out->json_body);
            kms_cert_record_free(&rec);
            return KMS_SIGN_REQ_OK;
        }
        kms_cert_record_free(&rec);
        if (qrc == KMS_CERT_REG_ERR_NOT_FOUND)
        {
            set_err(err, err_cap, "not_found");
            return KMS_SIGN_REQ_ERR_NOT_FOUND;
        }
        if (qrc == KMS_CERT_REG_ERR_CORRUPT)
        {
            set_err(err, err_cap, "registry_corrupt");
            return KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT;
        }
        set_err(err, err_cap, "query 失败");
        return KMS_SIGN_REQ_ERR_INVALID;
    }

    if (req->op == KMS_SIGN_OP_CERT_LIST)
    {
        int limit = req->limit;
        int offset = req->offset;
        if (limit <= 0 || limit > 100)
        {
            set_err(err, err_cap, "limit 非法");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        if (offset < 0)
        {
            set_err(err, err_cap, "offset 非法");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        KmsCertRecord* items = (KmsCertRecord*)calloc((size_t)limit, sizeof(KmsCertRecord));
        if (items == NULL)
        {
            set_err(err, err_cap, "内存不足");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        size_t out_count = 0u;
        size_t out_total = 0u;
        int lrc = kms_cert_registry_list(registry, offset, limit, items, (size_t)limit, &out_count, &out_total, err,
                                         err_cap);
        if (lrc != KMS_CERT_REG_OK)
        {
            kms_cert_record_free_array(items, (size_t)limit);
            free(items);
            if (lrc == KMS_CERT_REG_ERR_CORRUPT)
            {
                set_err(err, err_cap, "registry_corrupt");
                return KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT;
            }
            set_err(err, err_cap, "list 失败");
            return KMS_SIGN_REQ_ERR_INVALID;
        }
        out->json_body = build_list_json(items, out_count, out_total, offset, limit);
        kms_cert_record_free_array(items, (size_t)limit);
        free(items);
        if (out->json_body == NULL)
        {
            set_err(err, err_cap, "响应构造失败");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        out->json_body_len = strlen(out->json_body);
        return KMS_SIGN_REQ_OK;
    }

    /* SIGN / ISSUE 需要 session 和 key */
    if (session == CK_INVALID_HANDLE)
    {
        set_err(err, err_cap, "会话非法");
        return KMS_SIGN_REQ_ERR_PKCS11;
    }
    if (req->data == NULL || req->data_len == 0u || req->data_len > KMS_SIGN_REQ_MAX_DATA)
    {
        set_err(err, err_cap, "data 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }
    if (req->key_id[0] == '\0' || strlen(req->key_id) >= KMS_SIGN_REQ_MAX_KEY_ID)
    {
        set_err(err, err_cap, "key_id 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }
    if (req->key_algorithm != KMS_KEY_ALG_RSA && req->key_algorithm != KMS_KEY_ALG_ECDSA)
    {
        set_err(err, err_cap, "key_algorithm 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }
    if (EVP_get_digestbynid(req->digest_nid) == NULL)
    {
        set_err(err, err_cap, "digest 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }

    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    int krc = kms_key_find_by_label(session, req->key_id, &meta);
    if (krc != KMS_KEY_OK)
    {
        char tmp[128];
        (void)snprintf(tmp, sizeof(tmp), "密钥检索失败(krc=%d)", krc);
        set_err(err, err_cap, tmp);
        return KMS_SIGN_REQ_ERR_PKCS11;
    }
    CK_OBJECT_HANDLE ca_private_key = meta.private_handle;
    int result = KMS_SIGN_REQ_ERR_SIGN;

    if (req->op == KMS_SIGN_OP_SIGN)
    {
        unsigned char* sig = (unsigned char*)malloc(KMS_SIG_CAP);
        if (sig == NULL)
        {
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "内存不足");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        memset(sig, 0, KMS_SIG_CAP);
        if (kms_mem_lock(sig, KMS_SIG_CAP) != KMS_MEM_OK)
        {
            kms_mem_zeroize(sig, KMS_SIG_CAP);
            free(sig);
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "内存锁定失败");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        size_t sig_len = 0u;
        int sign_rc = kms_p11_signer_sign(session, ca_private_key, req->data, req->data_len, req->key_algorithm,
                                          req->digest_nid, sig, KMS_SIG_CAP, &sig_len);
        if (sign_rc == KMS_SIGNER_OK && sig_len > 0u && sig_len <= KMS_SIG_CAP)
        {
            unsigned char* resp_sig = (unsigned char*)malloc(sig_len);
            if (resp_sig != NULL)
            {
                memcpy(resp_sig, sig, sig_len);
                if (kms_mem_lock(resp_sig, sig_len) == KMS_MEM_OK)
                {
                    out->sig = resp_sig;
                    out->sig_len = sig_len;
                    result = KMS_SIGN_REQ_OK;
                }
                else
                {
                    kms_mem_zeroize(resp_sig, sig_len);
                    free(resp_sig);
                    result = KMS_SIGN_REQ_ERR_SIGN;
                }
            }
            else
            {
                result = KMS_SIGN_REQ_ERR_SIGN;
            }
        }
        else
        {
            result = (sign_rc == KMS_SIGNER_ERR_PKCS11 || sign_rc == KMS_SIGNER_ERR_BUF) ? KMS_SIGN_REQ_ERR_PKCS11
                                                                                         : KMS_SIGN_REQ_ERR_SIGN;
            char tmp[128];
            (void)snprintf(tmp, sizeof(tmp), "签名失败(sign_rc=%d)", sign_rc);
            set_err(err, err_cap, tmp);
        }
        (void)kms_mem_unlock_zero(sig, KMS_SIG_CAP);
        free(sig);
    }
    else if (req->op == KMS_SIGN_OP_ISSUE)
    {
        KmsCsrView view;
        EVP_PKEY* subject_key = NULL;
        if (parse_csr(req->data, req->data_len, &view, &subject_key) != 0)
        {
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "CSR 解析失败");
            return KMS_SIGN_REQ_ERR_PARSE;
        }

        const char* tpl = req->template_json;
        char issuer_cn[KMS_CSR_MAX_VALUE];
        char crl_uri[KMS_POLICY_VALUE_MAX];
        char numbuf[32];
        long serial = 1L;
        long validity_days = 365L;
        long pathlen = -1L;
        snprintf(issuer_cn, sizeof(issuer_cn), "%s", KMS_TPL_DEFAULT_ISSUER_CN);
        snprintf(crl_uri, sizeof(crl_uri), "%s", KMS_TPL_DEFAULT_CRL_URI);
        if (tpl != NULL)
        {
            if (tpl_find_scalar(tpl, "issuer_cn", issuer_cn, sizeof(issuer_cn)) != 0)
            {
                snprintf(issuer_cn, sizeof(issuer_cn), "%s", KMS_TPL_DEFAULT_ISSUER_CN);
            }
            if (tpl_find_scalar(tpl, "crl_uri", crl_uri, sizeof(crl_uri)) != 0)
            {
                snprintf(crl_uri, sizeof(crl_uri), "%s", KMS_TPL_DEFAULT_CRL_URI);
            }
            if (tpl_find_scalar(tpl, "serial", numbuf, sizeof(numbuf)) == 0)
            {
                char* end = NULL;
                long v = strtol(numbuf, &end, 10);
                if (end != numbuf && *end == '\0' && v > 0L)
                {
                    serial = v;
                }
            }
            if (tpl_find_scalar(tpl, "validity_days", numbuf, sizeof(numbuf)) == 0)
            {
                char* end = NULL;
                long v = strtol(numbuf, &end, 10);
                if (end != numbuf && *end == '\0' && v > 0L)
                {
                    validity_days = v;
                }
            }
            if (tpl_find_scalar(tpl, "pathlen", numbuf, sizeof(numbuf)) == 0)
            {
                char* end = NULL;
                long v = strtol(numbuf, &end, 10);
                if (end != numbuf && *end == '\0' && v >= -1L)
                {
                    pathlen = v;
                }
            }
        }
        if (issuer_cn[0] == '\0')
        {
            snprintf(issuer_cn, sizeof(issuer_cn), "%s", KMS_TPL_DEFAULT_ISSUER_CN);
        }

        KmsCertPolicy policy;
        memset(&policy, 0, sizeof(policy));
        policy.count = 1u;
        (void)snprintf(policy.key[0], KMS_POLICY_KEY_MAX, "crl.uri");
        (void)snprintf(policy.value[0], KMS_POLICY_VALUE_MAX, "%s", crl_uri);

        KmsIssueParams params;
        memset(&params, 0, sizeof(params));
        params.csr = &view;
        params.policy = &policy;
        params.subject_pubkey = subject_key;
        params.issuer_cn = issuer_cn;
        params.serial = serial;
        params.validity_days = (int)validity_days;
        params.pathlen = (int)pathlen;
        params.key_algorithm = req->key_algorithm;

        X509* cert = NULL;
        int irc = kms_cert_issue_terminal(session, ca_private_key, &params, &cert);
        if (irc != KMS_ISSUE_OK || cert == NULL)
        {
            EVP_PKEY_free(subject_key);
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "签发失败");
            return irc == KMS_ISSUE_ERR_PKCS11 ? KMS_SIGN_REQ_ERR_PKCS11 : KMS_SIGN_REQ_ERR_SIGN;
        }

        unsigned char* der_tmp = (unsigned char*)malloc(KMS_CERT_DER_CAP);
        if (der_tmp == NULL)
        {
            X509_free(cert);
            EVP_PKEY_free(subject_key);
            kms_key_meta_free(&meta);
            set_err(err, err_cap, "内存不足");
            return KMS_SIGN_REQ_ERR_SIGN;
        }
        memset(der_tmp, 0, KMS_CERT_DER_CAP);
        size_t der_len = 0u;
        int locked_tmp = kms_mem_lock(der_tmp, KMS_CERT_DER_CAP) == KMS_MEM_OK ? 1 : 0;
        int erc = kms_cert_export_der(cert, der_tmp, KMS_CERT_DER_CAP, &der_len);
        if (erc == KMS_ISSUE_OK && der_len > 0u)
        {
            /* 先登记注册表；失败则不返回成功、不返回证书 */
            KmsCertRecord rec;
            int rec_ok = cert_record_from_x509(cert, der_tmp, der_len, req->key_id, &rec);
            X509_free(cert);
            cert = NULL;
            EVP_PKEY_free(subject_key);
            subject_key = NULL;
            if (rec_ok != 0)
            {
                kms_cert_record_free(&rec);
                if (locked_tmp)
                {
                    (void)kms_mem_unlock_zero(der_tmp, KMS_CERT_DER_CAP);
                }
                else
                {
                    kms_mem_zeroize(der_tmp, KMS_CERT_DER_CAP);
                }
                free(der_tmp);
                kms_key_meta_free(&meta);
                set_err(err, err_cap, "证书元数据提取失败");
                return KMS_SIGN_REQ_ERR_REGISTRY_WRITE;
            }

            int arc = kms_cert_registry_append_issue(registry, &rec, err, err_cap);
            if (arc != KMS_CERT_REG_OK)
            {
                int ret = KMS_SIGN_REQ_ERR_REGISTRY_WRITE;
                if (arc == KMS_CERT_REG_ERR_DUPLICATE_SERIAL)
                {
                    set_err(err, err_cap, "cert_serial_duplicate");
                    ret = KMS_SIGN_REQ_ERR_INVALID;
                }
                else if (arc == KMS_CERT_REG_ERR_FULL)
                {
                    set_err(err, err_cap, "registry_full");
                    ret = KMS_SIGN_REQ_ERR_REGISTRY_FULL;
                }
                else if (arc == KMS_CERT_REG_ERR_CORRUPT)
                {
                    set_err(err, err_cap, "registry_corrupt");
                    ret = KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT;
                }
                else
                {
                    set_err(err, err_cap, "registry_write");
                    ret = KMS_SIGN_REQ_ERR_REGISTRY_WRITE;
                }
                /* 记录登记失败审计所需元数据通过 err 不够；rest_server 根据 rc 写审计。
                 * 将关键信息编码到 err 供 rest_server? 不，err 是文本。我们在 rest_server
                 * 侧基于返回码和 req/rec 做不到，因为 rec 已释放。为满足 spec-6:108，
                 * 这里把 serial/fp/subject_cn 存入一个静态线程局部？不优雅。
                 * 简化：在 rest_server 处理 -9 时从 req 中取不到 serial/fp - 但我们有 der_tmp。
                 * 更好的做法：把 audit 写在这里？但没有 audit log 句柄。
                 * 折中：将失败元数据附加到 err 为 "registry_write|serial=...|fp=...|subject_cn=..." 不暴露敏感信息（都是公开证书元数据）。rest_server 可解析。 */
                if (ret == KMS_SIGN_REQ_ERR_REGISTRY_WRITE)
                {
                    /* err 已被 set_err 覆盖；附加公开元数据供审计 */
                    (void)snprintf(err, err_cap, "registry_write serial=%s fp=%s cn=%s", rec.serial,
                                   rec.fingerprint_sha256, rec.subject_cn);
                }
                kms_cert_record_free(&rec);
                if (locked_tmp)
                {
                    (void)kms_mem_unlock_zero(der_tmp, KMS_CERT_DER_CAP);
                }
                else
                {
                    kms_mem_zeroize(der_tmp, KMS_CERT_DER_CAP);
                }
                free(der_tmp);
                kms_key_meta_free(&meta);
                return ret;
            }
            kms_cert_record_free(&rec);

            unsigned char* resp_der = (unsigned char*)malloc(der_len);
            if (resp_der != NULL)
            {
                memcpy(resp_der, der_tmp, der_len);
                if (kms_mem_lock(resp_der, der_len) == KMS_MEM_OK)
                {
                    out->cert_der = resp_der;
                    out->cert_der_len = der_len;
                    result = KMS_SIGN_REQ_OK;
                }
                else
                {
                    kms_mem_zeroize(resp_der, der_len);
                    free(resp_der);
                    result = KMS_SIGN_REQ_ERR_SIGN;
                }
            }
            else
            {
                result = KMS_SIGN_REQ_ERR_SIGN;
            }
        }
        else
        {
            X509_free(cert);
            EVP_PKEY_free(subject_key);
            result = KMS_SIGN_REQ_ERR_SIGN;
            set_err(err, err_cap, "证书 DER 导出失败");
        }
        if (locked_tmp)
        {
            (void)kms_mem_unlock_zero(der_tmp, KMS_CERT_DER_CAP);
        }
        else
        {
            kms_mem_zeroize(der_tmp, KMS_CERT_DER_CAP);
        }
        free(der_tmp);
    }
    else
    {
        kms_key_meta_free(&meta);
        set_err(err, err_cap, "op 非法");
        return KMS_SIGN_REQ_ERR_INVALID;
    }

    kms_key_meta_free(&meta);
    if (result != KMS_SIGN_REQ_OK && err != NULL && err_cap > 0u && err[0] == '\0')
    {
        set_err(err, err_cap, "失败");
    }
    return result;
}

int kms_sign_request_handle(CK_SESSION_HANDLE session, KmsCertRegistry* registry, const KmsSignRequest* req,
                            KmsSignResponse* out, char* err, size_t err_cap)
{
    KmsSignDispatchCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.session = session;
    ctx.registry = registry;
    ctx.cert_registry_path = NULL;
    ctx.crl_output_path = NULL;
    ctx.crl_validity_seconds = 0;
    ctx.ca_key_id = NULL;
    ctx.ca_key_algorithm = 0;
    ctx.issuer_cn = NULL;
    ctx.audit = NULL;
    return kms_sign_request_handle_ctx(&ctx, req, out, err, err_cap);
}

void kms_sign_response_free(KmsSignResponse* resp)
{
    if (resp == NULL)
    {
        return;
    }
    if (resp->sig != NULL)
    {
        if (resp->sig_len > 0u)
        {
            (void)kms_mem_unlock_zero(resp->sig, resp->sig_len);
        }
        free(resp->sig);
        resp->sig = NULL;
        resp->sig_len = 0u;
    }
    if (resp->cert_der != NULL)
    {
        if (resp->cert_der_len > 0u)
        {
            (void)kms_mem_unlock_zero(resp->cert_der, resp->cert_der_len);
        }
        free(resp->cert_der);
        resp->cert_der = NULL;
        resp->cert_der_len = 0u;
    }
    if (resp->json_body != NULL)
    {
        free(resp->json_body);
        resp->json_body = NULL;
        resp->json_body_len = 0u;
    }
}
