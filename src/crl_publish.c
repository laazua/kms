#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "crl_publish.h"

#include "crl_issuer.h"
#include "mem_guard.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

static int sha256_hex_buf(const unsigned char* data, size_t len, char out_hex[65])
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    if (data == NULL || out_hex == NULL)
    {
        return -1;
    }
    if (SHA256(data, len, md) == NULL)
    {
        return -1;
    }
    static const char* hex = "0123456789abcdef";
    for (size_t i = 0u; i < SHA256_DIGEST_LENGTH; ++i)
    {
        out_hex[i * 2u] = hex[(md[i] >> 4) & 0xFu];
        out_hex[i * 2u + 1u] = hex[md[i] & 0xFu];
    }
    out_hex[64] = '\0';
    return 0;
}

static int read_file_all(const char* path, unsigned char** out, size_t* out_len)
{
    if (out == NULL || out_len == NULL)
    {
        return -1;
    }
    *out = NULL;
    *out_len = 0u;
    FILE* fp = fopen(path, "rb");
    if (fp == NULL)
    {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0)
    {
        fclose(fp);
        return -1;
    }
    long sz = ftell(fp);
    if (sz < 0)
    {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0)
    {
        fclose(fp);
        return -1;
    }
    unsigned char* buf = (unsigned char*)malloc((size_t)sz + 1u);
    if (buf == NULL)
    {
        fclose(fp);
        return -1;
    }
    size_t rd = fread(buf, 1u, (size_t)sz, fp);
    fclose(fp);
    buf[rd] = '\0';
    *out = buf;
    *out_len = rd;
    return 0;
}

static int write_file_atomic(const char* path, const void* data, size_t len, mode_t mode)
{
    if (path == NULL || (data == NULL && len > 0u))
    {
        return -1;
    }
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp))
    {
        return -1;
    }
    int fd = open(tmp, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, mode);
    if (fd < 0)
    {
        return -1;
    }
    if (len > 0u)
    {
        const unsigned char* p = (const unsigned char*)data;
        size_t left = len;
        while (left > 0u)
        {
            ssize_t w = write(fd, p, left);
            if (w < 0)
            {
                close(fd);
                unlink(tmp);
                return -1;
            }
            p += (size_t)w;
            left -= (size_t)w;
        }
    }
    if (fsync(fd) != 0)
    {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (fchmod(fd, mode) != 0)
    {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) != 0)
    {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0)
    {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void state_init(KmsCrlState* st)
{
    if (st == NULL)
    {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->crl_number = 0u;
    st->has_pending = 0;
    st->pending_crl_number = 0u;
    st->pending_crl_sha256[0] = '\0';
    st->stale = 0;
    st->last_this_update[0] = '\0';
    st->last_next_update[0] = '\0';
}

static int json_get_uint64(const char* json, const char* key, uint64_t* out, int* present)
{
    if (present != NULL)
    {
        *present = 0;
    }
    if (json == NULL || key == NULL || out == NULL)
    {
        return -1;
    }
    char pat[128];
    (void)snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char* p = strstr(json, pat);
    if (p == NULL)
    {
        return 0;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
    {
        ++p;
    }
    if (*p == 'n')
    {
        /* null */
        if (strncmp(p, "null", 4u) == 0)
        {
            return 0;
        }
        return -1;
    }
    if (*p < '0' || *p > '9')
    {
        return -1;
    }
    uint64_t v = 0u;
    while (*p >= '0' && *p <= '9')
    {
        unsigned d = (unsigned)(*p - '0');
        if (v > (UINT64_MAX - d) / 10u)
        {
            return -1;
        }
        v = v * 10u + d;
        ++p;
    }
    *out = v;
    if (present != NULL)
    {
        *present = 1;
    }
    return 0;
}

static int json_get_bool(const char* json, const char* key, int* out, int* present)
{
    if (present != NULL)
    {
        *present = 0;
    }
    if (json == NULL || key == NULL || out == NULL)
    {
        return -1;
    }
    char pat[128];
    (void)snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char* p = strstr(json, pat);
    if (p == NULL)
    {
        return 0;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
    {
        ++p;
    }
    if (strncmp(p, "true", 4u) == 0)
    {
        *out = 1;
        if (present != NULL)
        {
            *present = 1;
        }
        return 0;
    }
    if (strncmp(p, "false", 5u) == 0)
    {
        *out = 0;
        if (present != NULL)
        {
            *present = 1;
        }
        return 0;
    }
    return -1;
}

static int json_get_string(const char* json, const char* key, char* out, size_t cap, int* present, int* is_null)
{
    if (present != NULL)
    {
        *present = 0;
    }
    if (is_null != NULL)
    {
        *is_null = 0;
    }
    if (json == NULL || key == NULL || out == NULL || cap == 0u)
    {
        return -1;
    }
    out[0] = '\0';
    char pat[128];
    (void)snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char* p = strstr(json, pat);
    if (p == NULL)
    {
        return 0;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
    {
        ++p;
    }
    if (strncmp(p, "null", 4u) == 0)
    {
        if (is_null != NULL)
        {
            *is_null = 1;
        }
        if (present != NULL)
        {
            *present = 1;
        }
        return 0;
    }
    if (*p != '"')
    {
        return -1;
    }
    ++p;
    size_t o = 0u;
    while (*p != '\0' && *p != '"')
    {
        char c = *p++;
        if (c == '\\' && *p != '\0')
        {
            c = *p++;
        }
        if (o + 1u < cap)
        {
            out[o++] = c;
        }
    }
    if (*p != '"')
    {
        return -1;
    }
    out[o] = '\0';
    if (present != NULL)
    {
        *present = 1;
    }
    return 0;
}

static int state_parse(const char* json, KmsCrlState* out)
{
    if (json == NULL || out == NULL)
    {
        return -1;
    }
    state_init(out);
    int present = 0;
    uint64_t v = 0u;
    if (json_get_uint64(json, "crl_number", &v, &present) != 0)
    {
        return -1;
    }
    if (present)
    {
        out->crl_number = v;
    }

    present = 0;
    int is_null = 0;
    v = 0u;
    if (json_get_uint64(json, "pending_crl_number", &v, &present) != 0)
    {
        /* could be null - json_get_uint64 returns 0 for null and present=0; we need to detect null */
    }
    /* reparse for null explicitly */
    {
        char pat[] = "\"pending_crl_number\":";
        const char* p = strstr(json, pat);
        if (p != NULL)
        {
            p += strlen(pat);
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            {
                ++p;
            }
            if (strncmp(p, "null", 4u) == 0)
            {
                out->has_pending = 0;
                out->pending_crl_number = 0u;
            }
            else if (*p >= '0' && *p <= '9')
            {
                uint64_t pv = 0u;
                int pp = 0;
                if (json_get_uint64(json, "pending_crl_number", &pv, &pp) != 0 || !pp)
                {
                    return -1;
                }
                out->has_pending = 1;
                out->pending_crl_number = pv;
            }
            else
            {
                return -1;
            }
        }
    }

    {
        char tmp[128];
        tmp[0] = '\0';
        present = 0;
        is_null = 0;
        if (json_get_string(json, "pending_crl_sha256", tmp, sizeof(tmp), &present, &is_null) != 0)
        {
            return -1;
        }
        if (present && !is_null)
        {
            size_t tl = strlen(tmp);
            if (tl != 64u)
            {
                return -1;
            }
            for (size_t i = 0u; i < 64u; ++i)
            {
                char c = tmp[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                {
                    return -1;
                }
            }
            (void)snprintf(out->pending_crl_sha256, sizeof(out->pending_crl_sha256), "%.64s", tmp);
        }
        else
        {
            out->pending_crl_sha256[0] = '\0';
        }
    }

    {
        int b = 0;
        present = 0;
        if (json_get_bool(json, "stale", &b, &present) != 0)
        {
            return -1;
        }
        out->stale = present ? b : 0;
    }
    {
        char tmp[64];
        tmp[0] = '\0';
        present = 0;
        is_null = 0;
        if (json_get_string(json, "last_this_update", tmp, sizeof(tmp), &present, &is_null) != 0)
        {
            return -1;
        }
        if (present && !is_null)
        {
            (void)snprintf(out->last_this_update, sizeof(out->last_this_update), "%.31s", tmp);
        }
    }
    {
        char tmp[64];
        tmp[0] = '\0';
        present = 0;
        is_null = 0;
        if (json_get_string(json, "last_next_update", tmp, sizeof(tmp), &present, &is_null) != 0)
        {
            return -1;
        }
        if (present && !is_null)
        {
            (void)snprintf(out->last_next_update, sizeof(out->last_next_update), "%.31s", tmp);
        }
    }
    /* if has_pending but sha256 null/empty - allowed; if no pending, sha256 must be ignored */
    if (!out->has_pending)
    {
        out->pending_crl_sha256[0] = '\0';
        out->pending_crl_number = 0u;
    }
    return 0;
}

static int state_to_json(const KmsCrlState* st, char* out, size_t cap)
{
    if (st == NULL || out == NULL || cap == 0u)
    {
        return -1;
    }
    const char* stale_s = st->stale ? "true" : "false";
    int n;
    if (st->has_pending)
    {
        if (st->pending_crl_sha256[0] != '\0')
        {
            n = snprintf(out, cap,
                         "{\"crl_number\":%llu,\"pending_crl_number\":%llu,\"pending_crl_sha256\":\"%s\","
                         "\"stale\":%s,\"last_this_update\":\"%s\",\"last_next_update\":\"%s\"}",
                         (unsigned long long)st->crl_number, (unsigned long long)st->pending_crl_number,
                         st->pending_crl_sha256, stale_s, st->last_this_update, st->last_next_update);
        }
        else
        {
            n = snprintf(out, cap,
                         "{\"crl_number\":%llu,\"pending_crl_number\":%llu,\"pending_crl_sha256\":null,"
                         "\"stale\":%s,\"last_this_update\":\"%s\",\"last_next_update\":\"%s\"}",
                         (unsigned long long)st->crl_number, (unsigned long long)st->pending_crl_number, stale_s,
                         st->last_this_update, st->last_next_update);
        }
    }
    else
    {
        n = snprintf(out, cap,
                     "{\"crl_number\":%llu,\"pending_crl_number\":null,\"pending_crl_sha256\":null,"
                     "\"stale\":%s,\"last_this_update\":\"%s\",\"last_next_update\":\"%s\"}",
                     (unsigned long long)st->crl_number, stale_s, st->last_this_update, st->last_next_update);
    }
    if (n <= 0 || (size_t)n >= cap)
    {
        return -1;
    }
    return 0;
}

static int state_write(const char* cert_registry_path, const KmsCrlState* st, char* err, size_t err_cap)
{
    char sp[PATH_MAX];
    if (kms_crl_state_path(cert_registry_path, sp, sizeof(sp)) != KMS_CRL_PUB_OK)
    {
        set_err(err, err_cap, "state path failed");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    char json[1024];
    if (state_to_json(st, json, sizeof(json)) != 0)
    {
        set_err(err, err_cap, "state serialize failed");
        return KMS_CRL_PUB_ERR_STATE;
    }
    if (write_file_atomic(sp, json, strlen(json), 0600) != 0)
    {
        set_err(err, err_cap, "state write failed");
        return KMS_CRL_PUB_ERR_IO;
    }
    return KMS_CRL_PUB_OK;
}

int kms_crl_state_path(const char* cert_registry_path, char* out, size_t cap)
{
    if (cert_registry_path == NULL || cert_registry_path[0] == '\0' || out == NULL || cap == 0u)
    {
        return KMS_CRL_PUB_ERR_INVALID;
    }
    int n = snprintf(out, cap, "%s.state.json", cert_registry_path);
    if (n <= 0 || (size_t)n >= cap)
    {
        return KMS_CRL_PUB_ERR_INVALID;
    }
    return KMS_CRL_PUB_OK;
}

static int load_state_file(const char* cert_registry_path, KmsCrlState* out, char* err, size_t err_cap)
{
    state_init(out);
    char sp[PATH_MAX];
    int rc = kms_crl_state_path(cert_registry_path, sp, sizeof(sp));
    if (rc != KMS_CRL_PUB_OK)
    {
        set_err(err, err_cap, "state path failed");
        return rc;
    }
    unsigned char* buf = NULL;
    size_t len = 0u;
    if (read_file_all(sp, &buf, &len) != 0)
    {
        if (errno == ENOENT)
        {
            return KMS_CRL_PUB_OK; /* init default */
        }
        set_err(err, err_cap, "state read failed");
        return KMS_CRL_PUB_ERR_IO;
    }
    if (len == 0u)
    {
        free(buf);
        return KMS_CRL_PUB_OK;
    }
    /* ensure NUL */
    char* json = (char*)realloc(buf, len + 1u);
    if (json == NULL)
    {
        free(buf);
        set_err(err, err_cap, "oom");
        return KMS_CRL_PUB_ERR_IO;
    }
    json[len] = '\0';
    if (state_parse(json, out) != 0)
    {
        free(json);
        set_err(err, err_cap, "state corrupt");
        return KMS_CRL_PUB_ERR_CORRUPT;
    }
    free(json);
    return KMS_CRL_PUB_OK;
}

static int crl_der_get_number(const unsigned char* der, size_t der_len, uint64_t* out_num)
{
    if (der == NULL || der_len == 0u || out_num == NULL)
    {
        return -1;
    }
    const unsigned char* p = der;
    X509_CRL* crl = d2i_X509_CRL(NULL, &p, (long)der_len);
    if (crl == NULL)
    {
        return -1;
    }
    int idx = X509_CRL_get_ext_by_NID(crl, NID_crl_number, -1);
    if (idx < 0)
    {
        X509_CRL_free(crl);
        return -1;
    }
    X509_EXTENSION* ext = X509_CRL_get_ext(crl, idx);
    if (ext == NULL)
    {
        X509_CRL_free(crl);
        return -1;
    }
    ASN1_INTEGER* ai = X509V3_EXT_d2i(ext);
    if (ai == NULL)
    {
        X509_CRL_free(crl);
        return -1;
    }
    uint64_t v = 0u;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    int ok = ASN1_INTEGER_get_uint64(&v, ai);
    ASN1_INTEGER_free(ai);
    X509_CRL_free(crl);
    if (ok != 1)
    {
        return -1;
    }
#else
    BIGNUM* bn = ASN1_INTEGER_to_BN(ai, NULL);
    ASN1_INTEGER_free(ai);
    X509_CRL_free(crl);
    if (bn == NULL)
    {
        return -1;
    }
    char* dec = BN_bn2dec(bn);
    BN_free(bn);
    if (dec == NULL)
    {
        return -1;
    }
    char* endp = NULL;
    unsigned long long uv = strtoull(dec, &endp, 10);
    OPENSSL_free(dec);
    if (endp == dec || *endp != '\0')
    {
        return -1;
    }
    v = (uint64_t)uv;
#endif
    *out_num = v;
    return 0;
}

static int crl_der_get_times(const unsigned char* der, size_t der_len, char this_up[32], char next_up[32])
{
    if (this_up != NULL)
    {
        this_up[0] = '\0';
    }
    if (next_up != NULL)
    {
        next_up[0] = '\0';
    }
    if (der == NULL || der_len == 0u)
    {
        return -1;
    }
    const unsigned char* p = der;
    X509_CRL* crl = d2i_X509_CRL(NULL, &p, (long)der_len);
    if (crl == NULL)
    {
        return -1;
    }
    const ASN1_TIME* tu = X509_CRL_get0_lastUpdate(crl);
    const ASN1_TIME* nu = X509_CRL_get0_nextUpdate(crl);
    /* convert to ISO8601 */
    struct tm tmv;
    if (tu != NULL && ASN1_TIME_to_tm(tu, &tmv) == 1 && this_up != NULL)
    {
        char tmp[64];
        int n = snprintf(tmp, sizeof(tmp), "%04d-%02d-%02dT%02d:%02d:%02dZ", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                         tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
        if (n > 0 && n < (int)sizeof(tmp))
            (void)snprintf(this_up, 32u, "%.31s", tmp);
    }
    if (nu != NULL && ASN1_TIME_to_tm(nu, &tmv) == 1 && next_up != NULL)
    {
        char tmp[64];
        int n = snprintf(tmp, sizeof(tmp), "%04d-%02d-%02dT%02d:%02d:%02dZ", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                         tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
        if (n > 0 && n < (int)sizeof(tmp))
            (void)snprintf(next_up, 32u, "%.31s", tmp);
    }
    X509_CRL_free(crl);
    return 0;
}

int kms_crl_state_read(const char* cert_registry_path, KmsCrlState* out, char* err, size_t err_cap)
{
    if (cert_registry_path == NULL || out == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    return load_state_file(cert_registry_path, out, err, err_cap);
}

int kms_crl_state_mark_stale(const char* cert_registry_path, char* err, size_t err_cap)
{
    if (cert_registry_path == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    KmsCrlState st;
    int rc = load_state_file(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        return rc;
    }
    st.stale = 1;
    return state_write(cert_registry_path, &st, err, err_cap);
}

int kms_crl_state_load_recover(const char* cert_registry_path, const char* crl_output_path, KmsCrlState* out,
                               int* out_recovered, char* out_recovery, size_t recovery_cap, char* err, size_t err_cap)
{
    if (out_recovered != NULL)
    {
        *out_recovered = 0;
    }
    if (out_recovery != NULL && recovery_cap > 0u)
    {
        out_recovery[0] = '\0';
    }
    if (cert_registry_path == NULL || out == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CRL_PUB_ERR_INVALID;
    }

    KmsCrlState st;
    int rc = load_state_file(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        return rc;
    }

    if (!st.has_pending)
    {
        *out = st;
        return KMS_CRL_PUB_OK;
    }

    int recovered = 0;
    const char* recovery = NULL;
    uint64_t pub_num = 0u;
    char pub_sha[65];
    pub_sha[0] = '\0';
    int have_pub = 0;
    if (crl_output_path != NULL && crl_output_path[0] != '\0')
    {
        unsigned char* der = NULL;
        size_t der_len = 0u;
        if (read_file_all(crl_output_path, &der, &der_len) == 0 && der_len > 0u)
        {
            if (crl_der_get_number(der, der_len, &pub_num) == 0 && sha256_hex_buf(der, der_len, pub_sha) == 0)
            {
                have_pub = 1;
            }
        }
        free(der);
    }

    if (have_pub && pub_num == st.pending_crl_number && st.pending_crl_sha256[0] != '\0' &&
        strcmp(pub_sha, st.pending_crl_sha256) == 0)
    {
        st.crl_number = st.pending_crl_number;
        st.has_pending = 0;
        st.pending_crl_number = 0u;
        st.pending_crl_sha256[0] = '\0';
        /* stale becomes 0 on finalized publish */
        st.stale = 0;
        /* update last_this/next from published CRL if possible */
        {
            unsigned char* der = NULL;
            size_t der_len = 0u;
            if (crl_output_path != NULL && read_file_all(crl_output_path, &der, &der_len) == 0 && der_len > 0u)
            {
                (void)crl_der_get_times(der, der_len, st.last_this_update, st.last_next_update);
            }
            free(der);
        }
        recovery = "recovered_published";
        recovered = 1;
    }
    else
    {
        uint64_t maxn = st.crl_number;
        if (st.pending_crl_number > maxn)
        {
            maxn = st.pending_crl_number;
        }
        st.crl_number = maxn;
        st.has_pending = 0;
        st.pending_crl_number = 0u;
        st.pending_crl_sha256[0] = '\0';
        st.stale = 1;
        recovery = "consumed_not_published";
        recovered = 1;
    }

    rc = state_write(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        return rc;
    }
    if (out_recovered != NULL)
    {
        *out_recovered = recovered;
    }
    if (out_recovery != NULL && recovery_cap > 0u && recovery != NULL)
    {
        (void)snprintf(out_recovery, recovery_cap, "%s", recovery);
    }
    *out = st;
    return KMS_CRL_PUB_OK;
}

static int iso8601_to_asn1time(const char* iso, char out[32])
{
    /* "YYYY-MM-DDTHH:MM:SSZ" -> "YYYYMMDDHHMMSSZ" */
    if (iso == NULL || out == NULL || strlen(iso) != 20u)
    {
        return -1;
    }
    if (iso[4] != '-' || iso[7] != '-' || iso[10] != 'T' || iso[13] != ':' || iso[16] != ':' || iso[19] != 'Z')
    {
        return -1;
    }
    /* YYYYMMDDHHMMSSZ = 15 chars + NUL */
    out[0] = iso[0];
    out[1] = iso[1];
    out[2] = iso[2];
    out[3] = iso[3];
    out[4] = iso[5];
    out[5] = iso[6];
    out[6] = iso[8];
    out[7] = iso[9];
    out[8] = iso[11];
    out[9] = iso[12];
    out[10] = iso[14];
    out[11] = iso[15];
    out[12] = iso[17];
    out[13] = iso[18];
    out[14] = 'Z';
    out[15] = '\0';
    return 0;
}

int kms_crl_publish(KmsCertRegistry* registry, const char* cert_registry_path, const char* crl_output_path,
                    int crl_validity_seconds, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                    int key_algorithm, const char* issuer_cn, uint64_t* out_crl_number, char* err, size_t err_cap)
{
    if (out_crl_number != NULL)
    {
        *out_crl_number = 0u;
    }
    if (registry == NULL || cert_registry_path == NULL || cert_registry_path[0] == '\0' || crl_output_path == NULL ||
        crl_output_path[0] == '\0')
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    if (crl_validity_seconds < 3600 || crl_validity_seconds > 2592000)
    {
        set_err(err, err_cap, "crl_validity_seconds invalid");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    if (session == CK_INVALID_HANDLE || ca_private_key == CK_INVALID_OBJECT_HANDLE)
    {
        set_err(err, err_cap, "invalid key/session");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    if (key_algorithm != KMS_KEY_ALG_RSA && key_algorithm != KMS_KEY_ALG_ECDSA)
    {
        set_err(err, err_cap, "invalid key algorithm");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    const char* issuer = (issuer_cn != NULL && issuer_cn[0] != '\0') ? issuer_cn : "KMS Sub CA";

    KmsCrlState st;
    int rc = load_state_file(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        return rc;
    }

    uint64_t base = st.crl_number;
    if (st.has_pending && st.pending_crl_number > base)
    {
        base = st.pending_crl_number;
    }
    uint64_t target = base + 1u;
    if (target == 0u)
    { /* overflow */
        set_err(err, err_cap, "crl number overflow");
        return KMS_CRL_PUB_ERR_STATE;
    }

    /* Step 1: persist pending */
    st.has_pending = 1;
    st.pending_crl_number = target;
    st.pending_crl_sha256[0] = '\0';
    rc = state_write(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        set_err(err, err_cap, "step1 state write failed");
        return KMS_CRL_PUB_ERR_IO;
    }

    /* Collect revoked entries */
    size_t revoked_total = 0u;
    size_t revoked_count = 0u;
    KmsCertRecord* revoked_items = NULL;
    /* first get total */
    {
        size_t tmp_count = 0u;
        size_t tmp_total = 0u;
        int lrc = kms_cert_registry_list_revoked(registry, NULL, 0u, &tmp_count, &tmp_total, err, err_cap);
        if (lrc != KMS_CERT_REG_OK)
        {
            set_err(err, err_cap, "list revoked failed");
            return KMS_CRL_PUB_ERR_IO;
        }
        revoked_total = tmp_total;
    }
    if (revoked_total > 0u)
    {
        revoked_items = (KmsCertRecord*)calloc(revoked_total, sizeof(KmsCertRecord));
        if (revoked_items == NULL)
        {
            set_err(err, err_cap, "oom");
            return KMS_CRL_PUB_ERR_IO;
        }
        int lrc = kms_cert_registry_list_revoked(registry, revoked_items, revoked_total, &revoked_count, &revoked_total,
                                                 err, err_cap);
        if (lrc != KMS_CERT_REG_OK)
        {
            kms_cert_record_free_array(revoked_items, revoked_total);
            free(revoked_items);
            set_err(err, err_cap, "list revoked failed");
            return KMS_CRL_PUB_ERR_IO;
        }
    }

    KmsRevokedEntryV2* entries = NULL;
    char (*rev_times)[32] = NULL;
    if (revoked_count > 0u)
    {
        entries = (KmsRevokedEntryV2*)calloc(revoked_count, sizeof(KmsRevokedEntryV2));
        rev_times = (char (*)[32])calloc(revoked_count, sizeof(*rev_times));
        if (entries == NULL || rev_times == NULL)
        {
            free(entries);
            free(rev_times);
            kms_cert_record_free_array(revoked_items, revoked_total);
            free(revoked_items);
            set_err(err, err_cap, "oom");
            return KMS_CRL_PUB_ERR_IO;
        }
        for (size_t i = 0u; i < revoked_count; ++i)
        {
            entries[i].serial_hex = revoked_items[i].serial;
            entries[i].reason_code = revoked_items[i].revoke_reason;
            if (entries[i].reason_code < -1 || entries[i].reason_code > 6)
            {
                entries[i].reason_code = -1;
            }
            if (iso8601_to_asn1time(revoked_items[i].revoked_at, rev_times[i]) != 0)
            {
                (void)snprintf(rev_times[i], sizeof(rev_times[i]), "19700101000000Z");
            }
            entries[i].revocation_time = rev_times[i];
        }
    }

    /* Step 2: generate CRL DER and sign via HSM */
    KmsCrlParamsV2 params;
    memset(&params, 0, sizeof(params));
    params.issuer_cn = issuer;
    params.crl_number = target;
    params.validity_days = (crl_validity_seconds + 86399) / 86400;
    if (params.validity_days <= 0)
    {
        params.validity_days = 1;
    }
    params.key_algorithm = key_algorithm;

    X509_CRL* crl = NULL;
    int irc = kms_crl_issue_v2(session, ca_private_key, &params, entries, revoked_count, &crl);
    free(entries);
    free(rev_times);
    kms_cert_record_free_array(revoked_items, revoked_total);
    free(revoked_items);
    if (irc != KMS_CRL_OK || crl == NULL)
    {
        set_err(err, err_cap, "crl issue failed");
        return KMS_CRL_PUB_ERR_SIGN;
    }

    /* export DER */
    int der_len_i = i2d_X509_CRL(crl, NULL);
    if (der_len_i <= 0)
    {
        X509_CRL_free(crl);
        set_err(err, err_cap, "crl der len failed");
        return KMS_CRL_PUB_ERR_SIGN;
    }
    size_t der_len = (size_t)der_len_i;
    if (der_len > KMS_CRL_PUB_MAX_DER)
    {
        X509_CRL_free(crl);
        set_err(err, err_cap, "crl too large");
        return KMS_CRL_PUB_ERR_TOO_LARGE;
    }
    unsigned char* der = (unsigned char*)malloc(der_len);
    if (der == NULL)
    {
        X509_CRL_free(crl);
        set_err(err, err_cap, "oom");
        return KMS_CRL_PUB_ERR_IO;
    }
    unsigned char* pder = der;
    if (i2d_X509_CRL(crl, &pder) != der_len_i)
    {
        free(der);
        X509_CRL_free(crl);
        set_err(err, err_cap, "crl der encode failed");
        return KMS_CRL_PUB_ERR_SIGN;
    }

    char this_up[32];
    char next_up[32];
    this_up[0] = '\0';
    next_up[0] = '\0';
    (void)crl_der_get_times(der, der_len, this_up, next_up);
    X509_CRL_free(crl);

    char sha[65];
    if (sha256_hex_buf(der, der_len, sha) != 0)
    {
        free(der);
        set_err(err, err_cap, "sha256 failed");
        return KMS_CRL_PUB_ERR_IO;
    }

    /* Step 3: persist pending sha256 */
    st.has_pending = 1;
    st.pending_crl_number = target;
    (void)snprintf(st.pending_crl_sha256, sizeof(st.pending_crl_sha256), "%s", sha);
    rc = state_write(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        free(der);
        set_err(err, err_cap, "step3 state write failed");
        return KMS_CRL_PUB_ERR_IO;
    }

    /* Step 4: atomic publish */
    if (write_file_atomic(crl_output_path, der, der_len, 0644) != 0)
    {
        free(der);
        set_err(err, err_cap, "crl publish failed");
        return KMS_CRL_PUB_ERR_IO;
    }
    free(der);

    /* Step 5: finalize */
    st.crl_number = target;
    st.has_pending = 0;
    st.pending_crl_number = 0u;
    st.pending_crl_sha256[0] = '\0';
    st.stale = 0;
    (void)snprintf(st.last_this_update, sizeof(st.last_this_update), "%s", this_up);
    (void)snprintf(st.last_next_update, sizeof(st.last_next_update), "%s", next_up);
    rc = state_write(cert_registry_path, &st, err, err_cap);
    if (rc != KMS_CRL_PUB_OK)
    {
        if (out_crl_number != NULL)
        {
            *out_crl_number = target;
        }
        set_err(err, err_cap, "step5 state write failed");
        return KMS_CRL_PUB_ERR_STATE;
    }

    if (out_crl_number != NULL)
    {
        *out_crl_number = target;
    }
    return KMS_CRL_PUB_OK;
}

int kms_crl_read_published(const char* crl_output_path, unsigned char* out, size_t cap, size_t* out_len, char* err,
                           size_t err_cap)
{
    if (out_len != NULL)
    {
        *out_len = 0u;
    }
    if (crl_output_path == NULL || crl_output_path[0] == '\0')
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    unsigned char* buf = NULL;
    size_t len = 0u;
    if (read_file_all(crl_output_path, &buf, &len) != 0)
    {
        if (errno == ENOENT)
        {
            set_err(err, err_cap, "not found");
            return KMS_CRL_PUB_ERR_NOT_FOUND;
        }
        set_err(err, err_cap, "read failed");
        return KMS_CRL_PUB_ERR_IO;
    }
    if (out == NULL || cap == 0u)
    {
        if (out_len != NULL)
        {
            *out_len = len;
        }
        free(buf);
        return KMS_CRL_PUB_OK;
    }
    if (len > cap)
    {
        free(buf);
        set_err(err, err_cap, "buffer too small");
        return KMS_CRL_PUB_ERR_INVALID;
    }
    memcpy(out, buf, len);
    if (out_len != NULL)
    {
        *out_len = len;
    }
    free(buf);
    return KMS_CRL_PUB_OK;
}
