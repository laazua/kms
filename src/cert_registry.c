/*
 * src/cert_registry.c — S6.1 文件型证书注册表实现
 * JSONL append-only, flock+fflush+fsync, serial 去重最新记录生效。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cert_registry.h"

#include "mem_guard.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct KmsCertRegistry
{
    char path[KMS_AUDIT_PATH_MAX];
    KmsAuditLog* audit; /* 可为 NULL */
};

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

static void audit_emit(KmsCertRegistry* reg, int event_code, const char* event, int result_code)
{
    if (reg == NULL || reg->audit == NULL || reg->audit->path[0] == '\0')
    {
        return;
    }
    KmsAuditEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.event_code = event_code;
    ev.result_code = result_code;
    (void)snprintf(ev.event, sizeof(ev.event), "%s", event);
    (void)kms_audit_log_write(reg->audit, &ev);
}

/* ---------- JSON helpers (minimal, controlled format) ---------- */

static void json_escape_buf(const char* s, char* out, size_t cap)
{
    if (out == NULL || cap == 0u)
    {
        return;
    }
    out[0] = '\0';
    if (s == NULL)
    {
        return;
    }
    size_t o = 0u;
    for (size_t i = 0u; s[i] != '\0' && o + 6u < cap; ++i)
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
            int n = snprintf(out + o, cap - o, "\\u%04x", (unsigned)c);
            if (n > 0)
            {
                o += (size_t)n;
            }
        }
        else
        {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static int json_get_string(const char* line, const char* key, char* out, size_t cap)
{
    if (line == NULL || key == NULL || out == NULL || cap == 0u)
    {
        return -1;
    }
    out[0] = '\0';
    char pat[128];
    (void)snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char* p = strstr(line, pat);
    if (p == NULL)
    {
        /* try with space variants not expected; also try null? no */
        return -1;
    }
    p += strlen(pat);
    size_t o = 0u;
    while (*p != '\0')
    {
        char c = *p++;
        if (c == '"')
        {
            out[o] = '\0';
            return 0;
        }
        if (c == '\\')
        {
            char e = *p++;
            if (e == '"' || e == '\\' || e == '/')
            {
                c = e;
            }
            else if (e == 'n')
            {
                c = '\n';
            }
            else if (e == 'r')
            {
                c = '\r';
            }
            else if (e == 't')
            {
                c = '\t';
            }
            else if (e == 'u')
            {
                /* skip unicode escape, keep as '?' for simplicity or decode ascii */
                unsigned v = 0u;
                for (int i = 0; i < 4 && *p; ++i)
                {
                    char h = *p++;
                    v <<= 4;
                    if (h >= '0' && h <= '9')
                        v |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f')
                        v |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F')
                        v |= (unsigned)(h - 'A' + 10);
                }
                c = (v <= 0x7Fu) ? (char)v : '?';
            }
            else
            {
                c = e;
            }
        }
        if (o + 1u < cap)
        {
            out[o++] = c;
        }
    }
    return -1;
}

static int json_get_int(const char* line, const char* key, int* out)
{
    if (line == NULL || key == NULL || out == NULL)
    {
        return -1;
    }
    char pat[128];
    (void)snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char* p = strstr(line, pat);
    if (p == NULL)
    {
        return -1;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t')
    {
        ++p;
    }
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    if (*p < '0' || *p > '9')
    {
        return -1;
    }
    long v = 0;
    while (*p >= '0' && *p <= '9')
    {
        v = v * 10 + (*p - '0');
        ++p;
    }
    *out = neg ? -(int)v : (int)v;
    return 0;
}

static int record_from_json_line(const char* line, KmsCertRecord* rec)
{
    if (line == NULL || rec == NULL)
    {
        return -1;
    }
    memset(rec, 0, sizeof(*rec));
    rec->revoke_reason = -1;
    if (json_get_string(line, "serial", rec->serial, sizeof(rec->serial)) != 0)
        return -1;
    if (json_get_string(line, "subject_cn", rec->subject_cn, sizeof(rec->subject_cn)) != 0)
        return -1;
    if (json_get_string(line, "issuer_cn", rec->issuer_cn, sizeof(rec->issuer_cn)) != 0)
        return -1;
    if (json_get_string(line, "not_before", rec->not_before, sizeof(rec->not_before)) != 0)
        return -1;
    if (json_get_string(line, "not_after", rec->not_after, sizeof(rec->not_after)) != 0)
        return -1;
    if (json_get_string(line, "fingerprint_sha256", rec->fingerprint_sha256, sizeof(rec->fingerprint_sha256)) != 0)
        return -1;
    /* cert_der_b64 */
    {
        char pat[] = "\"cert_der_b64\":\"";
        const char* p = strstr(line, pat);
        if (p == NULL)
            return -1;
        p += strlen(pat);
        /* find closing quote, handling escapes */
        const char* q = p;
        while (*q != '\0')
        {
            if (*q == '\\')
            {
                ++q;
                if (*q)
                    ++q;
                continue;
            }
            if (*q == '"')
                break;
            ++q;
        }
        size_t b64len = (size_t)(q - p);
        rec->cert_der_b64 = (char*)malloc(b64len + 1u);
        if (rec->cert_der_b64 == NULL)
            return -1;
        /* unescape */
        size_t o = 0u;
        while (p < q)
        {
            char c = *p++;
            if (c == '\\' && p < q)
            {
                char e = *p++;
                if (e == 'n')
                    c = '\n';
                else if (e == 'r')
                    c = '\r';
                else if (e == 't')
                    c = '\t';
                else if (e == '"' || e == '\\' || e == '/')
                    c = e;
                else
                    c = e;
            }
            rec->cert_der_b64[o++] = c;
        }
        rec->cert_der_b64[o] = '\0';
        rec->cert_der_b64_len = o;
    }
    if (json_get_string(line, "status", rec->status, sizeof(rec->status)) != 0)
    {
        kms_cert_record_free(rec);
        return -1;
    }
    (void)json_get_string(line, "revoked_at", rec->revoked_at, sizeof(rec->revoked_at));
    (void)json_get_int(line, "revoke_reason", &rec->revoke_reason);
    if (json_get_string(line, "key_id", rec->key_id, sizeof(rec->key_id)) != 0)
    {
        kms_cert_record_free(rec);
        return -1;
    }
    if (json_get_string(line, "issued_at", rec->issued_at, sizeof(rec->issued_at)) != 0)
    {
        kms_cert_record_free(rec);
        return -1;
    }
    if (rec->serial[0] == '\0')
    {
        kms_cert_record_free(rec);
        return -1;
    }
    return 0;
}

static int record_to_json(const KmsCertRecord* rec, char* out, size_t cap)
{
    if (rec == NULL || out == NULL || cap == 0u)
    {
        return -1;
    }
    char serial[128], subject[600], issuer[600], nb[64], na[64], fp[128], status[32], ra[64], kid[128], ia[64];
    json_escape_buf(rec->serial, serial, sizeof(serial));
    json_escape_buf(rec->subject_cn, subject, sizeof(subject));
    json_escape_buf(rec->issuer_cn, issuer, sizeof(issuer));
    json_escape_buf(rec->not_before, nb, sizeof(nb));
    json_escape_buf(rec->not_after, na, sizeof(na));
    json_escape_buf(rec->fingerprint_sha256, fp, sizeof(fp));
    json_escape_buf(rec->status, status, sizeof(status));
    json_escape_buf(rec->revoked_at, ra, sizeof(ra));
    json_escape_buf(rec->key_id, kid, sizeof(kid));
    json_escape_buf(rec->issued_at, ia, sizeof(ia));
    const char* b64 = rec->cert_der_b64 != NULL ? rec->cert_der_b64 : "";
    /* b64 应该是 base64 字符，无需转义；但为安全起见不转义（base64 安全） */
    int n = snprintf(out, cap,
                     "{\"serial\":\"%s\",\"subject_cn\":\"%s\",\"issuer_cn\":\"%s\",\"not_before\":\"%s\","
                     "\"not_after\":\"%s\",\"fingerprint_sha256\":\"%s\",\"cert_der_b64\":\"%s\",\"status\":\"%s\","
                     "\"revoked_at\":\"%s\",\"revoke_reason\":%d,\"key_id\":\"%s\",\"issued_at\":\"%s\"}",
                     serial, subject, issuer, nb, na, fp, b64, status, ra, rec->revoke_reason, kid, ia);
    if (n <= 0 || (size_t)n >= cap)
    {
        return -1;
    }
    return n;
}

static int validate_record(const KmsCertRecord* rec)
{
    if (rec == NULL)
        return -1;
    size_t sl = strlen(rec->serial);
    if (sl == 0u || sl > KMS_CERT_REG_SERIAL_HEX_MAX)
        return -1;
    for (size_t i = 0u; i < sl; ++i)
    {
        char c = rec->serial[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return -1;
    }
    size_t fl = strlen(rec->fingerprint_sha256);
    if (fl != KMS_CERT_REG_FPR_HEX_LEN)
        return -1;
    for (size_t i = 0u; i < fl; ++i)
    {
        char c = rec->fingerprint_sha256[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return -1;
    }
    if (rec->cert_der_b64 == NULL)
        return -1;
    /* status */
    if (strcmp(rec->status, "active") != 0 && strcmp(rec->status, "revoked") != 0 && strcmp(rec->status, "expired") != 0)
        return -1;
    return 0;
}

/* ---------- file ops ---------- */

static int read_file_all(const char* path, char** out_buf, size_t* out_len)
{
    *out_buf = NULL;
    *out_len = 0u;
    FILE* fp = fopen(path, "rb");
    if (fp == NULL)
    {
        if (errno == ENOENT)
        {
            *out_buf = (char*)calloc(1u, 1u);
            return (*out_buf != NULL) ? 0 : -1;
        }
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
    char* buf = (char*)malloc((size_t)sz + 1u);
    if (buf == NULL)
    {
        fclose(fp);
        return -1;
    }
    size_t rd = fread(buf, 1u, (size_t)sz, fp);
    fclose(fp);
    buf[rd] = '\0';
    *out_buf = buf;
    *out_len = rd;
    return 0;
}

typedef struct RecNode
{
    KmsCertRecord rec;
    int valid;
} RecNode;

typedef struct RecList
{
    RecNode* items;
    size_t count;
    size_t cap;
} RecList;

static int reclist_push(RecList* l, KmsCertRecord* rec)
{
    if (l->count == l->cap)
    {
        size_t ncap = l->cap == 0u ? 16u : l->cap * 2u;
        RecNode* n = (RecNode*)realloc(l->items, ncap * sizeof(RecNode));
        if (n == NULL)
            return -1;
        l->items = n;
        l->cap = ncap;
    }
    l->items[l->count].rec = *rec; /* take ownership */
    l->items[l->count].valid = 1;
    memset(rec, 0, sizeof(*rec));
    rec->revoke_reason = -1;
    l->count++;
    return 0;
}

static void reclist_free(RecList* l)
{
    if (l == NULL)
        return;
    for (size_t i = 0u; i < l->count; ++i)
    {
        kms_cert_record_free(&l->items[i].rec);
    }
    free(l->items);
    l->items = NULL;
    l->count = 0u;
    l->cap = 0u;
}

static int load_records(KmsCertRegistry* reg, RecList* out, int* out_tail_corrupt, char* err, size_t err_cap)
{
    out->items = NULL;
    out->count = 0u;
    out->cap = 0u;
    if (out_tail_corrupt)
        *out_tail_corrupt = 0;

    char* buf = NULL;
    size_t len = 0u;
    if (read_file_all(reg->path, &buf, &len) != 0)
    {
        set_err(err, err_cap, "registry read failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (len == 0u)
    {
        free(buf);
        return KMS_CERT_REG_OK;
    }

    /* split lines */
    size_t line_start = 0u;
    size_t line_no = 0u;
    size_t total_lines = 0u;
    for (size_t i = 0u; i < len; ++i)
    {
        if (buf[i] == '\n')
            total_lines++;
    }
    /* if last char not \n, there's a trailing partial line */
    int has_trailing = (len > 0u && buf[len - 1u] != '\n');

    for (size_t i = 0u; i <= len; ++i)
    {
        int is_end = (i == len);
        int is_nl = (!is_end && buf[i] == '\n');
        if (!is_end && !is_nl)
            continue;
        size_t lstart = line_start;
        size_t llen = i - line_start;
        line_start = i + 1u;
        if (llen == 0u)
        {
            if (is_nl)
                line_no++;
            continue;
        }
        /* trim \r */
        size_t tlen = llen;
        if (tlen > 0u && buf[lstart + tlen - 1u] == '\r')
            tlen--;
        if (tlen == 0u)
        {
            if (is_nl)
                line_no++;
            continue;
        }

        int is_last_line = 0;
        if (is_nl)
        {
            is_last_line = (line_no == total_lines - 1u && !has_trailing);
        }
        else
        {
            /* trailing partial without \n - last line */
            is_last_line = 1;
        }

        char saved = buf[lstart + llen];
        buf[lstart + llen] = '\0';
        KmsCertRecord rec;
        int prc = record_from_json_line(buf + lstart, &rec);
        buf[lstart + llen] = saved;
        if (prc != 0)
        {
            /* incomplete/corrupt */
            if (is_last_line)
            {
                if (out_tail_corrupt)
                    *out_tail_corrupt = 1;
                audit_emit(reg, KMS_AUDIT_EVT_REGISTRY_CORRUPT_TAIL, "REGISTRY_CORRUPT_TAIL", 0);
                /* discard tail */
                if (is_nl)
                    line_no++;
                continue;
            }
            else
            {
                reclist_free(out);
                free(buf);
                audit_emit(reg, KMS_AUDIT_EVT_REGISTRY_WARNING, "REGISTRY_WARNING", KMS_CERT_REG_ERR_CORRUPT);
                set_err(err, err_cap, "registry corrupt");
                return KMS_CERT_REG_ERR_CORRUPT;
            }
        }
        if (reclist_push(out, &rec) != 0)
        {
            kms_cert_record_free(&rec);
            reclist_free(out);
            free(buf);
            set_err(err, err_cap, "oom");
            return KMS_CERT_REG_ERR_IO;
        }
        if (is_nl)
            line_no++;
    }

    free(buf);
    return KMS_CERT_REG_OK;
}

/* dedup: latest record per serial wins */
static int find_serial_index(const RecList* l, const char* serial)
{
    for (size_t i = l->count; i > 0u; --i)
    {
        if (strcmp(l->items[i - 1u].rec.serial, serial) == 0)
        {
            return (int)(i - 1u);
        }
    }
    return -1;
}

static size_t count_effective(const RecList* l)
{
    /* count unique serials by latest record */
    size_t n = 0u;
    for (size_t i = 0u; i < l->count; ++i)
    {
        const char* s = l->items[i].rec.serial;
        int is_latest = 1;
        for (size_t j = i + 1u; j < l->count; ++j)
        {
            if (strcmp(l->items[j].rec.serial, s) == 0)
            {
                is_latest = 0;
                break;
            }
        }
        if (is_latest)
            n++;
    }
    return n;
}

static int get_file_size(const char* path, size_t* out)
{
    struct stat st;
    if (stat(path, &st) != 0)
    {
        if (errno == ENOENT)
        {
            *out = 0u;
            return 0;
        }
        return -1;
    }
    if (st.st_size < 0)
        return -1;
    *out = (size_t)st.st_size;
    return 0;
}

/* ---------- public API ---------- */

int kms_cert_registry_open(const char* path, KmsCertRegistry** out, KmsAuditLog* audit, char* err, size_t err_cap)
{
    if (path == NULL || path[0] == '\0' || out == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    *out = NULL;
    KmsCertRegistry* reg = (KmsCertRegistry*)calloc(1u, sizeof(*reg));
    if (reg == NULL)
    {
        set_err(err, err_cap, "oom");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)snprintf(reg->path, sizeof(reg->path), "%s", path);
    reg->audit = audit;

    /* ensure file exists with 0600 */
    int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        free(reg);
        set_err(err, err_cap, "registry open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)fchmod(fd, 0600);
    if (flock(fd, LOCK_EX) != 0)
    {
        close(fd);
        free(reg);
        set_err(err, err_cap, "registry lock failed");
        return KMS_CERT_REG_ERR_IO;
    }

    /* load and validate (also triggers tail recovery audit) */
    RecList list = {0};
    int tail_corrupt = 0;
    int lrc = load_records(reg, &list, &tail_corrupt, err, err_cap);
    reclist_free(&list);

    (void)flock(fd, LOCK_UN);
    close(fd);
    if (lrc != KMS_CERT_REG_OK)
    {
        free(reg);
        return lrc;
    }

    *out = reg;
    return KMS_CERT_REG_OK;
}

void kms_cert_registry_close(KmsCertRegistry* reg)
{
    if (reg == NULL)
        return;
    kms_mem_zeroize(reg, sizeof(*reg));
    free(reg);
}

int kms_cert_registry_append_issue(KmsCertRegistry* reg, const KmsCertRecord* rec, char* err, size_t err_cap)
{
    if (reg == NULL || rec == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    if (validate_record(rec) != 0)
    {
        set_err(err, err_cap, "invalid record");
        return KMS_CERT_REG_ERR_INVALID;
    }

    /* build json line */
    char line[KMS_CERT_REG_RECORD_MAX + 2u];
    int n = record_to_json(rec, line, KMS_CERT_REG_RECORD_MAX + 1u);
    if (n <= 0)
    {
        set_err(err, err_cap, "record too large or invalid");
        return KMS_CERT_REG_ERR_INVALID;
    }
    size_t line_len = (size_t)n;
    if (line_len > KMS_CERT_REG_RECORD_MAX)
    {
        set_err(err, err_cap, "record too large");
        return KMS_CERT_REG_ERR_INVALID;
    }
    line[line_len] = '\n';
    line[line_len + 1u] = '\0';
    line_len += 1u;

    int fd = open(reg->path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)fchmod(fd, 0600);
    if (flock(fd, LOCK_EX) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }

    /* check file size hard limit before append */
    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "stat failed");
        return KMS_CERT_REG_ERR_IO;
    }
    size_t fsize = (st.st_size < 0) ? 0u : (size_t)st.st_size;
    if (fsize >= KMS_CERT_REG_FILE_MAX)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "registry full");
        return KMS_CERT_REG_ERR_FULL;
    }

    /* load records for dedup/limit checks */
    RecList list = {0};
    int tail_corrupt = 0;
    char lerr[128];
    int lrc = load_records(reg, &list, &tail_corrupt, lerr, sizeof(lerr));
    if (lrc != KMS_CERT_REG_OK)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, lrc == KMS_CERT_REG_ERR_CORRUPT ? "registry corrupt" : "registry read failed");
        return lrc;
    }

    int existing_idx = find_serial_index(&list, rec->serial);
    size_t eff = count_effective(&list);
    if (existing_idx >= 0)
    {
        /* serial already exists: for S6.1 append_issue we treat as duplicate */
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "duplicate serial");
        return KMS_CERT_REG_ERR_DUPLICATE_SERIAL;
    }
    if (eff >= KMS_CERT_REG_EFFECTIVE_MAX)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "registry full");
        return KMS_CERT_REG_ERR_FULL;
    }
    reclist_free(&list);

    /* append */
    if (lseek(fd, 0, SEEK_END) < 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "seek failed");
        return KMS_CERT_REG_ERR_IO;
    }
    ssize_t wr = write(fd, line, line_len);
    if (wr < 0 || (size_t)wr != line_len)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "write failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (fflush(NULL) != 0)
    {
        /* fflush(NULL) flushes stdio streams; fd write is unbuffered but contract says fflush+fsync */
    }
    if (fsync(fd) != 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "fsync failed");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)flock(fd, LOCK_UN);
    close(fd);
    return KMS_CERT_REG_OK;
}

/* internal: append any record (for tests/future revoke) - not public in header but useful.
 * S6.1 contract allows same-serial append for revoke scenarios in S6.2; we expose via
 * append_issue? No, append_issue rejects duplicate. Contract says "S6.1 须在 test_cert_registry.c 用单测构造..."
 * We need a way. I'll add a non-static internal function with a known name and also declare it in header? 
 * Contract header is fixed - I must follow it exactly. But I can add an extra function (header doesn't forbid extras).
 * I'll add `kms_cert_registry_append_record` as an extension, declare in cert_registry.h. */

int kms_cert_registry_append_record(KmsCertRegistry* reg, const KmsCertRecord* rec, char* err, size_t err_cap)
{
    if (reg == NULL || rec == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    if (validate_record(rec) != 0)
    {
        set_err(err, err_cap, "invalid record");
        return KMS_CERT_REG_ERR_INVALID;
    }
    char line[KMS_CERT_REG_RECORD_MAX + 2u];
    int n = record_to_json(rec, line, KMS_CERT_REG_RECORD_MAX + 1u);
    if (n <= 0 || (size_t)n > KMS_CERT_REG_RECORD_MAX)
    {
        set_err(err, err_cap, "record too large");
        return KMS_CERT_REG_ERR_INVALID;
    }
    size_t line_len = (size_t)n;
    line[line_len] = '\n';
    line[line_len + 1u] = '\0';
    line_len += 1u;

    int fd = open(reg->path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)fchmod(fd, 0600);
    if (flock(fd, LOCK_EX) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return KMS_CERT_REG_ERR_IO;
    }
    size_t fsize = (st.st_size < 0) ? 0u : (size_t)st.st_size;
    if (fsize >= KMS_CERT_REG_FILE_MAX)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "registry full");
        return KMS_CERT_REG_ERR_FULL;
    }
    /* For same-serial append (revoke scenario): do not increase effective count limit, but still enforce file size */
    RecList list = {0};
    char lerr[128];
    int lrc = load_records(reg, &list, NULL, lerr, sizeof(lerr));
    if (lrc != KMS_CERT_REG_OK)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return lrc;
    }
    int existing_idx = find_serial_index(&list, rec->serial);
    size_t eff = count_effective(&list);
    if (existing_idx < 0 && eff >= KMS_CERT_REG_EFFECTIVE_MAX)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "registry full");
        return KMS_CERT_REG_ERR_FULL;
    }
    reclist_free(&list);

    if (lseek(fd, 0, SEEK_END) < 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return KMS_CERT_REG_ERR_IO;
    }
    ssize_t wr = write(fd, line, line_len);
    if (wr < 0 || (size_t)wr != line_len)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return KMS_CERT_REG_ERR_IO;
    }
    if (fsync(fd) != 0)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return KMS_CERT_REG_ERR_IO;
    }
    (void)flock(fd, LOCK_UN);
    close(fd);
    return KMS_CERT_REG_OK;
}

int kms_cert_registry_query(KmsCertRegistry* reg, const char* serial, const char* fingerprint_sha256,
                            KmsCertRecord* out, char* err, size_t err_cap)
{
    if (reg == NULL || out == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->revoke_reason = -1;
    int has_serial = (serial != NULL && serial[0] != '\0');
    int has_fp = (fingerprint_sha256 != NULL && fingerprint_sha256[0] != '\0');
    if (has_serial == has_fp)
    {
        set_err(err, err_cap, "exactly one of serial/fingerprint required");
        return KMS_CERT_REG_ERR_INVALID;
    }

    int fd = open(reg->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        if (errno == ENOENT)
        {
            set_err(err, err_cap, "not found");
            return KMS_CERT_REG_ERR_NOT_FOUND;
        }
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (flock(fd, LOCK_SH) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }

    RecList list = {0};
    int tail_corrupt = 0;
    int lrc = load_records(reg, &list, &tail_corrupt, err, err_cap);
    (void)flock(fd, LOCK_UN);
    close(fd);
    if (lrc != KMS_CERT_REG_OK)
    {
        reclist_free(&list);
        return lrc;
    }

    /* find latest matching */
    int found = -1;
    for (size_t i = 0u; i < list.count; ++i)
    {
        int match = 0;
        if (has_serial && strcmp(list.items[i].rec.serial, serial) == 0)
            match = 1;
        if (has_fp && strcasecmp(list.items[i].rec.fingerprint_sha256, fingerprint_sha256) == 0)
            match = 1;
        if (match)
        {
            /* is this latest for this serial? */
            int latest = 1;
            for (size_t j = i + 1u; j < list.count; ++j)
            {
                if (strcmp(list.items[j].rec.serial, list.items[i].rec.serial) == 0)
                {
                    latest = 0;
                    break;
                }
            }
            if (latest)
            {
                found = (int)i;
            }
        }
    }

    if (found < 0)
    {
        reclist_free(&list);
        set_err(err, err_cap, "not found");
        return KMS_CERT_REG_ERR_NOT_FOUND;
    }

    /* copy out */
    KmsCertRecord* src = &list.items[(size_t)found].rec;
    *out = *src;
    out->cert_der_b64 = NULL;
    out->cert_der_b64_len = 0u;
    if (src->cert_der_b64 != NULL)
    {
        size_t blen = strlen(src->cert_der_b64);
        out->cert_der_b64 = (char*)malloc(blen + 1u);
        if (out->cert_der_b64 == NULL)
        {
            reclist_free(&list);
            set_err(err, err_cap, "oom");
            return KMS_CERT_REG_ERR_IO;
        }
        memcpy(out->cert_der_b64, src->cert_der_b64, blen + 1u);
        out->cert_der_b64_len = blen;
    }
    reclist_free(&list);
    return KMS_CERT_REG_OK;
}

int kms_cert_registry_list(KmsCertRegistry* reg, int offset, int limit, KmsCertRecord* out_items, size_t cap,
                           size_t* out_count, size_t* out_total, char* err, size_t err_cap)
{
    if (reg == NULL || out_items == NULL || out_count == NULL || out_total == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    *out_count = 0u;
    *out_total = 0u;
    if (offset < 0 || limit <= 0 || (size_t)limit > cap)
    {
        set_err(err, err_cap, "invalid range");
        return KMS_CERT_REG_ERR_INVALID;
    }

    int fd = open(reg->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        if (errno == ENOENT)
        {
            return KMS_CERT_REG_OK;
        }
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (flock(fd, LOCK_SH) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }
    RecList list = {0};
    char lerr[128];
    int lrc = load_records(reg, &list, NULL, lerr, sizeof(lerr));
    (void)flock(fd, LOCK_UN);
    close(fd);
    if (lrc != KMS_CERT_REG_OK)
    {
        reclist_free(&list);
        return lrc;
    }

    /* build latest-per-serial view */
    size_t eff = count_effective(&list);
    *out_total = eff;

    /* collect latest indices in order of appearance? contract doesn't specify; use appearance order of latest */
    size_t emitted = 0u;
    size_t seen = 0u;
    for (size_t i = 0u; i < list.count && emitted < (size_t)limit; ++i)
    {
        int latest = 1;
        for (size_t j = i + 1u; j < list.count; ++j)
        {
            if (strcmp(list.items[j].rec.serial, list.items[i].rec.serial) == 0)
            {
                latest = 0;
                break;
            }
        }
        if (!latest)
            continue;
        if (seen < (size_t)offset)
        {
            seen++;
            continue;
        }
        KmsCertRecord* src = &list.items[i].rec;
        KmsCertRecord* dst = &out_items[emitted];
        memset(dst, 0, sizeof(*dst));
        *dst = *src;
        dst->cert_der_b64 = NULL; /* list 不含 cert_der_b64 */
        dst->cert_der_b64_len = 0u;
        emitted++;
        seen++;
    }

    *out_count = emitted;
    reclist_free(&list);
    return KMS_CERT_REG_OK;
}

int kms_cert_registry_count_effective(KmsCertRegistry* reg, size_t* out_count, char* err, size_t err_cap)
{
    if (reg == NULL || out_count == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    *out_count = 0u;
    int fd = open(reg->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        if (errno == ENOENT)
            return KMS_CERT_REG_OK;
        return KMS_CERT_REG_ERR_IO;
    }
    if (flock(fd, LOCK_SH) != 0)
    {
        close(fd);
        return KMS_CERT_REG_ERR_IO;
    }
    RecList list = {0};
    char lerr[128];
    int lrc = load_records(reg, &list, NULL, lerr, sizeof(lerr));
    (void)flock(fd, LOCK_UN);
    close(fd);
    if (lrc != KMS_CERT_REG_OK)
    {
        reclist_free(&list);
        return lrc;
    }
    *out_count = count_effective(&list);
    reclist_free(&list);
    return KMS_CERT_REG_OK;
}

int kms_cert_registry_warning(KmsCertRegistry* reg, int* out_warn, char* err, size_t err_cap)
{
    if (reg == NULL || out_warn == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    *out_warn = 0;
    size_t eff = 0u;
    int rc = kms_cert_registry_count_effective(reg, &eff, err, err_cap);
    if (rc != KMS_CERT_REG_OK)
    {
        return rc;
    }
    size_t fsize = 0u;
    if (get_file_size(reg->path, &fsize) != 0)
    {
        return KMS_CERT_REG_ERR_IO;
    }
    if (eff >= KMS_CERT_REG_WARN_EFFECTIVE || fsize >= KMS_CERT_REG_WARN_FILE)
    {
        *out_warn = 1;
    }
    return KMS_CERT_REG_OK;
}

static int is_hex_char_local(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_hex_serial(const char* s)
{
    if (s == NULL)
    {
        return 0;
    }
    size_t n = strlen(s);
    if (n == 0u || n > KMS_CERT_REG_SERIAL_HEX_MAX)
    {
        return 0;
    }
    for (size_t i = 0u; i < n; ++i)
    {
        if (!is_hex_char_local((char)s[i]))
        {
            return 0;
        }
    }
    return 1;
}

static int parse_utc_iso8601(const char* s)
{
    if (s == NULL || strlen(s) != 20u)
    {
        return -1;
    }
    /* YYYY-MM-DDTHH:MM:SSZ */
    for (int i = 0; i < 20; ++i)
    {
        char c = s[i];
        if (i == 4 || i == 7)
        {
            if (c != '-')
                return -1;
        }
        else if (i == 10)
        {
            if (c != 'T')
                return -1;
        }
        else if (i == 13 || i == 16)
        {
            if (c != ':')
                return -1;
        }
        else if (i == 19)
        {
            if (c != 'Z')
                return -1;
        }
        else if (!isdigit((unsigned char)c))
        {
            return -1;
        }
    }
    int year = atoi(s);
    int mon = atoi(s + 5);
    int day = atoi(s + 8);
    int hh = atoi(s + 11);
    int mm = atoi(s + 14);
    int ss = atoi(s + 17);
    if (year < 1970 || mon < 1 || mon > 12 || day < 1 || day > 31 || hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 ||
        ss > 60)
    {
        return -1;
    }
    return 0;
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

static int cert_record_copy(KmsCertRecord* dst, const KmsCertRecord* src)
{
    if (dst == NULL || src == NULL)
    {
        return -1;
    }
    *dst = *src;
    dst->cert_der_b64 = NULL;
    dst->cert_der_b64_len = 0u;
    if (src->cert_der_b64 != NULL)
    {
        size_t n = strlen(src->cert_der_b64);
        dst->cert_der_b64 = (char*)malloc(n + 1u);
        if (dst->cert_der_b64 == NULL)
        {
            return -1;
        }
        memcpy(dst->cert_der_b64, src->cert_der_b64, n + 1u);
        dst->cert_der_b64_len = n;
    }
    return 0;
}

int kms_cert_registry_revoke(KmsCertRegistry* reg, const char* serial, int reason, const char* revoked_at_utc, char* err,
                             size_t err_cap)
{
    if (reg == NULL || serial == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    if (!is_hex_serial(serial))
    {
        set_err(err, err_cap, "invalid serial");
        return KMS_CERT_REG_ERR_INVALID;
    }
    if (reason < KMS_CERT_REG_REASON_UNSPECIFIED || reason > KMS_CERT_REG_REASON_CERTIFICATE_HOLD)
    {
        set_err(err, err_cap, "invalid reason");
        return KMS_CERT_REG_ERR_INVALID;
    }
    char revoked_at[32];
    revoked_at[0] = '\0';
    if (revoked_at_utc != NULL && revoked_at_utc[0] != '\0')
    {
        if (parse_utc_iso8601(revoked_at_utc) != 0)
        {
            set_err(err, err_cap, "invalid revoked_at");
            return KMS_CERT_REG_ERR_INVALID;
        }
        (void)snprintf(revoked_at, sizeof(revoked_at), "%s", revoked_at_utc);
    }
    else
    {
        now_utc_iso8601(revoked_at);
    }

    int fd = open(reg->path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)fchmod(fd, 0600);
    if (flock(fd, LOCK_EX) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }

    RecList list = {0};
    char lerr[128];
    int lrc = load_records(reg, &list, NULL, lerr, sizeof(lerr));
    if (lrc != KMS_CERT_REG_OK)
    {
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, lrc == KMS_CERT_REG_ERR_CORRUPT ? "registry corrupt" : "registry read failed");
        return lrc;
    }

    int latest = -1;
    for (size_t i = 0u; i < list.count; ++i)
    {
        if (strcmp(list.items[i].rec.serial, serial) == 0)
        {
            latest = (int)i;
            /* keep scanning to get latest */
        }
    }
    if (latest < 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "not found");
        return KMS_CERT_REG_ERR_NOT_FOUND;
    }
    {
        int is_latest = 1;
        for (size_t j = (size_t)latest + 1u; j < list.count; ++j)
        {
            if (strcmp(list.items[j].rec.serial, serial) == 0)
            {
                is_latest = 0;
                break;
            }
        }
        if (!is_latest)
        {
            /* find true latest */
            for (size_t j = list.count; j > 0u; --j)
            {
                if (strcmp(list.items[j - 1u].rec.serial, serial) == 0)
                {
                    latest = (int)(j - 1u);
                    break;
                }
            }
        }
    }

    KmsCertRecord* cur = &list.items[(size_t)latest].rec;
    if (strcmp(cur->status, "revoked") == 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "already revoked");
        return KMS_CERT_REG_ERR_ALREADY_REVOKED;
    }
    if (strcmp(cur->status, "active") != 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "not active");
        return KMS_CERT_REG_ERR_NOT_ACTIVE;
    }

    KmsCertRecord revoked;
    if (cert_record_copy(&revoked, cur) != 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "oom");
        return KMS_CERT_REG_ERR_IO;
    }
    (void)snprintf(revoked.status, sizeof(revoked.status), "revoked");
    (void)snprintf(revoked.revoked_at, sizeof(revoked.revoked_at), "%s", revoked_at);
    revoked.revoke_reason = reason;

    char line[KMS_CERT_REG_RECORD_MAX + 2u];
    int n = record_to_json(&revoked, line, KMS_CERT_REG_RECORD_MAX + 1u);
    kms_cert_record_free(&revoked);
    if (n <= 0 || (size_t)n > KMS_CERT_REG_RECORD_MAX)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "record too large");
        return KMS_CERT_REG_ERR_INVALID;
    }
    size_t line_len = (size_t)n;
    line[line_len] = '\n';
    line[line_len + 1u] = '\0';
    line_len += 1u;

    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "stat failed");
        return KMS_CERT_REG_ERR_IO;
    }
    size_t fsize = (st.st_size < 0) ? 0u : (size_t)st.st_size;
    if (fsize >= KMS_CERT_REG_FILE_MAX)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "registry full");
        return KMS_CERT_REG_ERR_FULL;
    }

    if (lseek(fd, 0, SEEK_END) < 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "seek failed");
        return KMS_CERT_REG_ERR_IO;
    }
    ssize_t wr = write(fd, line, line_len);
    if (wr < 0 || (size_t)wr != line_len)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "write failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (fsync(fd) != 0)
    {
        reclist_free(&list);
        (void)flock(fd, LOCK_UN);
        close(fd);
        set_err(err, err_cap, "fsync failed");
        return KMS_CERT_REG_ERR_IO;
    }

    reclist_free(&list);
    (void)flock(fd, LOCK_UN);
    close(fd);
    return KMS_CERT_REG_OK;
}

int kms_cert_registry_list_revoked(KmsCertRegistry* reg, KmsCertRecord* out_items, size_t cap, size_t* out_count,
                                   size_t* out_total, char* err, size_t err_cap)
{
    if (reg == NULL || out_count == NULL || out_total == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    if (cap > 0u && out_items == NULL)
    {
        set_err(err, err_cap, "invalid args");
        return KMS_CERT_REG_ERR_INVALID;
    }
    *out_count = 0u;
    *out_total = 0u;

    int fd = open(reg->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        if (errno == ENOENT)
        {
            return KMS_CERT_REG_OK;
        }
        set_err(err, err_cap, "open failed");
        return KMS_CERT_REG_ERR_IO;
    }
    if (flock(fd, LOCK_SH) != 0)
    {
        close(fd);
        set_err(err, err_cap, "lock failed");
        return KMS_CERT_REG_ERR_IO;
    }
    RecList list = {0};
    char lerr[128];
    int lrc = load_records(reg, &list, NULL, lerr, sizeof(lerr));
    (void)flock(fd, LOCK_UN);
    close(fd);
    if (lrc != KMS_CERT_REG_OK)
    {
        reclist_free(&list);
        set_err(err, err_cap, lrc == KMS_CERT_REG_ERR_CORRUPT ? "registry corrupt" : "registry read failed");
        return lrc;
    }

    /* total revoked latest records */
    size_t total = 0u;
    for (size_t i = 0u; i < list.count; ++i)
    {
        int latest = 1;
        for (size_t j = i + 1u; j < list.count; ++j)
        {
            if (strcmp(list.items[j].rec.serial, list.items[i].rec.serial) == 0)
            {
                latest = 0;
                break;
            }
        }
        if (latest && strcmp(list.items[i].rec.status, "revoked") == 0)
        {
            total++;
        }
    }
    *out_total = total;

    size_t emitted = 0u;
    for (size_t i = 0u; i < list.count && emitted < cap; ++i)
    {
        int latest = 1;
        for (size_t j = i + 1u; j < list.count; ++j)
        {
            if (strcmp(list.items[j].rec.serial, list.items[i].rec.serial) == 0)
            {
                latest = 0;
                break;
            }
        }
        if (!latest)
        {
            continue;
        }
        if (strcmp(list.items[i].rec.status, "revoked") != 0)
        {
            continue;
        }
        KmsCertRecord* src = &list.items[i].rec;
        KmsCertRecord* dst = &out_items[emitted];
        memset(dst, 0, sizeof(*dst));
        *dst = *src;
        dst->cert_der_b64 = NULL;
        dst->cert_der_b64_len = 0u;
        emitted++;
    }
    *out_count = emitted;
    reclist_free(&list);
    return KMS_CERT_REG_OK;
}

void kms_cert_record_free(KmsCertRecord* rec)
{
    if (rec == NULL)
        return;
    if (rec->cert_der_b64 != NULL)
    {
        free(rec->cert_der_b64);
        rec->cert_der_b64 = NULL;
    }
    rec->cert_der_b64_len = 0u;
}

void kms_cert_record_free_array(KmsCertRecord* items, size_t count)
{
    if (items == NULL)
        return;
    for (size_t i = 0u; i < count; ++i)
    {
        kms_cert_record_free(&items[i]);
    }
}
