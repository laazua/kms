#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/unit/test_cert_registry.c — S6.1 F6-02 证书注册表单元测试
 */
#include "cert_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

static void mkrec(KmsCertRecord* r, const char* serial, const char* fp, const char* cn, const char* status)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "%s", cn);
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    (void)snprintf(r->fingerprint_sha256, sizeof(r->fingerprint_sha256), "%s", fp);
    r->cert_der_b64 = strdup("AQID"); /* "abc" */
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "%s", status);
    r->revoked_at[0] = '\0';
    r->revoke_reason = -1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "signing-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

static void test_basic_append_query_list(void)
{
    char dir[] = "/tmp/kms_reg_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);

    KmsCertRegistry* reg = NULL;
    char err[256];
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");

    struct stat st;
    ASSERT(stat(path, &st) == 0, "file exists");
    ASSERT((st.st_mode & 0777) == 0600, "0600");

    KmsCertRecord r;
    mkrec(&r, "01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cn1", "active");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    mkrec(&r, "02", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cn2", "active");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append2");
    kms_cert_record_free(&r);

    /* duplicate */
    mkrec(&r, "01", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "cn1b", "active");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_ERR_DUPLICATE_SERIAL, "dup");
    kms_cert_record_free(&r);

    /* query by serial */
    KmsCertRecord out;
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "01", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK, "query serial");
    ASSERT(strcmp(out.serial, "01") == 0, "serial");
    ASSERT(strcmp(out.status, "active") == 0, "status");
    ASSERT(out.revoked_at[0] == '\0', "revoked_at empty");
    ASSERT(out.revoke_reason == -1, "revoke_reason -1");
    ASSERT(out.cert_der_b64 != NULL, "has b64");
    kms_cert_record_free(&out);

    /* query by fp */
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, NULL, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &out, err, sizeof(err)) == KMS_CERT_REG_OK, "query fp");
    ASSERT(strcmp(out.serial, "02") == 0, "serial2");
    kms_cert_record_free(&out);

    /* not found */
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "ff", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_ERR_NOT_FOUND, "not found");
    kms_cert_record_free(&out);

    /* list */
    KmsCertRecord items[10];
    memset(items, 0, sizeof(items));
    size_t count = 0, total = 0;
    ASSERT(kms_cert_registry_list(reg, 0, 10, items, 10, &count, &total, err, sizeof(err)) == KMS_CERT_REG_OK, "list");
    ASSERT(total == 2u, "total 2");
    ASSERT(count == 2u, "count 2");
    ASSERT(items[0].cert_der_b64 == NULL, "list no b64");
    kms_cert_record_free_array(items, count);

    size_t eff = 0;
    ASSERT(kms_cert_registry_count_effective(reg, &eff, err, sizeof(err)) == KMS_CERT_REG_OK, "count");
    ASSERT(eff == 2u, "eff 2");

    int warn = 0;
    ASSERT(kms_cert_registry_warning(reg, &warn, err, sizeof(err)) == KMS_CERT_REG_OK, "warn");
    ASSERT(warn == 0, "no warn");

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_basic_append_query_list\n");
}

static void test_same_serial_append_no_effective_increase(void)
{
    char dir[] = "/tmp/kms_reg2_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");

    KmsCertRecord r;
    mkrec(&r, "0a", "1111111111111111111111111111111111111111111111111111111111111111", "cn", "active");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    size_t eff1 = 0;
    ASSERT(kms_cert_registry_count_effective(reg, &eff1, err, sizeof(err)) == KMS_CERT_REG_OK, "count1");
    ASSERT(eff1 == 1u, "eff1");

    struct stat st1;
    ASSERT(stat(path, &st1) == 0, "stat1");

    /* same serial revoked append - should not increase effective count but increase file size */
    mkrec(&r, "0a", "1111111111111111111111111111111111111111111111111111111111111111", "cn", "revoked");
    (void)snprintf(r.revoked_at, sizeof(r.revoked_at), "2026-06-01T00:00:00Z");
    r.revoke_reason = 1;
    ASSERT(kms_cert_registry_append_record(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append revoked same serial");
    kms_cert_record_free(&r);

    size_t eff2 = 0;
    ASSERT(kms_cert_registry_count_effective(reg, &eff2, err, sizeof(err)) == KMS_CERT_REG_OK, "count2");
    ASSERT(eff2 == 1u, "eff still 1");

    struct stat st2;
    ASSERT(stat(path, &st2) == 0, "stat2");
    ASSERT(st2.st_size > st1.st_size, "file grew");

    KmsCertRecord out;
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "0a", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK, "query");
    ASSERT(strcmp(out.status, "revoked") == 0, "latest revoked");
    ASSERT(out.revoke_reason == 1, "reason 1");
    kms_cert_record_free(&out);

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_same_serial_append_no_effective_increase\n");
}

static void test_limits(void)
{
    char dir[] = "/tmp/kms_reg3_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");

    /* oversize record > 8192 */
    KmsCertRecord r;
    mkrec(&r, "0b", "2222222222222222222222222222222222222222222222222222222222222222", "cn", "active");
    free(r.cert_der_b64);
    r.cert_der_b64 = (char*)malloc(9000);
    memset(r.cert_der_b64, 'A', 8999);
    r.cert_der_b64[8999] = '\0';
    r.cert_der_b64_len = 8999;
    int rc = kms_cert_registry_append_issue(reg, &r, err, sizeof(err));
    ASSERT(rc == KMS_CERT_REG_ERR_INVALID, "oversize rejected");
    kms_cert_record_free(&r);

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_limits\n");
}

int main(void)
{
    test_basic_append_query_list();
    test_same_serial_append_no_effective_increase();
    test_limits();
    printf("ALL PASS test_cert_registry\n");
    return 0;
}
