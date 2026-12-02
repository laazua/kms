#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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

static void mkrec(KmsCertRecord* r, const char* serial, const char* fp, const char* cn)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "%s", cn);
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    (void)snprintf(r->fingerprint_sha256, sizeof(r->fingerprint_sha256), "%s", fp);
    r->cert_der_b64 = strdup("AQID");
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "active");
    r->revoked_at[0] = '\0';
    r->revoke_reason = -1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "signing-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

static void test_revoke_basic(void)
{
    char dir[] = "/tmp/kms_rev_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");

    KmsCertRecord r;
    mkrec(&r, "01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cn1");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    ASSERT(kms_cert_registry_revoke(reg, "01", 1, "2026-06-01T00:00:00Z", err, sizeof(err)) == KMS_CERT_REG_OK, "revoke");
    KmsCertRecord out;
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "01", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK, "query");
    ASSERT(strcmp(out.status, "revoked") == 0, "revoked");
    ASSERT(strcmp(out.revoked_at, "2026-06-01T00:00:00Z") == 0, "revoked_at");
    ASSERT(out.revoke_reason == 1, "reason");
    kms_cert_record_free(&out);

    /* already revoked */
    ASSERT(kms_cert_registry_revoke(reg, "01", 1, "2026-06-02T00:00:00Z", err, sizeof(err)) ==
               KMS_CERT_REG_ERR_ALREADY_REVOKED,
           "already revoked");
    /* not found */
    ASSERT(kms_cert_registry_revoke(reg, "ff", 1, "2026-06-02T00:00:00Z", err, sizeof(err)) == KMS_CERT_REG_ERR_NOT_FOUND,
           "not found");
    /* bad reason */
    ASSERT(kms_cert_registry_revoke(reg, "01", 7, "2026-06-02T00:00:00Z", err, sizeof(err)) == KMS_CERT_REG_ERR_INVALID,
           "bad reason");

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_revoke_basic\n");
}

static void test_revoke_not_active(void)
{
    char dir[] = "/tmp/kms_rev2_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");
    KmsCertRecord r;
    mkrec(&r, "02", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cn2");
    (void)snprintf(r.status, sizeof(r.status), "expired");
    ASSERT(kms_cert_registry_append_record(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append expired");
    kms_cert_record_free(&r);
    ASSERT(kms_cert_registry_revoke(reg, "02", 0, "2026-06-01T00:00:00Z", err, sizeof(err)) == KMS_CERT_REG_ERR_NOT_ACTIVE,
           "not active");
    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_revoke_not_active\n");
}

static void test_list_revoked(void)
{
    char dir[] = "/tmp/kms_rev3_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");
    KmsCertRecord r;
    mkrec(&r, "03", "3333333333333333333333333333333333333333333333333333333333333333", "cn3");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);
    ASSERT(kms_cert_registry_revoke(reg, "03", 3, "2026-06-01T00:00:00Z", err, sizeof(err)) == KMS_CERT_REG_OK, "revoke");
    KmsCertRecord items[4];
    memset(items, 0, sizeof(items));
    size_t count = 0, total = 0;
    ASSERT(kms_cert_registry_list_revoked(reg, items, 4, &count, &total, err, sizeof(err)) == KMS_CERT_REG_OK, "list");
    ASSERT(total == 1u && count == 1u, "one revoked");
    ASSERT(strcmp(items[0].serial, "03") == 0, "serial");
    ASSERT(items[0].revoke_reason == 3, "reason");
    ASSERT(items[0].cert_der_b64 == NULL, "no der b64");
    kms_cert_record_free_array(items, count);
    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_list_revoked\n");
}

int main(void)
{
    test_revoke_basic();
    test_revoke_not_active();
    test_list_revoked();
    printf("ALL PASS test_cert_registry_revoke\n");
    return 0;
}
