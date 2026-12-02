#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/unit/test_cert_registry_recovery.c — S6.1 F6-02 崩溃恢复/损坏处理
 */
#include "audit_log.h"
#include "cert_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static void mkrec(KmsCertRecord* r, const char* serial)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "cn");
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    (void)snprintf(r->fingerprint_sha256, sizeof(r->fingerprint_sha256),
                   "3333333333333333333333333333333333333333333333333333333333333333");
    r->cert_der_b64 = strdup("AQID");
    r->cert_der_b64_len = 4u;
    (void)snprintf(r->status, sizeof(r->status), "active");
    r->revoke_reason = -1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "k");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

static void test_tail_corrupt_recovery(void)
{
    char dir[] = "/tmp/kms_recover_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256], alog_path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    (void)snprintf(alog_path, sizeof(alog_path), "%s/audit.log", dir);

    KmsAuditLog alog;
    memset(&alog, 0, sizeof(alog));
    ASSERT(kms_audit_log_open(&alog, alog_path) == KMS_AUDIT_OK, "audit open");

    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, &alog, err, sizeof(err)) == KMS_CERT_REG_OK, "open");
    KmsCertRecord r;
    mkrec(&r, "01");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);
    kms_cert_registry_close(reg);

    /* append incomplete tail line */
    FILE* fp = fopen(path, "a");
    ASSERT(fp != NULL, "fopen");
    fputs("{\"serial\":\"02\",\"subject_cn\":\"cn", fp);
    fclose(fp);

    reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, &alog, err, sizeof(err)) == KMS_CERT_REG_OK, "open with tail corrupt");
    size_t eff = 0;
    ASSERT(kms_cert_registry_count_effective(reg, &eff, err, sizeof(err)) == KMS_CERT_REG_OK, "count");
    ASSERT(eff == 1u, "only complete record");

    KmsCertRecord out;
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "01", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK, "query 01");
    kms_cert_record_free(&out);
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "02", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_ERR_NOT_FOUND, "02 not found");
    kms_cert_record_free(&out);
    kms_cert_registry_close(reg);

    char buf[4096];
    size_t blen = 0u;
    ASSERT(kms_audit_log_read(&alog, buf, sizeof(buf), &blen) == KMS_AUDIT_OK, "read audit");
    buf[blen] = '\0';
    ASSERT(strstr(buf, "REGISTRY_CORRUPT_TAIL") != NULL, "tail audit");

    kms_audit_log_close(&alog);
    (void)unlink(path);
    (void)unlink(alog_path);
    (void)rmdir(dir);
    printf("PASS test_tail_corrupt_recovery\n");
}

static void test_non_tail_corrupt(void)
{
    char dir[] = "/tmp/kms_recover2_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];

    /* write: good line, corrupt line, good line */
    FILE* fp = fopen(path, "w");
    ASSERT(fp != NULL, "fopen");
    fputs("{\"serial\":\"01\",\"subject_cn\":\"cn\",\"issuer_cn\":\"i\",\"not_before\":\"2026-01-01T00:00:00Z\",\"not_after\":\"2027-01-01T00:00:00Z\",\"fingerprint_sha256\":\"3333333333333333333333333333333333333333333333333333333333333333\",\"cert_der_b64\":\"AQID\",\"status\":\"active\",\"revoked_at\":\"\",\"revoke_reason\":-1,\"key_id\":\"k\",\"issued_at\":\"2026-01-01T00:00:00Z\"}\n",
          fp);
    fputs("{broken\n", fp);
    fputs("{\"serial\":\"02\",\"subject_cn\":\"cn\",\"issuer_cn\":\"i\",\"not_before\":\"2026-01-01T00:00:00Z\",\"not_after\":\"2027-01-01T00:00:00Z\",\"fingerprint_sha256\":\"4444444444444444444444444444444444444444444444444444444444444444\",\"cert_der_b64\":\"AQID\",\"status\":\"active\",\"revoked_at\":\"\",\"revoke_reason\":-1,\"key_id\":\"k\",\"issued_at\":\"2026-01-01T00:00:00Z\"}\n",
          fp);
    fclose(fp);

    KmsCertRegistry* reg = NULL;
    int rc = kms_cert_registry_open(path, &reg, NULL, err, sizeof(err));
    ASSERT(rc == KMS_CERT_REG_ERR_CORRUPT, "non-tail corrupt");
    ASSERT(reg == NULL, "reg null");
    (void)unlink(path);
    (void)rmdir(dir);
    printf("PASS test_non_tail_corrupt\n");
}

int main(void)
{
    test_tail_corrupt_recovery();
    test_non_tail_corrupt();
    printf("ALL PASS test_cert_registry_recovery\n");
    return 0;
}
