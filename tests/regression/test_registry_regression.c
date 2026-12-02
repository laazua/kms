#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/regression/test_registry_regression.c — S6.1 回归冒烟
 */
#include "cert_registry.h"
#include "sign_request.h"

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

int main(void)
{
    char dir[] = "/tmp/kms_rreg_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");

    KmsCertRecord r;
    memset(&r, 0, sizeof(r));
    (void)snprintf(r.serial, sizeof(r.serial), "01");
    (void)snprintf(r.subject_cn, sizeof(r.subject_cn), "cn");
    (void)snprintf(r.issuer_cn, sizeof(r.issuer_cn), "i");
    (void)snprintf(r.not_before, sizeof(r.not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r.not_after, sizeof(r.not_after), "2027-01-01T00:00:00Z");
    (void)snprintf(r.fingerprint_sha256, sizeof(r.fingerprint_sha256),
                   "5555555555555555555555555555555555555555555555555555555555555555");
    r.cert_der_b64 = strdup("AQI=");
    r.cert_der_b64_len = 4;
    (void)snprintf(r.status, sizeof(r.status), "active");
    r.revoke_reason = -1;
    (void)snprintf(r.key_id, sizeof(r.key_id), "k");
    (void)snprintf(r.issued_at, sizeof(r.issued_at), "2026-01-01T00:00:00Z");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    KmsSignRequest req;
    KmsSignResponse resp;
    memset(&resp, 0, sizeof(resp));
    const char* w = "{\"op\":3,\"serial\":\"01\"}";
    ASSERT(kms_sign_request_parse(w, strlen(w), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse");
    ASSERT(kms_sign_request_handle(CK_INVALID_HANDLE, reg, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_OK, "query");
    ASSERT(resp.json_body != NULL, "body");
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("ALL PASS test_registry_regression\n");
    return 0;
}
