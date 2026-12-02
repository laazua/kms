#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/integration/test_cert_query_list.c — S6.1 F6-04 查询/列表接口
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

static void mkrec(KmsCertRecord* r, const char* serial, const char* fp, const char* cn)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "%s", cn);
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    (void)snprintf(r->fingerprint_sha256, sizeof(r->fingerprint_sha256), "%s", fp);
    r->cert_der_b64 = strdup("AQIDBA==");
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "active");
    r->revoke_reason = -1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "signing-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

int main(void)
{
    char dir[] = "/tmp/kms_qry_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/reg.jsonl", dir);
    char err[256];

    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open");
    KmsCertRecord r;
    mkrec(&r, "01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    /* CERT_QUERY by serial */
    KmsSignRequest req;
    KmsSignResponse resp;
    memset(&resp, 0, sizeof(resp));
    const char* w1 = "{\"op\":3,\"serial\":\"01\"}";
    ASSERT(kms_sign_request_parse(w1, strlen(w1), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse query");
    int rc = kms_sign_request_handle(CK_INVALID_HANDLE, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "handle query");
    ASSERT(resp.json_body != NULL, "json");
    ASSERT(strstr(resp.json_body, "\"ok\":1") != NULL, "ok");
    ASSERT(strstr(resp.json_body, "\"op\":3") != NULL, "op3");
    ASSERT(strstr(resp.json_body, "\"serial\":\"01\"") != NULL, "serial");
    ASSERT(strstr(resp.json_body, "\"cert_der_b64\":\"AQIDBA==\"") != NULL, "b64 in query");
    ASSERT(strstr(resp.json_body, "\"revoked_at\":\"\"") != NULL, "revoked_at empty");
    ASSERT(strstr(resp.json_body, "\"revoke_reason\":-1") != NULL, "revoke_reason -1");
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);

    /* CERT_QUERY not found */
    memset(&resp, 0, sizeof(resp));
    const char* wnf = "{\"op\":3,\"serial\":\"ff\"}";
    ASSERT(kms_sign_request_parse(wnf, strlen(wnf), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse nf");
    rc = kms_sign_request_handle(CK_INVALID_HANDLE, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_NOT_FOUND, "not found rc");
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);

    /* CERT_QUERY both empty/invalid */
    const char* wbad = "{\"op\":3}";
    rc = kms_sign_request_parse(wbad, strlen(wbad), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_INVALID, "both empty");
    kms_sign_request_free(&req);

    /* CERT_QUERY both provided */
    const char* wboth = "{\"op\":3,\"serial\":\"01\",\"fingerprint_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";
    rc = kms_sign_request_parse(wboth, strlen(wboth), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_INVALID, "both provided");
    kms_sign_request_free(&req);

    /* CERT_LIST */
    memset(&resp, 0, sizeof(resp));
    const char* wl = "{\"op\":4,\"limit\":10,\"offset\":0}";
    ASSERT(kms_sign_request_parse(wl, strlen(wl), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse list");
    rc = kms_sign_request_handle(CK_INVALID_HANDLE, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "list ok");
    ASSERT(resp.json_body != NULL, "list json");
    ASSERT(strstr(resp.json_body, "\"total_count\":1") != NULL, "total");
    ASSERT(strstr(resp.json_body, "\"items\":[") != NULL, "items");
    ASSERT(strstr(resp.json_body, "cert_der_b64") == NULL, "list no b64");
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);

    /* CERT_LIST limit invalid */
    const char* wlbad = "{\"op\":4,\"limit\":0}";
    rc = kms_sign_request_parse(wlbad, strlen(wlbad), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_INVALID, "limit 0");
    kms_sign_request_free(&req);

    /* op 5-7 unsupported */
    memset(&resp, 0, sizeof(resp));
    const char* w5 = "{\"op\":5}";
    ASSERT(kms_sign_request_parse(w5, strlen(w5), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse op5");
    rc = kms_sign_request_handle(CK_INVALID_HANDLE, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_UNSUPPORTED, "op5 unsupported");
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);

    kms_cert_registry_close(reg);
    (void)unlink(path);
    (void)rmdir(dir);
    printf("ALL PASS test_cert_query_list\n");
    return 0;
}
