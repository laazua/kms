#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "audit_log.h"
#include "cert_registry.h"
#include "crl_publish.h"
#include "sign_request.h"

#include <pthread.h>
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

typedef struct ThrArg
{
    KmsSignDispatchCtx* ctx;
    int rc;
} ThrArg;

static void* thr_revoke(void* p)
{
    ThrArg* a = (ThrArg*)p;
    KmsSignRequest req;
    KmsSignResponse resp;
    char err[256];
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.op = KMS_SIGN_OP_CERT_REVOKE;
    (void)snprintf(req.serial, sizeof(req.serial), "01");
    req.has_serial = 1;
    req.revoke_reason = 1;
    req.has_revoke_reason = 1;
    a->rc = kms_sign_request_handle_ctx(a->ctx, &req, &resp, err, sizeof(err));
    kms_sign_response_free(&resp);
    return NULL;
}

static void mkrec(KmsCertRecord* r)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "01");
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "cn1");
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    memset(r->fingerprint_sha256, 'b', 64);
    r->fingerprint_sha256[64] = '\0';
    r->cert_der_b64 = strdup("AQID");
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "active");
    r->revoke_reason = -1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "signing-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

int main(void)
{
    char dir[] = "/tmp/kms_revoke_it_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    KmsCertRecord r;
    mkrec(&r);
    ASSERT(kms_cert_registry_append_issue(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    KmsSignDispatchCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.registry = reg;
    ctx.cert_registry_path = regpath;
    ctx.crl_output_path = "/tmp/kms_revoke_it_none.crl";
    ctx.crl_validity_seconds = 86400;
    ctx.ca_key_id = "ca";
    ctx.ca_key_algorithm = KMS_KEY_ALG_RSA;

    /* concurrent revoke */
    pthread_t th[8];
    ThrArg args[8];
    for (int i = 0; i < 8; ++i)
    {
        args[i].ctx = &ctx;
        args[i].rc = -999;
        pthread_create(&th[i], NULL, thr_revoke, &args[i]);
    }
    int ok = 0, already = 0;
    for (int i = 0; i < 8; ++i)
    {
        pthread_join(th[i], NULL);
        if (args[i].rc == KMS_SIGN_REQ_OK)
            ok++;
        else if (args[i].rc == KMS_SIGN_REQ_ERR_ALREADY_REVOKED)
            already++;
    }
    ASSERT(ok == 1, "only one success");
    ASSERT(ok + already == 8, "all accounted");

    /* already revoked wire */
    KmsSignRequest req;
    KmsSignResponse resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.op = KMS_SIGN_OP_CERT_REVOKE;
    (void)snprintf(req.serial, sizeof(req.serial), "01");
    req.has_serial = 1;
    req.revoke_reason = 1;
    req.has_revoke_reason = 1;
    int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_ALREADY_REVOKED, "already revoked");
    kms_sign_response_free(&resp);

    kms_cert_registry_close(reg);
    char sp[300];
    (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
    (void)unlink(sp);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("ALL PASS test_cert_revoke\n");
    return 0;
}
