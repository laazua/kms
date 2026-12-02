#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "audit_log.h"
#include "cert_registry.h"
#include "crl_publish.h"
#include "key_manager.h"
#include "pkcs11.h"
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

static void mkrev(KmsCertRecord* r, const char* serial)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "cn-%s", serial);
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    memset(r->fingerprint_sha256, 'c', 64);
    r->fingerprint_sha256[63] = serial[0];
    r->fingerprint_sha256[64] = '\0';
    r->cert_der_b64 = strdup("AQID");
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "revoked");
    (void)snprintf(r->revoked_at, sizeof(r->revoked_at), "2026-06-01T00:00:00Z");
    r->revoke_reason = 1;
    (void)snprintf(r->key_id, sizeof(r->key_id), "ca-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

int main(void)
{
    char dir[] = "/tmp/kms_crlops_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    char err[256];

    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    KmsCertRecord r;
    mkrev(&r, "01");
    ASSERT(kms_cert_registry_append_record(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &session) == CKR_OK, "session");
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "ca-key", &meta) == KMS_KEY_OK, "gen key");
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(session, meta.private_handle);

    KmsSignDispatchCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.session = session;
    ctx.registry = reg;
    ctx.cert_registry_path = regpath;
    ctx.crl_output_path = crlpath;
    ctx.crl_validity_seconds = 86400;
    ctx.ca_key_id = "ca-key";
    ctx.ca_key_algorithm = KMS_KEY_ALG_RSA;
    ctx.issuer_cn = "KMS Sub CA";

    /* publish */
    KmsSignRequest req;
    KmsSignResponse resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.op = KMS_SIGN_OP_CRL_PUBLISH;
    int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "publish ok");
    ASSERT(resp.json_body != NULL && strstr(resp.json_body, "\"crl_number\":1") != NULL, "crl number 1");
    kms_sign_response_free(&resp);

    /* CRL_GET */
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.op = KMS_SIGN_OP_CRL_GET;
    rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "get ok");
    ASSERT(resp.cert_der != NULL && resp.cert_der_len > 0, "der");
    ASSERT(resp.json_body != NULL && strstr(resp.json_body, "crl_der_b64") != NULL, "b64");
    kms_sign_response_free(&resp);

    /* stale mark on revoke */
    KmsCertRecord r2;
    mkrev(&r2, "02");
    (void)snprintf(r2.status, sizeof(r2.status), "active");
    r2.revoked_at[0] = '\0';
    r2.revoke_reason = -1;
    memset(r2.fingerprint_sha256, 'd', 64);
    r2.fingerprint_sha256[64] = '\0';
    ASSERT(kms_cert_registry_append_issue(reg, &r2, err, sizeof(err)) == KMS_CERT_REG_OK, "append active");
    kms_cert_record_free(&r2);
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.op = KMS_SIGN_OP_CERT_REVOKE;
    (void)snprintf(req.serial, sizeof(req.serial), "02");
    req.has_serial = 1;
    req.revoke_reason = 5;
    req.has_revoke_reason = 1;
    rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "revoke ok");
    kms_sign_response_free(&resp);
    /* mark stale (rest_server does this; here simulate) */
    ASSERT(kms_crl_state_mark_stale(regpath, err, sizeof(err)) == KMS_CRL_PUB_OK, "mark stale");
    KmsCrlState st;
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_OK, "read state");
    ASSERT(st.stale == 1, "stale");

    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    char sp[300];
    (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
    (void)unlink(sp);
    (void)unlink(crlpath);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("ALL PASS test_crl_publish_ops\n");
    return 0;
}
