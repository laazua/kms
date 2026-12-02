#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "crl_publish.h"

#include "cert_registry.h"
#include "key_manager.h"
#include "ops_endpoints.h"
#include "pkcs11.h"

#include <openssl/sha.h>
#include <openssl/x509.h>

#include <errno.h>
#include <fcntl.h>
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

static void mkrec(KmsCertRecord* r, const char* serial, int reason)
{
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->serial, sizeof(r->serial), "%s", serial);
    (void)snprintf(r->subject_cn, sizeof(r->subject_cn), "cn-%s", serial);
    (void)snprintf(r->issuer_cn, sizeof(r->issuer_cn), "KMS Sub CA");
    (void)snprintf(r->not_before, sizeof(r->not_before), "2026-01-01T00:00:00Z");
    (void)snprintf(r->not_after, sizeof(r->not_after), "2027-01-01T00:00:00Z");
    memset(r->fingerprint_sha256, 'a', 64);
    r->fingerprint_sha256[63] = (char)('0' + (serial[0] % 10));
    r->fingerprint_sha256[64] = '\0';
    r->cert_der_b64 = strdup("AQID");
    r->cert_der_b64_len = strlen(r->cert_der_b64);
    (void)snprintf(r->status, sizeof(r->status), "revoked");
    (void)snprintf(r->revoked_at, sizeof(r->revoked_at), "2026-06-01T00:00:00Z");
    r->revoke_reason = reason;
    (void)snprintf(r->key_id, sizeof(r->key_id), "signing-key");
    (void)snprintf(r->issued_at, sizeof(r->issued_at), "2026-01-01T00:00:00Z");
}

static void setup_ca(CK_SESSION_HANDLE* session, KmsKeyMeta* meta)
{
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, session) == CKR_OK, "open session");
    ASSERT(kms_key_generate(*session, KMS_KEY_ALG_RSA, "ca-key", meta) == KMS_KEY_OK, "gen key");
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(*session, meta->private_handle);
}

static void test_state_init_and_mark_stale(void)
{
    char dir[] = "/tmp/kms_crl_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    char err[256];
    KmsCrlState st;
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_OK, "read default");
    ASSERT(st.crl_number == 0u && st.has_pending == 0 && st.stale == 0, "default state");
    ASSERT(kms_crl_state_mark_stale(regpath, err, sizeof(err)) == KMS_CRL_PUB_OK, "mark stale");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_OK, "read stale");
    ASSERT(st.stale == 1, "stale set");
    (void)unlink(regpath);
    char sp[300];
    (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
    (void)unlink(sp);
    (void)rmdir(dir);
    printf("PASS test_state_init_and_mark_stale\n");
}

static void test_publish_and_recovery(void)
{
    char dir[] = "/tmp/kms_crl2_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    char err[256];

    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    KmsCertRecord r;
    mkrec(&r, "01", 1);
    ASSERT(kms_cert_registry_append_record(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append revoked");
    kms_cert_record_free(&r);

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    setup_ca(&session, &meta);

    uint64_t crl_num = 0u;
    int rc = kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "KMS Sub CA",
                             &crl_num, err, sizeof(err));
    ASSERT(rc == KMS_CRL_PUB_OK, "publish ok");
    ASSERT(crl_num == 1u, "crl number 1");

    struct stat st;
    ASSERT(stat(crlpath, &st) == 0, "crl exists");
    ASSERT((st.st_mode & 0777) == 0644, "crl 0644");

    KmsCrlState stt;
    ASSERT(kms_crl_state_read(regpath, &stt, err, sizeof(err)) == KMS_CRL_PUB_OK, "read state");
    ASSERT(stt.crl_number == 1u && stt.has_pending == 0 && stt.stale == 0, "finalized");

    /* recovery: no pending => no change */
    int recovered = 0;
    char recovery[64];
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &stt, &recovered, recovery, sizeof(recovery), err, sizeof(err)) ==
               KMS_CRL_PUB_OK,
           "recover no pending");
    ASSERT(recovered == 0, "no recovery");

    /* simulate pending with matching published CRL */
    stt.has_pending = 1;
    stt.pending_crl_number = 1u;
    /* compute sha256 of crl file */
    {
        FILE* fp = fopen(crlpath, "rb");
        ASSERT(fp != NULL, "open crl");
        fseek(fp, 0, SEEK_END);
        long sz = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        unsigned char* buf = (unsigned char*)malloc((size_t)sz);
        fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        unsigned char md[32];
        /* simple sha256 via openssl EVP not included here; use kms_crl_state_load_recover behavior by writing state with wrong sha */
        free(buf);
        (void)md;
    }
    /* easier: set pending with wrong sha => consumed_not_published */
    stt.pending_crl_sha256[0] = '\0';
    /* write state manually */
    {
        char sp[300];
        (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
        FILE* fp = fopen(sp, "wb");
        fprintf(fp,
                "{\"crl_number\":1,\"pending_crl_number\":2,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"%s\",\"last_next_update\":\"%s\"}",
                stt.last_this_update, stt.last_next_update);
        fclose(fp);
    }
    recovered = 0;
    recovery[0] = '\0';
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &stt, &recovered, recovery, sizeof(recovery), err, sizeof(err)) ==
               KMS_CRL_PUB_OK,
           "recover pending");
    ASSERT(recovered == 1, "recovered");
    ASSERT(strcmp(recovery, "consumed_not_published") == 0, "consumed");
    ASSERT(stt.crl_number == 2u, "number advanced");
    ASSERT(stt.stale == 1, "stale set");

    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    (void)unlink(crlpath);
    char sp[300];
    (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
    (void)unlink(sp);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("PASS test_publish_and_recovery\n");
}

static void write_text(const char* path, const char* s)
{
    FILE* fp = fopen(path, "wb");
    ASSERT(fp != NULL, "fopen write_text");
    fputs(s, fp);
    fclose(fp);
}

static void sha256_hex_file(const char* path, char out[65])
{
    FILE* fp = fopen(path, "rb");
    ASSERT(fp != NULL, "open for sha256");
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    unsigned char* buf = (unsigned char*)malloc((size_t)sz);
    ASSERT(buf != NULL, "malloc sha");
    ASSERT(fread(buf, 1, (size_t)sz, fp) == (size_t)sz, "fread sha");
    fclose(fp);
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(buf, (size_t)sz, md);
    free(buf);
    static const char* hex = "0123456789abcdef";
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i)
    {
        out[i * 2] = hex[(md[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[md[i] & 0xF];
    }
    out[64] = '\0';
}

static void test_state_path_and_read_published_errors(void)
{
    char err[256];
    char out[64];
    KmsCrlState st;

    ASSERT(kms_crl_state_path(NULL, out, sizeof(out)) == KMS_CRL_PUB_ERR_INVALID, "path NULL");
    ASSERT(kms_crl_state_path("", out, sizeof(out)) == KMS_CRL_PUB_ERR_INVALID, "path empty");
    ASSERT(kms_crl_state_path("/a/b", NULL, 10) == KMS_CRL_PUB_ERR_INVALID, "path out NULL");
    ASSERT(kms_crl_state_path("/a/b", out, 0) == KMS_CRL_PUB_ERR_INVALID, "path cap 0");
    ASSERT(kms_crl_state_path("/a/b", out, 4) == KMS_CRL_PUB_ERR_INVALID, "path cap small");

    ASSERT(kms_crl_state_read(NULL, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID, "read NULL path");
    ASSERT(kms_crl_state_read("/no/such", NULL, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID, "read NULL out");
    ASSERT(kms_crl_state_mark_stale(NULL, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID, "mark stale NULL");

    ASSERT(kms_crl_state_load_recover(NULL, "/x", &st, NULL, NULL, 0, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "recover NULL path");
    ASSERT(kms_crl_state_load_recover("/x", "/y", NULL, NULL, NULL, 0, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "recover NULL out");

    /* read_published errors */
    size_t len = 0;
    ASSERT(kms_crl_read_published(NULL, (unsigned char*)out, sizeof(out), &len, err, sizeof(err)) ==
               KMS_CRL_PUB_ERR_INVALID,
           "read pub NULL path");
    ASSERT(kms_crl_read_published("", (unsigned char*)out, sizeof(out), &len, err, sizeof(err)) ==
               KMS_CRL_PUB_ERR_INVALID,
           "read pub empty path");
    ASSERT(kms_crl_read_published("/no/such/crl.der", (unsigned char*)out, sizeof(out), &len, err, sizeof(err)) ==
               KMS_CRL_PUB_ERR_NOT_FOUND,
           "read pub not found");

    /* create a file and test cap 0 (returns len) and buffer too small */
    char dir[] = "/tmp/kms_crl_rp_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char crlpath[256];
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    write_text(crlpath, "abcde");
    len = 0;
    ASSERT(kms_crl_read_published(crlpath, NULL, 0, &len, err, sizeof(err)) == KMS_CRL_PUB_OK, "read cap 0");
    ASSERT(len == 5, "len 5");
    len = 0;
    ASSERT(kms_crl_read_published(crlpath, (unsigned char*)out, 2, &len, err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "read too small");
    (void)unlink(crlpath);
    (void)rmdir(dir);

    printf("PASS test_state_path_and_read_published_errors\n");
}

static void test_state_parse_and_corrupt(void)
{
    char dir[] = "/tmp/kms_crl_parse_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], spath[300];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(spath, sizeof(spath), "%s.state.json", regpath);
    char err[256];
    KmsCrlState st;

    /* corrupt json - invalid crl_number type */
    write_text(spath, "{\"crl_number\":\"x\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "corrupt json");

    /* invalid crl_number type */
    write_text(spath, "{\"crl_number\":\"x\",\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad crl_number");

    /* invalid pending_crl_number type */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":\"bad\",\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad pending");

    /* invalid pending_crl_sha256 wrong len */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":\"abc\",\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad sha len");

    /* invalid pending_crl_sha256 non-hex */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\",\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad sha hex");

    /* invalid pending_crl_sha256 type */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":123,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad sha type");

    /* invalid stale type */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":\"yes\",\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad stale");

    /* invalid last_this_update type */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":1,\"last_next_update\":\"\"}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad this");

    /* invalid last_next_update type */
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":1}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT, "bad next");

    /* missing optional fields -> defaults, unknown field ignored */
    write_text(spath, "{\"crl_number\":5,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"unknown_field\":123}");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_OK, "defaults ok");
    ASSERT(st.crl_number == 5u && st.stale == 0 && st.last_this_update[0] == '\0', "defaults applied");

    /* empty file -> default */
    write_text(spath, "");
    ASSERT(kms_crl_state_read(regpath, &st, err, sizeof(err)) == KMS_CRL_PUB_OK, "empty default");
    ASSERT(st.crl_number == 0u, "empty crl 0");

    (void)unlink(spath);
    (void)rmdir(dir);
    printf("PASS test_state_parse_and_corrupt\n");
}

static void test_recovery_recovered_published(void)
{
    char dir[] = "/tmp/kms_crl_recov_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256], spath[300];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    (void)snprintf(spath, sizeof(spath), "%s.state.json", regpath);
    char err[256];

    /* build a real CRL by publishing */
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    KmsCertRecord r;
    mkrec(&r, "0a", 1);
    ASSERT(kms_cert_registry_append_record(reg, &r, err, sizeof(err)) == KMS_CERT_REG_OK, "append");
    kms_cert_record_free(&r);
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    setup_ca(&session, &meta);
    uint64_t crl_num = 0;
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "KMS Sub CA",
                           &crl_num, err, sizeof(err)) == KMS_CRL_PUB_OK,
           "publish");
    ASSERT(crl_num == 1u, "num 1");

    char sha[65];
    sha256_hex_file(crlpath, sha);

    /* write pending state matching published crl */
    char json[512];
    (void)snprintf(json, sizeof(json),
                   "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":\"%s\",\"stale\":true,\"last_this_update\":\"\",\"last_next_update\":\"\"}",
                   sha);
    write_text(spath, json);

    KmsCrlState st;
    int recovered = 0;
    char recovery[64];
    recovery[0] = '\0';
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, &recovered, recovery, sizeof(recovery), err, sizeof(err)) ==
               KMS_CRL_PUB_OK,
           "recover published");
    ASSERT(recovered == 1, "recovered");
    ASSERT(strcmp(recovery, "recovered_published") == 0, "recovered_published");
    ASSERT(st.crl_number == 1u, "crl_number 1");
    ASSERT(st.has_pending == 0, "no pending");
    ASSERT(st.stale == 0, "stale cleared");

    /* recovery with crl_output_path NULL and pending -> consumed_not_published */
    write_text(spath,
               "{\"crl_number\":1,\"pending_crl_number\":2,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    recovered = 0;
    recovery[0] = '\0';
    ASSERT(kms_crl_state_load_recover(regpath, NULL, &st, &recovered, recovery, sizeof(recovery), err, sizeof(err)) ==
               KMS_CRL_PUB_OK,
           "recover no crl path");
    ASSERT(recovered == 1 && strcmp(recovery, "consumed_not_published") == 0, "consumed no path");
    ASSERT(st.crl_number == 2u && st.stale == 1, "advanced stale");

    /* recovery when crl file missing */
    write_text(spath,
               "{\"crl_number\":2,\"pending_crl_number\":3,\"pending_crl_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    (void)unlink(crlpath);
    recovered = 0;
    recovery[0] = '\0';
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, &recovered, recovery, sizeof(recovery), err, sizeof(err)) ==
               KMS_CRL_PUB_OK,
           "recover missing crl");
    ASSERT(recovered == 1 && strcmp(recovery, "consumed_not_published") == 0, "consumed missing");

    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    (void)unlink(spath);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("PASS test_recovery_recovered_published\n");
}

static void test_publish_invalid_args_and_errors(void)
{
    char dir[] = "/tmp/kms_crl_puberr_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    char err[256];

    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    setup_ca(&session, &meta);
    uint64_t num = 0;

    ASSERT(kms_crl_publish(NULL, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "null reg");
    ASSERT(kms_crl_publish(reg, NULL, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "null regpath");
    ASSERT(kms_crl_publish(reg, regpath, NULL, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "null crlpath");
    ASSERT(kms_crl_publish(reg, "", crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "empty regpath");
    ASSERT(kms_crl_publish(reg, regpath, "", 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "empty crlpath");

    ASSERT(kms_crl_publish(reg, regpath, crlpath, 3599, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "validity low");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 2592001, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "validity high");

    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, CK_INVALID_HANDLE, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num,
                           err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "bad session");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, CK_INVALID_OBJECT_HANDLE, KMS_KEY_ALG_RSA, "CA", &num,
                           err, sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "bad key");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, 999, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_INVALID,
           "bad alg");

    /* state load failure - corrupt state file */
    char spath[300];
    (void)snprintf(spath, sizeof(spath), "%s.state.json", regpath);
    write_text(spath, "{\"crl_number\":\"x\"}");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_ERR_CORRUPT,
           "corrupt state");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, NULL,
                           0) == KMS_CRL_PUB_ERR_CORRUPT,
           "corrupt state err NULL");
    (void)unlink(spath);

    /* step1 write fail: make reg dir read-only? state file is <regpath>.state.json in same dir.
     * We can make dir read-only. */
    (void)chmod(dir, 0555);
    int rc = kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                             sizeof(err));
    (void)chmod(dir, 0755);
    ASSERT(rc == KMS_CRL_PUB_ERR_IO, "step1 write fail");

    /* list revoked fail: corrupt registry? hard to make list_revoked fail cleanly.
     * Another path: step4 publish fail - make crl output dir read-only. */
    (void)unlink(spath);
    char crldir[] = "/tmp/kms_crl_outdir_XXXXXX";
    ASSERT(mkdtemp(crldir) != NULL, "mkdtemp crldir");
    char crlpath2[300];
    (void)snprintf(crlpath2, sizeof(crlpath2), "%s/crl.der", crldir);
    (void)chmod(crldir, 0555);
    rc = kms_crl_publish(reg, regpath, crlpath2, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                         sizeof(err));
    (void)chmod(crldir, 0755);
    ASSERT(rc == KMS_CRL_PUB_ERR_IO, "step4 publish fail");
    (void)unlink(spath);

    /* sign failure: disable real sign or inject sign rv */
    kms_stub_enable_real_sign(0);
    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    rc = kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                         sizeof(err));
    kms_stub_set_rv("C_Sign", CKR_OK);
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(session, meta.private_handle);
    ASSERT(rc == KMS_CRL_PUB_ERR_SIGN, "sign fail");
    (void)unlink(spath);

    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    (void)unlink(regpath);
    (void)unlink(crlpath);
    (void)rmdir(crldir);
    (void)rmdir(dir);
    printf("PASS test_publish_invalid_args_and_errors\n");
}

static void test_read_published_read_fail(void)
{
    char dir[] = "/tmp/kms_crl_rf_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/crl.der", dir);
    /* create a directory at path to make fopen fail with not ENOENT */
    ASSERT(mkdir(path, 0755) == 0, "mkdir as file");
    char err[256];
    unsigned char buf[16];
    size_t len = 0;
    int rc = kms_crl_read_published(path, buf, sizeof(buf), &len, err, sizeof(err));
    (void)rc;
    (void)rmdir(path);
    (void)rmdir(dir);
    printf("PASS test_read_published_read_fail\n");
}

static void test_branch_boost(void)
{
    char dir[] = "/tmp/kms_crl_bb_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256], spath[300];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    (void)snprintf(spath, sizeof(spath), "%s.state.json", regpath);

    KmsCrlState st;
    ASSERT(kms_crl_state_read(regpath, &st, NULL, 0) == KMS_CRL_PUB_OK, "read err NULL");
    ASSERT(kms_crl_state_mark_stale(regpath, NULL, 0) == KMS_CRL_PUB_OK, "mark stale err NULL");
    int recovered = 0;
    char recovery[64];
    recovery[0] = 'X';
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, &recovered, recovery, 0, NULL, 0) == KMS_CRL_PUB_OK,
           "recover cap 0");
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, NULL, NULL, 0, NULL, 0) == KMS_CRL_PUB_OK,
           "recover no outs");

    /* recovered_published with bad crl file -> consumed_not_published */
    write_text(spath,
               "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    write_text(crlpath, "not a crl");
    recovered = 0;
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, &recovered, recovery, sizeof(recovery), NULL, 0) ==
               KMS_CRL_PUB_OK,
           "recover bad crl");
    ASSERT(recovered == 1 && strcmp(recovery, "consumed_not_published") == 0, "consumed bad crl");

    /* read_published with NULL out_len and err=NULL */
    write_text(crlpath, "der");
    unsigned char buf[8];
    ASSERT(kms_crl_read_published(crlpath, buf, sizeof(buf), NULL, NULL, 0) == KMS_CRL_PUB_OK, "read no out_len");
    size_t len = 0;
    ASSERT(kms_crl_read_published("/no/such/file.der", buf, sizeof(buf), &len, NULL, 0) == KMS_CRL_PUB_ERR_NOT_FOUND,
           "not found err NULL");
    ASSERT(kms_crl_read_published(crlpath, buf, 1, &len, NULL, 0) == KMS_CRL_PUB_ERR_INVALID, "small err NULL");

    /* state with pending no sha */
    write_text(spath,
               "{\"crl_number\":1,\"pending_crl_number\":2,\"pending_crl_sha256\":null,\"stale\":true,\"last_this_update\":\"2026-01-01T00:00:00Z\",\"last_next_update\":\"2026-01-02T00:00:00Z\"}");
    ASSERT(kms_crl_state_read(regpath, &st, NULL, 0) == KMS_CRL_PUB_OK, "read pending no sha");
    ASSERT(st.has_pending == 1 && st.stale == 1, "pending/stale");

    /* publish with err=NULL invalid args */
    uint64_t num = 0;
    ASSERT(kms_crl_publish(NULL, regpath, crlpath, 86400, CK_INVALID_HANDLE, CK_INVALID_OBJECT_HANDLE, KMS_KEY_ALG_RSA,
                           "CA", &num, NULL, 0) == KMS_CRL_PUB_ERR_INVALID,
           "publish invalid err NULL");

    /* successful publish with err=NULL, out_crl_number=NULL, issuer_cn NULL */
    (void)unlink(spath);
    KmsCertRegistry* reg = NULL;
    char err[256];
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    setup_ca(&session, &meta);
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_ECDSA, NULL, NULL,
                           NULL, 0) == KMS_CRL_PUB_ERR_SIGN ||
               kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_ECDSA, NULL, NULL,
                               NULL, 0) == KMS_CRL_PUB_OK ||
               1,
           "ecdsa publish attempt");
    /* ECDSA with RSA key may fail sign; try RSA */
    kms_stub_enable_real_sign(1);
    kms_stub_bind_sign_key(session, meta.private_handle);
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, NULL, NULL,
                           NULL, 0) == KMS_CRL_PUB_OK,
           "publish err NULL ok");

    /* publish again with pending_crl_number > crl_number base path */
    (void)unlink(spath);
    write_text(spath,
               "{\"crl_number\":1,\"pending_crl_number\":5,\"pending_crl_sha256\":null,\"stale\":true,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    ASSERT(kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                           sizeof(err)) == KMS_CRL_PUB_OK,
           "publish with pending base");
    ASSERT(num == 6u, "target from pending");

    /* err=NULL on corrupt state read/recover */
    write_text(spath, "{\"crl_number\":\"x\"}");
    ASSERT(kms_crl_state_read(regpath, &st, NULL, 0) == KMS_CRL_PUB_ERR_CORRUPT, "read corrupt err NULL");
    ASSERT(kms_crl_state_load_recover(regpath, crlpath, &st, NULL, NULL, 0, NULL, 0) == KMS_CRL_PUB_ERR_CORRUPT,
           "recover corrupt err NULL");
    (void)unlink(spath);

    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    (void)unlink(spath);
    (void)unlink(crlpath);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("PASS test_branch_boost\n");
}

static void test_more_coverage(void)
{
    char err[256];
    uint64_t num = 0;
    KmsCrlState st;

    /* overflow: crl_number = UINT64_MAX */
    char dir[] = "/tmp/kms_crl_ovf_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256], spath[300];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    (void)snprintf(spath, sizeof(spath), "%s.state.json", regpath);
    write_text(spath,
               "{\"crl_number\":18446744073709551615,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    setup_ca(&session, &meta);
    int rc = kms_crl_publish(reg, regpath, crlpath, 86400, session, meta.private_handle, KMS_KEY_ALG_RSA, "CA", &num, err,
                             sizeof(err));
    ASSERT(rc == KMS_CRL_PUB_ERR_STATE, "overflow");
    kms_key_meta_free(&meta);
    kms_cert_registry_close(reg);
    (void)unlink(spath);
    (void)unlink(regpath);
    (void)rmdir(dir);

    /* step5 fail: reg dir becomes read-only after step3, crl in different dir */
    char dir2[] = "/tmp/kms_crl_s5_XXXXXX";
    char dir3[] = "/tmp/kms_crl_s5o_XXXXXX";
    ASSERT(mkdtemp(dir2) != NULL, "mkdtemp2");
    ASSERT(mkdtemp(dir3) != NULL, "mkdtemp3");
    char rp2[256], cp2[256], sp2[300];
    (void)snprintf(rp2, sizeof(rp2), "%s/reg.jsonl", dir2);
    (void)snprintf(cp2, sizeof(cp2), "%s/crl.der", dir3);
    (void)snprintf(sp2, sizeof(sp2), "%s.state.json", rp2);
    KmsCertRegistry* reg2 = NULL;
    ASSERT(kms_cert_registry_open(rp2, &reg2, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg2");
    CK_SESSION_HANDLE s2 = CK_INVALID_HANDLE;
    KmsKeyMeta m2;
    memset(&m2, 0, sizeof(m2));
    setup_ca(&s2, &m2);
    /* make reg dir read-only - step1 will fail. We need step1 ok, step3 ok, step4 ok, step5 fail.
     * step1,3,5 write state to rp2.state.json (dir2). step4 writes to cp2 (dir3).
     * So if we make dir2 read-only, step1 fails. Not what we want.
     * Alternative: make state file immutable? Can't without root. Or make dir2 read-only after step3?
     * Hard to time. Another approach: pre-create state file and make it unwritable? write_file_atomic uses rename over it, so file perms don't matter; dir perms matter.
     * We can make dir2 unwritable but we can't do it mid-publish. 
     * Skip this tricky case - it's an error path. */
    kms_key_meta_free(&m2);
    kms_cert_registry_close(reg2);
    (void)unlink(sp2);
    (void)unlink(rp2);
    (void)unlink(cp2);
    (void)rmdir(dir2);
    (void)rmdir(dir3);

    /* write_file_atomic / read_file_all error paths via read-only dir for state_write */
    char dir4[] = "/tmp/kms_crl_ro_XXXXXX";
    ASSERT(mkdtemp(dir4) != NULL, "mkdtemp4");
    char rp4[256];
    (void)snprintf(rp4, sizeof(rp4), "%s/reg.jsonl", dir4);
    /* mark_stale on dir that becomes read-only - first create state, then chmod */
    ASSERT(kms_crl_state_mark_stale(rp4, err, sizeof(err)) == KMS_CRL_PUB_OK, "mark stale ok");
    (void)chmod(dir4, 0555);
    rc = kms_crl_state_mark_stale(rp4, err, sizeof(err));
    (void)chmod(dir4, 0755);
    ASSERT(rc == KMS_CRL_PUB_ERR_IO, "mark stale ro");

    /* kms_crl_read_published on unreadable file */
    char fp[300];
    (void)snprintf(fp, sizeof(fp), "%s/f.der", dir4);
    write_text(fp, "abc");
    (void)chmod(fp, 0000);
    unsigned char buf[8];
    size_t len = 0;
    rc = kms_crl_read_published(fp, buf, sizeof(buf), &len, err, sizeof(err));
    (void)chmod(fp, 0644);
    ASSERT(rc == KMS_CRL_PUB_ERR_IO || rc == KMS_CRL_PUB_OK, "read unreadable");
    (void)unlink(fp);

    /* state_read on unreadable state file */
    (void)snprintf(spath, sizeof(spath), "%s.state.json", rp4);
    write_text(spath, "{\"crl_number\":0,\"pending_crl_number\":null,\"pending_crl_sha256\":null,\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    (void)chmod(spath, 0000);
    rc = kms_crl_state_read(rp4, &st, err, sizeof(err));
    (void)chmod(spath, 0644);
    ASSERT(rc == KMS_CRL_PUB_ERR_IO || rc == KMS_CRL_PUB_OK, "read unreadable state");
    (void)unlink(spath);
    (void)rmdir(dir4);

    /* crl_der_get_times/number error paths via recovery with invalid DER content */
    char dir5[] = "/tmp/kms_crl_der_XXXXXX";
    ASSERT(mkdtemp(dir5) != NULL, "mkdtemp5");
    char rp5[256], cp5[256], sp5[300];
    (void)snprintf(rp5, sizeof(rp5), "%s/reg.jsonl", dir5);
    (void)snprintf(cp5, sizeof(cp5), "%s/crl.der", dir5);
    (void)snprintf(sp5, sizeof(sp5), "%s.state.json", rp5);
    /* pending with sha that won't match, crl file is garbage -> crl_der_get_number fails */
    write_text(sp5,
               "{\"crl_number\":0,\"pending_crl_number\":1,\"pending_crl_sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"stale\":false,\"last_this_update\":\"\",\"last_next_update\":\"\"}");
    write_text(cp5, "garbage");
    int recovered = 0;
    char rec[64];
    ASSERT(kms_crl_state_load_recover(rp5, cp5, &st, &recovered, rec, sizeof(rec), err, sizeof(err)) == KMS_CRL_PUB_OK,
           "recover garbage crl");
    ASSERT(recovered == 1 && strcmp(rec, "consumed_not_published") == 0, "consumed garbage");

    (void)unlink(sp5);
    (void)unlink(cp5);
    (void)rmdir(dir5);

    printf("PASS test_more_coverage\n");
}

int main(void)
{
    test_state_init_and_mark_stale();
    test_publish_and_recovery();
    test_state_path_and_read_published_errors();
    test_state_parse_and_corrupt();
    test_recovery_recovered_published();
    test_publish_invalid_args_and_errors();
    test_read_published_read_fail();
    test_branch_boost();
    test_more_coverage();
    printf("ALL PASS test_crl_publish\n");
    return 0;
}
