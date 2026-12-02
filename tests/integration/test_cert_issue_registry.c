#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/integration/test_cert_issue_registry.c — S6.1 F6-03 签发登记闭环
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "cert_registry.h"
#include "key_manager.h"
#include "pkcs11.h"
#include "session_pool.h"
#include "sign_request.h"

#include <openssl/x509.h>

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

#define CSR_PATH "tests/fixtures/csr_valid.der"

static void read_file_all(const char* path, unsigned char** out, size_t* out_len)
{
    FILE* fp = fopen(path, "rb");
    ASSERT(fp != NULL, "open csr");
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    ASSERT(sz > 0, "csr size");
    rewind(fp);
    unsigned char* buf = (unsigned char*)malloc((size_t)sz);
    ASSERT(buf != NULL, "alloc");
    ASSERT(fread(buf, 1u, (size_t)sz, fp) == (size_t)sz, "read");
    fclose(fp);
    *out = buf;
    *out_len = (size_t)sz;
}

int main(void)
{
    kms_stub_reset();
    ASSERT(setenv("KMS_TEST_PIN", "test-pin", 1) == 0, "pin");
    ASSERT(kms_pool_init("KMS_TEST_PIN", 4u, 1000L) == KMS_ERR_POOL_OK, "pool");
    kms_stub_enable_real_sign(1);

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    ASSERT(kms_pool_acquire(&session) == KMS_ERR_POOL_OK, "acquire");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(session, KMS_KEY_ALG_RSA, "ca-key", &meta) == KMS_KEY_OK, "gen");
    kms_key_meta_free(&meta);

    unsigned char* csr = NULL;
    size_t csr_len = 0u;
    read_file_all(CSR_PATH, &csr, &csr_len);

    char dir[] = "/tmp/kms_issue_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char reg_path[256];
    (void)snprintf(reg_path, sizeof(reg_path), "%s/reg.jsonl", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(reg_path, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");

    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_ISSUE;
    req.digest_nid = NID_sha256;
    req.data = csr;
    req.data_len = csr_len;
    (void)snprintf(req.key_id, sizeof(req.key_id), "ca-key");
    req.key_algorithm = KMS_KEY_ALG_RSA;
    req.template_json = "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":100,\"validity_days\":30}";

    KmsSignResponse resp;
    memset(&resp, 0, sizeof(resp));
    int rc = kms_sign_request_handle(session, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "issue ok");
    ASSERT(resp.cert_der != NULL && resp.cert_der_len > 0u, "cert");

    /* registry has record */
    KmsCertRecord out;
    memset(&out, 0, sizeof(out));
    ASSERT(kms_cert_registry_query(reg, "64", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK ||
               kms_cert_registry_query(reg, "0064", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK ||
               kms_cert_registry_query(reg, "100", NULL, &out, err, sizeof(err)) == KMS_CERT_REG_OK,
           "query by serial hex - serial 100 decimal => 0x64");
    /* serial 100 decimal becomes hex 64 in our impl? BN_bn2hex gives hex of the ASN1 integer value. 100 decimal = 0x64. */
    kms_cert_record_free(&out);

    /* find by listing */
    KmsCertRecord items[10];
    memset(items, 0, sizeof(items));
    size_t count = 0, total = 0;
    ASSERT(kms_cert_registry_list(reg, 0, 10, items, 10, &count, &total, err, sizeof(err)) == KMS_CERT_REG_OK, "list");
    ASSERT(total == 1u, "one record");
    ASSERT(strcmp(items[0].key_id, "ca-key") == 0, "key_id");
    ASSERT(strcmp(items[0].status, "active") == 0, "active");
    kms_cert_record_free_array(items, count);

    kms_sign_response_free(&resp);

    /* duplicate serial should be rejected */
    memset(&resp, 0, sizeof(resp));
    rc = kms_sign_request_handle(session, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_INVALID, "dup serial -> INVALID");
    ASSERT(strstr(err, "cert_serial_duplicate") != NULL, "dup err text");
    ASSERT(resp.cert_der == NULL, "no cert on dup");
    kms_sign_response_free(&resp);

    /* registry write failure: chmod 0000 */
    ASSERT(chmod(reg_path, 0000) == 0, "chmod");
    KmsSignRequest req2 = req;
    req2.template_json = "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":101,\"validity_days\":30}";
    memset(&resp, 0, sizeof(resp));
    rc = kms_sign_request_handle(session, reg, &req2, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_REGISTRY_WRITE, "registry write fail -> -9");
    ASSERT(resp.cert_der == NULL, "no cert on registry write fail");
    ASSERT(strstr(err, "serial=") != NULL, "err has serial");
    ASSERT(strstr(err, "fp=") != NULL, "err has fp");
    ASSERT(strstr(err, "cn=") != NULL, "err has cn");
    kms_sign_response_free(&resp);
    chmod(reg_path, 0600);

    kms_cert_registry_close(reg);
    free(csr);
    (void)kms_pool_release(session);
    (void)kms_pool_cleanup_thread();
    (void)kms_pool_finalize();
    (void)unlink(reg_path);
    (void)rmdir(dir);
    printf("ALL PASS test_cert_issue_registry\n");
    return 0;
}
