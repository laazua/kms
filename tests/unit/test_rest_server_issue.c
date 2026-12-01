#define _POSIX_C_SOURCE 200809L
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "key_manager.h"
#include "pkcs11.h"
#include "rest_server.h"
#include "session_pool.h"
#include "tls_transport.h"
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define CA "tests/fixtures/tls/ca.crt"
#define SC "tests/fixtures/tls/server.crt"
#define SK "tests/fixtures/tls/server.key"
#define CC "tests/fixtures/tls/client.crt"
#define CKF "tests/fixtures/tls/client.key"
#include <stddef.h>
static KmsServerConfig cfg;
static void* srv(void* p)
{
    int fd = *(int*)p;
    char e[256];
    int rc = kms_rest_server_handle_conn(&cfg, fd, "127.0.0.1", e, sizeof e);
    (void)rc;
    (void)e;
    return NULL;
}
int main(void)
{
    /* header-only; body below */
    kms_stub_reset();
    setenv("KMS_TEST_PIN", "t", 1);
    kms_pool_init("KMS_TEST_PIN", 4, 1000);
    kms_stub_enable_real_sign(1);
    /* ACL */
    FILE* f = fopen("build/rs_acl", "w");
    fputs("allow client-ok 3 k\n", f);
    fclose(f);
    f = fopen("build/rs_ip", "w");
    fputs("allow 127.0.0.1\n", f);
    fclose(f);
    memset(&cfg, 0, sizeof cfg);
    cfg.ca_file = CA;
    cfg.server_cert = SC;
    cfg.server_key = SK;
    cfg.acl_file = "build/rs_acl";
    cfg.ip_acl_file = "build/rs_ip";
    cfg.listen_addr = "127.0.0.1";
    /* key k */
    CK_SESSION_HANDLE s;
    if (kms_pool_acquire(&s) == KMS_ERR_POOL_OK)
    {
        KmsKeyMeta m;
        memset(&m, 0, sizeof m);
        kms_key_generate(s, KMS_KEY_ALG_RSA, "k", &m);
        kms_key_meta_free(&m);
        kms_pool_release(s);
    }
    /* CSR */
    f = fopen("tests/fixtures/csr_valid.der", "rb");
    fseek(f, 0, SEEK_END);
    long csz = ftell(f);
    rewind(f);
    unsigned char* csr = malloc(csz);
    if (fread(csr, 1, csz, f) != (size_t)csz)
        return 1;
    fclose(f);
    size_t bc = ((size_t)csz * 4) / 3 + 16;
    char* b64 = malloc(bc);
    int bn = EVP_EncodeBlock((unsigned char*)b64, csr, csz);
    free(csr);
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    int cfd = sv[0];
    pthread_t th;
    pthread_create(&th, NULL, srv, &cfd);
    SSL_CTX* cctx = NULL;
    SSL* cssl = NULL;
    char e[256];
    kms_tls_client_ctx(CA, CC, CKF, "localhost", &cctx, e, sizeof e);
    kms_tls_connect(cctx, sv[1], &cssl, e, sizeof e);
    char* wire = malloc(bc + 256);
    int wn = snprintf(wire, bc + 256, "{\"op\":2,\"data_b64\":\"%s\",\"key_id\":\"k\"}", b64);
    free(b64);
    unsigned char hdr[4] = {0, (unsigned char)((wn >> 16) & 0xFF), (unsigned char)((wn >> 8) & 0xFF),
                            (unsigned char)(wn & 0xFF)};
    hdr[0] = (unsigned char)((wn >> 24) & 0xFF);
    (void)0;
    SSL_write(cssl, hdr, 4);
    SSL_write(cssl, wire, wn);
    free(wire);
    pthread_join(th, NULL);
    SSL_free(cssl);
    SSL_CTX_free(cctx);
    close(sv[0]);
    close(sv[1]);
    kms_pool_cleanup_thread();
    kms_pool_finalize();
    return 0;
}
