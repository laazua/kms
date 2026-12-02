#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cert_acl.h"
#include "cert_registry.h"
#include "server_config.h"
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
    /* old parse behavior for op1-4 */
    KmsSignRequest req;
    char err[256];
    memset(&req, 0, sizeof(req));
    const char* wl = "{\"op\":4,\"limit\":10,\"offset\":0}";
    ASSERT(kms_sign_request_parse(wl, strlen(wl), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "parse list ok");
    kms_sign_request_free(&req);

    /* ACL old mask=3 allows SIGN+ISSUE */
    KmsAclEntry e;
    memset(&e, 0, sizeof(e));
    (void)snprintf(e.subject_cn, sizeof(e.subject_cn), "client-ok");
    e.allowed_ops = 3u; /* SIGN|ISSUE */
    e.key_id_count = 1;
    (void)snprintf(e.key_ids[0], sizeof(e.key_ids[0]), "k1");
    /* can't fully test authorize without X509; just ensure struct/const compat compiles and mask logic holds */
    ASSERT((e.allowed_ops & (1u << (KMS_SIGN_OP_SIGN - 1))) != 0u, "mask sign");
    ASSERT((e.allowed_ops & (1u << (KMS_SIGN_OP_ISSUE - 1))) != 0u, "mask issue");

    /* config defaults still present */
    KmsServerSettings s;
    memset(&s, 0, sizeof(s));
    (void)snprintf(s.pkcs11_lib, sizeof(s.pkcs11_lib), "x");
    (void)snprintf(s.pkcs11_token_label, sizeof(s.pkcs11_token_label), "t");
    (void)snprintf(s.key_label, sizeof(s.key_label), "k");
    (void)snprintf(s.cert_policy_file, sizeof(s.cert_policy_file), "p");
    (void)snprintf(s.tls_ca_file, sizeof(s.tls_ca_file), "ca");
    (void)snprintf(s.tls_cert_file, sizeof(s.tls_cert_file), "crt");
    (void)snprintf(s.tls_key_file, sizeof(s.tls_key_file), "key");
    (void)snprintf(s.listen_addr, sizeof(s.listen_addr), "127.0.0.1");
    (void)snprintf(s.network_zone, sizeof(s.network_zone), "z");
    (void)snprintf(s.acl_file, sizeof(s.acl_file), "a");
    (void)snprintf(s.ip_acl_file, sizeof(s.ip_acl_file), "i");
    s.tls_min_version = 771;
    s.port = 8443;
    s.pin_source = 1; /* env */
    (void)snprintf(s.pin_env_name, sizeof(s.pin_env_name), "KMS_PIN");
    (void)snprintf(s.cert_registry_path, sizeof(s.cert_registry_path), "data/cert-registry.jsonl");
    (void)snprintf(s.crl_output_path, sizeof(s.crl_output_path), "data/kms.crl.der");
    s.crl_validity_seconds = 86400;
    s.cert_list_default_limit = 50;
    s.cert_list_max_limit = 100;
    ASSERT(kms_server_config_validate(&s, err, sizeof(err)) == KMS_CFG_OK, "validate ok");

    printf("ALL PASS test_registry_crl_regression\n");
    return 0;
}
