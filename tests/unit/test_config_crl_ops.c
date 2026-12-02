#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "audit_log.h"
#include "cert_registry.h"
#include "crl_publish.h"
#include "ops_endpoints.h"
#include "server_config.h"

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

static void test_ops_crl_state(void)
{
    char dir[] = "/tmp/kms_ops_XXXXXX";
    ASSERT(mkdtemp(dir) != NULL, "mkdtemp");
    char regpath[256], crlpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", dir);
    (void)snprintf(crlpath, sizeof(crlpath), "%s/crl.der", dir);
    char err[256];
    KmsCertRegistry* reg = NULL;
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, err, sizeof(err)) == KMS_CERT_REG_OK, "open reg");
    kms_cert_registry_close(reg);

    KmsOpsRegistryStatus st;
    ASSERT(kms_ops_registry_status(regpath, crlpath, &st) == KMS_OPS_OK, "ops status");
    ASSERT(st.crl_number == 0 && st.crl_publish_pending == 0 && st.crl_stale == 0, "defaults");
    ASSERT(st.crl_output_exists == 0, "no crl");

    ASSERT(kms_crl_state_mark_stale(regpath, err, sizeof(err)) == KMS_CRL_PUB_OK, "mark stale");
    ASSERT(kms_ops_registry_status(regpath, crlpath, &st) == KMS_OPS_OK, "ops status2");
    ASSERT(st.crl_stale == 1, "stale visible");

    /* create fake crl file >=12MiB for warning */
    FILE* fp = fopen(crlpath, "wb");
    ASSERT(fp != NULL, "create crl");
    unsigned char buf[4096];
    memset(buf, 0, sizeof(buf));
    for (size_t i = 0; i < (12u * 1024u * 1024u / sizeof(buf)); ++i)
    {
        fwrite(buf, 1, sizeof(buf), fp);
    }
    fclose(fp);
    ASSERT(kms_ops_registry_status(regpath, crlpath, &st) == KMS_OPS_OK, "ops status3");
    ASSERT(st.crl_output_exists == 1, "exists");
    ASSERT(st.crl_warning == 1, "warning at >=12MiB");

    (void)unlink(crlpath);
    char sp[300];
    (void)snprintf(sp, sizeof(sp), "%s.state.json", regpath);
    (void)unlink(sp);
    (void)unlink(regpath);
    (void)rmdir(dir);
    printf("PASS test_ops_crl_state\n");
}

static void test_audit_crl_fields(void)
{
    const char* path = "target/test_audit_crl.log";
    (void)system("mkdir -p target");
    KmsAuditLog log;
    ASSERT(kms_audit_log_open(&log, path) == KMS_AUDIT_OK, "open");
    KmsAuditEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.event_code = KMS_AUDIT_EVT_CRL_PUBLISH;
    ev.op = 6;
    ev.result_code = 0;
    ev.crl_number = 7ul;
    (void)snprintf(ev.event, sizeof(ev.event), "CRL_PUBLISH");
    (void)snprintf(ev.crl_stage, sizeof(ev.crl_stage), "finalized");
    (void)snprintf(ev.who, sizeof(ev.who), "client-ok");
    ASSERT(kms_audit_log_write(&log, &ev) == KMS_AUDIT_OK, "write");
    char out[4096];
    size_t out_len = 0;
    ASSERT(kms_audit_log_read(&log, out, sizeof(out), &out_len) == KMS_AUDIT_OK, "read");
    out[out_len] = '\0';
    ASSERT(strstr(out, "event=CRL_PUBLISH") != NULL, "event");
    ASSERT(strstr(out, "crl_number=7") != NULL, "crl_number");
    ASSERT(strstr(out, "crl_stage=finalized") != NULL, "crl_stage");
    ASSERT(strstr(out, "who=client-ok") != NULL, "who");
    kms_audit_log_close(&log);
    (void)unlink(path);
    printf("PASS test_audit_crl_fields\n");
}

int main(void)
{
    test_ops_crl_state();
    test_audit_crl_fields();
    printf("ALL PASS test_config_crl_ops\n");
    return 0;
}
