/*
 * tests/unit/test_cert_acl.c — R4-02 证书 CN 访问控制单元测试
 *
 * 真实 C 断言：授权 CN + 授权操作 + 授权 key_id 放行；未授权 CN、越权操作、
 * 越权 key_id、字段异常四类拒绝；X509_get_subject_name 取 CN 路径正确。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_acl.h"

#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define TLS_DIR "tests/fixtures/tls"
#define CLIENT_OK_CRT TLS_DIR "/client.crt"
#define CLIENT_BAD_CRT TLS_DIR "/unauthorized.crt"

static X509* load_cert(const char* path)
{
    FILE* fp = fopen(path, "r");
    ASSERT(fp != NULL, "打开证书失败");
    X509* cert = PEM_read_X509(fp, NULL, NULL, NULL);
    (void)fclose(fp);
    ASSERT(cert != NULL, "PEM 读取证书失败");
    return cert;
}

/* 生成一张合成证书，指定 CN（无需私钥签名，仅供 ACL 取 CN）。 */
static X509* make_cert_cn(const char* cn)
{
    X509* cert = X509_new();
    ASSERT(cert != NULL, "X509_new");
    X509_NAME* name = X509_NAME_new();
    ASSERT(name != NULL, "X509_NAME_new");
    if (cn != NULL)
    {
        ASSERT(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char*)cn, (int)strlen(cn),
                                          -1, 0) == 1,
               "加 CN");
    }
    ASSERT(X509_set_subject_name(cert, name) == 1, "set subject");
    X509_NAME_free(name);
    return cert;
}

static void write_tmp_acl(const char* path, const char* content)
{
    FILE* fp = fopen(path, "w");
    ASSERT(fp != NULL, "写临时 ACL");
    ASSERT(fputs(content, fp) >= 0, "fputs");
    (void)fclose(fp);
}

static void test_load_and_authorize(void)
{
    const char* path = "build/test_acl_sample.conf";
    write_tmp_acl(path, "# comment line\n"
                        "\n"
                        "allow client-ok 1 k1,k2\n"
                        "allow client-ro 1 k1\n"
                        "allow client-issue 2 ca-key\n");
    KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
    size_t count = 0u;
    char err[256];
    int rc = kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err));
    ASSERT(rc == KMS_ACL_OK, "ACL 加载应成功");
    ASSERT(count == 3u, "应加载 3 条");

    X509* ok = make_cert_cn("client-ok");
    /* 授权 CN + 授权操作 + 授权 key_id 放行 */
    ASSERT(kms_acl_authorize(entries, count, ok, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_OK, "SIGN k1 应放行");
    ASSERT(kms_acl_authorize(entries, count, ok, KMS_SIGN_OP_SIGN, "k2") == KMS_ACL_OK, "SIGN k2 应放行");
    ASSERT(kms_acl_authorize(entries, count, ok, KMS_SIGN_OP_ISSUE, "k1") == KMS_ACL_ERR_DENIED,
           "client-ok 无 ISSUE 权");
    /* key_ids 授权边界 */
    X509* issue = make_cert_cn("client-issue");
    ASSERT(kms_acl_authorize(entries, count, issue, KMS_SIGN_OP_ISSUE, "ca-key") == KMS_ACL_OK, "ISSUE ca-key 放行");
    X509_free(issue);
    /* 越权 key_id */
    ASSERT(kms_acl_authorize(entries, count, ok, KMS_SIGN_OP_SIGN, "k3") == KMS_ACL_ERR_DENIED, "越权 key_id 拒绝");
    ASSERT(kms_acl_authorize(entries, count, ok, KMS_SIGN_OP_SIGN, "K1") == KMS_ACL_ERR_DENIED, "key_id 大小写敏感");
    /* 越权操作 */
    X509* ro = make_cert_cn("client-ro");
    ASSERT(kms_acl_authorize(entries, count, ro, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_OK, "client-ro SIGN 放行");
    ASSERT(kms_acl_authorize(entries, count, ro, KMS_SIGN_OP_ISSUE, "k1") == KMS_ACL_ERR_DENIED,
           "client-ro 越权 ISSUE");
    X509_free(ro);
    X509_free(ok);
    printf("PASS test_load_and_authorize\n");
}

static void test_unauthorized_cn(void)
{
    const char* path = "build/test_acl_sample2.conf";
    write_tmp_acl(path, "allow client-ok 1 k1\n");
    KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
    size_t count = 0u;
    char err[256];
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) == KMS_ACL_OK, "加载");

    /* 真实夹具：未授权证书 CN=client-bad */
    X509* bad = load_cert(CLIENT_BAD_CRT);
    ASSERT(kms_acl_authorize(entries, count, bad, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED,
           "unauthorized.crt CN=client-bad 应拒绝");
    X509_free(bad);

    /* 真实夹具：授权证书 CN=client-ok（X509_get_subject_name 取 CN 路径） */
    X509* okc = load_cert(CLIENT_OK_CRT);
    /* 夹具 CN=client-ok 但 ACL 只放行...本表只有 client-ok；key k1 */
    ASSERT(kms_acl_authorize(entries, count, okc, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_OK, "授权夹具证书应放行");
    X509_free(okc);
    printf("PASS test_unauthorized_cn\n");
}

static void test_field_anomaly_denied(void)
{
    KmsAclEntry entries[1];
    memset(entries, 0, sizeof(entries));
    snprintf(entries[0].subject_cn, sizeof(entries[0].subject_cn), "client-ok");
    entries[0].allowed_ops = 0x3u;
    snprintf(entries[0].key_ids[0], KMS_SIGN_REQ_MAX_KEY_ID, "k1");
    entries[0].key_id_count = 1u;

    X509* nocn = make_cert_cn(NULL); /* 无 CN */
    ASSERT(kms_acl_authorize(entries, 1u, nocn, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED, "无 CN 应拒绝");
    X509_free(nocn);

    X509* ok = make_cert_cn("client-ok");
    /* NULL 参数 */
    ASSERT(kms_acl_authorize(entries, 1u, ok, KMS_SIGN_OP_SIGN, NULL) == KMS_ACL_ERR_DENIED, "空 key_id 拒绝");
    ASSERT(kms_acl_authorize(entries, 1u, ok, KMS_SIGN_OP_SIGN, "") == KMS_ACL_ERR_DENIED, "空 key_id 拒绝");
    ASSERT(kms_acl_authorize(entries, 1u, NULL, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED, "空证书拒绝");
    ASSERT(kms_acl_authorize(NULL, 0u, ok, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED, "空表拒绝");
    ASSERT(kms_acl_authorize(entries, 0u, ok, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED, "空表拒绝");
    /* 非法 op */
    ASSERT(kms_acl_authorize(entries, 1u, ok, 0, "k1") == KMS_ACL_ERR_DENIED, "op=0 拒绝");
    ASSERT(kms_acl_authorize(entries, 1u, ok, 99, "k1") == KMS_ACL_ERR_DENIED, "op 非法拒绝");
    X509_free(ok);
    printf("PASS test_field_anomaly_denied\n");
}

static void test_load_invalid(void)
{
    KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
    size_t count = 0u;
    char err[256];
    /* 不存在文件 */
    ASSERT(kms_acl_load("/nonexistent/acl.conf", entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0,
           "不存在文件应失败");
    /* 非法行 */
    const char* path = "build/test_acl_bad.conf";
    write_tmp_acl(path, "allow\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "非法行应失败");
    /* 参数非法 */
    ASSERT(kms_acl_load(NULL, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "null file");
    ASSERT(kms_acl_load(path, NULL, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "null out");
    ASSERT(kms_acl_load(path, entries, 0u, &count, err, sizeof(err)) < 0, "cap 0");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, NULL, err, sizeof(err)) < 0, "null count");
    /* 非 allow 行 */
    write_tmp_acl(path, "deny x 3 k1\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "非 allow 行应失败");
    /* 空 key_ids */
    write_tmp_acl(path, "allow cn 3 \n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "空 key_ids 应失败");
    printf("PASS test_load_invalid\n");
}

static void test_load_edge(void)
{
    KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
    size_t count = 0u;
    char err[256];
    const char* path = "build/test_acl_edge.conf";
    /* ops=0 无权但加载合法；ops 超限；key_ids 空；多余字段；CN 过长 */
    write_tmp_acl(path, "allow cn 0 k1\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) == KMS_ACL_OK, "ops=0 加载");
    X509* c = make_cert_cn("cn");
    ASSERT(kms_acl_authorize(entries, count, c, KMS_SIGN_OP_SIGN, "k1") == KMS_ACL_ERR_DENIED, "ops=0 拒");
    X509_free(c);
    write_tmp_acl(path, "allow cn 99999999999 k1\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "ops 超限");
    write_tmp_acl(path, "allow cn 1 k1,,k2\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "key_id 空项");
    write_tmp_acl(path, "allow cn 1 k1 extra\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) < 0, "多余字段");
    /* 多 key_id */
    write_tmp_acl(path, "allow cn 3 a,b,c\n");
    ASSERT(kms_acl_load(path, entries, KMS_ACL_MAX_ENTRIES, &count, err, sizeof(err)) == KMS_ACL_OK, "多 key");
    X509* c2 = make_cert_cn("cn");
    ASSERT(kms_acl_authorize(entries, count, c2, KMS_SIGN_OP_ISSUE, "b") == KMS_ACL_OK, "key b");
    ASSERT(kms_acl_authorize(entries, count, c2, KMS_SIGN_OP_ISSUE, "z") == KMS_ACL_ERR_DENIED, "key z");
    X509_free(c2);
    printf("PASS test_load_edge\n");
}

int main(void)
{
    test_load_and_authorize();
    test_unauthorized_cn();
    test_field_anomaly_denied();
    test_load_invalid();
    test_load_edge();
    printf("ALL PASS test_cert_acl\n");
    return 0;
}
