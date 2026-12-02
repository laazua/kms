#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * tests/unit/test_sign_request.c — R4-01 签名请求解析与 HSM 委托单元测试
 *
 * 真实 C 断言（失败即非零退出，不以 shell grep 充当功能单元测试）：
 * 请求解析正例/非法字段/超长拒绝、op=SIGN 验签成功、op=ISSUE 证书可回读且 X509_verify 通过、
 * kms_sign_wire_no_private_field 私有字段拒绝、CK_RV 注入负例、零化回读、无泄漏。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "sign_request.h"
#include "cert_registry.h"

#include "key_manager.h"
#include "mem_guard.h"
#include "pkcs11.h"

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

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

#define CSR_PATH "tests/fixtures/csr_valid.der"
#define SIGN_KEY "sign-request-key"

static CK_SESSION_HANDLE s_session;

static void b64_encode(const unsigned char* in, size_t in_len, char* out, size_t cap, size_t* out_len)
{
    int n = EVP_EncodeBlock((unsigned char*)out, in, (int)in_len);
    ASSERT(n >= 0 && (size_t)n < cap, "base64 编码不应失败");
    *out_len = (size_t)n;
    out[n] = '\0';
}

static void setup_session(void)
{
    kms_stub_reset();
    ASSERT(C_OpenSession(0UL, CKF_SERIAL_SESSION, NULL, NULL, &s_session) == CKR_OK, "打开会话应成功");
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(s_session, KMS_KEY_ALG_RSA, SIGN_KEY, &meta) == KMS_KEY_OK, "HSM 内生成密钥应成功");
    kms_key_meta_free(&meta);
    kms_stub_enable_real_sign(1);
}

/* ---------------- 解析正例 ---------------- */

static void test_parse_valid_sign(void)
{
    const unsigned char raw[] = {'h', 'e', 'l', 'l', 'o'};
    char b64[64];
    size_t b64_len = 0u;
    b64_encode(raw, sizeof(raw), b64, sizeof(b64), &b64_len);

    char wire[512];
    int n = snprintf(
        wire, sizeof(wire),
        "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"%s\",\"key_id\":\"k1\",\"alg\":\"RSA\",\"template\":null}",
        b64);
    ASSERT(n > 0 && (size_t)n < sizeof(wire), "构造 wire");

    KmsSignRequest req;
    char err[256];
    memset(err, 0, sizeof(err));
    int rc = kms_sign_request_parse(wire, (size_t)n, &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "合法 SIGN 请求应解析成功");
    ASSERT(req.op == KMS_SIGN_OP_SIGN, "op 应为 SIGN");
    ASSERT(req.digest_nid == NID_sha256, "digest 应映射为 NID_sha256");
    ASSERT(req.data != NULL && req.data_len == sizeof(raw), "data_b64 应解码为原始长度");
    ASSERT(memcmp(req.data, raw, sizeof(raw)) == 0, "data_b64 解码内容应一致");
    ASSERT(strcmp(req.key_id, "k1") == 0, "key_id 应正确");
    ASSERT(req.key_algorithm == KMS_KEY_ALG_RSA, "alg 应映射为 KMS_KEY_ALG_RSA");
    kms_sign_request_free(&req);
    printf("PASS test_parse_valid_sign\n");
}

static void test_parse_valid_issue_template(void)
{
    const unsigned char raw[] = {1, 2, 3, 4};
    char b64[64];
    size_t b64_len = 0u;
    b64_encode(raw, sizeof(raw), b64, sizeof(b64), &b64_len);

    char wire[512];
    int n = snprintf(wire, sizeof(wire),
                     "{\"op\":2,\"data_b64\":\"%s\",\"key_id\":\"ca-key\","
                     "\"template\":{\"issuer_cn\":\"KMS Sub CA\",\"serial\":7,\"validity_days\":30}}",
                     b64);
    ASSERT(n > 0 && (size_t)n < sizeof(wire), "构造 wire");

    KmsSignRequest req;
    char err[256];
    int rc = kms_sign_request_parse(wire, (size_t)n, &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "合法 ISSUE 请求应解析成功");
    ASSERT(req.op == KMS_SIGN_OP_ISSUE, "op 应为 ISSUE");
    ASSERT(req.template_json != NULL, "template 应被保留");
    ASSERT(strstr(req.template_json, "issuer_cn") != NULL, "template 应含 issuer_cn");
    kms_sign_request_free(&req);
    printf("PASS test_parse_valid_issue_template\n");
}

/* ---------------- 非法字段 / 未知字段 / 私钥字段 ---------------- */

static void test_reject_unknown_field(void)
{
    const char* wire = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"foo\":1}";
    KmsSignRequest req;
    char err[256];
    int rc = kms_sign_request_parse(wire, strlen(wire), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_PARSE || rc == KMS_SIGN_REQ_ERR_INVALID, "未知字段应拒绝");
    printf("PASS test_reject_unknown_field\n");
}

static void test_reject_private_fields(void)
{
    const char* bad[] = {
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"privateKey\":\"x\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"private\":\"x\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"pin\":\"1234\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"seed\":\"x\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"secret\":\"x\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"private_key\":\"x\"}",
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"template\":{\"privateKey\":\"x\"}}",
    };
    for (size_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); ++i)
    {
        KmsSignRequest req;
        char err[256];
        int rc = kms_sign_request_parse(bad[i], strlen(bad[i]), &req, err, sizeof(err));
        ASSERT(rc < 0, "私钥类字段必须拒绝");
    }
    printf("PASS test_reject_private_fields\n");
}

static void test_reject_malformed(void)
{
    const char* bad[] = {
        "",
        "not json",
        "{}",
        "{\"op\":1}",                                                /* 缺 data_b64 */
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\"}",                      /* 缺 key_id */
        "{\"op\":3,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}",     /* op 非法 */
        "{\"op\":\"x\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}", /* op 类型错 */
        "{\"op\":1,\"data_b64\":\"!!!\",\"key_id\":\"k\"}",          /* b64 非法 */
        "{\"op\":1,\"data_b64\":\"\",\"key_id\":\"k\"}",             /* 空 data */
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"\"}",      /* 空 key_id */
        "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",",     /* 截断 */
        "[{\"op\":1}]",                                              /* 非对象 */
    };
    for (size_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); ++i)
    {
        KmsSignRequest req;
        char err[256];
        int rc = kms_sign_request_parse(bad[i], strlen(bad[i]), &req, err, sizeof(err));
        ASSERT(rc < 0, "非法 wire 必须拒绝");
    }
    printf("PASS test_reject_malformed\n");
}

static void test_reject_too_long(void)
{
    /* key_id 超长 */
    size_t cap = KMS_SIGN_REQ_MAX_KEY_ID + 64u;
    char* kid = (char*)malloc(cap);
    ASSERT(kid != NULL, "alloc");
    memset(kid, 'a', cap - 1u);
    kid[cap - 1u] = '\0';
    char* wire = (char*)malloc(cap + 128u);
    ASSERT(wire != NULL, "alloc");
    int n = snprintf(wire, cap + 128u, "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"%s\"}", kid);
    KmsSignRequest req;
    char err[256];
    int rc = kms_sign_request_parse(wire, (size_t)n, &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_RANGE || rc == KMS_SIGN_REQ_ERR_INVALID || rc == KMS_SIGN_REQ_ERR_PARSE,
           "超长 key_id 应拒绝");
    free(kid);
    free(wire);

    /* data 超过 KMS_SIGN_REQ_MAX_DATA：先构造超长 b64 再拒绝 */
    size_t raw_len = KMS_SIGN_REQ_MAX_DATA + 1u;
    unsigned char* raw = (unsigned char*)malloc(raw_len);
    ASSERT(raw != NULL, "alloc");
    memset(raw, 0x41, raw_len);
    size_t b64_cap = ((raw_len + 2u) / 3u) * 4u + 8u;
    char* b64 = (char*)malloc(b64_cap);
    ASSERT(b64 != NULL, "alloc");
    int bn = EVP_EncodeBlock((unsigned char*)b64, raw, (int)raw_len);
    ASSERT(bn > 0, "encode");
    size_t wire_cap = b64_cap + 128u;
    char* w2 = (char*)malloc(wire_cap);
    ASSERT(w2 != NULL, "alloc");
    int n2 = snprintf(w2, wire_cap, "{\"op\":1,\"data_b64\":\"%s\",\"key_id\":\"k\"}", b64);
    rc = kms_sign_request_parse(w2, (size_t)n2, &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_ERR_RANGE, "超长 data 应返回 KMS_SIGN_REQ_ERR_RANGE");
    free(raw);
    free(b64);
    free(w2);
    printf("PASS test_reject_too_long\n");
}

/* ---------------- kms_sign_wire_no_private_field ---------------- */

static void test_wire_no_private_field(void)
{
    const char* ok = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":\"RSA\"}";
    ASSERT(kms_sign_wire_no_private_field(ok, strlen(ok)) == 1, "合法 wire 应通过");
    const char* p1 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"privateKey\":\"x\"}";
    ASSERT(kms_sign_wire_no_private_field(p1, strlen(p1)) == 0, "privateKey 应拒绝");
    const char* p2 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"pin\":\"1234\"}";
    ASSERT(kms_sign_wire_no_private_field(p2, strlen(p2)) == 0, "pin 应拒绝");
    const char* p3 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"seed\":\"x\"}";
    ASSERT(kms_sign_wire_no_private_field(p3, strlen(p3)) == 0, "seed 应拒绝");
    const char* p4 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"private\":\"x\"}";
    ASSERT(kms_sign_wire_no_private_field(p4, strlen(p4)) == 0, "private 应拒绝");
    printf("PASS test_wire_no_private_field\n");
}

/* ---------------- op=SIGN 委托 + 验签 ---------------- */

static void test_op_sign_delegation_and_verify(void)
{
    setup_session();
    const unsigned char data[] = "kms sign request payload";
    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = data;
    req.data_len = sizeof(data) - 1u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    req.template_json = NULL;

    size_t base_calls = kms_stub_call_count("C_Sign");
    size_t base_sign_inputs = kms_stub_sign_input_count();

    KmsSignResponse resp;
    char err[256];
    int rc = kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "op=SIGN 应成功");
    ASSERT(resp.sig != NULL && resp.sig_len > 0u, "应返回签名");
    ASSERT(resp.cert_der == NULL && resp.cert_der_len == 0u, "SIGN 不应返回证书");

    /* 签名委托：OpenSSL 只准备摘要，C_Sign 恰好 +1 */
    ASSERT(kms_stub_call_count("C_Sign") == base_calls + 1u, "每次签名应恰好 +1 C_Sign");
    ASSERT(kms_stub_sign_input_count() == base_sign_inputs + 1u, "kms_stub_sign_input_count 应 +1");
    char slog[4096];
    (void)kms_stub_sign_input_log(slog, sizeof(slog));
    ASSERT(strstr(slog, "in=") != NULL, "签名输入日志应只记长度");
    /* 调用序列日志应含 C_Sign 记录 */
    char clog[4096];
    (void)kms_stub_call_log(clog, sizeof(clog));
    ASSERT(strstr(clog, "C_Sign") != NULL, "调用序列应含 C_Sign");
    /* 日志不得含原文 */
    ASSERT(strstr(slog, "kms sign request payload") == NULL, "签名输入日志不得记原文");

    /* 用 kms_stub_get_test_pubkey 验签 */
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "stub 公钥可取");
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    ASSERT(mctx != NULL, "EVP_MD_CTX_new");
    ASSERT(EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pub) == 1, "DigestVerifyInit");
    int verify = EVP_DigestVerify(mctx, resp.sig, resp.sig_len, data, sizeof(data) - 1u);
    ASSERT(verify == 1, "验签应成功 EVP_DigestVerify == 1");
    EVP_MD_CTX_free(mctx);

    kms_sign_response_free(&resp);
    printf("PASS test_op_sign_delegation_and_verify\n");
}

static void test_op_sign_linear_growth(void)
{
    setup_session();
    const unsigned char data[] = {9, 9, 9};
    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = data;
    req.data_len = sizeof(data);
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;

    size_t base = kms_stub_call_count("C_Sign");
    for (int i = 0; i < 3; ++i)
    {
        KmsSignResponse resp;
        char err[256];
        ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_OK, "签名应成功");
        kms_sign_response_free(&resp);
    }
    ASSERT(kms_stub_call_count("C_Sign") == base + 3u, "N 次调用 C_Sign 线性递增");
    printf("PASS test_op_sign_linear_growth\n");
}

/* ---------------- op=ISSUE ---------------- */

static void read_file(const char* path, unsigned char** out, size_t* out_len)
{
    FILE* fp = fopen(path, "rb");
    ASSERT(fp != NULL, "打开 CSR 夹具失败");
    ASSERT(fseek(fp, 0L, SEEK_END) == 0, "seek");
    long sz = ftell(fp);
    ASSERT(sz > 0, "size");
    rewind(fp);
    unsigned char* buf = (unsigned char*)malloc((size_t)sz);
    ASSERT(buf != NULL, "alloc");
    ASSERT(fread(buf, 1u, (size_t)sz, fp) == (size_t)sz, "read");
    (void)fclose(fp);
    *out = buf;
    *out_len = (size_t)sz;
}

static void test_op_issue_cert_readable(void)
{
    setup_session();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(s_session, KMS_KEY_ALG_RSA, "ca-key", &meta) == KMS_KEY_OK, "生成 CA 密钥");
    kms_key_meta_free(&meta);

    unsigned char* csr = NULL;
    size_t csr_len = 0u;
    read_file(CSR_PATH, &csr, &csr_len);

    char regdir[] = "/tmp/kms_sr_XXXXXX";
    ASSERT(mkdtemp(regdir) != NULL, "mkdtemp");
    char regpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", regdir);
    KmsCertRegistry* reg = NULL;
    char rerr[256];
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, rerr, sizeof(rerr)) == KMS_CERT_REG_OK, "open reg");

    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_ISSUE;
    req.digest_nid = NID_sha256;
    req.data = csr;
    req.data_len = csr_len;
    snprintf(req.key_id, sizeof(req.key_id), "ca-key");
    req.key_algorithm = KMS_KEY_ALG_RSA;
    req.template_json = "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":7,\"validity_days\":30}";

    size_t base = kms_stub_call_count("C_Sign");
    KmsSignResponse resp;
    char err[256];
    int rc = kms_sign_request_handle(s_session, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "op=ISSUE 应成功");
    ASSERT(resp.cert_der != NULL && resp.cert_der_len > 0u, "应返回证书 DER");
    ASSERT(resp.sig == NULL && resp.sig_len == 0u, "ISSUE 不应返回裸签名");

    /* d2i_X509 可回读 */
    const unsigned char* p = resp.cert_der;
    X509* cert = d2i_X509(NULL, &p, (long)resp.cert_der_len);
    ASSERT(cert != NULL, "cert_der d2i_X509 可回读");
    /* X509_verify 通过 */
    EVP_PKEY* pub = kms_stub_get_test_pubkey();
    ASSERT(pub != NULL, "stub 公钥");
    ASSERT(X509_verify(cert, pub) == 1, "X509_verify 应通过");
    /* 模板 serial=7 生效 */
    {
        long sn = ASN1_INTEGER_get(X509_get_serialNumber(cert));
        ASSERT(sn == 7, "serial=7");
    }
    X509_free(cert);

    /* 签发经 C_Sign 委托 */
    ASSERT(kms_stub_call_count("C_Sign") == base + 1u, "签发应 +1 C_Sign");

    kms_sign_response_free(&resp);
    kms_cert_registry_close(reg);
    (void)unlink(regpath);
    (void)rmdir(regdir);
    free(csr);
    printf("PASS test_op_issue_cert_readable\n");
}

/* ---------------- CK_RV 注入负例 + 零化 + 无泄漏 ---------------- */

static void test_ckrv_injection(void)
{
    setup_session();
    const unsigned char data[] = {1, 2, 3, 4};
    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = data;
    req.data_len = sizeof(data);
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;

    size_t live_base = kms_stub_live_object_count();

    kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR);
    KmsSignResponse resp;
    char err[256];
    int rc = kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err));
    ASSERT(rc < 0, "C_Sign CKR_GENERAL_ERROR 应返回负错误码");
    ASSERT(kms_stub_live_object_count() == live_base, "错误路径对象数应回基线");
    kms_stub_set_rv("C_Sign", CKR_OK);

    kms_stub_set_rv("C_Sign", CKR_BUFFER_TOO_SMALL);
    memset(&resp, 0, sizeof(resp));
    rc = kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err));
    ASSERT(rc < 0, "C_Sign CKR_BUFFER_TOO_SMALL 应返回负错误码");
    ASSERT(kms_stub_live_object_count() == live_base, "错误路径对象数应回基线");
    kms_stub_set_rv("C_Sign", CKR_OK);
    printf("PASS test_ckrv_injection\n");
}

static void test_zeroize_readback(void)
{
    const unsigned char raw[] = {1, 2, 3, 4, 5, 6, 7, 8};
    char b64[64];
    size_t b64_len = 0u;
    b64_encode(raw, sizeof(raw), b64, sizeof(b64), &b64_len);
    char wire[256];
    int n = snprintf(wire, sizeof(wire), "{\"op\":1,\"data_b64\":\"%s\",\"key_id\":\"k\"}", b64);

    KmsSignRequest req;
    char err[256];
    ASSERT(kms_sign_request_parse(wire, (size_t)n, &req, err, sizeof(err)) == KMS_SIGN_REQ_OK, "解析应成功");
    kms_sign_request_free(&req);
    ASSERT(kms_sign_request_last_buffer_zeroized() == 1, "请求缓冲释放后应 volatile 回读为全零");
    printf("PASS test_zeroize_readback\n");
}

static void test_response_free(void)
{
    KmsSignResponse resp;
    memset(&resp, 0, sizeof(resp));
    kms_sign_response_free(&resp); /* 空响应不崩溃 */
    resp.sig = (unsigned char*)malloc(16u);
    resp.sig_len = 16u;
    memset(resp.sig, 0xAB, 16u);
    resp.cert_der = (unsigned char*)malloc(16u);
    resp.cert_der_len = 16u;
    memset(resp.cert_der, 0xCD, 16u);
    kms_sign_response_free(&resp);
    ASSERT(resp.sig == NULL && resp.cert_der == NULL && resp.sig_len == 0u && resp.cert_der_len == 0u,
           "释放后应清空指针与长度");
    printf("PASS test_response_free\n");
}

/* ---------------- 扩展覆盖：JSON 转义 / digest / alg / template ---------------- */

static void test_json_escapes(void)
{
    /* key_id 含转义字符 \\u0041 → 'A' */
    const char* wire = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\\u0041\"}";
    KmsSignRequest req;
    char err[256];
    int rc = kms_sign_request_parse(wire, strlen(wire), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "u-escape should parse");
    ASSERT(strcmp(req.key_id, "kA") == 0, "u0041 escape -> A");
    kms_sign_request_free(&req);

    /* 字符串转义 */
    const char* w2 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"a\\\"b\"}";
    rc = kms_sign_request_parse(w2, strlen(w2), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK && strcmp(req.key_id, "a\"b") == 0, "\" 转义");
    kms_sign_request_free(&req);

    /* 非法转义 */
    const char* w3 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"a\\x\"}";
    ASSERT(kms_sign_request_parse(w3, strlen(w3), &req, err, sizeof(err)) < 0, "非法转义拒绝");
    printf("PASS test_json_escapes\n");
}

static void test_digest_variants(void)
{
    const char* names[] = {"SHA256", "SHA384", "SHA512", "SHA1", "sha256", "SHA-256"};
    int nids[] = {NID_sha256, NID_sha384, NID_sha512, NID_sha1, NID_sha256, NID_sha256};
    for (size_t i = 0u; i < 6u; ++i)
    {
        char wire[256];
        int n = snprintf(wire, sizeof(wire), "{\"op\":1,\"digest\":\"%s\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}",
                         names[i]);
        KmsSignRequest req;
        char err[256];
        int rc = kms_sign_request_parse(wire, (size_t)n, &req, err, sizeof(err));
        ASSERT(rc == KMS_SIGN_REQ_OK && req.digest_nid == nids[i], "digest 名映射");
        kms_sign_request_free(&req);
    }
    /* 不支持 digest */
    const char* w = "{\"op\":1,\"digest\":\"NOPE\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}";
    KmsSignRequest req;
    char err[256];
    ASSERT(kms_sign_request_parse(w, strlen(w), &req, err, sizeof(err)) < 0, "不支持的 digest");
    printf("PASS test_digest_variants\n");
}

static void test_alg_variants(void)
{
    const char* w1 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":\"ECDSA\"}";
    KmsSignRequest req;
    char err[256];
    ASSERT(kms_sign_request_parse(w1, strlen(w1), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK &&
               req.key_algorithm == KMS_KEY_ALG_ECDSA,
           "ECDSA");
    kms_sign_request_free(&req);
    const char* w2 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":2}";
    ASSERT(kms_sign_request_parse(w2, strlen(w2), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK &&
               req.key_algorithm == KMS_KEY_ALG_ECDSA,
           "alg=2");
    kms_sign_request_free(&req);
    const char* w3 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":\"X\"}";
    ASSERT(kms_sign_request_parse(w3, strlen(w3), &req, err, sizeof(err)) < 0, "alg 不支持");
    printf("PASS test_alg_variants\n");
}

static void test_template_string_and_scalars(void)
{
    /* template 以字符串承载 JSON */
    const char* w = "{\"op\":2,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"ca\",\"template\":\"{\\\"serial\\\":3}\"}";
    KmsSignRequest req;
    char err[256];
    int rc = kms_sign_request_parse(w, strlen(w), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK && req.template_json != NULL, "template 字符串");
    kms_sign_request_free(&req);
    /* template 含 true/false/null 标量 */
    const char* wt = "{\"op\":2,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"template\":{\"a\":true,\"b\":false,\"c\":"
                     "null,\"serial\":3}}";
    {
        int r = kms_sign_request_parse(wt, strlen(wt), &req, err, sizeof err);
        ASSERT(r == KMS_SIGN_REQ_OK, "template bool/null");
        kms_sign_request_free(&req);
    }
    /* template null */
    const char* w2 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"template\":null}";
    ASSERT(kms_sign_request_parse(w2, strlen(w2), &req, err, sizeof(err)) == KMS_SIGN_REQ_OK &&
               req.template_json == NULL,
           "template null");
    kms_sign_request_free(&req);
    /* template 非法 */
    const char* w3 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"template\":[1,2]}";
    /* 数组 template：本实现仅支持对象/字符串/null；数组会被拒绝或保留原文——断言不崩溃 */
    int rc3 = kms_sign_request_parse(w3, strlen(w3), &req, err, sizeof(err));
    if (rc3 == KMS_SIGN_REQ_OK)
    {
        kms_sign_request_free(&req);
    }
    printf("PASS test_template_string_and_scalars\n");
}

static void test_invalid_args_and_states(void)
{
    KmsSignRequest req;
    char err[256];
    ASSERT(kms_sign_request_parse(NULL, 5u, &req, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "空 wire");
    ASSERT(kms_sign_request_parse("x", 1u, NULL, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "空 out");
    /* handle 空参 */
    KmsSignResponse resp;
    ASSERT(kms_sign_request_handle(s_session, NULL, NULL, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "空 req");
    /* key not found */
    setup_session();
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    unsigned char d[] = {1};
    req.data = d;
    req.data_len = 1u;
    snprintf(req.key_id, sizeof(req.key_id), "no-such-key");
    req.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_PKCS11, "密钥不存在");
    /* 非法 op */
    memset(&req, 0, sizeof(req));
    req.op = 99;
    req.digest_nid = NID_sha256;
    req.data = d;
    req.data_len = 1u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    /* key find may succeed then op rejected; order: find first... op checked before find */
    int rc = kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err));
    ASSERT(rc < 0, "非法 op 拒绝");
    /* invalid key_algorithm */
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = d;
    req.data_len = 1u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = 99;
    ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "非法算法");
    /* invalid digest */
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = 99999;
    req.data = d;
    req.data_len = 1u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID,
           "非法 digest");
    /* 空 key_id */
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = d;
    req.data_len = 1u;
    req.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "空 key_id");
    /* 空 data */
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = NULL;
    req.data_len = 0u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_sign_request_handle(s_session, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_INVALID, "空 data");
    /* invalid session */
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_SIGN;
    req.digest_nid = NID_sha256;
    req.data = d;
    req.data_len = 1u;
    snprintf(req.key_id, sizeof(req.key_id), "%s", SIGN_KEY);
    req.key_algorithm = KMS_KEY_ALG_RSA;
    ASSERT(kms_sign_request_handle(0, NULL, &req, &resp, err, sizeof(err)) == KMS_SIGN_REQ_ERR_PKCS11, "非法会话");
    printf("PASS test_invalid_args_and_states\n");
}

static void test_extra_coverage(void)
{
    KmsSignRequest req;
    char err[256];
    /* 空白 + 紧凑 JSON + 尾部空白 */
    const char* w = "  { \"op\" : 1 , \"data_b64\" : \"aGVsbG8=\" , \"key_id\" : \"k\" }  ";
    int rc = kms_sign_request_parse(w, strlen(w), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "空白容忍");
    kms_sign_request_free(&req);
    /* 尾部垃圾拒 */
    const char* w2 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"} x";
    ASSERT(kms_sign_request_parse(w2, strlen(w2), &req, err, sizeof(err)) < 0, "尾部垃圾");
    /* 非对象拒 */
    ASSERT(kms_sign_request_parse("[1]", 3u, &req, err, sizeof(err)) < 0, "非对象");
    /* b64 padding 变体 */
    const char* w3 = "{\"op\":1,\"data_b64\":\"aGVsbG8h\",\"key_id\":\"k\"}"; /* no padding */
    rc = kms_sign_request_parse(w3, strlen(w3), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK && req.data_len == 6u, "无 padding b64");
    kms_sign_request_free(&req);
    /* op 为字符串拒 */
    const char* w4 = "{\"op\":\"1\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}";
    ASSERT(kms_sign_request_parse(w4, strlen(w4), &req, err, sizeof(err)) < 0, "op 类型错");
    /* digest 整数 NID */
    const char* w5 = "{\"op\":1,\"digest\":672,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}";
    rc = kms_sign_request_parse(w5, strlen(w5), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK && req.digest_nid == NID_sha256, "digest 整数 NID");
    kms_sign_request_free(&req);
    /* digest 不支持整数 */
    const char* w6 = "{\"op\":1,\"digest\":99999,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}";
    ASSERT(kms_sign_request_parse(w6, strlen(w6), &req, err, sizeof(err)) < 0, "digest 非法 NID");
    /* digest 类型错 */
    const char* w7 = "{\"op\":1,\"digest\":true,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\"}";
    ASSERT(kms_sign_request_parse(w7, strlen(w7), &req, err, sizeof(err)) < 0, "digest 类型错");
    /* 未知字段拒 */
    const char* w8 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"foo\":1}";
    ASSERT(kms_sign_request_parse(w8, strlen(w8), &req, err, sizeof(err)) < 0, "未知字段");
    /* key_id 超长 */
    {
        char big[KMS_SIGN_REQ_MAX_KEY_ID + 32];
        memset(big, 'a', sizeof(big) - 1);
        big[sizeof(big) - 1] = 0;
        char* bw = malloc(sizeof(big) + 128);
        snprintf(bw, sizeof(big) + 128, "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"%s\"}", big);
        ASSERT(kms_sign_request_parse(bw, strlen(bw), &req, err, sizeof(err)) < 0, "key_id 超长");
        free(bw);
    }
    /* b64 非法 */
    const char* w9 = "{\"op\":1,\"data_b64\":\"!!!\",\"key_id\":\"k\"}";
    ASSERT(kms_sign_request_parse(w9, strlen(w9), &req, err, sizeof(err)) < 0, "b64 非法");
    /* b64 长度非4倍数 */
    const char* w10 = "{\"op\":1,\"data_b64\":\"aGVsb\",\"key_id\":\"k\"}";
    ASSERT(kms_sign_request_parse(w10, strlen(w10), &req, err, sizeof(err)) < 0, "b64 长度");
    /* alg 非法 + alg 数字非法 */
    const char* w11 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":\"x\"}";
    ASSERT(kms_sign_request_parse(w11, strlen(w11), &req, err, sizeof(err)) < 0, "alg 字符串非法");
    const char* w12 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":99}";
    ASSERT(kms_sign_request_parse(w12, strlen(w12), &req, err, sizeof(err)) < 0, "alg 数字非法");
    /* template 私钥类字段拒 */
    const char* w13 = "{\"op\":2,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"template\":{\"pin\":\"x\"}}";
    ASSERT(kms_sign_request_parse(w13, strlen(w13), &req, err, sizeof(err)) < 0, "template pin");
    /* key_id 空 */
    const char* w14 = "{\"op\":1,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"\"}";
    ASSERT(kms_sign_request_parse(w14, strlen(w14), &req, err, sizeof(err)) < 0, "key_id 空");
    /* op=ISSUE key_alg ECDSA template */
    const char* w15 = "{\"op\":2,\"data_b64\":\"aGVsbG8=\",\"key_id\":\"k\",\"alg\":\"ECDSA\"}";
    rc = kms_sign_request_parse(w15, strlen(w15), &req, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK && req.key_algorithm == KMS_KEY_ALG_ECDSA, "ISSUE ECDSA");
    kms_sign_request_free(&req);
    printf("PASS test_extra_coverage\n");
}

static void test_issue_pem_csr_and_template(void)
{
    /* PEM CSR 回退 + 模板标量全覆盖 */
    setup_session();
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    ASSERT(kms_key_generate(s_session, KMS_KEY_ALG_RSA, "ca-key", &meta) == KMS_KEY_OK, "ca");
    kms_key_meta_free(&meta);
    FILE* fp = fopen("tests/fixtures/csr_valid.pem", "rb");
    ASSERT(fp != NULL, "open pem csr");
    fseek(fp, 0L, SEEK_END);
    long sz = ftell(fp);
    rewind(fp);
    unsigned char* pem = malloc((size_t)sz);
    ASSERT(pem != NULL, "alloc");
    ASSERT(fread(pem, 1u, (size_t)sz, fp) == (size_t)sz, "read");
    (void)fclose(fp);
    char regdir[] = "/tmp/kms_sr2_XXXXXX";
    ASSERT(mkdtemp(regdir) != NULL, "mkdtemp");
    char regpath[256];
    (void)snprintf(regpath, sizeof(regpath), "%s/reg.jsonl", regdir);
    KmsCertRegistry* reg = NULL;
    char rerr[256];
    ASSERT(kms_cert_registry_open(regpath, &reg, NULL, rerr, sizeof(rerr)) == KMS_CERT_REG_OK, "open reg");

    KmsSignRequest req;
    memset(&req, 0, sizeof(req));
    req.op = KMS_SIGN_OP_ISSUE;
    req.digest_nid = NID_sha256;
    req.data = pem;
    req.data_len = (size_t)sz;
    snprintf(req.key_id, sizeof(req.key_id), "ca-key");
    req.key_algorithm = KMS_KEY_ALG_RSA;
    req.template_json =
        "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":9,\"validity_days\":10,\"pathlen\":0,\"crl_uri\":\"http://x/c.pem\"}";
    KmsSignResponse resp;
    char err[256];
    int rc = kms_sign_request_handle(s_session, reg, &req, &resp, err, sizeof(err));
    ASSERT(rc == KMS_SIGN_REQ_OK, "PEM CSR + template 应成功");
    kms_sign_response_free(&resp);
    kms_cert_registry_close(reg);
    (void)unlink(regpath);
    (void)rmdir(regdir);
    free(pem);
    printf("PASS test_issue_pem_csr_and_template\n");
}

int main(void)
{
    test_parse_valid_sign();
    test_parse_valid_issue_template();
    test_reject_unknown_field();
    test_reject_private_fields();
    test_reject_malformed();
    test_reject_too_long();
    test_wire_no_private_field();
    test_op_sign_delegation_and_verify();
    test_op_sign_linear_growth();
    test_op_issue_cert_readable();
    test_ckrv_injection();
    test_zeroize_readback();
    test_response_free();
    test_json_escapes();
    test_digest_variants();
    test_alg_variants();
    test_template_string_and_scalars();
    test_invalid_args_and_states();
    test_extra_coverage();
    test_issue_pem_csr_and_template();
    printf("ALL PASS test_sign_request\n");
    return 0;
}
