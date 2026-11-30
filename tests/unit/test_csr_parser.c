/*
 * tests/unit/test_csr_parser.c — C3-01 PKCS#10 CSR 解析单元测试（真实 C 断言）
 *
 * 覆盖：PEM / DER 两条解析路径逐项断言 Subject / SAN / KeyUsage / BasicConstraints；
 * 空 / 截断 / 超大 / 非法字符四类畸形负例返回可控错误且不崩溃；
 * 文件解析缓冲用后 volatile 逐字节零化（仅测试用观测接口）。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "csr_parser.h"
#include "mem_guard.h"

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

#define FIXTURES "tests/fixtures/"
#define VALID_PEM FIXTURES "csr_valid.pem"
#define VALID_DER FIXTURES "csr_valid.der"

static const KmsCsrField* find_field(const KmsCsrView* view, KmsCsrFieldType type, size_t nth)
{
    size_t seen = 0u;
    for (size_t i = 0u; i < view->field_count; ++i)
    {
        if (view->fields[i].type == type)
        {
            if (seen == nth)
            {
                return &view->fields[i];
            }
            ++seen;
        }
    }
    return NULL;
}

static void assert_field_str(const KmsCsrView* view, KmsCsrFieldType type, size_t nth, const char* expected,
                             const char* msg)
{
    const KmsCsrField* field = find_field(view, type, nth);
    ASSERT(field != NULL, msg);
    ASSERT(field->len == strlen(expected), "字段长度与夹具不符");
    ASSERT(memcmp(field->value, expected, field->len) == 0, "字段内容与夹具不符");
}

static int read_fixture(const char* path, unsigned char* buf, size_t cap, size_t* len)
{
    FILE* fp = fopen(path, "rb");
    if (fp == NULL)
    {
        return -1;
    }
    size_t n = fread(buf, 1u, cap, fp);
    int bad = ferror(fp) != 0;
    fclose(fp);
    if (bad)
    {
        return -1;
    }
    *len = n;
    return 0;
}

static unsigned char* load_all(const char* path, size_t* len)
{
    FILE* fp = fopen(path, "rb");
    ASSERT(fp != NULL, "打开夹具失败");
    ASSERT(fseek(fp, 0L, SEEK_END) == 0, "定位夹具结束失败");
    long size = ftell(fp);
    ASSERT(size > 0L, "夹具大小非法");
    ASSERT(fseek(fp, 0L, SEEK_SET) == 0, "回退夹具失败");
    unsigned char* buf = (unsigned char*)malloc((size_t)size);
    ASSERT(buf != NULL, "分配夹具缓冲失败");
    ASSERT(fread(buf, 1u, (size_t)size, fp) == (size_t)size, "读取夹具失败");
    fclose(fp);
    *len = (size_t)size;
    return buf;
}

static void test_parse_pem_fields(void)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    size_t len = 0u;
    unsigned char* pem = load_all(VALID_PEM, &len);
    ASSERT(kms_csr_parse(pem, len, KMS_CSR_FORMAT_PEM, &view, err, sizeof(err)) == KMS_CSR_OK, "PEM CSR 解析应成功");
    ASSERT(err[0] == '\0', "成功路径错误信息应为空");
    ASSERT(view.field_count >= 9u, "应提取至少 9 项字段");
    ASSERT(view.signature_valid == 1, "CSR 自签名校验应通过");

    assert_field_str(&view, KMS_CSR_FIELD_SUBJECT_C, 0u, "CN", "Subject C 应为 CN");
    assert_field_str(&view, KMS_CSR_FIELD_SUBJECT_O, 0u, "Example Corp", "Subject O 应为 Example Corp");
    assert_field_str(&view, KMS_CSR_FIELD_SUBJECT_OU, 0u, "Engineering", "Subject OU 应为 Engineering");
    assert_field_str(&view, KMS_CSR_FIELD_SUBJECT_CN, 0u, "server.example.com", "Subject CN 应为 server.example.com");
    assert_field_str(&view, KMS_CSR_FIELD_SAN_DNS, 0u, "server.example.com", "SAN DNS[0] 应正确");
    assert_field_str(&view, KMS_CSR_FIELD_SAN_DNS, 1u, "www.example.com", "SAN DNS[1] 应正确");
    assert_field_str(&view, KMS_CSR_FIELD_SAN_EMAIL, 0u, "admin@example.com", "SAN email 应正确");
    assert_field_str(&view, KMS_CSR_FIELD_SAN_URI, 0u, "spiffe://example.com/svc", "SAN URI 应正确");

    const KmsCsrField* ip = find_field(&view, KMS_CSR_FIELD_SAN_IP, 0u);
    ASSERT(ip != NULL && ip->len == 4u, "SAN IP 应为 4 字节");
    const unsigned char expect_ip[4] = {127u, 0u, 0u, 1u};
    ASSERT(memcmp(ip->value, expect_ip, sizeof(expect_ip)) == 0, "SAN IP 应为 127.0.0.1");

    ASSERT(view.has_key_usage == 1, "应提取 KeyUsage 扩展");
    ASSERT((view.key_usage & KMS_KU_DIGITAL_SIGNATURE) != 0u, "KeyUsage 应含 digitalSignature");
    ASSERT((view.key_usage & KMS_KU_KEY_ENCIPHERMENT) != 0u, "KeyUsage 应含 keyEncipherment");
    ASSERT((view.key_usage & KMS_KU_KEY_CERT_SIGN) == 0u, "KeyUsage 不应含 keyCertSign");
    ASSERT(view.basic_ca == 0, "BasicConstraints CA 应为 FALSE");
    ASSERT(view.basic_pathlen == 0, "BasicConstraints pathLen 应为 0");
    free(pem);
    printf("PASS test_parse_pem_fields\n");
}

static void test_parse_der_fields(void)
{
    unsigned char der[4096] = {0};
    size_t len = 0u;
    ASSERT(read_fixture(VALID_DER, der, sizeof(der), &len) == 0, "读取 DER 夹具失败");
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    ASSERT(kms_csr_parse(der, len, KMS_CSR_FORMAT_DER, &view, err, sizeof(err)) == KMS_CSR_OK, "DER CSR 解析应成功");
    assert_field_str(&view, KMS_CSR_FIELD_SUBJECT_CN, 0u, "server.example.com", "DER Subject CN 应正确");
    assert_field_str(&view, KMS_CSR_FIELD_SAN_DNS, 1u, "www.example.com", "DER SAN DNS[1] 应正确");
    const KmsCsrField* ip = find_field(&view, KMS_CSR_FIELD_SAN_IP, 0u);
    ASSERT(ip != NULL && ip->len == 4u && memcmp(ip->value, "\177\0\0\1", 4u) == 0, "DER SAN IP 应正确");
    ASSERT((view.key_usage & (KMS_KU_DIGITAL_SIGNATURE | KMS_KU_KEY_ENCIPHERMENT)) ==
               (KMS_KU_DIGITAL_SIGNATURE | KMS_KU_KEY_ENCIPHERMENT),
           "DER KeyUsage 位应正确");
    ASSERT(view.basic_ca == 0 && view.basic_pathlen == 0, "DER BasicConstraints 应正确");
    ASSERT(view.signature_valid == 1, "DER 自签名校验应通过");
    printf("PASS test_parse_der_fields\n");
}

static void assert_rejected(const char* path, int format, int expect_code, const char* msg)
{
    unsigned char buf[KMS_CSR_MAX_INPUT + 64u];
    size_t len = 0u;
    ASSERT(read_fixture(path, buf, sizeof(buf), &len) == 0, "读取负例夹具失败");
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    int rc = kms_csr_parse(buf, len, format, &view, err, sizeof(err));
    ASSERT(rc == expect_code, msg);
    ASSERT(err[0] != '\0', "负例必须给出非空可读错误信息");
    printf("  reject %-40s rc=%d err=%s\n", path, rc, err);
}

static void test_malformed_inputs(void)
{
    assert_rejected(FIXTURES "csr_empty.pem", KMS_CSR_FORMAT_PEM, KMS_CSR_ERR_INVALID, "空 CSR 应可控拒绝");
    assert_rejected(FIXTURES "csr_truncated.der", KMS_CSR_FORMAT_DER, KMS_CSR_ERR_PARSE, "截断 DER 应可控拒绝");
    assert_rejected(FIXTURES "csr_oversized.pem", KMS_CSR_FORMAT_PEM, KMS_CSR_ERR_RANGE, "超大 CSR 应可控拒绝");
    assert_rejected(FIXTURES "csr_badchars.der", KMS_CSR_FORMAT_DER, KMS_CSR_ERR_INVALID,
                    "嵌入 NUL 的 Subject 应可控拒绝");

    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    unsigned char der[8] = {0x30u, 0x82u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
    ASSERT(kms_csr_parse(NULL, sizeof(der), KMS_CSR_FORMAT_DER, &view, err, sizeof(err)) == KMS_CSR_ERR_INVALID,
           "空缓冲应返回非法参数");
    ASSERT(kms_csr_parse(der, 0u, KMS_CSR_FORMAT_DER, &view, err, sizeof(err)) == KMS_CSR_ERR_INVALID,
           "零长度应返回非法参数");
    ASSERT(kms_csr_parse(der, sizeof(der), 99, &view, err, sizeof(err)) == KMS_CSR_ERR_INVALID,
           "未知格式应返回非法参数");
    ASSERT(kms_csr_parse(der, sizeof(der), KMS_CSR_FORMAT_DER, NULL, err, sizeof(err)) == KMS_CSR_ERR_INVALID,
           "空输出应返回非法参数");
    printf("PASS test_malformed_inputs\n");
}

static void test_file_parse_zeroization(void)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    ASSERT(kms_csr_parse_file(VALID_PEM, &view, err, sizeof(err)) == KMS_CSR_OK, "文件解析合法 CSR 应成功");
    ASSERT(find_field(&view, KMS_CSR_FIELD_SUBJECT_CN, 0u) != NULL, "文件解析应提取 CN");
    ASSERT(kms_csr_file_buffer_zeroized() == 1, "文件解析缓冲用后应逐字节零化");
    ASSERT(kms_csr_parse_file(FIXTURES "not-exist.pem", &view, err, sizeof(err)) == KMS_CSR_ERR_IO,
           "不可读文件应返回 IO 错误");
    ASSERT(err[0] != '\0', "IO 错误应可读");
    printf("PASS test_file_parse_zeroization\n");
}

static void test_extra_error_paths(void)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};

    size_t len = 0u;
    unsigned char* big = load_all(FIXTURES "csr_bigfields.pem", &len);
    ASSERT(kms_csr_parse(big, len, KMS_CSR_FORMAT_PEM, &view, err, sizeof(err)) == KMS_CSR_ERR_RANGE,
           "字段数超上限应可控拒绝");
    ASSERT(err[0] != '\0', "字段数超限应给出错误信息");
    free(big);

    memset(&view, 0, sizeof(view));
    ASSERT(kms_csr_parse_file(FIXTURES "csr_noext.pem", &view, err, sizeof(err)) == KMS_CSR_OK, "无扩展 CSR 应可解析");
    ASSERT(view.has_key_usage == 0 && view.basic_ca == -1 && view.basic_pathlen == -1, "无扩展时 KU/BC 应标记为未声明");

    memset(&view, 0, sizeof(view));
    unsigned char der[4096] = {0};
    ASSERT(read_fixture(FIXTURES "csr_badsig.der", der, sizeof(der), &len) == 0, "读取篡改签名夹具失败");
    ASSERT(kms_csr_parse(der, len, KMS_CSR_FORMAT_DER, &view, err, sizeof(err)) == KMS_CSR_ERR_VERIFY,
           "篡改签名的 CSR 应自签名校验失败");
    ASSERT(err[0] != '\0', "自签名校验失败应可读");

    kms_mem_inject_lock_failure(1);
    ASSERT(kms_csr_parse_file(VALID_PEM, &view, err, sizeof(err)) == KMS_CSR_ERR_NOMEM, "mlock 失败应返回可控错误");
    kms_mem_inject_lock_failure(0);
    printf("PASS test_extra_error_paths\n");
}

int main(void)
{
    test_parse_pem_fields();
    test_parse_der_fields();
    test_malformed_inputs();
    test_file_parse_zeroization();
    test_extra_error_paths();
    printf("test_csr_parser 全部通过（PEM/DER + 四类畸形 + 零化 + 错误路径）\n");
    return 0;
}
