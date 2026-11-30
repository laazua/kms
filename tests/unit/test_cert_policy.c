/*
 * tests/unit/test_cert_policy.c — C3-02 证书策略校验单元测试（真实 C 断言）
 *
 * 覆盖：加载 tests/fixtures/cert-policy.conf → 合法 CSR 通过；
 * Subject / SAN / KeyUsage / BasicConstraints.CA / pathLen 五类违规均被拒且错误信息可读；
 * 策略文件 IO / 格式 / 参数负例；N=1000 解析+校验性能计时。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_policy.h"
#include "csr_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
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

#define FIXTURES "tests/fixtures/"
#define POLICY_PATH FIXTURES "cert-policy.conf"
#define VALID_PEM FIXTURES "csr_valid.pem"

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

static void assert_violation(const KmsCertPolicy* policy, const char* path, const char* token, const char* msg)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    ASSERT(kms_csr_parse_file(path, &view, err, sizeof(err)) == KMS_CSR_OK, "违规夹具本身应可解析");
    int rc = kms_policy_validate(policy, &view, err, sizeof(err));
    ASSERT(rc == KMS_POLICY_ERR_VIOLATION, msg);
    ASSERT(err[0] != '\0', "违规必须给出非空错误信息");
    ASSERT(strstr(err, token) != NULL, "错误信息应指明违规字段/原因");
    printf("  reject %-40s err=%s\n", path, err);
}

static void test_load_and_accept(void)
{
    KmsCertPolicy policy;
    memset(&policy, 0, sizeof(policy));
    char err[256] = {0};
    ASSERT(kms_policy_load(POLICY_PATH, &policy, err, sizeof(err)) == KMS_POLICY_OK, "加载策略文件应成功");
    ASSERT(policy.count >= 10u, "策略条目数应完整");

    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    ASSERT(kms_csr_parse_file(VALID_PEM, &view, err, sizeof(err)) == KMS_CSR_OK, "合法 CSR 应解析成功");
    err[0] = '\0';
    ASSERT(kms_policy_validate(&policy, &view, err, sizeof(err)) == KMS_POLICY_OK, "合法 CSR 应通过策略校验");
    ASSERT(err[0] == '\0', "通过时错误信息应为空");
    printf("PASS test_load_and_accept\n");
}

static void test_all_violations(void)
{
    KmsCertPolicy policy;
    memset(&policy, 0, sizeof(policy));
    char err[256] = {0};
    ASSERT(kms_policy_load(POLICY_PATH, &policy, err, sizeof(err)) == KMS_POLICY_OK, "加载策略文件应成功");
    assert_violation(&policy, FIXTURES "csr_violation_subject.pem", "Subject.CN", "Subject 不在允许列表应被拒");
    assert_violation(&policy, FIXTURES "csr_violation_san.pem", "SubjectAltName.DNS", "SAN 后缀不允许应被拒");
    assert_violation(&policy, FIXTURES "csr_violation_ku.pem", "KeyUsage", "KeyUsage 缺必需位或含禁止位应被拒");
    assert_violation(&policy, FIXTURES "csr_violation_ca.pem", "BasicConstraints.CA", "CA:TRUE 策略禁止应被拒");
    assert_violation(&policy, FIXTURES "csr_violation_pathlen.pem", "BasicConstraints.pathLen", "pathLen 超限应被拒");
    printf("PASS test_all_violations\n");
}

static void test_policy_error_paths(void)
{
    KmsCertPolicy policy;
    memset(&policy, 0, sizeof(policy));
    char err[256] = {0};
    ASSERT(kms_policy_load(FIXTURES "not-exist.conf", &policy, err, sizeof(err)) == KMS_POLICY_ERR_IO,
           "不可读策略文件应返回 IO 错误");
    ASSERT(err[0] != '\0', "策略 IO 错误应可读");
    ASSERT(kms_policy_load(NULL, &policy, err, sizeof(err)) == KMS_POLICY_ERR_INVALID, "空路径应返回非法参数");
    ASSERT(kms_policy_load(POLICY_PATH, NULL, err, sizeof(err)) == KMS_POLICY_ERR_INVALID, "空输出应返回非法参数");

    char bad_path[] = "/tmp/kms-policy-bad-XXXXXX";
    int fd = mkstemp(bad_path);
    ASSERT(fd >= 0, "创建格式错误策略文件");
    const char* bad = "this-is-not-key-value\n";
    ASSERT(write(fd, bad, strlen(bad)) == (ssize_t)strlen(bad), "写入格式错误策略");
    ASSERT(close(fd) == 0, "关闭格式错误策略文件");
    ASSERT(kms_policy_load(bad_path, &policy, err, sizeof(err)) == KMS_POLICY_ERR_FORMAT,
           "格式错误策略文件应返回可控错误");
    ASSERT(unlink(bad_path) == 0, "清理格式错误策略文件");

    ASSERT(kms_policy_validate(NULL, NULL, err, sizeof(err)) == KMS_POLICY_ERR_INVALID, "空策略应返回非法参数");
    printf("PASS test_policy_error_paths\n");
}

static void test_performance(void)
{
    KmsCertPolicy policy;
    memset(&policy, 0, sizeof(policy));
    char err[256] = {0};
    ASSERT(kms_policy_load(POLICY_PATH, &policy, err, sizeof(err)) == KMS_POLICY_OK, "加载策略应成功");
    size_t ok_len = 0u;
    size_t bad_len = 0u;
    unsigned char* ok = load_all(VALID_PEM, &ok_len);
    unsigned char* bad = load_all(FIXTURES "csr_violation_ku.pem", &bad_len);

    const int iterations = 1000;
    struct timespec start;
    struct timespec end;
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "单调时钟开始计时");
    for (int i = 0; i < iterations; ++i)
    {
        const unsigned char* buf = (i % 2 == 0) ? ok : bad;
        size_t len = (i % 2 == 0) ? ok_len : bad_len;
        KmsCsrView view;
        memset(&view, 0, sizeof(view));
        ASSERT(kms_csr_parse(buf, len, KMS_CSR_FORMAT_PEM, &view, err, sizeof(err)) == KMS_CSR_OK, "循环中解析应成功");
        (void)kms_policy_validate(&policy, &view, err, sizeof(err));
    }
    ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "单调时钟结束计时");
    double elapsed = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1000000000.0;
    double avg_ms = elapsed * 1000.0 / (double)iterations;
    printf("perf N=%d 解析+校验平均 %.6f ms/次（本地 OpenSSL 内存路径，基线 < 1 ms）\n", iterations, avg_ms);
    ASSERT(avg_ms < 1.0, "平均耗时应低于 1 ms/次（性能基线）");
    free(ok);
    free(bad);
    printf("PASS test_performance\n");
}

int main(void)
{
    test_load_and_accept();
    test_all_violations();
    test_policy_error_paths();
    test_performance();
    printf("test_cert_policy 全部通过（合法/五类违规/性能）\n");
    return 0;
}
