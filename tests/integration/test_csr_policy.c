/*
 * tests/integration/test_csr_policy.c — S3.1 策略加载 → CSR 解析 → 校验跨模块集成测试（真实 C 断言）
 *
 * 覆盖：加载唯一策略夹具 → PEM 合法 CSR 解析并校验通过 → 五类违规 CSR 解析并被拒且错误信息可读
 * → DER 合法 CSR 走同一策略 → 全部 OpenSSL 对象内部释放、文件解析缓冲逐字节零化。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cert_policy.h"
#include "csr_parser.h"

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

static void check_valid(const KmsCertPolicy* policy, const char* path, int format, const char* msg)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    ASSERT(format == KMS_CSR_FORMAT_PEM || format == KMS_CSR_FORMAT_DER, "格式参数应合法");
    int rc = kms_csr_parse_file(path, &view, err, sizeof(err));
    ASSERT(rc == KMS_CSR_OK, msg);
    ASSERT(kms_csr_file_buffer_zeroized() == 1, "集成中文件解析缓冲用后必须零化");
    err[0] = '\0';
    ASSERT(kms_policy_validate(policy, &view, err, sizeof(err)) == KMS_POLICY_OK, "合法 CSR 应通过集成校验");
    ASSERT(err[0] == '\0', "通过时错误信息应为空");
}

static void check_violation(const KmsCertPolicy* policy, const char* path, const char* token, const char* msg)
{
    KmsCsrView view;
    memset(&view, 0, sizeof(view));
    char err[256] = {0};
    ASSERT(kms_csr_parse_file(path, &view, err, sizeof(err)) == KMS_CSR_OK, "违规 CSR 应可解析");
    ASSERT(kms_csr_file_buffer_zeroized() == 1, "违规 CSR 文件解析缓冲也应零化");
    int rc = kms_policy_validate(policy, &view, err, sizeof(err));
    ASSERT(rc == KMS_POLICY_ERR_VIOLATION, msg);
    ASSERT(err[0] != '\0' && strstr(err, token) != NULL, "集成违规错误信息应可读且含字段");
}

int main(void)
{
    KmsCertPolicy policy;
    memset(&policy, 0, sizeof(policy));
    char err[256] = {0};
    ASSERT(kms_policy_load(FIXTURES "cert-policy.conf", &policy, err, sizeof(err)) == KMS_POLICY_OK,
           "集成前置：策略文件加载应成功");

    check_valid(&policy, FIXTURES "csr_valid.pem", KMS_CSR_FORMAT_PEM, "PEM 合法 CSR 解析应成功");
    check_violation(&policy, FIXTURES "csr_violation_subject.pem", "Subject.CN", "Subject 违规应被拒");
    check_violation(&policy, FIXTURES "csr_violation_san.pem", "SubjectAltName.DNS", "SAN 违规应被拒");
    check_violation(&policy, FIXTURES "csr_violation_ku.pem", "KeyUsage", "KeyUsage 违规应被拒");
    check_violation(&policy, FIXTURES "csr_violation_ca.pem", "BasicConstraints.CA", "CA 违规应被拒");
    check_violation(&policy, FIXTURES "csr_violation_pathlen.pem", "BasicConstraints.pathLen", "pathLen 违规应被拒");
    check_valid(&policy, FIXTURES "csr_valid.der", KMS_CSR_FORMAT_DER, "同一策略下 DER 合法 CSR 应通过");

    printf("test_csr_policy 集成测试全部通过（策略→解析→合法/违规校验→零化）\n");
    return 0;
}
