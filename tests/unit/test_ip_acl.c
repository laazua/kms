/*
 * tests/unit/test_ip_acl.c — R4-03 IPv4/CIDR 白名单单元测试
 *
 * 真实 C 断言：127.0.0.1 与白名单网段命中允许；192.0.2.10 等非白名单源拒绝；
 * 非法格式/空表拒绝；CIDR 边界正确；配置样例可被 kms_ip_acl_load 加载。
 */
#include "ip_acl.h"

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

static void write_tmp(const char* path, const char* content)
{
    FILE* fp = fopen(path, "w");
    ASSERT(fp != NULL, "写临时文件");
    ASSERT(fputs(content, fp) >= 0, "fputs");
    (void)fclose(fp);
}

static void test_basic(void)
{
    const char* path = "build/test_ip_acl.conf";
    write_tmp(path, "# comment\n"
                    "\n"
                    "allow 127.0.0.1\n"
                    "allow 10.0.0.0/8\n"
                    "allow 192.168.1.0/24\n"
                    "allow 172.16.5.4\n");
    KmsIpAcl acl;
    memset(&acl, 0, sizeof(acl));
    char err[256];
    int rc = kms_ip_acl_load(path, &acl, err, sizeof(err));
    ASSERT(rc == KMS_IP_ACL_OK, "IP ACL 加载应成功");
    ASSERT(acl.count == 4u, "应加载 4 条");

    ASSERT(kms_ip_acl_check(&acl, "127.0.0.1") == KMS_IP_ACL_OK, "127.0.0.1 应允许");
    ASSERT(kms_ip_acl_check(&acl, "10.1.2.3") == KMS_IP_ACL_OK, "10/8 网段应允许");
    ASSERT(kms_ip_acl_check(&acl, "10.255.255.255") == KMS_IP_ACL_OK, "10/8 边界应允许");
    ASSERT(kms_ip_acl_check(&acl, "11.0.0.1") == KMS_IP_ACL_ERR_DENIED, "10/8 之外应拒绝");
    ASSERT(kms_ip_acl_check(&acl, "192.168.1.0") == KMS_IP_ACL_OK, "子网起点应允许");
    ASSERT(kms_ip_acl_check(&acl, "192.168.1.255") == KMS_IP_ACL_OK, "子网终点应允许");
    ASSERT(kms_ip_acl_check(&acl, "192.168.2.1") == KMS_IP_ACL_ERR_DENIED, "子网外应拒绝");
    ASSERT(kms_ip_acl_check(&acl, "172.16.5.4") == KMS_IP_ACL_OK, "精确 IP 应允许");
    ASSERT(kms_ip_acl_check(&acl, "172.16.5.5") == KMS_IP_ACL_ERR_DENIED, "非精确 IP 应拒绝");
    /* 非白名单源拒绝 */
    ASSERT(kms_ip_acl_check(&acl, "192.0.2.10") == KMS_IP_ACL_ERR_DENIED, "192.0.2.10 应拒绝");
    printf("PASS test_basic\n");
}

static void test_cidr_boundary(void)
{
    const char* path = "build/test_ip_acl_cidr.conf";
    write_tmp(path, "allow 192.168.1.0/24\nallow 0.0.0.0/0\nallow 203.0.113.7/32\n");
    KmsIpAcl acl;
    memset(&acl, 0, sizeof(acl));
    char err[256];
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_OK, "加载");
    ASSERT(kms_ip_acl_check(&acl, "192.168.1.1") == KMS_IP_ACL_OK, "/24");
    ASSERT(kms_ip_acl_check(&acl, "192.168.0.255") == KMS_IP_ACL_OK, "/0 any");
    ASSERT(kms_ip_acl_check(&acl, "8.8.8.8") == KMS_IP_ACL_OK, "/0 any");
    ASSERT(kms_ip_acl_check(&acl, "203.0.113.7") == KMS_IP_ACL_OK, "/32 exact");

    /* /32 只匹配精确 */
    KmsIpAcl one;
    memset(&one, 0, sizeof(one));
    snprintf(one.rules[0], KMS_IP_STR_MAX, "203.0.113.7/32");
    one.count = 1u;
    ASSERT(kms_ip_acl_check(&one, "203.0.113.7") == KMS_IP_ACL_OK, "/32 精确");
    ASSERT(kms_ip_acl_check(&one, "203.0.113.8") == KMS_IP_ACL_ERR_DENIED, "/32 不匹配邻位");

    /* /0 匹配所有合法 IPv4 */
    KmsIpAcl any;
    memset(&any, 0, sizeof(any));
    snprintf(any.rules[0], KMS_IP_STR_MAX, "0.0.0.0/0");
    any.count = 1u;
    ASSERT(kms_ip_acl_check(&any, "1.2.3.4") == KMS_IP_ACL_OK, "/0 匹配");
    ASSERT(kms_ip_acl_check(&any, "255.255.255.255") == KMS_IP_ACL_OK, "/0 匹配边界");
    printf("PASS test_cidr_boundary\n");
}

static void test_invalid(void)
{
    KmsIpAcl acl;
    memset(&acl, 0, sizeof(acl));
    char err[256];
    /* 非法文件 */
    ASSERT(kms_ip_acl_load("/nonexistent/ip.conf", &acl, err, sizeof(err)) < 0, "不存在文件应失败");
    /* 非法行 */
    const char* path = "build/test_ip_acl_bad.conf";
    write_tmp(path, "allow 999.1.1.1\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "非法 IPv4 应失败");
    write_tmp(path, "allow 10.0.0.0/33\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "CIDR>32 应失败");
    write_tmp(path, "allow 10.0.0.0/-1\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "CIDR<0 应失败");
    write_tmp(path, "deny 10.0.0.0\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "非 allow 应失败");
    write_tmp(path, "allow 1.2.3\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "非点分应失败");
    write_tmp(path, "allow\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "缺参应失败");
    write_tmp(path, "allow 1.2.3.4/24 extra\n");
    ASSERT(kms_ip_acl_load(path, &acl, err, sizeof(err)) == KMS_IP_ACL_ERR_INVALID, "多余字段应失败");

    /* CIDR 边界严格 */
    write_tmp(path, "allow 10.0.0.0/31\n");
    {
        KmsIpAcl a2;
        memset(&a2, 0, sizeof a2);
        char e[256];
        ASSERT(kms_ip_acl_load(path, &a2, e, sizeof e) == KMS_IP_ACL_OK, "/31");
        ASSERT(kms_ip_acl_check(&a2, "10.0.0.0") == KMS_IP_ACL_OK, "/31 .0");
        ASSERT(kms_ip_acl_check(&a2, "10.0.0.1") == KMS_IP_ACL_OK, "/31 .1");
        ASSERT(kms_ip_acl_check(&a2, "10.0.0.2") == KMS_IP_ACL_ERR_DENIED, "/31 .2");
    }
    write_tmp(path, "allow 10.0.0.1/32\n");
    {
        KmsIpAcl a3;
        memset(&a3, 0, sizeof a3);
        char e[256];
        ASSERT(kms_ip_acl_load(path, &a3, e, sizeof e) == KMS_IP_ACL_OK, "/32");
        ASSERT(kms_ip_acl_check(&a3, "10.0.0.1") == KMS_IP_ACL_OK, "/32 exact");
        ASSERT(kms_ip_acl_check(&a3, "10.0.0.0") == KMS_IP_ACL_ERR_DENIED, "/32 no");
    }
    /* check 非法输入 */
    KmsIpAcl good;
    memset(&good, 0, sizeof(good));
    snprintf(good.rules[0], KMS_IP_STR_MAX, "127.0.0.1");
    good.count = 1u;
    ASSERT(kms_ip_acl_check(&good, "999.999.999.999") == KMS_IP_ACL_ERR_DENIED, "非法源 IP 拒绝");
    ASSERT(kms_ip_acl_check(&good, "1.2.3") == KMS_IP_ACL_ERR_DENIED, "非法源 IP 拒绝");
    ASSERT(kms_ip_acl_check(&good, "::1") == KMS_IP_ACL_ERR_DENIED, "IPv6 源拒绝");
    ASSERT(kms_ip_acl_check(&good, NULL) == KMS_IP_ACL_ERR_DENIED, "空源拒绝");
    ASSERT(kms_ip_acl_check(NULL, "127.0.0.1") == KMS_IP_ACL_ERR_DENIED, "空表拒绝");

    /* 空表 */
    KmsIpAcl empty;
    memset(&empty, 0, sizeof(empty));
    ASSERT(kms_ip_acl_check(&empty, "127.0.0.1") == KMS_IP_ACL_ERR_DENIED, "空表拒绝");
    printf("PASS test_invalid\n");
}

static void test_load_sample_config(void)
{
    /* 验收项 8：配置样例中的白名单规则可被 kms_ip_acl_load 正确加载 */
    KmsIpAcl acl;
    memset(&acl, 0, sizeof(acl));
    char err[256];
    int rc = kms_ip_acl_load("config/ip_acl.example", &acl, err, sizeof(err));
    ASSERT(rc == KMS_IP_ACL_OK, "config/ip_acl.example 应可加载");
    ASSERT(acl.count >= 1u, "样例应含至少一条白名单");
    ASSERT(kms_ip_acl_check(&acl, "127.0.0.1") == KMS_IP_ACL_OK, "样例含 127.0.0.1");
    printf("PASS test_load_sample_config\n");
}

int main(void)
{
    test_basic();
    test_cidr_boundary();
    test_invalid();
    test_load_sample_config();
    printf("ALL PASS test_ip_acl\n");
    return 0;
}
