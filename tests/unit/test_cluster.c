/*
 * tests/unit/test_cluster.c — R4-04 多实例与故障转移状态机单元测试
 * 纯内存；断言 KmsCluster/KmsClusterInstance 仅含 host/port/healthy，无私钥/PIN 字段。
 */
#include "cluster.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, (msg));                                             \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

int main(void)
{
    /* init/add 边界 */
    KmsCluster c;
    CHECK(kms_cluster_init(NULL) == KMS_CLUSTER_ERR_INVALID, "init NULL 拒");
    CHECK(kms_cluster_init(&c) == KMS_CLUSTER_OK, "init");
    CHECK(c.count == 0u, "初始 count=0");
    CHECK(c.next == 0u, "初始 next=0");

    CHECK(kms_cluster_add(NULL, "127.0.0.1", 8443) == KMS_CLUSTER_ERR_INVALID, "add NULL cluster");
    CHECK(kms_cluster_add(&c, NULL, 8443) == KMS_CLUSTER_ERR_INVALID, "add NULL host");
    CHECK(kms_cluster_add(&c, "", 8443) == KMS_CLUSTER_ERR_INVALID, "add 空 host");
    CHECK(kms_cluster_add(&c, "127.0.0.1", 0) == KMS_CLUSTER_ERR_INVALID, "add port=0");
    CHECK(kms_cluster_add(&c, "127.0.0.1", -1) == KMS_CLUSTER_ERR_INVALID, "add 负 port");
    {
        char longhost[KMS_CLUSTER_ADDR_MAX + 8u];
        memset(longhost, 'a', sizeof(longhost) - 1u);
        longhost[sizeof(longhost) - 1u] = '\0';
        CHECK(kms_cluster_add(&c, longhost, 8443) == KMS_CLUSTER_ERR_INVALID, "add 超长 host 拒");
    }

    CHECK(kms_cluster_add(&c, "127.0.0.1", 8443) == KMS_CLUSTER_OK, "add A");
    CHECK(kms_cluster_add(&c, "127.0.0.1", 8444) == KMS_CLUSTER_OK, "add B");
    CHECK(c.count == 2u, "count=2");
    CHECK(c.instances[0].healthy == 1, "A healthy");
    CHECK(c.instances[0].port == 8443 && c.instances[1].port == 8444, "port 读回");

    /* 结构体仅含 host/port/healthy：大小不含任何密钥材料；无私钥/PIN 字段 */
    CHECK(sizeof(KmsClusterInstance) <= KMS_CLUSTER_ADDR_MAX + 2u * sizeof(int) + 8u, "KmsClusterInstance 无额外字段");
    CHECK(sizeof(KmsClusterInstance) >= KMS_CLUSTER_ADDR_MAX + 2u * sizeof(int), "KmsClusterInstance 布局");
    CHECK(KMS_CLUSTER_ADDR_MAX == 128u, "ADDR_MAX 契约");
    CHECK(KMS_CLUSTER_MAX_INSTANCES == 16u, "MAX_INSTANCES 契约");
    CHECK(KMS_CLUSTER_OK == 0 && KMS_CLUSTER_ERR_INVALID == -1 && KMS_CLUSTER_ERR_UNAVAILABLE == -2 &&
              KMS_CLUSTER_ERR_NOMEM == -3,
          "CLUSTER_* 错误码契约");

    /* round-robin 游标 */
    KmsClusterInstance out;
    memset(&out, 0, sizeof(out));
    CHECK(kms_cluster_select(NULL, &out) == KMS_CLUSTER_ERR_INVALID, "select NULL cluster");
    CHECK(kms_cluster_select(&c, NULL) == KMS_CLUSTER_ERR_INVALID, "select NULL out");
    CHECK(kms_cluster_select(&c, &out) == KMS_CLUSTER_OK, "select 1");
    CHECK(out.port == 8443, "rr 先 A");
    CHECK(kms_cluster_select(&c, &out) == KMS_CLUSTER_OK, "select 2");
    CHECK(out.port == 8444, "rr 后 B");
    CHECK(kms_cluster_select(&c, &out) == KMS_CLUSTER_OK, "select 3");
    CHECK(out.port == 8443, "rr 回 A");

    /* mark_down 注入失败后 select 返回另一健康实例 */
    CHECK(kms_cluster_mark_down(&c, 0) == KMS_CLUSTER_OK, "mark_down A");
    CHECK(c.instances[0].healthy == 0, "A down");
    CHECK(kms_cluster_healthy_count(&c) == 1u, "healthy_count=1");
    CHECK(kms_cluster_select(&c, &out) == KMS_CLUSTER_OK, "select after down");
    CHECK(out.port == 8444, "选另一健康 B");
    CHECK(kms_cluster_mark_up(&c, 0) == KMS_CLUSTER_OK, "mark_up A");
    CHECK(kms_cluster_healthy_count(&c) == 2u, "healthy_count=2");

    /* mark_down 越界 */
    CHECK(kms_cluster_mark_down(&c, 99u) == KMS_CLUSTER_ERR_INVALID, "mark_down 越界");
    CHECK(kms_cluster_mark_up(&c, 99u) == KMS_CLUSTER_ERR_INVALID, "mark_up 越界");
    CHECK(kms_cluster_mark_down(NULL, 0u) == KMS_CLUSTER_ERR_INVALID, "mark_down NULL");

    /* kms_cluster_failover 排除 failed_index */
    CHECK(kms_cluster_failover(NULL, 0u, &out) == KMS_CLUSTER_ERR_INVALID, "failover NULL");
    CHECK(kms_cluster_failover(&c, 0u, NULL) == KMS_CLUSTER_ERR_INVALID, "failover NULL out");
    CHECK(kms_cluster_failover(&c, 99u, &out) == KMS_CLUSTER_ERR_INVALID, "failover 越界 index");
    CHECK(kms_cluster_failover(&c, 0u, &out) == KMS_CLUSTER_OK, "failover 0");
    CHECK(out.port == 8444, "failover 排除 failed_index 选 B");
    CHECK(c.instances[0].healthy == 0, "failed_index 已标记失效");
    CHECK(kms_cluster_healthy_count(&c) == 1u, "failover 后 healthy=1");

    /* 单实例失效 → KMS_CLUSTER_ERR_UNAVAILABLE */
    KmsCluster one;
    CHECK(kms_cluster_init(&one) == KMS_CLUSTER_OK, "init one");
    CHECK(kms_cluster_add(&one, "127.0.0.1", 9000) == KMS_CLUSTER_OK, "add one");
    CHECK(kms_cluster_mark_down(&one, 0u) == KMS_CLUSTER_OK, "mark down only");
    CHECK(kms_cluster_select(&one, &out) == KMS_CLUSTER_ERR_UNAVAILABLE, "单实例失效 UNAVAILABLE");
    CHECK(kms_cluster_failover(&one, 0u, &out) == KMS_CLUSTER_ERR_UNAVAILABLE, "单实例 failover UNAVAILABLE");
    CHECK(kms_cluster_healthy_count(&one) == 0u, "healthy=0");

    /* 全部失效 → KMS_CLUSTER_ERR_UNAVAILABLE 不崩溃 */
    CHECK(kms_cluster_mark_down(&c, 1u) == KMS_CLUSTER_OK, "mark down B");
    CHECK(kms_cluster_select(&c, &out) == KMS_CLUSTER_ERR_UNAVAILABLE, "全部失效 UNAVAILABLE");
    CHECK(kms_cluster_failover(&c, 1u, &out) == KMS_CLUSTER_ERR_UNAVAILABLE, "全部失效 failover UNAVAILABLE");
    CHECK(kms_cluster_healthy_count(&c) == 0u, "全部 healthy=0");

    /* 空集群 */
    KmsCluster empty;
    CHECK(kms_cluster_init(&empty) == KMS_CLUSTER_OK, "init empty");
    CHECK(kms_cluster_select(&empty, &out) == KMS_CLUSTER_ERR_UNAVAILABLE, "空集群 UNAVAILABLE");
    CHECK(kms_cluster_healthy_count(&empty) == 0u, "空集群 healthy=0");
    CHECK(kms_cluster_healthy_count(NULL) == 0u, "healthy_count NULL=0");

    /* add 超 KMS_CLUSTER_MAX_INSTANCES 拒 */
    KmsCluster full;
    CHECK(kms_cluster_init(&full) == KMS_CLUSTER_OK, "init full");
    for (unsigned i = 0u; i < KMS_CLUSTER_MAX_INSTANCES; i++)
    {
        CHECK(kms_cluster_add(&full, "127.0.0.1", 9000 + (int)i) == KMS_CLUSTER_OK, "add 到 MAX");
    }
    CHECK(full.count == KMS_CLUSTER_MAX_INSTANCES, "count==MAX");
    CHECK(kms_cluster_add(&full, "127.0.0.1", 9999) == KMS_CLUSTER_ERR_INVALID, "add 超 MAX 拒");

    printf("ALL PASS test_cluster\n");
    return 0;
}
