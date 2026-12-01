/*
 * src/cluster.c — R4-04 多实例与故障转移实现。纯内存，无 I/O，不触碰私钥/PIN/HSM。
 */
#include "cluster.h"

#include <string.h>

int kms_cluster_init(KmsCluster* cluster)
{
    if (cluster == NULL)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    memset(cluster, 0, sizeof(*cluster));
    return KMS_CLUSTER_OK;
}

int kms_cluster_add(KmsCluster* cluster, const char* host, int port)
{
    if (cluster == NULL || host == NULL || host[0] == '\0' || port <= 0)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    size_t host_len = strlen(host);
    if (host_len >= KMS_CLUSTER_ADDR_MAX)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    if (cluster->count >= KMS_CLUSTER_MAX_INSTANCES)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    KmsClusterInstance* inst = &cluster->instances[cluster->count];
    memset(inst, 0, sizeof(*inst));
    memcpy(inst->host, host, host_len);
    inst->host[host_len] = '\0';
    inst->port = port;
    inst->healthy = 1;
    cluster->count++;
    return KMS_CLUSTER_OK;
}

int kms_cluster_mark_down(KmsCluster* cluster, size_t index)
{
    if (cluster == NULL || index >= cluster->count)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    cluster->instances[index].healthy = 0;
    return KMS_CLUSTER_OK;
}

int kms_cluster_mark_up(KmsCluster* cluster, size_t index)
{
    if (cluster == NULL || index >= cluster->count)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    cluster->instances[index].healthy = 1;
    return KMS_CLUSTER_OK;
}

/* round-robin 扫描健康实例；exclude_index 不参与（传 count 表示不排除） */
static int cluster_pick(KmsCluster* cluster, size_t exclude_index, KmsClusterInstance* out)
{
    if (cluster == NULL || out == NULL)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    size_t count = cluster->count;
    if (count == 0u)
    {
        return KMS_CLUSTER_ERR_UNAVAILABLE;
    }
    size_t start = cluster->next % count;
    for (size_t k = 0u; k < count; k++)
    {
        size_t i = (start + k) % count;
        if (i == exclude_index)
        {
            continue;
        }
        if (cluster->instances[i].healthy == 1)
        {
            *out = cluster->instances[i];
            cluster->next = (i + 1u) % count;
            return KMS_CLUSTER_OK;
        }
    }
    return KMS_CLUSTER_ERR_UNAVAILABLE;
}

int kms_cluster_select(KmsCluster* cluster, KmsClusterInstance* out)
{
    return cluster_pick(cluster, cluster != NULL ? cluster->count : 0u, out);
}

int kms_cluster_failover(KmsCluster* cluster, size_t failed_index, KmsClusterInstance* out)
{
    if (cluster == NULL || out == NULL)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    if (failed_index >= cluster->count)
    {
        return KMS_CLUSTER_ERR_INVALID;
    }
    /* 标记 failed_index 失效并排除它，切换到另一健康实例 */
    cluster->instances[failed_index].healthy = 0;
    return cluster_pick(cluster, failed_index, out);
}

size_t kms_cluster_healthy_count(const KmsCluster* cluster)
{
    if (cluster == NULL)
    {
        return 0u;
    }
    size_t n = 0u;
    for (size_t i = 0u; i < cluster->count; i++)
    {
        if (cluster->instances[i].healthy == 1)
        {
            n++;
        }
    }
    return n;
}
