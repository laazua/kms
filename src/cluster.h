/*
 * src/cluster.h — R4-04 多实例与故障转移状态机（纯内存，不碰私钥/PIN/网络）
 *
 * 服务以多个独立无状态 kms_rest_server_handle_conn 实例部署；每实例独立 mTLS + 独立网络区绑定 +
 * 同一 HSM 会话池口径；PIN 只经 pin_provider 注入；实例间不传密钥材料、不共享私钥副本。
 * KmsClusterInstance 仅含 host/port/healthy（非密钥材料）。不改任何既有接口。本模块不调用 PKCS#11。
 */
#ifndef KMS_CLUSTER_H_
#define KMS_CLUSTER_H_

#include <stddef.h>

#define KMS_CLUSTER_OK 0
#define KMS_CLUSTER_ERR_INVALID (-1)
#define KMS_CLUSTER_ERR_UNAVAILABLE (-2) /* 无可用实例：可控错误，不崩溃 */
#define KMS_CLUSTER_ERR_NOMEM (-3)
#define KMS_CLUSTER_MAX_INSTANCES 16u
#define KMS_CLUSTER_ADDR_MAX 128u

typedef struct KmsClusterInstance
{
    char host[KMS_CLUSTER_ADDR_MAX]; /* 主机名/地址，非密钥材料 */
    int port;
    int healthy; /* 1 可用，0 失效（注入/探测标记） */
} KmsClusterInstance;

typedef struct KmsCluster
{
    KmsClusterInstance instances[KMS_CLUSTER_MAX_INSTANCES];
    size_t count;
    size_t next; /* round-robin 游标 */
} KmsCluster;

int kms_cluster_init(KmsCluster* cluster);
int kms_cluster_add(KmsCluster* cluster, const char* host, int port);
int kms_cluster_mark_down(KmsCluster* cluster, size_t index); /* 注入失败 */
int kms_cluster_mark_up(KmsCluster* cluster, size_t index);
/* 选下一个健康实例（round-robin）；无可用实例返回 KMS_CLUSTER_ERR_UNAVAILABLE */
int kms_cluster_select(KmsCluster* cluster, KmsClusterInstance* out);
/* 标记 failed_index 失效并切换到另一健康实例；无可用返回 KMS_CLUSTER_ERR_UNAVAILABLE */
int kms_cluster_failover(KmsCluster* cluster, size_t failed_index, KmsClusterInstance* out);
size_t kms_cluster_healthy_count(const KmsCluster* cluster);

#endif /* KMS_CLUSTER_H_ */
