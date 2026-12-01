/*
 * src/rest_server.h — R4-01~03 装配：单连接同步处理
 *
 * kms_rest_server_handle_conn 顺序执行：
 *   mTLS 握手（要求客户端证书）→ src/ip_acl 源 IP 校验 → src/cert_acl 证书授权
 *   → src/sign_request 解析与签名/签发 → 写回响应；
 * 任一步拒绝即返回对应负错误码并完整释放 SSL/对象/会话。
 * （为对接 kms_acl_authorize 的 op/key_id，结构化解析先于证书授权；签名始终在全部检查通过后才发起。）
 */
#ifndef KMS_REST_SERVER_H_
#define KMS_REST_SERVER_H_

#include <stddef.h>

typedef struct KmsServerConfig
{
    const char* ca_file;
    const char* server_cert;
    const char* server_key;
    const char* acl_file;
    const char* ip_acl_file;
    const char* listen_addr; /* 独立网络区绑定地址，config 样例为 127.0.0.1 */
    int port;
} KmsServerConfig;

int kms_rest_server_handle_conn(const KmsServerConfig* cfg, int fd, const char* src_ip, char* err, size_t err_cap);

#endif /* KMS_REST_SERVER_H_ */
