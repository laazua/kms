/* examples/mtls_client.h — 最小 mTLS 客户端接口（S4.1 连接→签名→验签 + S4.2 超时/重试/故障转移）
 *
 * S4.1 kms_mtls_client_call 签名与行为不变。不自行实现 TLS；不引入第三方依赖；不引入私钥导出。
 * 客户端私钥仅由调用方提供路径供 OpenSSL 加载、不输出、不进审计。
 */
#ifndef KMS_MTLS_CLIENT_H_
#define KMS_MTLS_CLIENT_H_

#include <stddef.h>

/* S4.1 不变 */
int kms_mtls_client_call(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file,
                         const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, char* err,
                         size_t err_cap);

/* ---- S4.2 扩展 ---- */
#define KMS_CLIENT_MAX_TARGETS 8u
#define KMS_MTLS_HOST_MAX 128u
#define KMS_CLIENT_ERR_UNAVAILABLE (-2) /* 全部目标失败/无可用实例：可控错误，不崩溃 */

typedef struct KmsMtlsTarget
{
    char host[KMS_MTLS_HOST_MAX]; /* 目标实例值类型；owned host；非密钥 */
    int port;
} KmsMtlsTarget;

typedef struct KmsMtlsRetryPolicy
{
    int timeout_ms;  /* 单次连接 + 读写超时（SO_RCVTIMEO/SO_SNDTIMEO + 连接超时 + SSL_connect/SSL_accept），必填 >0 */
    int max_retries; /* 每目标重试次数，必填 >=0 */
    int failover;    /* 1 故障转移到下一健康目标，0 仅当前目标重试；必填 */
} KmsMtlsRetryPolicy;

/* S4.2 扩展：超时/重试/故障转移。targets 顺序即优先级；每目标重试 max_retries 后（failover=1）切下一目标；
   全部失败返回负错误码（KMS_CLIENT_ERR_UNAVAILABLE 或对应 -1），SSL/SSL_CTX/X509/fd 完整释放，不崩溃，不泄露密钥材料；
   out_attempts 可空；非空时输出总尝试次数供 C 断言 */
int kms_mtls_client_call_failover(const KmsMtlsTarget* targets, size_t target_count,
                                  const char* ca_file, const char* cert_file, const char* key_file,
                                  const KmsMtlsRetryPolicy* policy,
                                  const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len,
                                  size_t* out_attempts, char* err, size_t err_cap);

/* 仅测试注入：让接下来 n 次连接/握手确定性失败（可控注入；不影响生产路径；0 恢复） */
void kms_mtls_client_inject_failures(int n);

/* 客户端配置样例加载（config/mtls-client.conf.example 同口径；无 PIN；不改 kms_mtls_client_call）
   固定键：targets=host1:port,host2:port（逗号分隔，1..KMS_CLIENT_MAX_TARGETS）、tls.ca、tls.crt、tls.key、
   timeout_ms、max_retries、failover；未知键拒；# 注释/空行/trim；无 PIN 字面量 */
typedef struct KmsMtlsClientSettings
{
    KmsMtlsTarget targets[KMS_CLIENT_MAX_TARGETS]; /* 值类型数组，owned host 副本 */
    size_t target_count;
    char tls_ca_file[512];
    char tls_cert_file[512];
    char tls_key_file[512];
    KmsMtlsRetryPolicy policy;
} KmsMtlsClientSettings;
int kms_mtls_client_config_load(const char* path, KmsMtlsClientSettings* out, char* err, size_t err_cap);

#endif /* KMS_MTLS_CLIENT_H_ */
