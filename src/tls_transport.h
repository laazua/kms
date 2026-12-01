/*
 * src/tls_transport.h — R4-02 基于 OpenSSL 3.5.8 SSL_CTX 的 mTLS 传输封装
 *
 * 不自行实现 TLS。最低版本 TLS1_2_VERSION（TLS 1.3 由 OpenSSL 支持）。
 * 服务端 SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT（无客户端证书握手即失败）；
 * 客户端 SSL_VERIFY_PEER + SSL_set1_host 校验服务端证书与主机名。
 * 所有 OpenSSL 调用逐条检查返回值并写可读 err；SSL_CTX/SSL 在成功与错误路径完整释放。
 */
#ifndef KMS_TLS_TRANSPORT_H_
#define KMS_TLS_TRANSPORT_H_

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stddef.h>

#define KMS_TLS_OK 0
#define KMS_TLS_ERR_INVALID (-1)
#define KMS_TLS_ERR_CONFIG (-2)
#define KMS_TLS_ERR_SSL (-3)
#define KMS_TLS_ERR_VERIFY (-4)

int kms_tls_server_ctx(const char* ca_file, const char* cert_file, const char* key_file, SSL_CTX** out, char* err,
                       size_t err_cap);
int kms_tls_client_ctx(const char* ca_file, const char* cert_file, const char* key_file, const char* expect_host,
                       SSL_CTX** out, char* err, size_t err_cap);
int kms_tls_accept(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap);
int kms_tls_connect(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap);
int kms_tls_peer_cert(SSL* ssl, X509** out); /* 增加引用，调用方 X509_free */
int kms_tls_min_proto_version(void);         /* 返回 TLS1_2_VERSION，供 C 断言 */

#endif /* KMS_TLS_TRANSPORT_H_ */
