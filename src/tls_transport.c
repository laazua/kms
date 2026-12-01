/*
 * src/tls_transport.c — R4-02 OpenSSL 3.5.8 SSL_CTX mTLS 封装实现
 *
 * 不自行实现 TLS。最低 TLS1_2_VERSION；服务端 SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT；
 * 客户端 SSL_VERIFY_PEER + SSL_set1_host。所有 OpenSSL 调用逐条检查返回值并写可读 err；
 * SSL_CTX/SSL 成功与错误路径完整释放。证书/密钥路径不含任何 PIN；服务端私钥仅由 OpenSSL 从文件加载，
 * 不进入 HSM 应用层，不输出。
 */
#include "tls_transport.h"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <stdio.h>
#include <string.h>

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

static void set_err_ssl(char* err, size_t err_cap, const char* prefix)
{
    if (err != NULL && err_cap > 0u)
    {
        unsigned long e = ERR_get_error();
        char detail[256];
        if (e != 0UL)
        {
            ERR_error_string_n(e, detail, sizeof(detail));
            (void)snprintf(err, err_cap, "%s: %s", prefix, detail);
        }
        else
        {
            (void)snprintf(err, err_cap, "%s", prefix);
        }
    }
    ERR_clear_error();
}

int kms_tls_min_proto_version(void)
{
    return TLS1_2_VERSION;
}

int kms_tls_server_ctx(const char* ca_file, const char* cert_file, const char* key_file, SSL_CTX** out, char* err,
                       size_t err_cap)
{
    if (ca_file == NULL || cert_file == NULL || key_file == NULL || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    *out = NULL;
    ERR_clear_error();

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
    {
        set_err_ssl(err, err_cap, "SSL_CTX_new 失败");
        return KMS_TLS_ERR_SSL;
    }

    int rc = KMS_TLS_ERR_CONFIG;
    /* 最低 TLS 1.2；TLS 1.3 由 OpenSSL 自动支持；禁用低版本 */
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
    {
        set_err(err, err_cap, "设置最低 TLS 版本失败");
        goto fail;
    }
    /* 禁用弱套件：依赖 OpenSSL 安全默认 + 禁用压缩/重协商 */
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    /* 强制双向校验：无客户端证书握手即失败 */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1)
    {
        set_err_ssl(err, err_cap, "加载 CA 失败");
        goto fail;
    }
    /* 信任客户端证书的 CA 列表 */
    STACK_OF(X509_NAME)* client_cas = SSL_load_client_CA_file(ca_file);
    if (client_cas != NULL)
    {
        SSL_CTX_set_client_CA_list(ctx, client_cas); /* 转移所有权给 ctx */
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1)
    {
        set_err_ssl(err, err_cap, "加载服务端证书失败");
        goto fail;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1)
    {
        set_err_ssl(err, err_cap, "加载服务端私钥失败");
        goto fail;
    }
    if (SSL_CTX_check_private_key(ctx) != 1)
    {
        set_err_ssl(err, err_cap, "服务端证书与私钥不匹配");
        goto fail;
    }

    *out = ctx;
    return KMS_TLS_OK;

fail:
    SSL_CTX_free(ctx);
    return rc;
}

int kms_tls_client_ctx(const char* ca_file, const char* cert_file, const char* key_file, const char* expect_host,
                       SSL_CTX** out, char* err, size_t err_cap)
{
    if (ca_file == NULL || expect_host == NULL || expect_host[0] == '\0' || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    *out = NULL;
    ERR_clear_error();

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
    {
        set_err_ssl(err, err_cap, "SSL_CTX_new 失败");
        return KMS_TLS_ERR_SSL;
    }

    int rc = KMS_TLS_ERR_CONFIG;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
    {
        set_err(err, err_cap, "设置最低 TLS 版本失败");
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    /* 客户端验服务端证书 */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1)
    {
        set_err_ssl(err, err_cap, "加载 CA 失败");
        goto fail;
    }
    /* 可选客户端证书；未提供则服务端因 SSL_VERIFY_FAIL_IF_NO_PEER_CERT 拒绝 */
    if (cert_file != NULL)
    {
        if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1)
        {
            set_err_ssl(err, err_cap, "加载客户端证书失败");
            goto fail;
        }
        if (key_file == NULL)
        {
            set_err(err, err_cap, "提供客户端证书但缺少私钥");
            goto fail;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1)
        {
            set_err_ssl(err, err_cap, "加载客户端私钥失败");
            goto fail;
        }
        if (SSL_CTX_check_private_key(ctx) != 1)
        {
            set_err_ssl(err, err_cap, "客户端证书与私钥不匹配");
            goto fail;
        }
    }

    /* SSL_set1_host 在 kms_tls_connect 中施加；保存 caller-owned expect_host 指针（不复制、不转移所有权） */
    SSL_CTX_set_app_data(ctx, (void*)expect_host);

    *out = ctx;
    return KMS_TLS_OK;

fail:
    SSL_CTX_free(ctx);
    return rc;
}

int kms_tls_accept(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap)
{
    if (ctx == NULL || fd < 0 || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    *out = NULL;
    ERR_clear_error();

    SSL* ssl = SSL_new(ctx);
    if (ssl == NULL)
    {
        set_err_ssl(err, err_cap, "SSL_new 失败");
        return KMS_TLS_ERR_SSL;
    }
    if (SSL_set_fd(ssl, fd) != 1)
    {
        SSL_free(ssl);
        set_err_ssl(err, err_cap, "SSL_set_fd 失败");
        return KMS_TLS_ERR_SSL;
    }
    int rc = SSL_accept(ssl);
    if (rc != 1)
    {
        long verify = SSL_get_verify_result(ssl);
        int kms_rc = verify != X509_V_OK ? KMS_TLS_ERR_VERIFY : KMS_TLS_ERR_SSL;
        set_err_ssl(err, err_cap, verify != X509_V_OK ? "mTLS 客户端证书校验失败" : "SSL_accept 握手失败");
        SSL_free(ssl);
        return kms_rc;
    }
    /* 显式确认客户端证书存在 */
    X509* peer = SSL_get1_peer_certificate(ssl);
    if (peer == NULL)
    {
        SSL_free(ssl);
        set_err(err, err_cap, "无客户端证书");
        return KMS_TLS_ERR_VERIFY;
    }
    X509_free(peer);
    *out = ssl;
    return KMS_TLS_OK;
}

int kms_tls_connect(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap)
{
    if (ctx == NULL || fd < 0 || out == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    *out = NULL;
    ERR_clear_error();

    SSL* ssl = SSL_new(ctx);
    if (ssl == NULL)
    {
        set_err_ssl(err, err_cap, "SSL_new 失败");
        return KMS_TLS_ERR_SSL;
    }
    if (SSL_set_fd(ssl, fd) != 1)
    {
        SSL_free(ssl);
        set_err_ssl(err, err_cap, "SSL_set_fd 失败");
        return KMS_TLS_ERR_SSL;
    }
    /* 校验服务端证书与主机名 */
    const char* host = (const char*)SSL_CTX_get_app_data(ctx);
    if (host == NULL || host[0] == '\0' || SSL_set1_host(ssl, host) != 1)
    {
        SSL_free(ssl);
        set_err(err, err_cap, "SSL_set1_host 失败");
        return KMS_TLS_ERR_CONFIG;
    }
    int rc = SSL_connect(ssl);
    if (rc != 1)
    {
        long verify = SSL_get_verify_result(ssl);
        int kms_rc = verify != X509_V_OK ? KMS_TLS_ERR_VERIFY : KMS_TLS_ERR_SSL;
        set_err_ssl(err, err_cap, verify != X509_V_OK ? "服务端证书/主机名校验失败" : "SSL_connect 握手失败");
        SSL_free(ssl);
        return kms_rc;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK)
    {
        SSL_free(ssl);
        set_err(err, err_cap, "服务端证书校验结果非 X509_V_OK");
        return KMS_TLS_ERR_VERIFY;
    }
    *out = ssl;
    return KMS_TLS_OK;
}

int kms_tls_peer_cert(SSL* ssl, X509** out)
{
    if (ssl == NULL || out == NULL)
    {
        return KMS_TLS_ERR_INVALID;
    }
    *out = NULL;
    X509* peer = SSL_get1_peer_certificate(ssl); /* 增加引用，调用方 X509_free */
    if (peer == NULL)
    {
        return KMS_TLS_ERR_VERIFY;
    }
    *out = peer;
    return KMS_TLS_OK;
}
