/*
 * examples/mtls_client.c — 最小 mTLS 客户端（OpenSSL SSL_* API，不用 curl CLI，保证 C 可断言）
 *
 * 提供 kms_mtls_client_call：连接 → 签名 → 验签（本 sprint 只覆盖连接→签名→验签）。
 * 超时/重试/故障转移由 S4.2 在同一文件扩展。不引入第三方依赖。
 * 本 sprint 不改私钥边界：客户端证书/私钥路径由调用方提供，服务端私钥永不出 HSM。
 * main 置于 #ifdef KMS_CLIENT_MAIN 下，供人工演示。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "tls_transport.h"

#include "mtls_client.h"

#include <openssl/ssl.h>

#include <netdb.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* 4 字节大端长度前缀 + 载荷；与 src/rest_server.c 对称。 */
static int ssl_write_all(SSL* ssl, const unsigned char* buf, size_t len)
{
    size_t off = 0u;
    while (off < len)
    {
        int n = SSL_write(ssl, buf + off, (int)(len - off));
        if (n <= 0)
        {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int ssl_read_all(SSL* ssl, unsigned char* buf, size_t len)
{
    size_t off = 0u;
    while (off < len)
    {
        int n = SSL_read(ssl, buf + off, (int)(len - off));
        if (n <= 0)
        {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int ssl_read_frame(SSL* ssl, unsigned char** out, size_t* out_len, size_t cap)
{
    unsigned char hdr[4];
    if (ssl_read_all(ssl, hdr, sizeof(hdr)) != 0)
    {
        return -1;
    }
    size_t len = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | (size_t)hdr[3];
    if (len > cap)
    {
        return -1;
    }
    unsigned char* buf = (unsigned char*)malloc(len == 0u ? 1u : len);
    if (buf == NULL)
    {
        return -1;
    }
    if (ssl_read_all(ssl, buf, len) != 0)
    {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

int kms_mtls_client_call(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file,
                         const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, char* err,
                         size_t err_cap)
{
    if (host == NULL || host[0] == '\0' || port <= 0 || ca_file == NULL || req_wire == NULL || out_resp == NULL ||
        cap == 0u || out_len == NULL || err == NULL || err_cap == 0u)
    {
        return -1;
    }
    err[0] = '\0';
    *out_len = 0u;

    /* 解析并连接（getaddrinfo，不引入第三方） */
    char port_str[16];
    int pn = snprintf(port_str, sizeof(port_str), "%d", port);
    if (pn <= 0 || (size_t)pn >= sizeof(port_str))
    {
        (void)snprintf(err, err_cap, "port 非法");
        return -1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL)
    {
        (void)snprintf(err, err_cap, "解析主机失败");
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0)
    {
        freeaddrinfo(res);
        (void)snprintf(err, err_cap, "socket 失败");
        return -1;
    }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0)
    {
        freeaddrinfo(res);
        (void)close(fd);
        (void)snprintf(err, err_cap, "connect 失败");
        return -1;
    }
    freeaddrinfo(res);

    SSL_CTX* ctx = NULL;
    SSL* ssl = NULL;
    int rc = -1;
    if (kms_tls_client_ctx(ca_file, cert_file, key_file, host, &ctx, err, err_cap) != KMS_TLS_OK)
    {
        goto done;
    }
    if (kms_tls_connect(ctx, fd, &ssl, err, err_cap) != KMS_TLS_OK)
    {
        goto done;
    }

    /* 发送 4 字节 BE 长度 + req_wire */
    {
        unsigned char hdr[4];
        hdr[0] = (unsigned char)((req_len >> 24) & 0xFFu);
        hdr[1] = (unsigned char)((req_len >> 16) & 0xFFu);
        hdr[2] = (unsigned char)((req_len >> 8) & 0xFFu);
        hdr[3] = (unsigned char)(req_len & 0xFFu);
        if (ssl_write_all(ssl, hdr, sizeof(hdr)) != 0 ||
            ssl_write_all(ssl, (const unsigned char*)req_wire, req_len) != 0)
        {
            (void)snprintf(err, err_cap, "发送请求失败");
            goto done;
        }
    }

    /* 读取 4 字节 BE 长度 + 响应载荷 */
    {
        unsigned char* resp = NULL;
        size_t resp_len = 0u;
        if (ssl_read_frame(ssl, &resp, &resp_len, cap) != 0)
        {
            (void)snprintf(err, err_cap, "读取响应失败");
            goto done;
        }
        if (resp_len >= cap)
        {
            free(resp);
            (void)snprintf(err, err_cap, "响应缓冲不足");
            goto done;
        }
        memcpy(out_resp, resp, resp_len);
        out_resp[resp_len] = '\0';
        *out_len = resp_len;
        free(resp);
    }
    rc = 0;

done:
    if (ssl != NULL)
    {
        SSL_free(ssl);
    }
    if (ctx != NULL)
    {
        SSL_CTX_free(ctx);
    }
    (void)close(fd);
    return rc;
}

#ifdef KMS_CLIENT_MAIN
int main(int argc, char** argv)
{
    if (argc < 8)
    {
        fprintf(stderr,
                "usage: %s host port ca cert key req_wire [req_len]\n"
                "  人工演示最小 mTLS 客户端；仅本地测试，不含任何 PIN 字面量。\n",
                argv[0]);
        return 2;
    }
    const char* host = argv[1];
    int port = atoi(argv[2]);
    const char* ca = argv[3];
    const char* cert = argv[4];
    const char* key = argv[5];
    const char* req = argv[6];
    size_t req_len = (argc >= 8) ? (size_t)strtoul(argv[7], NULL, 10) : strlen(req);
    char resp[65536];
    size_t resp_len = 0u;
    char err[256];
    int rc =
        kms_mtls_client_call(host, port, ca, cert, key, req, req_len, resp, sizeof(resp), &resp_len, err, sizeof(err));
    if (rc != 0)
    {
        fprintf(stderr, "kms_mtls_client_call 失败: %s\n", err);
        return 1;
    }
    (void)fwrite(resp, 1u, resp_len, stdout);
    (void)fputc('\n', stdout);
    return 0;
}
#endif /* KMS_CLIENT_MAIN */
