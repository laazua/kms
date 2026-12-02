/*
 * examples/mtls_client.c — 最小 mTLS 客户端（OpenSSL SSL_* API，不用 curl CLI，保证 C 可断言）
 *
 * S4.1 kms_mtls_client_call：连接 → 签名 → 验签；签名/行为不变。
 * S4.2 扩展（同文件不改名）：kms_mtls_client_call_failover 超时/重试/故障转移 + 多实例切换 +
 * kms_mtls_client_inject_failures 确定性注入 + kms_mtls_client_config_load 客户端配置样例。
 * 不自行实现 TLS；不引入第三方依赖；不引入私钥导出；任何路径不输出/不记录私钥/PIN；
 * SSL/SSL_CTX/X509/fd 成功与错误路径完整释放。main 置于 #ifdef KMS_CLIENT_MAIN 下。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "tls_transport.h"

#include "mtls_client.h"

#include <openssl/ssl.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

/* 仅测试注入：接下来 n 次目标尝试确定性失败；不影响生产路径；0 恢复 */
static int s_injected_failures = 0;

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

/* 连接超时：非阻塞 connect + poll + SO_ERROR；timeout_ms<=0 时阻塞 connect */
static int connect_with_timeout(int fd, const struct sockaddr* addr, socklen_t addrlen, int timeout_ms)
{
    if (timeout_ms <= 0)
    {
        return connect(fd, addr, addrlen) == 0 ? 0 : -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
    {
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
    {
        return -1;
    }
    int rc = connect(fd, addr, addrlen);
    if (rc == 0)
    {
        (void)fcntl(fd, F_SETFL, flags);
        return 0;
    }
    if (errno != EINPROGRESS)
    {
        (void)fcntl(fd, F_SETFL, flags);
        return -1;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int pr;
    do
    {
        pr = poll(&pfd, 1u, timeout_ms);
    } while (pr < 0 && errno == EINTR);
    if (pr <= 0)
    {
        (void)fcntl(fd, F_SETFL, flags);
        return -1; /* 超时或 poll 失败 */
    }
    int so_error = 0;
    socklen_t slen = sizeof(so_error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &slen) != 0 || so_error != 0)
    {
        (void)fcntl(fd, F_SETFL, flags);
        return -1;
    }
    (void)fcntl(fd, F_SETFL, flags);
    return 0;
}

/* 单次尝试。timeout_ms>0 时设置 connect + SO_RCVTIMEO + SO_SNDTIMEO + SSL 覆盖读写超时；<=0 阻塞。 */
static int mtls_call_once(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file,
                          int timeout_ms, const char* req_wire, size_t req_len, char* out_resp, size_t cap,
                          size_t* out_len, char* err, size_t err_cap)
{
    /* 仅测试注入：接下来 n 次确定性失败（不影响生产路径；仍计入重试/故障转移） */
    if (s_injected_failures > 0)
    {
        s_injected_failures--;
        (void)snprintf(err, err_cap, "injected failure");
        return -1;
    }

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
    if (connect_with_timeout(fd, res->ai_addr, res->ai_addrlen, timeout_ms) != 0)
    {
        freeaddrinfo(res);
        (void)close(fd);
        (void)snprintf(err, err_cap, "connect 失败");
        return -1;
    }
    freeaddrinfo(res);

    /* 读写超时 + SSL 握手超时（SO_RCVTIMEO/SO_SNDTIMEO） */
    if (timeout_ms > 0)
    {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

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

/* S4.1 不变：签名与行为不变；仅复用内部实现，无超时（timeout<=0 阻塞） */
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
    return mtls_call_once(host, port, ca_file, cert_file, key_file, -1, req_wire, req_len, out_resp, cap, out_len, err,
                          err_cap);
}

void kms_mtls_client_inject_failures(int n)
{
    s_injected_failures = n < 0 ? 0 : n;
}

int kms_mtls_client_call_failover(const KmsMtlsTarget* targets, size_t target_count,
                                  const char* ca_file, const char* cert_file, const char* key_file,
                                  const KmsMtlsRetryPolicy* policy,
                                  const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len,
                                  size_t* out_attempts, char* err, size_t err_cap)
{
    if (targets == NULL || target_count == 0u || target_count > KMS_CLIENT_MAX_TARGETS || ca_file == NULL ||
        policy == NULL || req_wire == NULL || out_resp == NULL || cap == 0u || out_len == NULL || err == NULL ||
        err_cap == 0u)
    {
        return -1;
    }
    if (policy->timeout_ms <= 0 || policy->max_retries < 0)
    {
        return -1;
    }
    /* failover 必填 0/1 */
    if (policy->failover != 0 && policy->failover != 1)
    {
        return -1;
    }
    /* 目标校验：非空 host + port>0；非密钥 */
    for (size_t i = 0u; i < target_count; i++)
    {
        if (targets[i].host[0] == '\0' || targets[i].port <= 0 ||
            strlen(targets[i].host) >= KMS_MTLS_HOST_MAX)
        {
            return -1;
        }
    }
    err[0] = '\0';
    *out_len = 0u;
    if (out_attempts != NULL)
    {
        *out_attempts = 0u;
    }

    /* failover=1 故障转移下一健康目标；0 仅当前目标重试 */
    size_t limit = policy->failover ? target_count : 1u;
    for (size_t t = 0u; t < limit; t++)
    {
        const KmsMtlsTarget* tgt = &targets[t];
        for (int r = 0; r <= policy->max_retries; r++)
        {
            if (out_attempts != NULL)
            {
                (*out_attempts)++;
            }
            int rc = mtls_call_once(tgt->host, tgt->port, ca_file, cert_file, key_file, policy->timeout_ms, req_wire,
                                    req_len, out_resp, cap, out_len, err, err_cap);
            if (rc == 0)
            {
                return 0; /* 签名→验签成功；不传递密钥材料；不崩溃 */
            }
        }
    }
    /* 全部失败：可控错误，不崩溃，不泄漏，不调用 C_Sign（服务端未收到合法请求） */
    *out_len = 0u;
    if (err[0] == '\0')
    {
        (void)snprintf(err, err_cap, "all targets failed");
    }
    return KMS_CLIENT_ERR_UNAVAILABLE;
}

/* ---- kms_mtls_client_config_load ---- */
static char* mtrim(char* s)
{
    while (isspace((unsigned char)*s))
    {
        s++;
    }
    char* end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
    {
        *--end = '\0';
    }
    return s;
}

static int mcopy(char* dst, size_t cap, const char* val)
{
    size_t len = strlen(val);
    if (len >= cap)
    {
        return -1;
    }
    memcpy(dst, val, len + 1u);
    return 0;
}

static int parse_targets(KmsMtlsClientSettings* out, const char* val)
{
    /* comma-separated host:port；1..KMS_CLIENT_MAX_TARGETS */
    char buf[4096];
    if (mcopy(buf, sizeof(buf), val) != 0)
    {
        return -1;
    }
    size_t count = 0u;
    char* save = NULL;
    char* tok = strtok_r(buf, ",", &save);
    while (tok != NULL)
    {
        char* item = mtrim(tok);
        if (item[0] != '\0')
        {
            if (count >= KMS_CLIENT_MAX_TARGETS)
            {
                return -1;
            }
            char* colon = strrchr(item, ':');
            if (colon == NULL || colon == item || colon[1] == '\0')
            {
                return -1;
            }
            *colon = '\0';
            char* host = mtrim(item);
            char* portstr = mtrim(colon + 1u);
            if (host[0] == '\0' || strlen(host) >= KMS_MTLS_HOST_MAX)
            {
                return -1;
            }
            long port = 0;
            for (const char* p = portstr; *p != '\0'; p++)
            {
                if (!isdigit((unsigned char)*p))
                {
                    return -1;
                }
                port = port * 10 + (*p - '0');
                if (port > 65535)
                {
                    return -1;
                }
            }
            if (port < 1)
            {
                return -1;
            }
            KmsMtlsTarget* t = &out->targets[count];
            memset(t, 0, sizeof(*t));
            if (mcopy(t->host, sizeof(t->host), host) != 0)
            {
                return -1;
            }
            t->port = (int)port;
            count++;
        }
        tok = strtok_r(NULL, ",", &save);
    }
    if (count == 0u)
    {
        return -1;
    }
    out->target_count = count;
    return 0;
}

int kms_mtls_client_config_load(const char* path, KmsMtlsClientSettings* out, char* err, size_t err_cap)
{
    if (path == NULL || path[0] == '\0' || out == NULL)
    {
        if (err != NULL && err_cap > 0u)
        {
            (void)snprintf(err, err_cap, "invalid args");
        }
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->policy.timeout_ms = 0;
    out->policy.max_retries = 0;
    out->policy.failover = 0;

    FILE* fp = fopen(path, "r");
    if (fp == NULL)
    {
        if (err != NULL && err_cap > 0u)
        {
            (void)snprintf(err, err_cap, "open failed");
        }
        return -1;
    }
    char line[4096];
    int rc = 0;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        size_t L = strlen(line);
        while (L > 0u && (line[L - 1u] == '\n' || line[L - 1u] == '\r'))
        {
            line[--L] = '\0';
        }
        char* s = mtrim(line);
        if (s[0] == '\0' || s[0] == '#')
        {
            continue;
        }
        char* eq = strchr(s, '=');
        if (eq == NULL)
        {
            rc = -1;
            break;
        }
        *eq = '\0';
        char* key = mtrim(s);
        char* val = mtrim(eq + 1u);
        char* hash = strchr(val, '#');
        if (hash != NULL)
        {
            *hash = '\0';
            val = mtrim(val);
        }
        /* 无 PIN 字面量键；未知键拒 */
        char lk[128];
        size_t ki = 0u;
        for (; key[ki] != '\0' && ki + 1u < sizeof(lk); ki++)
        {
            lk[ki] = (char)tolower((unsigned char)key[ki]);
        }
        lk[ki] = '\0';
        if (strcmp(lk, "pin") == 0 || strcmp(lk, "pin.value") == 0 || strcmp(lk, "password") == 0 ||
            strcmp(lk, "secret") == 0 || strcmp(lk, "pin.literal") == 0)
        {
            rc = -1;
            break;
        }
        if (strcmp(key, "targets") == 0)
        {
            rc = parse_targets(out, val);
        }
        else if (strcmp(key, "tls.ca") == 0)
        {
            rc = mcopy(out->tls_ca_file, sizeof(out->tls_ca_file), val);
        }
        else if (strcmp(key, "tls.crt") == 0)
        {
            rc = mcopy(out->tls_cert_file, sizeof(out->tls_cert_file), val);
        }
        else if (strcmp(key, "tls.key") == 0)
        {
            rc = mcopy(out->tls_key_file, sizeof(out->tls_key_file), val);
        }
        else if (strcmp(key, "timeout_ms") == 0)
        {
            long v = strtol(val, NULL, 10);
            if (v <= 0 || v > 1000000L)
            {
                rc = -1;
            }
            else
            {
                out->policy.timeout_ms = (int)v;
            }
        }
        else if (strcmp(key, "max_retries") == 0)
        {
            long v = strtol(val, NULL, 10);
            if (v < 0 || v > 100L)
            {
                rc = -1;
            }
            else
            {
                out->policy.max_retries = (int)v;
            }
        }
        else if (strcmp(key, "failover") == 0)
        {
            if (strcmp(val, "1") == 0)
            {
                out->policy.failover = 1;
            }
            else if (strcmp(val, "0") == 0)
            {
                out->policy.failover = 0;
            }
            else
            {
                rc = -1;
            }
        }
        else
        {
            rc = -1; /* 未知键拒 */
        }
        if (rc != 0)
        {
            break;
        }
    }
    (void)fclose(fp);
    if (rc != 0)
    {
        if (err != NULL && err_cap > 0u)
        {
            (void)snprintf(err, err_cap, "config format");
        }
        return -1;
    }
    /* 必填 */
    if (out->target_count == 0u || out->tls_ca_file[0] == '\0' || out->tls_cert_file[0] == '\0' ||
        out->tls_key_file[0] == '\0' || out->policy.timeout_ms <= 0)
    {
        if (err != NULL && err_cap > 0u)
        {
            (void)snprintf(err, err_cap, "missing required key");
        }
        return -1;
    }
    return 0;
}

#ifdef KMS_CLIENT_MAIN
int main(int argc, char** argv)
{
    if (argc < 7)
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
