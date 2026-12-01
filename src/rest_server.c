/*
 * src/rest_server.c — R4-01~03 单连接同步装配实现
 *
 * 顺序：mTLS 握手（要求客户端证书）→ src/ip_acl 源 IP 校验 → src/cert_acl 证书授权
 * → src/sign_request 解析与签名/签发 → 写回响应；任一步拒绝返回负码并完整释放 SSL/对象/会话。
 * （结构化解析先于证书授权以取得 op/key_id 供 kms_acl_authorize；签名始终在全部检查通过后发起。）
 *
 * 帧格式：4 字节大端长度 + 载荷。响应为小 JSON：
 *   SIGN: {"ok":1,"sig_b64":"..."} ; ISSUE: {"ok":1,"cert_der_b64":"..."}
 * 响应不含私钥/PIN；审计不记录待签原文与签名位串。
 */
#include "rest_server.h"

#include "cert_acl.h"
#include "ip_acl.h"
#include "mem_guard.h"
#include "session_pool.h"
#include "sign_request.h"
#include "tls_transport.h"

#include <openssl/evp.h>
#include <openssl/ssl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KMS_WIRE_SLACK 8192u
#define KMS_RESP_CAP 32768u

static void set_err(char* err, size_t err_cap, const char* msg)
{
    if (err != NULL && err_cap > 0u)
    {
        (void)snprintf(err, err_cap, "%s", msg);
    }
}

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

static void put32be(unsigned char out[4], size_t v)
{
    out[0] = (unsigned char)((v >> 24) & 0xFFu);
    out[1] = (unsigned char)((v >> 16) & 0xFFu);
    out[2] = (unsigned char)((v >> 8) & 0xFFu);
    out[3] = (unsigned char)(v & 0xFFu);
}

static int emit_b64_frame(SSL* ssl, const char* field, const unsigned char* raw, size_t raw_len)
{
    unsigned char payload[KMS_RESP_CAP];
    size_t b64_cap = ((raw_len + 2u) / 3u) * 4u + 1u;
    char* b64 = (char*)malloc(b64_cap);
    if (b64 == NULL)
    {
        return -1;
    }
    int bn = EVP_EncodeBlock((unsigned char*)b64, raw, (int)raw_len);
    if (bn < 0 || (size_t)bn >= b64_cap)
    {
        free(b64);
        return -1;
    }
    int payload_len = snprintf((char*)payload, sizeof(payload), "{\"ok\":1,\"%s\":\"%s\"}", field, b64);
    free(b64);
    if (payload_len <= 0 || (size_t)payload_len >= sizeof(payload))
    {
        return -1;
    }
    unsigned char hdr[4];
    put32be(hdr, (size_t)payload_len);
    int wrc =
        ssl_write_all(ssl, hdr, sizeof(hdr)) == 0 && ssl_write_all(ssl, payload, (size_t)payload_len) == 0 ? 0 : -1;
    kms_mem_zeroize(payload, sizeof(payload));
    return wrc;
}

int kms_rest_server_handle_conn(const KmsServerConfig* cfg, int fd, const char* src_ip, char* err, size_t err_cap)
{
    if (cfg == NULL || fd < 0 || src_ip == NULL || src_ip[0] == '\0' || cfg->ca_file == NULL ||
        cfg->server_cert == NULL || cfg->server_key == NULL || cfg->acl_file == NULL || cfg->ip_acl_file == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    err[0] = '\0';

    SSL_CTX* ctx = NULL;
    SSL* ssl = NULL;
    X509* peer = NULL;
    KmsSignRequest req;
    KmsSignResponse resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    unsigned char* wire = NULL;
    size_t wire_len = 0u;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    int session_held = 0;
    int rc;

    /* ---- 1. mTLS 握手（要求客户端证书） ---- */
    rc = kms_tls_server_ctx(cfg->ca_file, cfg->server_cert, cfg->server_key, &ctx, err, err_cap);
    if (rc != KMS_TLS_OK)
    {
        goto fail;
    }
    rc = kms_tls_accept(ctx, fd, &ssl, err, err_cap);
    if (rc != KMS_TLS_OK)
    {
        goto fail;
    }

    /* ---- 2. 源 IP 校验 ---- */
    {
        KmsIpAcl ip_acl;
        memset(&ip_acl, 0, sizeof(ip_acl));
        int irc = kms_ip_acl_load(cfg->ip_acl_file, &ip_acl, err, err_cap);
        if (irc != KMS_IP_ACL_OK)
        {
            rc = KMS_IP_ACL_ERR_DENIED;
            goto fail;
        }
        int check = kms_ip_acl_check(&ip_acl, src_ip);
        if (check != KMS_IP_ACL_OK)
        {
            rc = KMS_IP_ACL_ERR_DENIED;
            set_err(err, err_cap, "源 IP 不在白名单");
            goto fail;
        }
    }

    /* ---- 读取请求帧（4 字节 BE 长度 + JSON），mem_guard 锁定，用后零化 ---- */
    {
        unsigned char hdr[4];
        if (ssl_read_all(ssl, hdr, sizeof(hdr)) != 0)
        {
            rc = KMS_SIGN_REQ_ERR_PARSE;
            set_err(err, err_cap, "读取请求头失败");
            goto fail;
        }
        wire_len = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | (size_t)hdr[3];
        if (wire_len == 0u || wire_len > KMS_SIGN_REQ_MAX_DATA + KMS_WIRE_SLACK)
        {
            rc = KMS_SIGN_REQ_ERR_RANGE;
            set_err(err, err_cap, "请求长度非法");
            goto fail;
        }
        wire = (unsigned char*)malloc(wire_len);
        if (wire == NULL)
        {
            rc = KMS_SIGN_REQ_ERR_INVALID;
            set_err(err, err_cap, "内存不足");
            goto fail;
        }
        if (kms_mem_lock(wire, wire_len) != KMS_MEM_OK)
        {
            rc = KMS_SIGN_REQ_ERR_INVALID;
            set_err(err, err_cap, "内存锁定失败");
            goto fail;
        }
        if (ssl_read_all(ssl, wire, wire_len) != 0)
        {
            rc = KMS_SIGN_REQ_ERR_PARSE;
            set_err(err, err_cap, "读取请求体失败");
            goto fail;
        }
    }

    /* ---- 解析请求（结构化，未知/私钥字段拒绝） ---- */
    rc = kms_sign_request_parse((const char*)wire, wire_len, &req, err, err_cap);
    if (rc != KMS_SIGN_REQ_OK)
    {
        goto fail;
    }

    /* ---- 3. 证书访问控制（CN → op + key_id 最小权限） ---- */
    {
        KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
        size_t acl_count = 0u;
        int arc = kms_acl_load(cfg->acl_file, entries, KMS_ACL_MAX_ENTRIES, &acl_count, err, err_cap);
        if (arc != KMS_ACL_OK)
        {
            rc = KMS_ACL_ERR_DENIED;
            goto fail;
        }
        int tls_rc = kms_tls_peer_cert(ssl, &peer);
        if (tls_rc != KMS_TLS_OK || peer == NULL)
        {
            rc = KMS_ACL_ERR_DENIED;
            set_err(err, err_cap, "无客户端证书");
            goto fail;
        }
        int auth = kms_acl_authorize(entries, acl_count, peer, req.op, req.key_id);
        if (auth != KMS_ACL_OK)
        {
            rc = KMS_ACL_ERR_DENIED;
            set_err(err, err_cap, "证书访问控制拒绝");
            goto fail;
        }
    }

    /* ---- 4. 会话池获取 + 签名/签发 ---- */
    rc = kms_pool_acquire(&session);
    if (rc != KMS_ERR_POOL_OK)
    {
        rc = KMS_SIGN_REQ_ERR_PKCS11;
        set_err(err, err_cap, "获取 HSM 会话失败");
        goto fail;
    }
    session_held = 1;

    rc = kms_sign_request_handle(session, &req, &resp, err, err_cap);
    if (rc != KMS_SIGN_REQ_OK)
    {
        goto fail;
    }

    /* ---- 5. 写回响应（仅公开签名/证书，无私钥/PIN） ---- */
    {
        const char* field = req.op == KMS_SIGN_OP_SIGN ? "sig_b64" : "cert_der_b64";
        const unsigned char* raw = req.op == KMS_SIGN_OP_SIGN ? resp.sig : resp.cert_der;
        size_t raw_len = req.op == KMS_SIGN_OP_SIGN ? resp.sig_len : resp.cert_der_len;
        int wrc = emit_b64_frame(ssl, field, raw, raw_len);
        if (wrc != 0)
        {
            rc = KMS_SIGN_REQ_ERR_SIGN;
            set_err(err, err_cap, "响应构造/写回失败");
            goto fail;
        }
    }

    rc = KMS_SIGN_REQ_OK;

fail:
    /* 完整释放：会话 / 签名响应 / 请求 / wire / X509 / SSL / SSL_CTX */
    if (session_held)
    {
        (void)kms_pool_release(session);
    }
    kms_sign_response_free(&resp);
    kms_sign_request_free(&req);
    if (wire != NULL)
    {
        if (wire_len > 0u)
        {
            (void)kms_mem_unlock_zero(wire, wire_len);
        }
        free(wire);
    }
    if (peer != NULL)
    {
        X509_free(peer);
    }
    if (ssl != NULL)
    {
        SSL_free(ssl);
    }
    if (ctx != NULL)
    {
        SSL_CTX_free(ctx);
    }
    return rc;
}
