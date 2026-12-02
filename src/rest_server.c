#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * src/rest_server.c — R4-01~03/S6.1 单连接同步装配实现
 *
 * 顺序：mTLS 握手（要求客户端证书）→ src/ip_acl 源 IP 校验 → 请求解析
 * → src/cert_acl 证书授权 → 打开/使用 cert_registry → 业务 dispatch → 审计记录 → 响应；
 * 任一步拒绝返回负码并完整释放 SSL/对象/会话/注册表。
 * S6.1: 新增 CERT_QUERY/CERT_LIST/json_body 响应、注册表、审计事件。
 */
#include "rest_server.h"

#include "audit_log.h"
#include "cert_acl.h"
#include "cert_registry.h"
#include "crl_publish.h"
#include "ip_acl.h"
#include "key_manager.h"
#include "mem_guard.h"
#include "session_pool.h"
#include "sign_request.h"
#include "tls_transport.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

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

static int send_frame(SSL* ssl, const unsigned char* payload, size_t len)
{
    unsigned char hdr[4];
    put32be(hdr, len);
    return (ssl_write_all(ssl, hdr, sizeof(hdr)) == 0 && ssl_write_all(ssl, payload, len) == 0) ? 0 : -1;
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
    int wrc = send_frame(ssl, payload, (size_t)payload_len);
    kms_mem_zeroize(payload, sizeof(payload));
    return wrc;
}

static const char* wire_err_name(int rc)
{
    switch (rc)
    {
    case KMS_SIGN_REQ_ERR_INVALID:
        return "invalid";
    case KMS_SIGN_REQ_ERR_PARSE:
        return "parse";
    case KMS_SIGN_REQ_ERR_RANGE:
        return "range";
    case KMS_SIGN_REQ_ERR_DENIED:
        return "denied";
    case KMS_SIGN_REQ_ERR_SIGN:
        return "sign";
    case KMS_SIGN_REQ_ERR_PKCS11:
        return "pkcs11";
    case KMS_SIGN_REQ_ERR_UNSUPPORTED:
        return "unsupported";
    case KMS_SIGN_REQ_ERR_NOT_FOUND:
        return "not_found";
    case KMS_SIGN_REQ_ERR_REGISTRY_WRITE:
        return "registry_write";
    case KMS_SIGN_REQ_ERR_REGISTRY_FULL:
        return "registry_full";
    case KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT:
        return "registry_corrupt";
    case KMS_SIGN_REQ_ERR_ALREADY_REVOKED:
        return "cert_already_revoked";
    case KMS_SIGN_REQ_ERR_NOT_ACTIVE:
        return "cert_not_active";
    case KMS_SIGN_REQ_ERR_CRL_PUBLISH:
        return "crl_publish_failed";
    case KMS_SIGN_REQ_ERR_CRL_STATE:
        return "crl_state_write";
    case KMS_SIGN_REQ_ERR_CRL_TOO_LARGE:
        return "crl_too_large";
    default:
        return "invalid";
    }
}

static int emit_error_frame(SSL* ssl, int rc, const char* err_detail)
{
    const char* name = wire_err_name(rc);
    /* duplicate serial: INVALID with cert_serial_duplicate */
    if (rc == KMS_SIGN_REQ_ERR_INVALID && err_detail != NULL &&
        strstr(err_detail, "cert_serial_duplicate") != NULL)
    {
        name = "cert_serial_duplicate";
    }
    char payload[256];
    int n = snprintf(payload, sizeof(payload), "{\"ok\":0,\"err\":\"%s\"}", name);
    if (n <= 0 || (size_t)n >= sizeof(payload))
    {
        return -1;
    }
    return send_frame(ssl, (const unsigned char*)payload, (size_t)n);
}

static unsigned long now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    return (unsigned long)(ts.tv_sec * 1000ul + (unsigned long)(ts.tv_nsec / 1000000ul));
}

static void audit_emit(KmsAuditLog* audit, int event_code, const char* event, int op, int result_code,
                       unsigned long session, const char* key_id, const char* serial, const char* fp,
                       const char* subject_cn, unsigned long crl_number, const char* crl_stage, const char* who)
{
    if (audit == NULL || audit->path[0] == '\0')
    {
        return;
    }
    KmsAuditEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ms = now_ms();
    ev.event_code = event_code;
    ev.op = op;
    ev.result_code = result_code;
    ev.session = session;
    ev.object_handle = 0ul;
    ev.crl_number = crl_number;
    if (key_id != NULL)
    {
        (void)snprintf(ev.key_id, sizeof(ev.key_id), "%s", key_id);
    }
    if (event != NULL)
    {
        (void)snprintf(ev.event, sizeof(ev.event), "%s", event);
    }
    if (serial != NULL)
    {
        (void)snprintf(ev.serial, sizeof(ev.serial), "%s", serial);
    }
    if (fp != NULL)
    {
        (void)snprintf(ev.fingerprint_sha256, sizeof(ev.fingerprint_sha256), "%s", fp);
    }
    if (subject_cn != NULL)
    {
        (void)snprintf(ev.subject_cn, sizeof(ev.subject_cn), "%s", subject_cn);
    }
    if (crl_stage != NULL)
    {
        (void)snprintf(ev.crl_stage, sizeof(ev.crl_stage), "%s", crl_stage);
    }
    if (who != NULL)
    {
        (void)snprintf(ev.who, sizeof(ev.who), "%s", who);
    }
    (void)kms_audit_log_write(audit, &ev);
}

static void parse_registry_write_err(const char* err, char* serial, size_t sc, char* fp, size_t fc, char* cn,
                                     size_t cc)
{
    if (serial != NULL && sc > 0u)
    {
        serial[0] = '\0';
    }
    if (fp != NULL && fc > 0u)
    {
        fp[0] = '\0';
    }
    if (cn != NULL && cc > 0u)
    {
        cn[0] = '\0';
    }
    if (err == NULL)
    {
        return;
    }
    const char* p;
    p = strstr(err, "serial=");
    if (p != NULL)
    {
        p += 7;
        size_t i = 0u;
        while (p[i] != '\0' && p[i] != ' ' && i + 1u < sc)
        {
            serial[i] = p[i];
            ++i;
        }
        if (sc > 0u)
        {
            serial[i] = '\0';
        }
    }
    p = strstr(err, "fp=");
    if (p != NULL)
    {
        p += 3;
        size_t i = 0u;
        while (p[i] != '\0' && p[i] != ' ' && i + 1u < fc)
        {
            fp[i] = p[i];
            ++i;
        }
        if (fc > 0u)
        {
            fp[i] = '\0';
        }
    }
    p = strstr(err, "cn=");
    if (p != NULL)
    {
        p += 3;
        size_t i = 0u;
        while (p[i] != '\0' && i + 1u < cc)
        {
            cn[i] = p[i];
            ++i;
        }
        if (cc > 0u)
        {
            cn[i] = '\0';
        }
    }
}


int kms_rest_server_handle_conn(const KmsServerConfig* cfg, int fd, const char* src_ip, char* err, size_t err_cap)
{
    if (cfg == NULL || fd < 0 || src_ip == NULL || src_ip[0] == '\0' || cfg->ca_file == NULL ||
        cfg->server_cert == NULL || cfg->server_key == NULL || cfg->acl_file == NULL || cfg->ip_acl_file == NULL)
    {
        set_err(err, err_cap, "参数非法");
        return KMS_TLS_ERR_INVALID;
    }
    if (err != NULL && err_cap > 0u)
    {
        err[0] = '\0';
    }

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
    KmsCertRegistry* registry = NULL;
    KmsAuditLog audit;
    int audit_active = 0;
    char peer_cn[257];
    int rc;
    int tls_established = 0;
    int responded = 0;
    int err_frame_rc = 0; /* 非零时用于错误帧的对外错误码（如 ACL 拒绝） */
    peer_cn[0] = '\0';

    memset(&audit, 0, sizeof(audit));
    if (cfg->audit_log_path != NULL && cfg->audit_log_path[0] != '\0')
    {
        (void)snprintf(audit.path, sizeof(audit.path), "%s", cfg->audit_log_path);
        audit.count = 0u;
        audit_active = 1;
    }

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
    tls_established = 1;

    /* ---- 2. 源 IP 校验 ---- */
    {
        KmsIpAcl ip_acl;
        memset(&ip_acl, 0, sizeof(ip_acl));
        int irc = kms_ip_acl_load(cfg->ip_acl_file, &ip_acl, err, err_cap);
        if (irc != KMS_IP_ACL_OK)
        {
            rc = KMS_IP_ACL_ERR_DENIED;
            err_frame_rc = KMS_SIGN_REQ_ERR_DENIED;
            goto fail;
        }
        int check = kms_ip_acl_check(&ip_acl, src_ip);
        if (check != KMS_IP_ACL_OK)
        {
            rc = KMS_IP_ACL_ERR_DENIED;
            err_frame_rc = KMS_SIGN_REQ_ERR_DENIED;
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

    /* ---- 3. 解析请求（结构化，未知/私钥字段拒绝） ---- */
    rc = kms_sign_request_parse((const char*)wire, wire_len, &req, err, err_cap);
    if (rc != KMS_SIGN_REQ_OK)
    {
        goto fail;
    }

    /* ---- 4. 证书访问控制（CN → op + key_id 最小权限） ---- */
    {
        KmsAclEntry entries[KMS_ACL_MAX_ENTRIES];
        size_t acl_count = 0u;
        int arc = kms_acl_load(cfg->acl_file, entries, KMS_ACL_MAX_ENTRIES, &acl_count, err, err_cap);
        if (arc != KMS_ACL_OK)
        {
            rc = KMS_ACL_ERR_DENIED;
            err_frame_rc = KMS_SIGN_REQ_ERR_DENIED;
            goto fail;
        }
        int tls_rc = kms_tls_peer_cert(ssl, &peer);
        if (tls_rc != KMS_TLS_OK || peer == NULL)
        {
            rc = KMS_ACL_ERR_DENIED;
            err_frame_rc = KMS_SIGN_REQ_ERR_DENIED;
            set_err(err, err_cap, "无客户端证书");
            goto fail;
        }
        int auth = kms_acl_authorize(entries, acl_count, peer, req.op, req.key_id);
        if (auth != KMS_ACL_OK)
        {
            rc = KMS_ACL_ERR_DENIED;
            err_frame_rc = KMS_SIGN_REQ_ERR_DENIED;
            set_err(err, err_cap, "证书访问控制拒绝");
            goto fail;
        }
        /* 提取 peer CN 供审计 who */
        {
            int nidx = X509_NAME_get_index_by_NID(X509_get_subject_name(peer), NID_commonName, -1);
            if (nidx >= 0)
            {
                X509_NAME_ENTRY* ne = X509_NAME_get_entry(X509_get_subject_name(peer), nidx);
                ASN1_STRING* nd = ne ? X509_NAME_ENTRY_get_data(ne) : NULL;
                if (nd != NULL)
                {
                    unsigned char* utf8 = NULL;
                    int un = ASN1_STRING_to_UTF8(&utf8, nd);
                    if (un > 0 && utf8 != NULL)
                    {
                        size_t cpy = (size_t)un < 256u ? (size_t)un : 256u;
                        memcpy(peer_cn, utf8, cpy);
                        peer_cn[cpy] = '\0';
                        OPENSSL_free(utf8);
                    }
                }
            }
        }
    }

    /* ---- 5. 打开注册表（op 2/3/4/5/6 需要；其他可选但打开无害） ---- */
    if (cfg->cert_registry_path != NULL && cfg->cert_registry_path[0] != '\0')
    {
        int rrc = kms_cert_registry_open(cfg->cert_registry_path, &registry, audit_active ? &audit : NULL, err, err_cap);
        if (rrc != KMS_CERT_REG_OK)
        {
            rc = KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT;
            set_err(err, err_cap, "注册表打开失败");
            goto fail;
        }
    }

    /* S6.2: op6 恢复钩子 */
    if (req.op == KMS_SIGN_OP_CRL_PUBLISH && cfg->cert_registry_path != NULL && cfg->crl_output_path != NULL)
    {
        KmsCrlState rec_st;
        int recovered = 0;
        char recovery[64];
        recovery[0] = '\0';
        char rerr[128];
        int lrrc = kms_crl_state_load_recover(cfg->cert_registry_path, cfg->crl_output_path, &rec_st, &recovered, recovery,
                                              sizeof(recovery), rerr, sizeof(rerr));
        if (lrrc == KMS_CRL_PUB_OK && recovered && audit_active)
        {
            unsigned long rn = rec_st.has_pending ? (unsigned long)rec_st.pending_crl_number : (unsigned long)rec_st.crl_number;
            /* recovery 已清 pending；用 crl_number */
            rn = (unsigned long)rec_st.crl_number;
            audit_emit(&audit, KMS_AUDIT_EVT_CRL_PUBLISH_RECOVERED, "CRL_PUBLISH_RECOVERED", 6, 0, 0ul, "", "", "", "", rn,
                       recovery, "");
        }
        /* 恢复幂等：失败不阻断主流程？契约未明确；保持可控失败 */
        if (lrrc != KMS_CRL_PUB_OK)
        {
            rc = KMS_SIGN_REQ_ERR_CRL_STATE;
            set_err(err, err_cap, "crl state recover failed");
            goto fail;
        }
    }

    /* ---- 6. 会话池获取 + 业务 dispatch ---- */
    if (req.op == KMS_SIGN_OP_SIGN || req.op == KMS_SIGN_OP_ISSUE || req.op == KMS_SIGN_OP_CRL_PUBLISH)
    {
        int pool_rc = kms_pool_acquire(&session);
        if (pool_rc != KMS_ERR_POOL_OK)
        {
            char tmp[128];
            (void)snprintf(tmp, sizeof(tmp), "获取 HSM 会话失败(pool_rc=%d)", pool_rc);
            set_err(err, err_cap, tmp);
            rc = KMS_SIGN_REQ_ERR_PKCS11;
            goto fail;
        }
        session_held = 1;
    }

    {
        KmsSignDispatchCtx dctx;
        memset(&dctx, 0, sizeof(dctx));
        dctx.session = session;
        dctx.registry = registry;
        dctx.cert_registry_path = cfg->cert_registry_path;
        dctx.crl_output_path = cfg->crl_output_path;
        dctx.crl_validity_seconds = cfg->crl_validity_seconds;
        dctx.ca_key_id = cfg->ca_key_id;
        dctx.ca_key_algorithm = 0;
        dctx.issuer_cn = cfg->crl_issuer_cn;
        dctx.audit = audit_active ? &audit : NULL;
        if (req.op == KMS_SIGN_OP_CRL_PUBLISH && dctx.ca_key_id != NULL && dctx.ca_key_id[0] != '\0' &&
            session != CK_INVALID_HANDLE)
        {
            KmsKeyMeta km;
            memset(&km, 0, sizeof(km));
            if (kms_key_find_by_label(session, dctx.ca_key_id, &km) == KMS_KEY_OK)
            {
                dctx.ca_key_algorithm = km.algorithm;
                kms_key_meta_free(&km);
            }
        }
        rc = kms_sign_request_handle_ctx(&dctx, &req, &resp, err, err_cap);
    }

    /* ---- 7. 审计记录 ---- */
    if (audit_active)
    {
        int a_result = (rc == KMS_SIGN_REQ_OK) ? 0 : rc;
        if (req.op == KMS_SIGN_OP_ISSUE)
        {
            if (rc == KMS_SIGN_REQ_OK)
            {
                const unsigned char* p = resp.cert_der;
                X509* x = d2i_X509(NULL, &p, (long)resp.cert_der_len);
                char serial[65] = {0};
                char fp[65] = {0};
                char cn[257] = {0};
                if (x != NULL)
                {
                    const ASN1_INTEGER* sn = X509_get0_serialNumber(x);
                    if (sn != NULL)
                    {
                        BIGNUM* bn = ASN1_INTEGER_to_BN(sn, NULL);
                        if (bn != NULL)
                        {
                            char* hex = BN_bn2hex(bn);
                            if (hex != NULL)
                            {
                                size_t hlen = strlen(hex);
                                if (hlen > 64u)
                                {
                                    hlen = 64u;
                                }
                                for (size_t i = 0u; i < hlen; ++i)
                                {
                                    char c = hex[i];
                                    serial[i] = (c >= 'A' && c <= 'F') ? (char)(c - 'A' + 'a') : c;
                                }
                                serial[hlen] = '\0';
                                OPENSSL_free(hex);
                            }
                            BN_free(bn);
                        }
                    }
                    unsigned char md[32];
                    unsigned int mdlen = 0u;
                    if (X509_digest(x, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32u)
                    {
                        static const char* hexd = "0123456789abcdef";
                        for (unsigned int i = 0u; i < 32u; ++i)
                        {
                            fp[i * 2u] = hexd[(md[i] >> 4) & 0xFu];
                            fp[i * 2u + 1u] = hexd[md[i] & 0xFu];
                        }
                        fp[64] = '\0';
                    }
                    int idx = X509_NAME_get_index_by_NID(X509_get_subject_name(x), NID_commonName, -1);
                    if (idx >= 0)
                    {
                        X509_NAME_ENTRY* e = X509_NAME_get_entry(X509_get_subject_name(x), idx);
                        ASN1_STRING* d = e ? X509_NAME_ENTRY_get_data(e) : NULL;
                        if (d != NULL)
                        {
                            unsigned char* utf8 = NULL;
                            int un = ASN1_STRING_to_UTF8(&utf8, d);
                            if (un > 0 && utf8 != NULL)
                            {
                                size_t cpy = (size_t)un < 256u ? (size_t)un : 256u;
                                memcpy(cn, utf8, cpy);
                                cn[cpy] = '\0';
                                OPENSSL_free(utf8);
                            }
                        }
                    }
                    X509_free(x);
                }
                audit_emit(&audit, KMS_AUDIT_EVT_CERT_ISSUE, "CERT_ISSUE", 2, 0, (unsigned long)session, req.key_id, serial,
                           fp, cn, 0ul, "", "");
            }
            else if (rc == KMS_SIGN_REQ_ERR_REGISTRY_WRITE)
            {
                char serial[65] = {0};
                char fp[65] = {0};
                char cn[257] = {0};
                parse_registry_write_err(err, serial, sizeof(serial), fp, sizeof(fp), cn, sizeof(cn));
                audit_emit(&audit, KMS_AUDIT_EVT_CERT_ISSUE_REGISTRY_FAIL, "CERT_ISSUE_REGISTRY_FAIL", 2,
                           KMS_SIGN_REQ_ERR_REGISTRY_WRITE, (unsigned long)session, req.key_id, serial, fp, cn, 0ul, "", "");
            }
        }
        else if (req.op == KMS_SIGN_OP_CERT_QUERY)
        {
            const char* serial = req.has_serial ? req.serial : "";
            const char* fp = req.has_fingerprint ? req.fingerprint_sha256 : "";
            audit_emit(&audit, KMS_AUDIT_EVT_CERT_QUERY, "CERT_QUERY", 3, a_result, 0ul, "", serial, fp, "", 0ul, "", "");
        }
        else if (req.op == KMS_SIGN_OP_CERT_LIST)
        {
            audit_emit(&audit, KMS_AUDIT_EVT_CERT_LIST, "CERT_LIST", 4, a_result, 0ul, "", "", "", "", 0ul, "", "");
        }
        else if (req.op == KMS_SIGN_OP_CERT_REVOKE)
        {
            char reason_stage[32];
            (void)snprintf(reason_stage, sizeof(reason_stage), "reason=%d", req.has_revoke_reason ? req.revoke_reason : 0);
            const char* serial = req.has_serial ? req.serial : "";
            char subject_cn[257];
            char fp[65];
            subject_cn[0] = '\0';
            fp[0] = '\0';
            if (registry != NULL && req.has_serial)
            {
                KmsCertRecord rec;
                memset(&rec, 0, sizeof(rec));
                char qerr[128];
                if (kms_cert_registry_query(registry, req.serial, NULL, &rec, qerr, sizeof(qerr)) == KMS_CERT_REG_OK)
                {
                    (void)snprintf(subject_cn, sizeof(subject_cn), "%s", rec.subject_cn);
                    (void)snprintf(fp, sizeof(fp), "%s", rec.fingerprint_sha256);
                }
                kms_cert_record_free(&rec);
            }
            audit_emit(&audit, KMS_AUDIT_EVT_CERT_REVOKE, "CERT_REVOKE", 5, a_result, 0ul, "", serial, fp, subject_cn, 0ul,
                       reason_stage, peer_cn);
            if (rc == KMS_SIGN_REQ_OK && cfg->cert_registry_path != NULL)
            {
                char serr[128];
                (void)kms_crl_state_mark_stale(cfg->cert_registry_path, serr, sizeof(serr));
            }
        }
        else if (req.op == KMS_SIGN_OP_CRL_PUBLISH)
        {
            unsigned long crl_num = 0ul;
            const char* stage = "fail_step1";
            if (rc == KMS_SIGN_REQ_OK)
            {
                stage = "finalized";
                /* parse crl_number from response json */
                if (resp.json_body != NULL)
                {
                    const char* p = strstr(resp.json_body, "\"crl_number\":");
                    if (p != NULL)
                    {
                        p += strlen("\"crl_number\":");
                        crl_num = strtoul(p, NULL, 10);
                    }
                }
            }
            else if (rc == KMS_SIGN_REQ_ERR_CRL_STATE)
            {
                stage = "fail_step5";
                if (cfg->cert_registry_path != NULL)
                {
                    KmsCrlState st;
                    char serr[128];
                    if (kms_crl_state_read(cfg->cert_registry_path, &st, serr, sizeof(serr)) == KMS_CRL_PUB_OK)
                    {
                        crl_num = (unsigned long)st.crl_number;
                    }
                }
            }
            else if (rc == KMS_SIGN_REQ_ERR_CRL_TOO_LARGE)
            {
                stage = "fail_step2";
                if (cfg->cert_registry_path != NULL)
                {
                    KmsCrlState st;
                    char serr[128];
                    if (kms_crl_state_read(cfg->cert_registry_path, &st, serr, sizeof(serr)) == KMS_CRL_PUB_OK && st.has_pending)
                    {
                        crl_num = (unsigned long)st.pending_crl_number;
                    }
                }
            }
            else if (rc == KMS_SIGN_REQ_ERR_CRL_PUBLISH)
            {
                stage = "fail_step2";
                if (cfg->cert_registry_path != NULL)
                {
                    KmsCrlState st;
                    char serr[128];
                    if (kms_crl_state_read(cfg->cert_registry_path, &st, serr, sizeof(serr)) == KMS_CRL_PUB_OK && st.has_pending)
                    {
                        crl_num = (unsigned long)st.pending_crl_number;
                    }
                }
            }
            else
            {
                stage = "fail_step1";
                crl_num = 0ul;
            }
            audit_emit(&audit, KMS_AUDIT_EVT_CRL_PUBLISH, "CRL_PUBLISH", 6, a_result, 0ul, "", "", "", "", crl_num, stage, "");
        }
    }

    if (rc != KMS_SIGN_REQ_OK)
    {
        /* 错误响应统一在 fail 处尽力发送 */
        goto fail;
    }

    /* ---- 8. 写回响应 ---- */
    if (req.op == KMS_SIGN_OP_CERT_QUERY || req.op == KMS_SIGN_OP_CERT_LIST)
    {
        if (resp.json_body == NULL || send_frame(ssl, (const unsigned char*)resp.json_body, resp.json_body_len) != 0)
        {
            rc = KMS_SIGN_REQ_ERR_SIGN;
            set_err(err, err_cap, "响应写回失败");
            goto fail;
        }
    }
    else
    {
        const char* field = req.op == KMS_SIGN_OP_SIGN ? "sig_b64" : "cert_der_b64";
        const unsigned char* raw = req.op == KMS_SIGN_OP_SIGN ? resp.sig : resp.cert_der;
        size_t raw_len = req.op == KMS_SIGN_OP_SIGN ? resp.sig_len : resp.cert_der_len;
        int wrc = emit_b64_frame(ssl, field, raw, raw_len);
        if (wrc != 0)
        {
            rc = KMS_SIGN_REQ_ERR_SIGN;
            set_err(err, err_cap, "响应写回失败");
            goto fail;
        }
    }

    rc = KMS_SIGN_REQ_OK;
    responded = 1;

fail:
    /* TLS 已建立且尚未写回响应时，尽力发送错误帧，避免客户端只看到连接中断 */
    if (tls_established && !responded && rc != KMS_SIGN_REQ_OK)
    {
        (void)emit_error_frame(ssl, err_frame_rc != 0 ? err_frame_rc : rc, err);
    }
    if (session_held)
    {
        (void)kms_pool_release(session);
    }
    if (registry != NULL)
    {
        kms_cert_registry_close(registry);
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
