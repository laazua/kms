/*
 * src/cert_chain.c — C3-08 证书链验证实现
 *
 * 仅用 OpenSSL X509_STORE / X509_STORE_CTX / X509_verify_cert 验证公开材料。
 * 信任锚只由调用方显式传入的根 CA 证书提供：只 add_cert(trust_anchor)，
 * 不调用 X509_STORE_set_default_paths、不依赖 SSL_CERT_FILE、不从待验链自选锚点。
 * 本模块无 PKCS#11 调用、无私钥入参。
 */
#include "cert_chain.h"

#include <openssl/x509_vfy.h>

#include <stdio.h>
#include <string.h>

int kms_chain_verify(X509* leaf, X509* const* untrusted, size_t untrusted_count, X509* trust_anchor, char* err,
                     size_t err_cap)
{
    if (err == NULL || err_cap == 0u)
    {
        return KMS_CHAIN_ERR_INVALID;
    }
    err[0] = '\0';
    if (leaf == NULL || trust_anchor == NULL || (untrusted_count > 0u && untrusted == NULL))
    {
        (void)snprintf(err, err_cap, "证书链参数非法：终端证书/信任锚/中间证书数组缺失");
        return KMS_CHAIN_ERR_INVALID;
    }

    X509_STORE* store = X509_STORE_new();
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    STACK_OF(X509)* intermediates = sk_X509_new_null();
    int rc = KMS_CHAIN_ERR_ALLOC;
    if (store == NULL || ctx == NULL || intermediates == NULL)
    {
        (void)snprintf(err, err_cap, "证书链验证分配失败");
        goto done;
    }
    if (X509_STORE_add_cert(store, trust_anchor) != 1)
    {
        (void)snprintf(err, err_cap, "信任锚加入 X509_STORE 失败");
        rc = KMS_CHAIN_ERR_VERIFY;
        goto done;
    }
    for (size_t i = 0u; i < untrusted_count; ++i)
    {
        if (untrusted[i] == NULL || sk_X509_push(intermediates, untrusted[i]) == 0)
        {
            (void)snprintf(err, err_cap, "中间证书数组第 %zu 项非法", i);
            rc = KMS_CHAIN_ERR_INVALID;
            goto done;
        }
    }
    if (X509_STORE_CTX_init(ctx, store, leaf, intermediates) != 1)
    {
        (void)snprintf(err, err_cap, "X509_STORE_CTX 初始化失败");
        goto done;
    }

    if (X509_verify_cert(ctx) == 1)
    {
        rc = KMS_CHAIN_OK;
        err[0] = '\0';
    }
    else
    {
        int code = X509_STORE_CTX_get_error(ctx);
        const char* reason = X509_verify_cert_error_string((long)code);
        (void)snprintf(err, err_cap, "证书链验证失败（%d）：%s", code, reason != NULL ? reason : "未知原因");
        rc = KMS_CHAIN_ERR_VERIFY;
    }

done:
    /* intermediates 只借用调用方的 X509 指针，不释放元素。 */
    sk_X509_free(intermediates);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return rc;
}
