/*
 * tests/unit/test_server_config.c — R4-06 配置集中管理单元测试
 * 固定键读回 / # 注释 / trim / 未知键拒 / 非法值拒 / 无 PIN 字面量 / 映射 rest+pin / kms_policy_load / kms_mtls_client_config_load。
 */
#include "server_config.h"

#include "cert_policy.h"
#include "mtls_client.h"
#include "pin_provider.h"
#include "rest_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, (msg));                                             \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

/* 在 root 前缀下定位样例（make 在根目录运行；测试也容忍 build/bin 运行目录） */
static const char* repo_path(char* buf, size_t cap, const char* rel)
{
    const char* env = getenv("KMS_ROOT");
    const char* root = (env != NULL && env[0] != '\0') ? env : ".";
    (void)snprintf(buf, cap, "%s/%s", root, rel);
    FILE* probe = fopen(buf, "r");
    if (probe != NULL)
    {
        fclose(probe);
        return buf;
    }
    (void)snprintf(buf, cap, "%s", rel);
    return buf;
}

int main(void)
{
    (void)system("mkdir -p build/bin");
    char err[512];
    char pathbuf[1024];

    /* 契约常量 */
    CHECK(KMS_CFG_OK == 0 && KMS_CFG_ERR_INVALID == -1 && KMS_CFG_ERR_IO == -2 && KMS_CFG_ERR_FORMAT == -3 &&
              KMS_CFG_ERR_NOMEM == -4,
          "KMS_CFG_* 错误码");
    CHECK(KMS_CFG_STR_MAX == 512u, "KMS_CFG_STR_MAX");

    /* 加载官方样例：固定键全部读回 */
    KmsServerSettings cfg;
    memset(&cfg, 0, sizeof(cfg));
    const char* sample = repo_path(pathbuf, sizeof(pathbuf), "config/kms-server.conf.example");
    memset(err, 0, sizeof(err));
    int rc = kms_server_config_load(sample, &cfg, err, sizeof(err));
    if (rc != KMS_CFG_OK)
    {
        fprintf(stderr, "load rc=%d err=%s\n", rc, err);
    }
    CHECK(rc == KMS_CFG_OK, "加载 kms-server.conf.example");
    CHECK(cfg.pkcs11_lib[0] != '\0', "pkcs11.lib 读回");
    CHECK(cfg.pkcs11_token_label[0] != '\0', "pkcs11.token_label 读回");
    CHECK(cfg.key_label[0] != '\0', "key.label 读回");
    CHECK(cfg.cert_policy_file[0] != '\0', "cert.policy.file 读回");
    CHECK(cfg.tls_ca_file[0] != '\0', "tls.ca 读回");
    CHECK(cfg.tls_cert_file[0] != '\0', "tls.crt 读回");
    CHECK(cfg.tls_key_file[0] != '\0', "tls.key 读回");
    CHECK(cfg.tls_min_version != 0, "tls.min_version 读回");
    CHECK(strcmp(cfg.listen_addr, "127.0.0.1") == 0, "listen_addr=127.0.0.1");
    CHECK(cfg.port > 0 && cfg.port <= 65535, "port 读回");
    CHECK(cfg.network_zone[0] != '\0', "network_zone 读回");
    CHECK(cfg.acl_file[0] != '\0', "acl.file 读回");
    CHECK(cfg.ip_acl_file[0] != '\0', "ip_acl.file 读回");
    CHECK(cfg.pin_source == KMS_PIN_SOURCE_ENV || cfg.pin_source == KMS_PIN_SOURCE_FILE, "pin.source 读回");
    CHECK(cfg.pin_env_name[0] != '\0' || cfg.pin_file_path[0] != '\0', "pin.env|pin.file 读回");

    /* validate 通过 */
    memset(err, 0, sizeof(err));
    CHECK(kms_server_config_validate(&cfg, err, sizeof(err)) == KMS_CFG_OK, "validate 样例通过");

    /* 无 PIN 字面量 */
    CHECK(kms_server_config_no_pin_literal(sample) == 1, "样例无 PIN 字面量");

    /* kms_server_config_to_rest 映射，不改 KmsServerConfig 接口 */
    KmsServerConfig rest;
    memset(&rest, 0, sizeof(rest));
    CHECK(kms_server_config_to_rest(NULL, &rest) == KMS_CFG_ERR_INVALID, "to_rest NULL in");
    CHECK(kms_server_config_to_rest(&cfg, NULL) == KMS_CFG_ERR_INVALID, "to_rest NULL out");
    CHECK(kms_server_config_to_rest(&cfg, &rest) == KMS_CFG_OK, "to_rest");
    CHECK(rest.ca_file != NULL && strcmp(rest.ca_file, cfg.tls_ca_file) == 0, "tls.ca → ca_file");
    CHECK(rest.server_cert != NULL && strcmp(rest.server_cert, cfg.tls_cert_file) == 0, "tls.crt → server_cert");
    CHECK(rest.server_key != NULL && strcmp(rest.server_key, cfg.tls_key_file) == 0, "tls.key → server_key");
    CHECK(rest.acl_file != NULL && strcmp(rest.acl_file, cfg.acl_file) == 0, "acl.file → acl_file");
    CHECK(rest.ip_acl_file != NULL && strcmp(rest.ip_acl_file, cfg.ip_acl_file) == 0, "ip_acl.file → ip_acl_file");
    CHECK(rest.listen_addr != NULL && strcmp(rest.listen_addr, cfg.listen_addr) == 0, "listen_addr");
    CHECK(rest.port == cfg.port, "port");

    /* kms_server_config_pin 映射 KmsPinConfig，不含 PIN 值 */
    KmsPinConfig pin;
    memset(&pin, 0, sizeof(pin));
    CHECK(kms_server_config_pin(NULL, &pin) == KMS_CFG_ERR_INVALID, "pin NULL in");
    CHECK(kms_server_config_pin(&cfg, NULL) == KMS_CFG_ERR_INVALID, "pin NULL out");
    CHECK(kms_server_config_pin(&cfg, &pin) == KMS_CFG_OK, "pin 映射");
    CHECK(pin.source == KMS_PIN_SOURCE_ENV || pin.source == KMS_PIN_SOURCE_FILE, "pin.source");
    CHECK(pin.agent_cb == NULL, "不注入 agent");
    /* 不返回 PIN 值：env_name/file_path 仅名/路径 */
    if (pin.source == KMS_PIN_SOURCE_ENV)
    {
        CHECK(pin.env_name != NULL && pin.env_name[0] != '\0', "env_name");
    }
    if (pin.source == KMS_PIN_SOURCE_FILE)
    {
        CHECK(pin.file_path != NULL && pin.file_path[0] != '\0', "file_path");
    }

    /* kms_policy_load 可加载 cert.policy.file 产物 */
    {
        KmsCertPolicy pol;
        char perr[256];
        memset(&pol, 0, sizeof(pol));
        const char* polpath = cfg.cert_policy_file;
        int prc = kms_policy_load(polpath, &pol, perr, sizeof(perr));
        if (prc != KMS_POLICY_OK)
        {
            /* 样例里的路径可能相对仓库根；再试官方样例路径 */
            prc = kms_policy_load(repo_path(pathbuf, sizeof(pathbuf), "config/cert-policy.example"), &pol, perr,
                                  sizeof(perr));
        }
        CHECK(prc == KMS_POLICY_OK, "kms_policy_load cert.policy.file");
    }

    /* 官方 cert-policy 样例可加载 */
    {
        KmsCertPolicy pol;
        char perr[256];
        CHECK(kms_policy_load(repo_path(pathbuf, sizeof(pathbuf), "config/cert-policy.example"), &pol, perr,
                              sizeof(perr)) == KMS_POLICY_OK,
              "kms_policy_load config/cert-policy.example");
    }

    /* ---- 最小临时配置：# 注释 / 空行 / trim / 未知键拒 / 非法值拒 ---- */
    const char* tmp = "build/bin/cfg_test.conf";
    {
        FILE* fp = fopen(tmp, "w");
        CHECK(fp != NULL, "写临时配置");
        fputs("# 注释行\n"
              "\n"
              "   \n"
              "  pkcs11.lib   =   /opt/hsm/lib.so   \n"
              "pkcs11.token_label= token-a\n"
              "key.label=signing-key\n"
              "cert.policy.file=config/cert-policy.example\n"
              "tls.ca=/etc/kms/ca.crt\n"
              "tls.crt=/etc/kms/s.crt\n"
              "tls.key=/etc/kms/s.key\n"
              "tls.min_version=1.2\n"
              "listen_addr=127.0.0.1\n"
              "port=8443\n"
              "network_zone=dmz-kms\n"
              "acl.file=config/acl.example\n"
              "ip_acl.file=config/ip_acl.example\n"
              "pin.source=env\n"
              "pin.env=KMS_PIN\n"
              "pin.file=/etc/kms/pin-file\n"
              "# trailing comment\n",
              fp);
        fclose(fp);
    }
    memset(&cfg, 0, sizeof(cfg));
    memset(err, 0, sizeof(err));
    CHECK(kms_server_config_load(tmp, &cfg, err, sizeof(err)) == KMS_CFG_OK, "临时配置加载");
    CHECK(strcmp(cfg.pkcs11_lib, "/opt/hsm/lib.so") == 0, "trim 值");
    CHECK(strcmp(cfg.pkcs11_token_label, "token-a") == 0, "token_label");
    CHECK(strcmp(cfg.key_label, "signing-key") == 0, "key.label");
    CHECK(cfg.port == 8443, "port=8443");
    CHECK(cfg.pin_source == KMS_PIN_SOURCE_ENV, "pin.source=env");
    CHECK(strcmp(cfg.pin_env_name, "KMS_PIN") == 0, "pin.env=KMS_PIN");
    CHECK(kms_server_config_validate(&cfg, err, sizeof(err)) == KMS_CFG_OK, "临时配置 validate");

    /* 未知键拒 */
    {
        FILE* fp = fopen(tmp, "w");
        fputs("unknown.key=1\n", fp);
        fclose(fp);
    }
    CHECK(kms_server_config_load(tmp, &cfg, err, sizeof(err)) == KMS_CFG_ERR_FORMAT, "未知键拒");

    /* 未知 pin 值键被拒 */
    {
        const char* bad_pin_keys[] = {"pin=1234", "pin.value=1234", "password=1234", "secret=1234", "pin.literal=x"};
        for (size_t i = 0u; i < sizeof(bad_pin_keys) / sizeof(bad_pin_keys[0]); i++)
        {
            FILE* fp = fopen(tmp, "w");
            fprintf(fp, "%s\n", bad_pin_keys[i]);
            fclose(fp);
            CHECK(kms_server_config_load(tmp, &cfg, err, sizeof(err)) != KMS_CFG_OK, "未知 pin 值键被拒");
            CHECK(kms_server_config_no_pin_literal(tmp) == 0, "no_pin_literal 发现 pin 字面量");
        }
    }

    /* 非法值拒：先写完整合法集合，再用非法值覆盖对应键 */
    {
        struct BadCase { const char* key; const char* value; };
        const struct BadCase bad[] = {{"port", "abc"},     {"port", "0"},       {"port", "-1"},   {"port", "99999"},
                                      {"port", "8443x"},   {"tls.min_version", "1.1"}, {"tls.min_version", "1.3"},
                                      {"pin.source", "agent"}, {"pin.source", "foo"}};
        for (size_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++)
        {
            char fullfile[4096];
            int n = snprintf(fullfile, sizeof(fullfile),
                             "pkcs11.lib=/x\npkcs11.token_label=t\nkey.label=k\ncert.policy.file=p\n"
                             "tls.ca=a\ntls.crt=b\ntls.key=c\ntls.min_version=1.2\nlisten_addr=127.0.0.1\n"
                             "port=8443\nnetwork_zone=z\nacl.file=a\nip_acl.file=i\npin.source=env\n"
                             "pin.env=KMS_PIN\npin.file=f\n%s=%s\n",
                             bad[i].key, bad[i].value);
            CHECK(n > 0 && (size_t)n < sizeof(fullfile), "构造测试文件");
            /* 把非法键放到前面，合法放后面是未定义；改为只保留一份：写合法时跳过被覆盖键 */
            FILE* fp = fopen(tmp, "w");
            CHECK(fp != NULL, "写非法值文件");
            /* 写完整合法集合但跳过被覆盖键，再写非法项 */
            const char* base =
                "pkcs11.lib=/x\npkcs11.token_label=t\nkey.label=k\ncert.policy.file=p\n"
                "tls.ca=a\ntls.crt=b\ntls.key=c\nlisten_addr=127.0.0.1\nnetwork_zone=z\nacl.file=a\n"
                "ip_acl.file=i\npin.source=env\npin.env=KMS_PIN\npin.file=f\n";
            /* 默认补上合法 tls.min_version/port，除非被覆盖 */
            (void)fputs(base, fp);
            if (strcmp(bad[i].key, "tls.min_version") != 0)
            {
                (void)fputs("tls.min_version=1.2\n", fp);
            }
            if (strcmp(bad[i].key, "port") != 0)
            {
                (void)fputs("port=8443\n", fp);
            }
            (void)fprintf(fp, "%s=%s\n", bad[i].key, bad[i].value);
            fclose(fp);
            int brc = kms_server_config_load(tmp, &cfg, err, sizeof(err));
            int vrc = KMS_CFG_OK;
            if (brc == KMS_CFG_OK)
            {
                vrc = kms_server_config_validate(&cfg, err, sizeof(err));
            }
            CHECK(brc != KMS_CFG_OK || vrc != KMS_CFG_OK, "非法值拒");
        }
    }

    /* validate 必填非空 */
    {
        KmsServerSettings empty;
        memset(&empty, 0, sizeof(empty));
        CHECK(kms_server_config_validate(&empty, err, sizeof(err)) != KMS_CFG_OK, "空配置 validate 拒");
        CHECK(kms_server_config_validate(NULL, err, sizeof(err)) == KMS_CFG_ERR_INVALID, "validate NULL");
    }

    /* load 参数校验 */
    CHECK(kms_server_config_load(NULL, &cfg, err, sizeof(err)) == KMS_CFG_ERR_INVALID, "load NULL path");
    CHECK(kms_server_config_load(tmp, NULL, err, sizeof(err)) == KMS_CFG_ERR_INVALID, "load NULL out");
    CHECK(kms_server_config_load("build/no_such_file_xyz.conf", &cfg, err, sizeof(err)) == KMS_CFG_ERR_IO,
          "load 不存在文件 IO");
    CHECK(kms_server_config_no_pin_literal("build/no_such_file_xyz.conf") != 1, "no_pin_literal 不存在文件");
    CHECK(kms_server_config_no_pin_literal(NULL) != 1, "no_pin_literal NULL");

    /* kms_mtls_client_config_load 读回 KmsMtlsClientSettings */
    {
        KmsMtlsClientSettings m;
        memset(&m, 0, sizeof(m));
        memset(err, 0, sizeof(err));
        const char* mp = repo_path(pathbuf, sizeof(pathbuf), "config/mtls-client.conf.example");
        int mrc = kms_mtls_client_config_load(mp, &m, err, sizeof(err));
        if (mrc != 0)
        {
            fprintf(stderr, "mtls client rc=%d err=%s\n", mrc, err);
        }
        CHECK(mrc == 0, "kms_mtls_client_config_load 样例");
        CHECK(m.target_count >= 1u && m.target_count <= KMS_CLIENT_MAX_TARGETS, "targets 1..MAX");
        CHECK(m.targets[0].host[0] != '\0' && m.targets[0].port > 0, "target[0]");
        CHECK(m.tls_ca_file[0] != '\0' && m.tls_cert_file[0] != '\0' && m.tls_key_file[0] != '\0', "mtls certs");
        CHECK(m.policy.timeout_ms > 0, "timeout_ms>0");
        CHECK(m.policy.max_retries >= 0, "max_retries>=0");
        CHECK(m.policy.failover == 0 || m.policy.failover == 1, "failover");
        /* 多实例样例 */
        CHECK(m.target_count >= 2u, "多实例 targets");
    }

    printf("ALL PASS test_server_config\n");
    return 0;
}
