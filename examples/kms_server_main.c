/*
 * examples/kms_server_main.c — 最小 KMS mTLS 服务端示例
 *
 * 用法: ./target/kms_server <config_path>
 * 配置见 config/kms-server.conf.example。PIN 仅通过 pin.source=env 指定的环境变量注入。
 * 不含任何 PIN/私钥字面量；私钥不出 HSM。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pkcs11_adapter.h"
#include "rest_server.h"
#include "server_config.h"
#include "session_pool.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int parse_ipv4(const char* ip, struct in_addr* out)
{
    if (ip == NULL || out == NULL)
    {
        return -1;
    }
    return inet_pton(AF_INET, ip, out) == 1 ? 0 : -1;
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        fprintf(stderr, "用法: %s <config_path>\n", argv[0]);
        return 2;
    }

    const char* cfg_path = argv[1];
    KmsServerSettings settings;
    memset(&settings, 0, sizeof(settings));
    char err[512];

    if (kms_server_config_load(cfg_path, &settings, err, sizeof(err)) != KMS_CFG_OK)
    {
        fprintf(stderr, "加载配置失败: %s\n", err);
        return 1;
    }
    if (kms_server_config_validate(&settings, err, sizeof(err)) != KMS_CFG_OK)
    {
        fprintf(stderr, "配置校验失败: %s\n", err);
        return 1;
    }

    KmsPinConfig pin_cfg;
    memset(&pin_cfg, 0, sizeof(pin_cfg));
    if (kms_server_config_pin(&settings, &pin_cfg) != KMS_CFG_OK)
    {
        fprintf(stderr, "PIN 配置解析失败\n");
        return 1;
    }
    if (pin_cfg.source != KMS_PIN_SOURCE_ENV || pin_cfg.env_name == NULL || pin_cfg.env_name[0] == '\0')
    {
        fprintf(stderr, "本示例仅支持 pin.source=env；请设置 pin.source=env 和 pin.env\n");
        return 1;
    }

    int rc = kms_pool_init(pin_cfg.env_name, 8u, 5000L);
    if (rc != 0)
    {
        fprintf(stderr, "会话池初始化失败: %d（检查 HSM/PKCS11 库与 PIN 环境变量）\n", rc);
        return 1;
    }

    if (settings.pkcs11_token_label[0] != '\0')
    {
        if (kms_pkcs11_resolve_slot_by_token_label(settings.pkcs11_token_label) != 0)
        {
            fprintf(stderr, "未找到 token label 对应 slot: %s\n", settings.pkcs11_token_label);
            (void)kms_pool_finalize();
            return 1;
        }
    }

    KmsServerConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (kms_server_config_to_rest(&settings, &cfg) != KMS_CFG_OK)
    {
        fprintf(stderr, "配置映射失败\n");
        (void)kms_pool_finalize();
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0)
    {
        perror("socket");
        (void)kms_pool_finalize();
        return 1;
    }
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)cfg.port);
    if (parse_ipv4(cfg.listen_addr, &addr.sin_addr) != 0)
    {
        fprintf(stderr, "listen_addr 非法 IPv4: %s\n", cfg.listen_addr ? cfg.listen_addr : "(null)");
        close(lfd);
        (void)kms_pool_finalize();
        return 1;
    }

    if (bind(lfd, (struct sockaddr*)&addr, sizeof(addr)) != 0)
    {
        perror("bind");
        close(lfd);
        (void)kms_pool_finalize();
        return 1;
    }
    if (listen(lfd, 16) != 0)
    {
        perror("listen");
        close(lfd);
        (void)kms_pool_finalize();
        return 1;
    }

    fprintf(stdout, "kms_server 监听 %s:%d（Ctrl+C 停止）\n", cfg.listen_addr, cfg.port);
    fflush(stdout);

    while (!g_stop)
    {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(lfd, (struct sockaddr*)&peer, &plen);
        if (cfd < 0)
        {
            if (errno == EINTR && g_stop)
            {
                break;
            }
            if (errno == EINTR)
            {
                continue;
            }
            perror("accept");
            continue;
        }

        char src_ip[INET_ADDRSTRLEN];
        const char* ip = inet_ntop(AF_INET, &peer.sin_addr, src_ip, sizeof(src_ip));
        if (ip == NULL)
        {
            src_ip[0] = '\0';
        }

        char cerr[512];
        cerr[0] = '\0';
        int hrc = kms_rest_server_handle_conn(&cfg, cfd, src_ip, cerr, sizeof(cerr));
        if (hrc != 0)
        {
            fprintf(stderr, "连接处理失败 rc=%d ip=%s err=%s\n", hrc, src_ip, cerr);
        }
        close(cfd);
        (void)kms_pool_cleanup_thread();
    }

    close(lfd);
    (void)kms_pool_finalize();
    fprintf(stdout, "kms_server 已停止\n");
    return 0;
}
