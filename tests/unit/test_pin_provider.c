/*
 * tests/unit/test_pin_provider.c — K2-10 PIN 获取配置单元测试（真实 C 断言）
 *
 * 覆盖：环境变量 / 受控文件 / 外部代理三种来源、禁用来源与缺失/过长 PIN 可控错误、
 * 缓冲锁定标记、三种来源用后 volatile 逐字节零化、锁定失败注入。
 * 伪 PIN 仅由本测试注入，生产源码与配置不含任何 PIN 字面量。断言失败即非零退出。
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "mem_guard.h"
#include "pin_provider.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ASSERT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define TEST_ENV_NAME "KMS_UNIT_PIN_SOURCE"

static char s_agent_pin[] = "agent-secret-42";

static int agent_ok(unsigned char* buf, size_t cap, size_t* out_len, void* ctx)
{
    const char* value = (const char*)ctx;
    size_t len = strlen(value);
    if (buf == NULL || out_len == NULL || len > cap)
    {
        return -1;
    }
    memcpy(buf, value, len);
    *out_len = len;
    return 0;
}

static int agent_fail(unsigned char* buf, size_t cap, size_t* out_len, void* ctx)
{
    (void)buf;
    (void)cap;
    (void)out_len;
    (void)ctx;
    return -1;
}

static int agent_too_long(unsigned char* buf, size_t cap, size_t* out_len, void* ctx)
{
    (void)ctx;
    if (buf == NULL || out_len == NULL)
    {
        return -1;
    }
    memset(buf, 'y', cap);
    *out_len = cap + 1u;
    return 0;
}

static void assert_zeroized(const KmsPinBuffer* pin, const char* msg)
{
    const volatile unsigned char* bytes = (const volatile unsigned char*)pin->bytes;
    for (size_t i = 0u; i < KMS_PIN_MAX_LEN; ++i)
    {
        ASSERT(bytes[i] == 0U, msg);
    }
    ASSERT(pin->locked == 0, "释放后缓冲应处于未锁定状态");
}

static void test_env_source(void)
{
    kms_mem_inject_lock_failure(0);
    const char* value = "env-secret-42";
    ASSERT(setenv(TEST_ENV_NAME, value, 1) == 0, "注入伪 PIN 环境变量");
    KmsPinConfig config;
    memset(&config, 0, sizeof(config));
    config.source = KMS_PIN_SOURCE_ENV;
    config.env_name = TEST_ENV_NAME;
    KmsPinBuffer pin;
    memset(&pin, 0, sizeof(pin));
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_OK, "环境变量来源应读取成功");
    ASSERT(pin.len == strlen(value), "环境变量 PIN 长度应正确");
    ASSERT(memcmp(pin.bytes, value, pin.len) == 0, "环境变量 PIN 字节应正确");
    ASSERT(pin.locked == 1, "PIN 缓冲应已锁定");
    ASSERT(kms_pin_release(&pin) == KMS_PIN_OK, "释放 PIN 应成功");
    assert_zeroized(&pin, "环境变量来源 PIN 用后必须逐字节零化");
    ASSERT(unsetenv(TEST_ENV_NAME) == 0, "清理测试环境变量");
    printf("PASS test_env_source\n");
}

static void test_file_source(void)
{
    char path[] = "/tmp/kms-pin-unit-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0, "创建受控临时 PIN 文件");
    const char* value = "file-secret-42";
    ASSERT(write(fd, value, strlen(value)) == (ssize_t)strlen(value), "写入伪 PIN 到受控文件");
    ASSERT(close(fd) == 0, "关闭受控文件");

    KmsPinConfig config;
    memset(&config, 0, sizeof(config));
    config.source = KMS_PIN_SOURCE_FILE;
    config.file_path = path;
    KmsPinBuffer pin;
    memset(&pin, 0, sizeof(pin));
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_OK, "受控文件来源应读取成功");
    ASSERT(pin.len == strlen(value), "受控文件 PIN 长度应正确");
    ASSERT(memcmp(pin.bytes, value, pin.len) == 0, "受控文件 PIN 字节应正确");
    ASSERT(pin.locked == 1, "受控文件 PIN 缓冲应已锁定");
    ASSERT(kms_pin_release(&pin) == KMS_PIN_OK, "释放 PIN 应成功");
    assert_zeroized(&pin, "受控文件来源 PIN 用后必须逐字节零化");
    ASSERT(unlink(path) == 0, "清理受控临时文件");
    printf("PASS test_file_source\n");
}

static void test_agent_source(void)
{
    KmsPinConfig config;
    memset(&config, 0, sizeof(config));
    config.source = KMS_PIN_SOURCE_AGENT;
    config.agent_cb = agent_ok;
    config.agent_ctx = s_agent_pin;
    KmsPinBuffer pin;
    memset(&pin, 0, sizeof(pin));
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_OK, "外部代理来源应读取成功");
    ASSERT(pin.len == strlen(s_agent_pin), "代理 PIN 长度应正确");
    ASSERT(memcmp(pin.bytes, s_agent_pin, pin.len) == 0, "代理 PIN 字节应正确");
    ASSERT(pin.locked == 1, "代理 PIN 缓冲应已锁定");
    ASSERT(kms_pin_release(&pin) == KMS_PIN_OK, "释放 PIN 应成功");
    assert_zeroized(&pin, "外部代理来源 PIN 用后必须逐字节零化");
    printf("PASS test_agent_source\n");
}

static void test_error_paths(void)
{
    KmsPinConfig config;
    KmsPinBuffer pin;
    memset(&config, 0, sizeof(config));
    memset(&pin, 0, sizeof(pin));

    config.source = 99;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_CONFIG, "禁用/未知来源应返回可控配置错误");
    ASSERT(pin.locked == 0, "失败路径不应持有锁定缓冲");

    config.source = KMS_PIN_SOURCE_ENV;
    config.env_name = TEST_ENV_NAME;
    ASSERT(unsetenv(TEST_ENV_NAME) == 0, "确保测试环境变量不存在");
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_NOT_FOUND, "缺失环境变量应返回可控错误");

    char too_long[KMS_PIN_MAX_LEN + 2u];
    memset(too_long, 'x', sizeof(too_long));
    too_long[sizeof(too_long) - 1u] = '\0';
    ASSERT(setenv(TEST_ENV_NAME, too_long, 1) == 0, "注入超长伪 PIN");
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_TOO_LONG, "过长 PIN 应返回可控错误且不崩溃");
    ASSERT(unsetenv(TEST_ENV_NAME) == 0, "清理超长伪 PIN 环境变量");

    char path[] = "/tmp/kms-pin-long-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0, "创建超长 PIN 临时文件");
    ASSERT(write(fd, too_long, strlen(too_long)) == (ssize_t)strlen(too_long), "写入超长伪 PIN");
    ASSERT(close(fd) == 0, "关闭临时文件");
    config.source = KMS_PIN_SOURCE_FILE;
    config.file_path = path;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_TOO_LONG, "过长文件 PIN 应返回可控错误");
    ASSERT(unlink(path) == 0, "清理超长 PIN 临时文件");

    config.source = KMS_PIN_SOURCE_AGENT;
    config.agent_cb = agent_fail;
    config.agent_ctx = NULL;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_SOURCE, "代理返回失败应返回可控错误");

    config.source = KMS_PIN_SOURCE_ENV;
    config.env_name = TEST_ENV_NAME;
    ASSERT(setenv(TEST_ENV_NAME, "lock-fail-pin", 1) == 0, "注入锁定失败测试用伪 PIN");
    kms_mem_inject_lock_failure(1);
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_LOCK, "mlock 失败应返回可控错误");
    kms_mem_inject_lock_failure(0);
    ASSERT(unsetenv(TEST_ENV_NAME) == 0, "清理锁定失败测试环境变量");

    ASSERT(kms_pin_acquire(NULL, &pin) == KMS_PIN_ERR_INVALID, "空配置应返回非法参数错误");
    config.source = KMS_PIN_SOURCE_ENV;
    ASSERT(kms_pin_acquire(&config, NULL) == KMS_PIN_ERR_INVALID, "空输出应返回非法参数错误");
    kms_pin_release(NULL);

    config.source = KMS_PIN_SOURCE_ENV;
    config.env_name = NULL;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_CONFIG, "未配置环境变量名应返回配置错误");
    config.source = KMS_PIN_SOURCE_FILE;
    config.file_path = NULL;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_CONFIG, "未配置文件路径应返回配置错误");
    config.file_path = "/tmp/kms-pin-does-not-exist-2-3";
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_IO, "不可读文件应返回 IO 错误");

    char nl_path[] = "/tmp/kms-pin-newline-XXXXXX";
    int nl_fd = mkstemp(nl_path);
    ASSERT(nl_fd >= 0, "创建带行尾的 PIN 文件");
    const char* nl_pin = "newline-pin";
    ASSERT(write(nl_fd, nl_pin, strlen(nl_pin)) == (ssize_t)strlen(nl_pin), "写入 PIN 主体");
    ASSERT(write(nl_fd, "\n", 1u) == 1, "写入行尾换行");
    ASSERT(close(nl_fd) == 0, "关闭文件");
    config.file_path = nl_path;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_OK, "带行尾的受控文件应读取成功");
    ASSERT(pin.len == strlen(nl_pin) && memcmp(pin.bytes, nl_pin, pin.len) == 0, "行尾换行应被剥离");
    ASSERT(kms_pin_release(&pin) == KMS_PIN_OK, "释放行尾测试 PIN");

    kms_mem_inject_lock_failure(1);
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_LOCK, "文件来源 mlock 失败应返回可控错误");
    ASSERT(unlink(nl_path) == 0, "清理行尾测试文件");
    config.source = KMS_PIN_SOURCE_AGENT;
    config.agent_cb = agent_ok;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_LOCK, "代理来源 mlock 失败应返回可控错误");
    kms_mem_inject_lock_failure(0);

    config.agent_cb = NULL;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_CONFIG, "未配置代理回调应返回配置错误");
    config.agent_cb = agent_too_long;
    ASSERT(kms_pin_acquire(&config, &pin) == KMS_PIN_ERR_TOO_LONG, "代理返回超长 PIN 应返回可控错误");
    printf("PASS test_error_paths\n");
}

int main(void)
{
    test_env_source();
    test_file_source();
    test_agent_source();
    test_error_paths();
    printf("test_pin_provider 全部通过（三来源 + 零化 + 可控错误）\n");
    return 0;
}
