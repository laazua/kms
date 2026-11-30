# 厂商 PKCS#11 适配说明（S2.1 / K2-01~02）

角色：generator ／ 会话ID：ses_generator_2_1 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 1. 生产构建配置

生产路径只使用厂商头文件与厂商动态库，源码 `#include` 指向厂商头，不使用通用最小头替代。

```sh
make build PKCS11_INC=/path/to/vendor/include PKCS11_LIB=/path/to/vendor/libpkcs11.so
```

- `PKCS11_INC`：厂商头文件目录，Makefile 展开为 `-I<目录>`；适配层默认包含 `pkcs11.h`。
  若厂商头文件名不同（如 `cryptoki.h`），在编译期定义 `-DKMS_PKCS11_VENDOR_HEADER='"cryptoki.h"'` 覆盖。
- `PKCS11_LIB`：厂商动态库（`.so` 或完整链接参数），Makefile 追加到链接参数。
- 生产构建**不得**定义 `KMS_TEST_STUB`；不得包含 `tests/stub/pkcs11.h`，也不得链接 `tests/stub/pkcs11.c`。
- 本机（无厂商头文件 / 无 SoftHSM / 无厂商库）只验证 stub 路径 `make build KMS_TEST_STUB=1`；真实库链接列为下方环境验证项，不作为本机验收条件。

## 2. 方言宏清单

| 宏 | 会话标志 | `C_Initialize` 兼容性 | 登录用户类型 |
|---|---|---|---|
| 未定义（默认） | `CKF_SERIAL_SESSION \| CKF_RW_SESSION` | 仅 `CKR_OK` 视为成功 | `CKU_USER` |
| `KMS_PKCS11_VENDOR_A` | `CKF_SERIAL_SESSION \| CKF_RW_SESSION` | 额外容忍 `CKR_CRYPTOKI_ALREADY_INITIALIZED` | `CKU_USER` |
| `KMS_PKCS11_VENDOR_B` | `CKF_SERIAL_SESSION`（只读会话） | 额外容忍 `CKR_CRYPTOKI_ALREADY_INITIALIZED` | `CKU_USER` |

宏定义在 `src/pkcs11_adapter.h`，实际分支落在 `src/pkcs11_adapter.c` 的初始化与会话打开逻辑中；
已用 `-DKMS_PKCS11_VENDOR_A` / `-DKMS_PKCS11_VENDOR_B` 分别编译并运行适配层单测（均通过）。

## 3. stub 与生产的差异

| 维度 | stub 路径（`KMS_TEST_STUB=1`） | 生产路径 |
|---|---|---|
| 头文件 | `tests/stub/pkcs11.h`，文件头明确标注「仅测试用、非生产适配」 | 厂商头（`PKCS11_INC`） |
| 实现 | `tests/stub/pkcs11.c`，可控 `CK_RV` 注入、延时注入、调用序列记录 | 厂商动态库（`PKCS11_LIB`） |
| 会话句柄 | 递增整数，非真实 HSM 对象 | 厂商 token 会话句柄 |
| 用途 | 验证 CK_RV 逐条检查、错误路径清理、并发/耗尽/超时逻辑 | 真实 HSM 上的密钥与签名操作 |

stub 只用于逻辑验证，绝不可冒充生产适配；`src/pkcs11_adapter.*` 在生产构建中不会包含 stub 头。

## 4. 会话池语义（K2-02）

- 粒度：**每线程一个会话**（thread-local），句柄保存在 TLS，线程内获取/归还复用，减少开关会话频次。
- 互斥：`pthread_mutex_t` 仅保护池元数据（计数、idle/busy、耗尽标志、PIN 缓冲）；本实现的「空闲链」退化为每线程 TLS idle 状态，不跨线程移交会话句柄。
- 所有 PKCS#11 调用在锁外执行；`C_OpenSession` 耗时超过 `timeout_ms` 时先 `C_CloseSession` 再返回 `KMS_ERR_POOL_TIMEOUT`。
- 耗尽返回 `KMS_ERR_POOL_EXHAUSTED`，不崩溃；登录失败时执行 `C_CloseSession` 清理；缺 PIN 时执行 `C_Finalize` 清理。
- 线程退出前调用 `kms_pool_cleanup_thread()`，主线程最后调用 `kms_pool_finalize()`。

## 5. 真实 HSM 验证项（需在有厂商库 / HSM 的环境执行）

1. 用 `PKCS11_INC` / `PKCS11_LIB` 完整构建并链接，确认无未定义符号、可加载厂商库。
2. 确认 `CKR_CRYPTOKI_ALREADY_INITIALIZED` / `CKU_USER` / 会话标志在目标厂商固件上的实际行为，必要时切换方言宏。
3. 真机验证 `C_Login` 失败、`C_OpenSession` 达到 token 上限、`C_Finalize` 异常返回值时的清理序列与句柄无泄漏。
4. 真机测量会话获取/归还耗时，替换本文档中的 stub mock 基线（本机基线 < 1 ms/次仅为不劣化参考）。
5. 验证 token 标签、插槽号（当前 `KMS_PKCS11_SLOT_ID` 默认为 0）与多插槽场景。

## 6. 安全铁律与本 sprint 边界

- **私钥永不导出 HSM**：本 sprint 不生成、不导出密钥，`src/pkcs11_adapter.*` 与 `src/session_pool.*`
  不提供任何密钥导出或对象接口；CKA 属性校验与不可导出验证属 S2.2。
- PIN 仅经环境变量读取，源码无 PIN 字面量；栈上读取缓冲与池内 PIN 副本用后显式清零。
- 每个 PKCS#11 调用逐条检查 `CK_RV`；错误路径执行 `C_CloseSession` / `C_Finalize`，无句柄泄漏。
- mTLS、审计脱敏、审计清单不属本 sprint（阶段 4 / 5）。
