# Sprint 2.1：适配与会话池

角色：generator
会话ID：ses_generator_2_1
父会话：ses_main_kms
时间：2026-11-30

## 交付物

- `src/pkcs11_adapter.h` / `src/pkcs11_adapter.c`（K2-01）：厂商 PKCS#11 头文件与动态库接入、方言条件编译适配层；生产代码只按厂商头文件编译，不用通用最小头替代生产适配
- `src/session_pool.h` / `src/session_pool.c`（K2-02）：会话池（`C_Initialize` / `C_Login` / 获取 / 归还 / 超时 / 耗尽可控错误 / `C_Finalize`）
- `tests/stub/pkcs11.h`：明确标注「仅测试用、非生产适配」的 stub 头文件，配合 `KMS_TEST_STUB=1`（Makefile 展开为 `-DKMS_TEST_STUB`）使用，支持可控 `CK_RV` 注入与调用序列记录
- `tests/unit/test_pkcs11_adapter.c`、`tests/unit/test_session_pool.c`：C 单元测试，使用真实断言（断言失败即非零退出），不以 shell `grep` 充当功能单元测试
- `tests/integration/test_session_pool.c`：C 集成测试，覆盖多请求/多线程并发「获取 → 归还」、耗尽、清理路径，使用真实 C 断言（与 unit 测试同样断言失败即非零退出）
- `Makefile`：扩展 `build` / `unit` / `integration` 目标，支持 `PKCS11_INC`（厂商头文件目录）/ `PKCS11_LIB`（厂商动态库）变量，并把 `KMS_TEST_STUB=1` 映射为编译器 `-DKMS_TEST_STUB`（口径见验收项前「构建与测试命令口径」）
- `docs/design/pkcs11-adapter.md`：厂商适配说明文档，写明真实环境如何配置 `PKCS11_INC` / `PKCS11_LIB`、方言宏开关清单、stub 与生产的差异、真实 HSM 验证项

## 验收项（逐条可测）

> 本机环境口径（主 Agent 已探查，决定验收分两条路径）：有 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件（`/usr/include`、`/usr/local/include` 均无）、无 SoftHSM / pkcs11 库或工具；`src/` 目前只有 `README.md`。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向真实厂商头文件与动态库，生产代码只包含厂商头文件。本机不要求链接成功；真实厂商库链接列入「需在有真实 HSM/厂商库的环境验证」，写入 `docs/design/pkcs11-adapter.md`，**不作为本机可测验收项**。理由：本机无厂商头文件与库，无法编译/链接，用 stub 顶替会掩盖真实方言差异，违背「不使用通用最小头文件替代生产适配」。
> - stub 测试构建路径：`tests/stub/pkcs11.h` 显式标注「仅测试用、非生产适配」，通过 `-DKMS_TEST_STUB` 让适配层在 stub 上编译并运行 C 单元测试，验证会话池/错误路径/`CK_RV` 处理逻辑；此为**本机可测验收项**。
> - 构建与测试命令口径（唯一，本契约全文适用）：生产编译 `make build PKCS11_INC=<厂商头目录> PKCS11_LIB=<厂商动态库>`；stub 编译 `make build KMS_TEST_STUB=1`；单元测试 `make unit KMS_TEST_STUB=1`；集成测试 `make integration KMS_TEST_STUB=1`；全部测试 `make test KMS_TEST_STUB=1`。**本契约全文凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指上述 `KMS_TEST_STUB=1` 的编译期展开，不再另给等价命令。** Makefile 映射约定：`ifeq ($(KMS_TEST_STUB),1)` 时向 CFLAGS 追加 `-DKMS_TEST_STUB -I tests/stub`，据此保证 `KMS_TEST_STUB=1` 与裸 `-DKMS_TEST_STUB` 完全等价；三类分析命令只在同一 CFLAGS 上追加对应 flag，不引入第二套变量。

1. 生产构建路径支持通过 `make build PKCS11_INC=<厂商头目录> PKCS11_LIB=<厂商动态库>` 指定厂商头文件与动态库（源码 `#include` 指向厂商头，非通用最小头）；stub 测试路径 `make build KMS_TEST_STUB=1`（唯一口径，见上节）编译通过 — 验证方式：本机核对 Makefile 变量与源码 include 来源，并记录 stub 路径编译命令退出码 0；生产链接退出码 0 仅在真实环境执行，本机不作为通过项。
2. 适配层为厂商方言预留条件编译，至少一种方言宏开关（如 `KMS_PKCS11_VENDOR_A`），在 `src/pkcs11_adapter.h/.c` 中以 `#if defined(...)` 分支体现 — 验证方式：源码核对存在方言宏分支且分支内容有差异；适配说明文档列出宏名与用途。
3. 会话池完成 `C_Initialize` / `C_Login` / 获取 / 归还 / 超时 / `C_Finalize`，stub 注入可控返回值（成功 / 失败 / 超时）— 验证方式：`tests/unit/test_session_pool.c` 以断言覆盖各路径，stub 提供可控返回值注入接口。
4. 会话耗尽时返回明确的可控错误码（约定 `KMS_ERR_POOL_EXHAUSTED`），不崩溃 — 验证方式：C 单元测试断言耗尽场景返回该错误码，且 ASan/UBSan 下无报错、进程退出码 0。
5. 每个 PKCS#11 调用检查 `CK_RV`；错误路径执行 `C_CloseSession` / `C_Finalize` 清理 — 验证方式：stub 记录调用序列，C 单元测试注入 `C_Login` / `C_OpenSession` 等失败 `CK_RV`，断言返回错误码且调用序列含 `C_CloseSession`、`C_Finalize`（按配置），无句柄泄漏。
6. PIN 从环境变量或受控文件读取，源码无 PIN 字面量 — 验证方式：源码检查无明文 PIN 字面量、实现走 `getenv` 或受控文件读取；单元测试用环境变量注入伪 PIN 验证读取路径；PIN 缓冲区用后显式清零。
7. C 单元测试真实断言覆盖上述路径，静态分析无 error，ASan/UBSan 无报错，覆盖率达阈值 — 验证方式：`make unit KMS_TEST_STUB=1`（唯一口径，见上节）运行 `tests/unit/test_*.c`，断言失败即非零退出；`clang-tidy` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 行覆盖率见「量化验收阈值」。
8. 集成测试覆盖会话池并发生命周期：多个（≥4）线程/请求并发执行「获取 → 归还」，并覆盖会话耗尽与最终清理路径，`tests/integration/test_session_pool.c` 以真实 C 断言校验——并发归还后池计数正确、耗尽时返回 `KMS_ERR_POOL_EXHAUSTED`、清理后会话全部关闭且无句柄泄漏 — 验证方式：`make integration KMS_TEST_STUB=1`（唯一口径）退出码 0；断言失败即非零退出；ASan/UBSan 下无报错（安全指标同验收项 7）。
9. 会话粒度与互斥语义明确且可测：会话粒度选定为「每线程一个会话」（thread-local session），理由——PKCS#11 会话对象及其登录状态不保证跨线程共享安全，每线程独享会话可避免跨线程状态竞争，并可复用会话以减少 `C_OpenSession` / `C_CloseSession` 频次；互斥方式——`pthread_mutex_t` 仅保护会话池元数据（空闲会话链、计数、耗尽标志），会话句柄本身不跨线程共享，PKCS#11 调用在锁外执行以避免长持锁 — 验证方式：源码 + 接口语义核对（头文件声明获取/归还接口的线程语义注释；实现中会话存储为线程私有，池元数据由 mutex 保护）；并由验收项 8 的并发注入断言佐证——各线程拿到不同会话句柄、无重复分配、无竞争（ASan/UBSan 无 data race 报错）。

## 安全硬指标（必填）

- 私钥不出 HSM / CKA 属性：本 sprint 不生成、不导出密钥，`src/pkcs11_adapter.*` 与 `src/session_pool.*` 不提供任何密钥导出或密钥对象接口；CKA 属性校验归 S2.2，不在本 sprint 验收（依据 `spec-2.md`）。适配说明文档写明「私钥永不导出 HSM」铁律及本 sprint 边界。
- mTLS：不适用（远程 mTLS 服务属阶段 4）。
- CK_RV 全检查与错误路径清理：每个 PKCS#11 调用逐条检查 `CK_RV`，错误路径执行 `C_CloseSession` / `C_Finalize`，由验收项 5 的 stub 调用序列断言 + 静态分析验证。
- 内存锁定与零化：本 sprint 不持有密钥材料，密钥内存 mlock/零化不适用；PIN 仅经环境变量/受控文件读取，用后缓冲区显式清零（验收项 6 的实现约定）。
- PIN 不硬编码：验收项 6，源码检查 + 单元测试注入验证。
- 审计脱敏：不适用（本 sprint 无审计日志，属阶段 5）。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... && ./<test_bin> && gcov src/pkcs11_adapter.c src/session_pool.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_session_pool.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=10000 次「获取 + 归还」循环计时，输出单次平均耗时（stub mock，不依赖真实 HSM）。
- 基线：单次会话获取 + 归还平均耗时 < 1 ms（stub 纯内存路径，作为不劣化基线）。
- 阈值：平均 < 1 ms/次；超出判定性能回退，不予 PASS。注明该数值为 stub mock 测量，非真实 HSM 性能。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + 运行 C 单测 + `gcov` 汇总 `src/pkcs11_adapter.c` / `src/session_pool.c`
- 会话耗尽错误码正确率 = 100%（C 断言：耗尽场景 100% 返回 `KMS_ERR_POOL_EXHAUSTED` 且无崩溃）
- CK_RV 调用检查覆盖率 = 100%（每个 PKCS#11 调用点均有返回值检查，evaluator 逐调用点核对 + 单元测试错误注入）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- stub 测试编译退出码 = 0；stub C 单元测试退出码 = 0；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- 阶段 1 完成（A1-01~04 已验收、门禁通过）
- planner 规格 `docs/harness/artifacts/spec-2.md`（S2.1 / K2-01~02）与 `docs/harness/artifacts/tasks.md` 中 K2-01~02

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；不写 `evaluation*.md`、不自批 done、不改 K2-01~02 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；stub 不得当作生产适配，源码不得出现 PIN 字面量。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 本机无真实厂商库：验收仅在 stub 可测范围内判定；真实 HSM/厂商库链接验证列为环境验证项写入适配说明文档，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
