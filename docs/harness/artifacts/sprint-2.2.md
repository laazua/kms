# Sprint 2.2：密钥生成与保护

角色：generator
会话ID：ses_generator_2_2
父会话：ses_main_kms
时间：2026-11-30

## 交付物

- `src/key_manager.h` / `src/key_manager.c`（K2-03、K2-04、K2-06）：HSM 内生成 RSA/ECDSA 密钥对并读回校验 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；按标签/句柄检索、禁用、销毁；对外仅返回元数据（句柄、标签、算法、密钥类型、公钥/证书字节），不返回任何私钥材料；敏感属性导出尝试被拒绝。
- `src/crypto_ops.h` / `src/crypto_ops.c`（K2-05）：签名与解密统一经 `C_Sign` / `C_Decrypt` 委托 HSM；接口只接受密钥句柄、待签数据/摘要与公钥/证书，不设私钥入参或出参。
- `src/mem_guard.h` / `src/mem_guard.c`（K2-07）：密钥相关临时材料（PIN 副本、临时缓冲、会话材料）`mlock` 锁定 + 用后 `explicit_bzero`（或等价 volatile 清零）零化；提供长度校验、边界检查与释放后清零，防越界/UAF/长度计算错误。复用 S2.1 已交付的 `kms_pkcs11_zeroize`，不重复造零化实现。
- `tests/stub/pkcs11.h` / `tests/stub/pkcs11.c`（仅测试用扩展）：在 S2.1 stub 基础上新增 `C_GenerateKeyPair`、`C_GetAttributeValue`、`C_SetAttributeValue`、`C_DestroyObject`、`C_Sign`、`C_Decrypt`、`C_FindObjectsInit` / `C_FindObjects` / `C_FindObjectsFinal` 的可控 `CK_RV` 注入与调用序列记录；支持敏感属性读回返回 `CKR_ATTRIBUTE_SENSITIVE` / `CKR_ATTRIBUTE_TYPE_INVALID` 注入；记录对象句柄数与未销毁对象计数。文件头继续明确标注「仅测试用、非生产适配」。
- `tests/unit/test_key_manager.c`、`tests/unit/test_crypto_ops.c`、`tests/unit/test_mem_guard.c`：C 单元测试，使用真实断言（断言失败即非零退出），不以 shell `grep` 充当功能单元测试。
- `tests/integration/test_key_lifecycle.c`、`tests/integration/test_nonexportable.c`：C 集成测试，覆盖密钥全生命周期跨模块协作与不可导出验证，使用真实 C 断言（断言失败即非零退出）。
- `Makefile`：沿用 S2.1 的 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量，扩展 `unit` / `integration` 目标纳入上述新增 `.c`（不引入第二套变量、口径见下节）。
- `docs/design/key-management.md`：密钥管理设计说明 + 本 sprint 安全审计清单（涉及密钥的 sprint 必附），写明生产配置、stub 与生产差异、真实 HSM 验证项、7 项安全审计条目及验证方式。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1，主 Agent 已探查，决定验收分两条路径）：有 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件（`/usr/include`、`/usr/local/include` 均无）、无 SoftHSM / pkcs11 库或工具；生产路径只使用厂商头文件与动态库。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向真实厂商头文件与动态库，生产代码只包含厂商头文件、不包含 `tests/stub/pkcs11.h`、不链接 `tests/stub/pkcs11.c`。本机不要求链接成功；真实厂商库链接列为「需在有真实 HSM/厂商库的环境验证」，写入 `docs/design/key-management.md`，**不作为本机可测验收项**（理由同 S2.1：本机无厂商头与库，stub 顶替会掩盖真实方言与密钥行为差异）。
> - stub 测试构建路径：`tests/stub/pkcs11.h` 显式标注「仅测试用、非生产适配」，通过 `-DKMS_TEST_STUB` 在 stub 上编译并运行 C 单元/集成测试，验证密钥管理逻辑、CK_RV 逐条检查、属性读回、导出拒绝、零化与错误路径清理；此为**本机可测验收项**。
> - 构建与测试命令口径（唯一，本契约全文适用）：stub 编译 `make build KMS_TEST_STUB=1`；单元测试 `make unit KMS_TEST_STUB=1`；集成测试 `make integration KMS_TEST_STUB=1`；全部测试 `make test KMS_TEST_STUB=1`。**本契约全文凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指上述 `KMS_TEST_STUB=1` 的编译期展开，不再另给等价命令。** Makefile 映射约定：`ifeq ($(KMS_TEST_STUB),1)` 时向 CFLAGS 追加 `-DKMS_TEST_STUB -I tests/stub`，据此保证 `KMS_TEST_STUB=1` 与裸 `-DKMS_TEST_STUB` 完全等价；三类分析命令只在同一 CFLAGS 上追加对应 flag，不引入第二套变量。

1. HSM 内生成 RSA/ECDSA 密钥对，`CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`，属性读回校验 — 验证方式：`tests/unit/test_key_manager.c` 注入 `C_GenerateKeyPair` 成功/失败 `CK_RV`，断言生成返回有效对象句柄与元数据，并通过 `C_GetAttributeValue` 读回上述两属性为指定值；调用序列含 `C_GenerateKeyPair`；失败注入断言返回统一错误码且无对象句柄泄漏。真机属性读回列为环境验证项（本机不作为 PASS 条件）。
2. 密钥检索/禁用/销毁：按标签/句柄操作，仅暴露元数据（无私钥材料进入应用内存）— 验证方式：C 单测断言 `C_FindObjectsInit` / `C_FindObjects` / `C_FindObjectsFinal` 序列与按句柄、按标签检索结果；断言通过 `C_SetAttributeValue` 将 `CKA_DISABLED` 置为 `CK_TRUE` 实现禁用，禁用后检索结果标记为禁用/不再返回可用句柄；断言 `C_DestroyObject` 后句柄失效；返回值结构体字段只允许句柄/标签/算法/密钥类型/公钥或证书字节，C 断言无私钥字段。
3. 签名/解密统一经 PKCS#11（`C_Sign` / `C_Decrypt`），应用只持句柄与公钥/证书，不接触私钥 — 验证方式：`tests/unit/test_crypto_ops.c` 注入 `C_Sign` / `C_Decrypt` 成功与失败 `CK_RV`，断言调用序列、输出缓冲与 stub 预置签名/明文一致；接口签名核对无私钥入参/出参，私钥仅以对象句柄形式出现；失败 `CK_RV` 逐条返回统一错误码。
4. 私钥不可导出验证：属性校验 + 导出尝试被拒绝（读 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 返回 `CKR_ATTRIBUTE_SENSITIVE` 或 `CKR_ATTRIBUTE_TYPE_INVALID`），C 断言 — 验证方式：stub 对敏感属性注入上述返回码；`tests/integration/test_nonexportable.c` 断言导出尝试 100% 被拒且应用缓冲不产生任何私钥字节，退出码 0；属性读回断言见验收项 1。
5. 内存锁定与零化：密钥相关临时材料（PIN、临时缓冲、会话材料）`mlock` 锁定 + 用后 `explicit_bzero`/等价零化，防越界/UAF/长度错误（ASan/UBSan 验证）— 验证方式：`tests/unit/test_mem_guard.c` 断言 `mlock` 成功路径、锁定失败返回可控错误、零化后缓冲逐字节为 0（volatile 读取）；构造长度错误/越界/UAF 用例在 ASan/UBSan 下无报错、进程退出码 0。
6. CK_RV 全检查 + 错误路径 `C_CloseSession` / `C_DestroyObject` / `C_Finalize` 清理，stub 记录调用序列断言，无会话/对象泄漏 — 验证方式：对每个新增 PKCS#11 调用注入失败 `CK_RV`，C 断言返回错误码、调用序列含对应清理调用，stub 的未关闭会话计数与未销毁对象计数归零；evaluator 逐调用点核对 `CK_RV` 检查覆盖率 100%。
7. 安全审计项（必填，涉及密钥）：列出本 sprint 的安全审计清单条目（私钥不出 HSM、CKA 属性、CK_RV、零化、PIN 不硬编码、审计脱敏）及验证方式 — 验证方式：`docs/design/key-management.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论；evaluator 核对文档存在且条目齐全（6 类，见「安全硬指标」），并与验收项 1/3/4/5/6 一一对应。
8. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（沿用 S2.1 命令口径）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 汇总 `src/key_manager.c` / `src/crypto_ops.c` / `src/mem_guard.c` 行覆盖率 ≥ 80%（见「量化验收阈值」）。
9. 集成测试覆盖密钥生命周期（生成 → 检索 → 签名/解密 → 禁用 → 销毁）跨模块协作，真实 C 断言 — 验证方式：`tests/integration/test_key_lifecycle.c` 经会话池获取会话 → `key_manager` 生成 → 检索元数据 → `crypto_ops` 签名/解密 → 禁用 → 销毁 → 清理；断言每步返回值与 stub 记录调用序列，退出码 0，无会话/对象句柄泄漏（同验收项 6）。

## 安全硬指标（必填）

- 私钥不出 HSM / CKA 属性：强制 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`；对外接口只返回对象句柄与公钥/证书字节，不设私钥材料入参/出参；属性读回校验（验收项 1）与敏感属性导出拒绝（验收项 4）均用 C 断言验证。生产路径真机密钥生成与属性读回列入环境验证项，写入 `docs/design/key-management.md`，本机不作为 PASS 条件。
- mTLS：不适用（远程 mTLS 服务属阶段 4，`spec-2.md` 范围声明）。
- CK_RV 全检查与错误路径清理：每个 PKCS#11 调用逐条检查 `CK_RV`，错误路径执行 `C_CloseSession` / `C_DestroyObject` / `C_Finalize`，检查覆盖率 100%（验收项 6 的 stub 调用序列断言 + evaluator 逐调用点核对）。
- 内存锁定与零化：密钥相关临时材料 `mlock` 锁定、`explicit_bzero`（或等价 volatile 清零）用后零化（验收项 5）；PIN 继续仅经环境变量/受控文件读取（复用 S2.1 `kms_pkcs11_read_pin_env`），栈上与池内副本用后显式清零。
- PIN 不硬编码：沿用 S2.1 口径——源码检查无明文 PIN 字面量、实现走 `getenv` 或受控文件读取，单元测试用环境变量注入伪 PIN 验证读取路径；本 sprint 不新增 PIN 读取实现，仅复用并补充零化断言。
- 审计脱敏：安全审计清单定义「日志不记录 PIN、私钥、`CKA_VALUE`/`CKA_PRIVATE_EXPONENT` 等材料，只记录句柄、标签（可脱敏）、算法与结果码」；本 sprint 只落清单与验证方式，审计日志实体输出属阶段 5（T5-06 / R4-05），不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... && ./<test_bin> && gcov src/key_manager.c src/crypto_ops.c src/mem_guard.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_crypto_ops.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=10000 次「`C_Sign` + `C_Decrypt`」循环计时，输出单次平均耗时（stub mock，不依赖真实 HSM）。
- 基线：单次签名 + 解密平均耗时 < 1 ms（stub 纯内存路径，作为不劣化基线，与 S2.1 会话获取基线口径一致）。
- 阈值：平均 < 1 ms/次；超出判定性能回退，不予 PASS。注明该数值为 stub mock 测量，非真实 HSM 性能；真机基线替换列入 `docs/design/key-management.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + 运行 C 单测 + `gcov` 汇总 `src/key_manager.c` / `src/crypto_ops.c` / `src/mem_guard.c`
- CK_RV 调用检查覆盖率 = 100%（每个 PKCS#11 调用点均有返回值检查，evaluator 逐调用点核对 + 单元测试错误注入）
- 导出尝试拒绝率 = 100%（C 断言：全部 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 等敏感属性读取均返回 `CKR_ATTRIBUTE_SENSITIVE` 或 `CKR_ATTRIBUTE_TYPE_INVALID`，且无私钥字节进入应用缓冲）
- 零化检查通过率 = 100%（零化后缓冲逐字节为 0，volatile 读取断言）
- 无会话/对象句柄泄漏：错误路径与生命周期结束后 stub 未关闭会话计数 = 0、未销毁对象计数 = 0（C 断言）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- stub 编译退出码 = 0；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- S2.1（K2-01、K2-02 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`、`tests/stub/pkcs11.{h,c}`、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量、`docs/design/pkcs11-adapter.md`
- planner 规格 `docs/harness/artifacts/spec-2.md`（S2.2 / K2-03~08）与 `docs/harness/artifacts/tasks.md` 中 K2-03~08

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；不写 `evaluation*.md`、不自批 done、不改 K2-03~08 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；stub 不得当作生产适配，源码不得出现 PIN 字面量；本契约当前为草稿，冻结与签字待主 Agent 确认。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 本机无真实厂商库：验收仅在 stub 可测范围内判定；真实 HSM/厂商库上的密钥生成、属性读回、签名/解密列为环境验证项写入 `docs/design/key-management.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
