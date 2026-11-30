# Sprint 2.3：轮转与 PIN

角色：generator
会话ID：ses_generator_2_3
父会话：ses_main_kms
时间：2026-11-30

## 交付物

- `src/key_rotation.h` / `src/key_rotation.c`（K2-09）：子 CA 密钥轮转基本流程——`C_GenerateKeyPair` 生成新密钥 → `C_SetAttributeValue(CKA_DISABLED=true)` 停用旧密钥 → 新密钥生效；复用 `key_manager` 的生成/检索/禁用/销毁与 `crypto_ops` 的签名委托，不自行操作私钥材料。轮转中途任一步 `CK_RV` 失败时回滚到旧密钥仍可用的状态（失败回退 + 原子性）；对外只返回新旧密钥元数据与轮转结果码，无私钥材料入参/出参。
- `src/pin_provider.h` / `src/pin_provider.c`（K2-10）：PIN 获取配置，按优先级支持**环境变量 / 受控文件 / 外部代理**三种来源（来源由配置项/参数选择，不硬编码优先级推测）；接口只输出 PIN 缓冲区与长度，调用方用 `mem_guard` 锁定、用后显式零化。源码不得出现任何 PIN 字面量；外部代理注入用于单测验证读取路径。
- `tests/stub/pkcs11.h` / `tests/stub/pkcs11.c`（仅测试用扩展）：沿用 S2.2 stub，补充轮转所需调用序列记录与 `CK_RV` 注入能力——确保可观测 `C_GenerateKeyPair` / `C_SetAttributeValue` / `C_DestroyObject` / `C_Sign` 的先后顺序、可按调用点注入失败、可查询对象禁用状态与未销毁对象计数。新增接口继续标注「仅测试用、非生产适配」；生产构建不得包含/链接本文件。
- `tests/unit/test_key_rotation.c`、`tests/unit/test_pin_provider.c`：C 单元测试，真实断言（断言失败即非零退出），不以 shell `grep` 充当功能单元测试；PIN 来源切换用环境变量 / 受控临时文件 / 外部代理回调注入伪 PIN 验证。
- `tests/integration/test_rotation.c`：C 集成测试，覆盖轮转全流程 + PIN 配置切换跨模块协作，真实 C 断言（断言失败即非零退出）。
- `Makefile`：沿用 S2.1/S2.2 的 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量，扩展 `unit` / `integration` 目标纳入上述新增 `.c`（不引入第二套变量，口径见下节）。
- `docs/design/key-rotation.md`（或并入安全审计文档）：轮转设计说明 + 本 sprint 安全审计清单（涉及密钥必附），写明轮转原子性/失败回退、PIN 三来源配置、stub 与生产差异、真实 HSM 验证项、6 类安全审计条目及验证方式。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1/S2.2，主 Agent 已探查，决定验收分两条路径）：有 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件（`/usr/include`、`/usr/local/include` 均无）、无 SoftHSM / pkcs11 库或工具；生产路径只使用厂商头文件与动态库。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向真实厂商头文件与动态库，生产代码只包含厂商头文件、不包含 `tests/stub/pkcs11.h`、不链接 `tests/stub/pkcs11.c`。本机不要求链接成功；真实厂商库链接列为「需在有真实 HSM/厂商库的环境验证」，写入 `docs/design/key-rotation.md`，**不作为本机可测验收项**（理由同 S2.1/S2.2：本机无厂商头与库，stub 顶替会掩盖真实方言与密钥行为差异）。
> - stub 测试构建路径：`tests/stub/pkcs11.h` 显式标注「仅测试用、非生产适配」，通过 `-DKMS_TEST_STUB` 在 stub 上编译并运行 C 单元/集成测试，验证轮转流程、PIN 三来源配置、`CK_RV` 逐条检查、原子性回退与错误路径清理；此为**本机可测验收项**。
> - 构建与测试命令口径（唯一，本契约全文适用）：stub 编译 `make build KMS_TEST_STUB=1`；单元测试 `make unit KMS_TEST_STUB=1`；集成测试 `make integration KMS_TEST_STUB=1`；全部测试 `make test KMS_TEST_STUB=1`。**本契约全文凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指上述 `KMS_TEST_STUB=1` 的编译期展开，不再另给等价命令。** Makefile 映射约定：`ifeq ($(KMS_TEST_STUB),1)` 时向 CFLAGS 追加 `-DKMS_TEST_STUB -I tests/stub`，据此保证 `KMS_TEST_STUB=1` 与裸 `-DKMS_TEST_STUB` 完全等价；三类分析命令只在同一 CFLAGS 上追加对应 flag，不引入第二套变量。

1. 子 CA 密钥轮转基本流程：生成新密钥 → 旧密钥停用 → 新密钥生效 — 验证方式：`tests/unit/test_key_rotation.c` 断言返回的有效新密钥句柄/标签与旧密钥不同；`tests/stub/pkcs11.c` 记录调用序列，断言顺序为 `C_GenerateKeyPair` → `C_SetAttributeValue`（`CKA_DISABLED=true`，作用于旧句柄）→ 新句柄签名成功；断言新密钥经 `C_GetAttributeValue` 读回 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`。真机轮转列为环境验证项（本机不作为 PASS 条件）。
2. 旧密钥停用后签名拒绝率 = 100% — 验证方式：`tests/unit/test_key_rotation.c` 在旧句柄被停用后调用 `kms_crypto_sign`，断言 100% 返回拒绝/失效错误码、`C_Sign` 不再以旧句柄产生有效签名（stub 调用序列与返回值双重断言）；新句柄签名仍成功。此指标对应「量化验收阈值」同名条目。
3. PIN 获取配置：环境变量 / 受控文件 / 外部代理三种来源，源码无 PIN 字面量，PIN 缓冲用后显式清零 — 验证方式：`tests/unit/test_pin_provider.c` 分别用 `setenv` 注入伪 PIN、受控临时文件写入伪 PIN、外部代理回调返回伪 PIN，断言三种来源均读取到预期字节与长度，禁用来源返回可控错误；`kms_mem_lock` / `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）断言 PIN 缓冲锁定且用后逐字节为 0（volatile 读取）；源码检查 `src/` 与 `tests/` 无 PIN 字面量（以单测注入为准，源码检查仅作辅助）。缺失/过长 PIN 返回可控错误，不崩溃。
4. 轮转过程 `CK_RV` 全检查 + 错误路径 `C_CloseSession` / `C_DestroyObject` / `C_Finalize` 清理，stub 记录调用序列断言，无会话/对象泄漏 — 验证方式：对轮转中每个 PKCS#11 调用点（`C_GenerateKeyPair`、`C_GetAttributeValue`、`C_SetAttributeValue`、`C_DestroyObject`、`C_Sign`）注入失败 `CK_RV`，C 断言返回统一错误码、调用序列含对应清理调用，stub 未关闭会话计数与未销毁对象计数归零；evaluator 逐调用点核对 `CK_RV` 检查覆盖率 100%。
5. 轮转原子性 / 失败回退：中途失败时旧密钥仍可用、状态一致 — 验证方式：在「新密钥生成后、旧密钥停用前」及「旧密钥停用后」两个失败注入点分别触发失败，`tests/unit/test_key_rotation.c` 断言旧密钥保持可用（签名成功）、新密钥被销毁或未生效、无半停用中间态；注入点断言对象/句柄状态与轮转开始前一致（回退不产生残留对象）。
6. 安全审计项（必填，涉及密钥）：列出 6 类（私钥不出 HSM、CKA 属性、CK_RV、零化、PIN 不硬编码、审计脱敏）条目及验证方式 — 验证方式：`docs/design/key-rotation.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论；evaluator 核对文档存在且条目齐全（6 类，见「安全硬指标」），并与验收项 1/2/3/4/5 一一对应。
7. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（沿用 S2.1/S2.2 命令口径）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 汇总 `src/key_rotation.c` / `src/pin_provider.c` 行覆盖率 ≥ 80%（见「量化验收阈值」）。
8. 集成测试覆盖轮转全流程 + PIN 配置切换跨模块协作，真实 C 断言 — 验证方式：`tests/integration/test_rotation.c` 经会话池获取会话 → `pin_provider` 按配置来源取 PIN → 登录 → `key_rotation` 生成/停用/生效 → `crypto_ops` 分别用新/旧句柄签名断言 → PIN 来源切换后重新登录再轮转 → 清理；断言每步返回值与 stub 记录调用序列，退出码 0，无会话/对象句柄泄漏（同验收项 4）。

## 安全硬指标（必填）

- 私钥不出 HSM / CKA 属性：`key_rotation` 复用 `key_manager` 生成路径，强制 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false` 并读回校验；对外只返回对象句柄与公钥/证书字节，不设私钥材料入参/出参（验收项 1 的 C 断言 + `KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 断言）。生产路径真机密钥生成与属性读回列入环境验证项，写入 `docs/design/key-rotation.md`，本机不作为 PASS 条件。
- mTLS：不适用（远程 mTLS 服务属阶段 4，`spec-2.md` 范围声明）。
- CK_RV 全检查与错误路径清理：轮转中每个 PKCS#11 调用逐条检查 `CK_RV`，错误路径执行 `C_CloseSession` / `C_DestroyObject` / `C_Finalize`，检查覆盖率 100%（验收项 4 的 stub 调用序列断言 + evaluator 逐调用点核对）。
- 内存锁定与零化：PIN 缓冲经 `kms_mem_lock` 锁定、`kms_mem_unlock_zero` / `kms_pkcs11_zeroize` 用后零化（验收项 3、7）；轮转临时元数据缓冲零化后 volatile 逐字节为 0；越界/UAF/长度错误在 ASan/UBSan 下报错 0。
- PIN 不硬编码：三种来源均不写入字面量——环境变量经 `getenv`（复用/对照 `kms_pkcs11_read_pin_env`）、受控文件由配置指定路径读取、外部代理由注入回调提供；单测用环境变量 / 受控文件 / 代理回调注入伪 PIN 验证读取路径（验收项 3），源码检查无 PIN 字面量。
- 审计脱敏：安全审计清单定义「日志不记录 PIN、私钥、`CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 等材料，只记录句柄、标签（可脱敏）、算法、轮转结果与结果码」；本 sprint 只落清单与验证方式，审计日志实体输出属阶段 5（T5-06 / R4-05），不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... && ./<test_bin> && gcov src/key_rotation.c src/pin_provider.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_key_rotation.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「生成新密钥 → 停用旧密钥 → 新密钥签名」轮转循环计时，输出单次平均耗时（stub mock，不依赖真实 HSM）。
- 基线：单次轮转 + 签名平均耗时 < 1 ms（stub 纯内存路径，作为不劣化基线，与 S2.1 会话获取、S2.2 签名/解密基线口径一致）。
- 阈值：平均 < 1 ms/次；超出判定性能回退，不予 PASS。注明该数值为 stub mock 测量，非真实 HSM 性能；真机基线替换列入 `docs/design/key-rotation.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + 运行 C 单测 + `gcov` 汇总 `src/key_rotation.c` / `src/pin_provider.c`
- CK_RV 调用检查覆盖率 = 100%（每个 PKCS#11 调用点均有返回值检查，evaluator 逐调用点核对 + 单元测试错误注入）
- 旧密钥停用后签名拒绝率 = 100%（C 断言：旧句柄签名 100% 被拒、无有效签名产出；新句柄签名成功）
- PIN 缓冲零化检查通过率 = 100%（用后 volatile 逐字节读取为 0；三种来源路径均覆盖）
- 轮转失败回退一致率 = 100%（两个注入点失败时旧密钥均可用、无半停用中间态与残留对象，C 断言）
- 无会话/对象句柄泄漏：错误路径与轮转结束后 stub 未关闭会话计数 = 0、未销毁对象计数 = 0（C 断言）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- stub 编译退出码 = 0（`make build KMS_TEST_STUB=1`）；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- S2.1（K2-01、K2-02 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`、`tests/stub/pkcs11.{h,c}`、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量、`docs/design/pkcs11-adapter.md`
- S2.2（K2-03~08 已 done）：`src/key_manager.{h,c}`（生成/检索/禁用/销毁/导出拒绝）、`src/crypto_ops.{h,c}`（签名/解密委托）、`src/mem_guard.{h,c}`（mlock + 零化 + `kms_pkcs11_zeroize`）、`docs/design/key-management.md`；轮转与 PIN 模块复用上述接口，不重复造零化/会话/密码学实现
- planner 规格 `docs/harness/artifacts/spec-2.md`（S2.3 / K2-09~10）与 `docs/harness/artifacts/tasks.md` 中 K2-09~10

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；不写 `evaluation*.md`、不自批 done、不改 K2-09~10 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；stub 不得当作生产适配，源码不得出现 PIN 字面量；本契约当前为草稿，冻结与签字待主 Agent 确认。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 功能点转 done 后的 git 提交（AGENTS.md 第 6 节第 11 条）：由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(K2-09): <结论> PASS`、`feat(K2-10): <结论> PASS`）；未完成提交不得视为该功能点闭环。
- 本机无真实厂商库：验收仅在 stub 可测范围内判定；真实 HSM/厂商库上的轮转、属性读回与 PIN 注入列为环境验证项写入 `docs/design/key-rotation.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
