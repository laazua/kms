# Sprint 5.2：审计、文档与构建收口（T5-01/T5-06/T5-07/T5-08）

角色：generator
会话ID：ses_generator_5_2
父会话：ses_main_kms
时间：2026-11-30

> 功能点：T5-01（SoftHSM 与真实 HSM 差异）、T5-06（安全审计清单）、T5-07（部署与运维文档）、T5-08（构建脚本说明与收口）。目标：固化 stub/SoftHSM/真实 HSM 三类口径与适配检查项，汇总可复核安全审计清单，交付部署/运维/构建文档，并保持 Makefile 为唯一构建/测试入口；完成阶段 5 文档与构建收口。依赖 S5.1 PASS。
> 路径口径唯一来源为 `docs/harness/artifacts/spec-5.md` 第 S5.2 节与 T5-01/T5-06/T5-07/T5-08。本文所有路径、命令、阈值均定死，无“二选一”待定项。
> **本轮只产出契约草稿，不写 C 代码、不跑测试、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`、不 git commit、不把 T5-01/T5-06/T5-07/T5-08 从 todo 移动。实现阶段除本文定死的文档与必要 Makefile 兼容性收口外，不改业务代码与既有测试断言语义。**

## 交付物

- `docs/design/softhsm-vs-hsm.md`（T5-01，新增，主文档，定死路径）：SoftHSM vs 真实 HSM 行为差异、厂商 PKCS#11 适配检查项、stub/SoftHSM/真实 HSM 三类口径；明确“本机 stub PASS 不等于真机验收”；不得声称真机已验收。至少覆盖 10 个差异维度；至少覆盖构建、配置、登录、密钥生成、签名、CRL、mTLS、审计 8 类适配检查项。
- `docs/security/audit-checklist.md`（T5-06，新增，主清单，定死路径）：汇总 AGENTS/process 要求的 6 类安全硬指标与专项条目（mTLS/TLS 1.2+/证书访问控制/IP 白名单/请求响应无私钥/无 SSL-会话对象泄漏/多实例故障转移/运维接口只读脱敏/配置集中管理/构建测试口径/内存零化等）；每条含检查项、适用范围、验证方式、证据位置、结论/状态、备注（含真机待复验）；标注“本机 stub 验收通过，不代表真实 HSM/真机部署已验收”。>= 20 条可检查项，6 类硬指标 100% 覆盖，每条有证据字段。
- `docs/ops/deployment.md`（T5-07，新增，定死路径）：部署前提、依赖安装、SoftHSM 开发测试配置、真实 HSM 适配说明、构建命令、配置文件说明、mTLS 证书准备、启动/停止/健康检查、网络区与 IP 白名单、密钥轮转操作边界、审计日志、备份恢复边界；PIN 不硬编码；区分“本机 stub 可验证步骤”和“真实 HSM/生产需现场确认步骤”。
- `docs/ops/operations.md`（T5-07，新增，定死路径）：日常巡检、故障转移、会话耗尽/CK_RV 错误处理、证书更新、CRL 更新、日志审计、升级回滚、应急响应边界；PIN 不硬编码；含 SoftHSM 开发测试与真实 HSM 适配说明。
- `docs/ops/build.md`（T5-08，新增，定死路径）：构建说明文档。说明库路径/头文件/运行时依赖、`KMS_TEST_STUB`/`PKCS11_INC`/`PKCS11_LIB`/`CC`/`CFLAGS` 输入、`target/*.o`/测试二进制/验收报告输出、stub/生产差异、`make clean && make build KMS_TEST_STUB=1` 验收命令；明确 Makefile 为唯一操作入口，不引入第二套构建入口。
- `Makefile`（T5-08，保持唯一入口，定死）：本 sprint 默认不改 Makefile 行为；若实现阶段为文档一致性做最小必要收口，仅允许兼容性变更（不破坏现有 `all/check/test/unit/integration/regression/acceptance/build/clean/help` 目标语义），且必须在 handoff 记录。`make build` 仍编译 `src/*.c` 到 `target/*.o`；不新增 CMake/第二套构建入口。
- `docs/harness/artifacts/handoff-5.2.md`（实现阶段产出）：记录实际交付文件、关键章节核对、命令输出摘要、真机环境验证项、风险与阶段 5 人工确认待办。

## 验收项（逐条可测）

> 本机口径：OpenSSL 3.5.8、gcc/clang/make；无厂商 PKCS#11 头文件/库、无 SoftHSM、无真实 HSM。自动化验收以 `KMS_TEST_STUB=1` 为本机口径；生产/真实 HSM/SoftHSM 真机行为差异列环境验证项，**不在本机判 PASS/FAIL，不声称真机已验收**。命令入口唯一：根目录 `Makefile`；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。

1. **SoftHSM/真实 HSM 差异文档存在且完整（T5-01）**：`docs/design/softhsm-vs-hsm.md` 存在，包含差异清单（至少覆盖 PKCS#11 行为、CKA 属性强制、并发/会话、性能、PIN/认证、密钥备份恢复、审计能力、固件/厂商方言、时钟/随机数、故障模式 10 个维度）；明确 stub、SoftHSM、真实 HSM 三类环境的测试口径与不可替代性；给出真实 HSM 适配检查项（至少覆盖构建、配置、登录、密钥生成、签名、CRL、mTLS、审计 8 类）；明确“本机 stub PASS 不等于真机验收”。— 验证方式：`文件 docs/design/softhsm-vs-hsm.md`；evaluator 核对 10 个差异维度、3 类口径、8 类适配检查项、“本机 stub PASS 不等于真机验收”字样存在。
2. **安全审计清单存在且可复核（T5-06）**：`docs/security/audit-checklist.md` 存在；覆盖 6 类硬指标（私钥不出 HSM、CKA 属性、CK_RV 全检查、内存锁定与零化、PIN 不硬编码、审计脱敏）100%；覆盖专项条目（mTLS 双向校验、TLS 1.2+、证书访问控制拒绝路径、IP 白名单拒绝、请求/响应无私钥、无 SSL/会话对象泄漏、多实例/故障转移、运维接口只读脱敏、配置集中管理、构建/测试口径）；每条含检查项、适用范围、验证方式、证据位置、结论/状态、备注（含真机待复验）；总条目 >= 20；标注“本机 stub 验收通过，不代表真实 HSM/真机部署已验收”。— 验证方式：`文件 docs/security/audit-checklist.md`；evaluator 核对 6 类覆盖、专项条目、每条字段完整、条目数 >= 20、真机待复验标注存在。
3. **部署与运维文档存在且可执行审阅（T5-07）**：`docs/ops/deployment.md` 存在，包含环境准备、依赖安装、SoftHSM 开发测试配置、真实 HSM 适配说明、构建命令、配置文件说明、mTLS 证书准备、启动/停止/健康检查、网络区与 IP 白名单、密钥轮转操作边界、审计日志、备份恢复边界（至少 8 个可执行步骤段落）；`docs/ops/operations.md` 存在，至少覆盖日常巡检、故障转移、会话耗尽/CK_RV 错误处理、证书更新、CRL 更新、日志审计 6 类常见事件；两文档明确区分本机 stub 可验证步骤与真实 HSM/生产需现场确认步骤；PIN 不硬编码。— 验证方式：`文件 docs/ops/deployment.md`；`文件 docs/ops/operations.md`；evaluator 核对章节/步骤覆盖、stub/真机边界、PIN 不硬编码说明。
4. **构建说明与 Makefile 唯一入口收口（T5-08）**：`docs/ops/build.md` 存在，说明 `CC/CFLAGS`、`KMS_TEST_STUB`、`PKCS11_INC`、`PKCS11_LIB` 4 类输入与 `target/*.o`、测试二进制、验收报告 3 类输出，说明库路径/头文件/运行时依赖/stub/生产差异，并包含 `make clean && make build KMS_TEST_STUB=1` 验收命令；`Makefile` 保持唯一操作入口，现有 `all/check/test/unit/integration/regression/acceptance/build/clean/help` 目标行为兼容；不引入 CMake 或第二套构建入口。— 验证方式：`文件 docs/ops/build.md`；`文件 Makefile`；`命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0`；`命令 make help — 退出码 0`；evaluator 源码审查无第二套构建入口。
5. **文档无敏感材料字面量（T5-01/T5-06/T5-07/T5-08）**：本 sprint 新增文档不包含 PIN/口令/私钥字面量（如 `BEGIN PRIVATE KEY`、`PRIVATE KEY`、硬编码 `pin=` 口令值、真实密钥材料）；配置/命令示例仅使用环境变量名、受控文件路径或占位符。— 验证方式：evaluator 对 `docs/design/softhsm-vs-hsm.md`、`docs/security/audit-checklist.md`、`docs/ops/deployment.md`、`docs/ops/operations.md`、`docs/ops/build.md` 做敏感串扫描（`BEGIN PRIVATE KEY`/`PRIVATE KEY`/`pin=...` 口令字面量/`password=` 字面量）0 命中；源码审查确认示例为占位符或环境变量名。
6. **真机项仅作环境验证项（T5-01/T5-06/T5-07）**：所有真实 HSM/SoftHSM 真机行为、厂商库联调、真实网络/多实例部署、真机性能基线均标注“环境验证项/未在本机验收”；文档不得出现“真机已验收/PASS（真机）”等结论。— 验证方式：evaluator 审查新增文档中真机相关条目均含“环境验证项”或“未在本机验收”标注；无真机 PASS 结论。
7. **既有门禁不回归（T5-08 收口）**：现有 harness 与测试门禁通过；本 sprint 文档/构建收口不破坏既有行为。— 验证方式：`命令 make check — 退出码 0`；`命令 make test KMS_TEST_STUB=1 — 退出码 0`。
8. **构建验收命令可重放（T5-08）**：clean build 在 stub 口径可重放通过；帮助信息可读。— 验证方式：`命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0`；`命令 make help — 退出码 0`。

## 安全硬指标（必填）

- **私钥不出 HSM**：本 sprint 无 C 代码变更，不新增私钥导出路径；文档必须声明私钥在 HSM 内生成/存储/使用、应用只持句柄与公钥/证书、私钥不可导出。验证方式：验收项 1/2/3/5 + 文档审查；`make test KMS_TEST_STUB=1` 不回归。
- **CKA 属性**：本 sprint 不生成/修改密钥；文档必须声明 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false` 且真机需复验。验证方式：验收项 1/2/3 + 文档审查。
- **mTLS / TLS 1.2+**：本 sprint 不改 TLS 实现；文档必须声明 mTLS 双向校验、TLS 1.2+ 最低版本、不降级、证书/IP 访问控制。验证方式：验收项 1/2/3 + 既有 S4.1/S4.2 证据引用；`make test KMS_TEST_STUB=1` 不回归。
- **证书访问控制**：本 sprint 不改 ACL/IP 策略实现；文档必须覆盖证书访问控制与 IP 白名单拒绝路径及证据。验证方式：验收项 2/3。
- **CK_RV 全检查**：本 sprint 无 C 代码变更，不适用新增 CK_RV 检查；既有实现 CK_RV 纪律由审计清单记录证据。验证方式：验收项 2 + 既有门禁不回归。
- **内存锁定与零化**：本 sprint 无 C 代码变更，不适用新增零化代码；文档必须声明 mlock/零化/敏感缓冲用后清理与 ASan/UBSan 证据口径。验证方式：验收项 1/2/3。
- **PIN 不硬编码**：新增文档/样例命令不得包含 PIN/口令/私钥字面量；必须声明 PIN 仅通过环境变量/受控文件/外部代理注入。验证方式：验收项 5。
- **审计脱敏**：本 sprint 不改审计代码；文档必须声明审计日志不记录私钥/PIN/待签原文/签名位串，并记录证据。验证方式：验收项 2/3/5。
- **C 代码静态分析 + ASan/UBSan + 覆盖率**：**本 sprint 无 C 代码变更，不适用**；不执行新增 clang-tidy/ASan/UBSan/覆盖率阈值门禁。既有门禁以 `make check`、`make test KMS_TEST_STUB=1`、`make build KMS_TEST_STUB=1` 通过为准；阶段 1-4/S5.1 已有安全审计与测试证据在审计清单中引用。

## 安全审计清单（本 sprint 涉及密钥/网络/证书文档与运维，必填）

| 检查项 | 适用 | 验收条款 | 验证方式 | 证据/结论 |
|---|---|---|---|---|
| 私钥不出 HSM | 是（文档声明与证据汇总） | 1/2/3/6 | 新增文档审查 + 既有测试/设计引用 | evaluation-5.2.md |
| CKA_SENSITIVE/EXTRACTABLE | 是（文档声明与真机复验标注） | 1/2/6 | 差异文档/审计清单审查 | evaluation-5.2.md |
| mTLS 双向校验 + TLS 1.2+ | 是（文档声明与证据汇总） | 1/2/3/6 | 审计清单/部署运维文档审查 | evaluation-5.2.md |
| 证书访问控制/IP 白名单拒绝路径 | 是（文档声明与证据汇总） | 2/3 | 审计清单/运维文档审查 | evaluation-5.2.md |
| CK_RV 全检查 | 回归（无 C 变更） | 2/7 | 审计清单引用既有证据 + `make test KMS_TEST_STUB=1` | evaluation-5.2.md |
| 内存锁定与零化 | 回归（无 C 变更） | 1/2/7 | 审计清单引用既有证据 + `make test KMS_TEST_STUB=1` | evaluation-5.2.md |
| PIN 不硬编码 | 是 | 1/2/3/4/5 | 新增文档敏感串扫描 + 审查 | evaluation-5.2.md |
| 审计脱敏 | 是（文档声明与证据汇总） | 2/3/5 | 审计清单/运维文档审查 + 敏感串扫描 | evaluation-5.2.md |
| 错误路径无会话/对象泄漏 | 回归（证据汇总） | 2/7 | 审计清单引用 S5.1/既有证据 + `make test KMS_TEST_STUB=1` | evaluation-5.2.md |
| 无 SSL/会话对象泄漏 | 回归（证据汇总） | 2/7 | 审计清单引用既有证据 + `make test KMS_TEST_STUB=1` | evaluation-5.2.md |
| 并发签名无崩溃/无泄漏 | 回归（证据汇总） | 2/7 | 审计清单引用 S5.1 验收证据 | evaluation-5.2.md |
| 真机环境验证项标注 | 是 | 1/2/3/6 | 文档审查“环境验证项/未在本机验收”标注 | evaluation-5.2.md |

## 性能基线（必填）

> 本 sprint 无 C 代码变更，不新增性能测试；性能基线为既有 stub 口径门禁与文档化真机重测要求。数值不代表真实 HSM/生产 SLA。

- **既有 stub 全量测试基线（回归门禁）**：
  - 基准命令：`命令 make test KMS_TEST_STUB=1 — 退出码 0`。
  - 基线：本机 stub 全量测试通过，耗时与 S5.1 基线同量级。
  - 阈值：**退出码 0；无新增 FAIL；总耗时 ≤ 600s（本机 stub，文档 sprint 宽松上限）**。超出需在 handoff 说明环境因素，不得伪造 PASS。
- **既有 stub 构建基线（T5-08）**：
  - 基准命令：`命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0`。
  - 基线：本机 stub clean build < 60s。
  - 阈值：**退出码 0；总耗时 ≤ 60s（建议，本机 stub）**。超出不单独判 FAIL，但 handoff 需记录。
- **真机性能基线（环境验证项）**：
  - 基准命令：不适用（本机未验收）。
  - 基线：无本机真机数据。
  - 阈值：**不适用，本机不判 PASS/FAIL**。真实 HSM/网络需现场重测签名延迟 P95、并发签名吞吐、会话池耗尽恢复时间；stub 数值仅作参考，不写入生产 SLA。

## 量化验收阈值（必填）

| 指标 | 阈值 | 测量方式 |
|---|---:|---|
| T5-01 差异维度 | >= 10 | evaluator 审查 `docs/design/softhsm-vs-hsm.md` 差异表/章节 |
| T5-01 真实 HSM 适配检查项类别 | >= 8（构建/配置/登录/密钥生成/签名/CRL/mTLS/审计） | evaluator 审查 `docs/design/softhsm-vs-hsm.md` |
| T5-01 三类口径声明 | 3/3（stub/SoftHSM/真实 HSM） | evaluator 审查 `docs/design/softhsm-vs-hsm.md` |
| T5-06 审计清单条目 | >= 20 | evaluator 统计 `docs/security/audit-checklist.md` 检查项 |
| T5-06 6 类硬指标覆盖 | 6/6 | evaluator 审查 `docs/security/audit-checklist.md` |
| T5-06 每条证据字段完整 | 100%（检查项/适用范围/验证方式/证据位置/结论状态/备注） | evaluator 抽查全部条目 |
| T5-07 部署文档可执行步骤段落 | >= 8 | evaluator 审查 `docs/ops/deployment.md` |
| T5-07 运维常见事件覆盖 | >= 6 | evaluator 审查 `docs/ops/operations.md` |
| T5-08 构建输入说明 | 4 类（CC/CFLAGS、KMS_TEST_STUB、PKCS11_INC、PKCS11_LIB） | evaluator 审查 `docs/ops/build.md` |
| T5-08 构建输出说明 | 3 类（target/*.o、测试二进制、验收报告） | evaluator 审查 `docs/ops/build.md` |
| 新增文档敏感串命中 | 0 | evaluator 扫描 5 个新增文档（`BEGIN PRIVATE KEY`/`PRIVATE KEY`/PIN口令字面量/`password=`字面量） |
| 真机 PASS 误报 | 0 | evaluator 审查新增文档无“真机已验收/PASS（真机）”结论 |
| `make check` | 退出码 0 | `命令 make check — 退出码 0` |
| `make test KMS_TEST_STUB=1` | 退出码 0 | `命令 make test KMS_TEST_STUB=1 — 退出码 0` |
| `make clean && make build KMS_TEST_STUB=1` | 退出码 0 | `命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0` |
| 并行构建入口 | 0（仅 Makefile） | evaluator 审查仓库无 CMake/meson/第二套强制入口新增 |

## 依赖

- S5.1 PASS（验收证据与测试路径稳定；`docs/harness/artifacts/evaluation-5.1.md` PASS 结论、`tests/acceptance/acceptance.sh`、`target/acceptance/acceptance-report.md` 口径、`make acceptance` 目标已固定）。
- 阶段 1-4 已完成产物与设计文档：`docs/design/threat-model.md`、`docs/design/ops-and-audit.md`、`docs/design/mtls-service.md`、`docs/design/architecture.md`、`docs/design/ca-flow.md`、`docs/design/remote-interface.md`。
- `docs/harness/artifacts/spec-5.md`（已冻结，ses_independent_0_2，2026-11-30）。
- 现有构建与验收入口：`Makefile`、`tests/run.sh`、`tests/acceptance/acceptance.sh`、`config/*.example`。
- AGENTS.md / process.md / sprint-contract 模板。

## 约定

- **generator**：本 sprint 为文档/构建收口，**无 C 代码变更**；不改业务代码、不改既有测试断言语义。命令仅通过根目录 `Makefile`（`make check`、`make test KMS_TEST_STUB=1`、`make clean && make build KMS_TEST_STUB=1`、`make help`）；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。不写 `evaluation*.md`、不自批 done、不改 `registry.md`/`tasks.md`/`progress.md`/`sessions.log`。文档不得包含 PIN/口令/私钥字面量；不得声称真实 HSM/真机已验收；真机项标注“环境验证项/未在本机验收”。若 Makefile 需最小兼容性收口，必须保持现有目标行为兼容并在 handoff 记录。
- **evaluator**：独立 subagent / 新会话；不接收 generator 自评；只基于契约 + 产物 + 测试输出验收；逐条检查验收项 1-8 与量化阈值；核对 10 维差异/3 类口径/8 类适配项/20+ 审计条目/6 类硬指标覆盖/证据字段完整/敏感串 0 命中/真机未验收标注；重放 `make check`、`make test KMS_TEST_STUB=1`、`make clean && make build KMS_TEST_STUB=1`；FAIL 带证据回到 generator，≤3 轮后升级人工。
- **Makefile 入口不变原则**：Makefile 仍是唯一操作入口；本 sprint 默认不改目标行为；任何兼容性收口不得破坏现有 `check/test/unit/integration/regression/acceptance/build/clean/help`。
- **真机边界**：本机 stub/无 SoftHSM/无厂商 HSM；所有真机结论仅为环境验证项，不在本机判 PASS/FAIL。
- **阶段 5 人工确认门禁**：S5.2 evaluator PASS 后，阶段 5 仍需人工确认；人工确认前不得将阶段 5 标记完成、不得将相关功能点写入 done（人工确认豁免按 AGENTS.md 第 6 节执行）。planner/evaluator/generator 不预写人工确认结论。

## 状态

- 契约：已冻结
- 冻结人：generator
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
- 阶段门禁：S5.2 PASS 后阶段 5 仍需人工确认
