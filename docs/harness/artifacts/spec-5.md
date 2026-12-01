# 规格：KMS 阶段 5 — 测试、审计清单、部署文档与运维手册

角色：planner
会话ID：ses_planner_5_0
父会话：ses_main_kms
时间：2026-11-30

## 目标

在阶段 1-4 已落地能力之上，闭合阶段 5 验收：补齐测试与验收缺口、固化安全审计清单、交付部署/运维文档与构建说明，使“私钥不可导出、CSR/链/CRL 验证、mTLS 拒绝无证书请求、错误路径无泄漏、并发签名压力无崩溃、密钥内存零化”具备可重放证据；真实 HSM 仅作文档化适配与环境验证项，不声称本机真机验收。

## 范围

- 包含：T5-01~T5-08（SoftHSM/真实 HSM 差异、单元测试、集成测试、回归测试、验收脚本、安全审计清单、部署与运维文档、构建脚本）。
- 不包含：新增业务功能、修改阶段 1-4 已冻结安全语义、真实厂商 HSM 联调结论、远程接口协议扩展、引入第二套并行构建入口。
- 不改动：`registry.md` / `tasks.md` / `progress.md` 状态（本轮仅规划）、不 git commit、不写实现代码。

## 现状基线（已落地资产）

### 测试资产

| 层级 | 现有资产 | 覆盖要点 | 阶段 5 观察 |
|---|---|---|---|
| 单元 | `tests/unit/harness_structure.sh` + 24 个 C 单测（`test_pkcs11_adapter.c`、`test_session_pool.c`、`test_key_manager.c`、`test_crypto_ops.c`、`test_mem_guard.c`、`test_key_rotation.c`、`test_pin_provider.c`、`test_csr_parser.c`、`test_cert_policy.c`、`test_openssl_p11_signer.c`、`test_cert_issuer.c`、`test_crl_issuer.c`、`test_cert_chain.c`、`test_ocsp_sign_decl.c`、`test_sign_request.c`、`test_tls_transport.c`、`test_cert_acl.c`、`test_ip_acl.c`、`test_rest_server.c`、`test_rest_server_issue.c`、`test_cluster.c`、`test_ops_endpoints.c`、`test_audit_log.c`、`test_server_config.c`） | 模块级断言、CK_RV 负例、内存/泄漏基线、mTLS/TLS1.2+、ACL/IP 白名单、配置与审计脱敏 | 资产较完整；阶段 5 需做覆盖映射、补缺口，不重复造同类单测 |
| 集成 | `tests/integration/harness_workflow.sh` + 12 个 C 集成测试（`test_key_lifecycle.c`、`test_nonexportable.c`、`test_session_pool.c`、`test_rotation.c`、`test_csr_policy.c`、`test_cert_issue.c`、`test_crl_chain.c`、`test_mtls_sign.c`、`test_ip_acl.c`、`test_failover.c`、`test_ops_audit.c`、`test_config.c`） | 跨模块流程：不可导出、签发/链/CRL、mTLS 拒绝无证书、IP 白名单、故障转移、运维审计、配置 | 缺显式“并发签名压力无崩溃”验收用例；错误路径泄漏检查分散在各测试，需验收聚合 |
| 回归 | `tests/regression/harness_stable.sh`（仅 1 个） | harness 基线稳定 | C 业务回归几乎空白，是 T5-04 主要缺口 |

### 脚本/构建/文档资产

| 类别 | 现有资产 | 观察 |
|---|---|---|
| Makefile | `Makefile`：`all/check/test/unit/integration/regression/build/clean/help`；`KMS_TEST_STUB=1` 注入 `-DKMS_TEST_STUB -Itests/stub`；`PKCS11_INC/PKCS11_LIB`；`build` 编译 `src/*.c` 到 `target/*.o` | 已是唯一入口；`check` 未含 `evidence-check.sh`；`build` 仅产出 .o，无链接产物；缺 `acceptance`/`coverage`/`sanitizers` 等阶段 5 显式目标约定（可在 Makefile 内扩展，不新增并行入口） |
| 测试入口 | `tests/run.sh`：支持 `unit/integration/regression/all`；stub 模式下编译运行 C 测试；自动生成 TLS 测试夹具到 `target/tls/` | 内部脚本，不直接调用；T5-05 应复用/扩展此入口或由 Makefile 调用新验收脚本 |
| harness 检查 | `docs/harness/checks/{harness-check,role-isolation-check,task-status,registry-check,evidence-check,evaluation-check}.sh` | `evidence-check.sh` 存在但未接入 `make check`，可作为阶段 5 质量收口项评估 |
| 配置样例 | `config/kms-server.conf.example`、`config/mtls-client.conf.example`、`config/cert-policy.example`、`config/acl.example`、`config/ip_acl.example` | 已有基础样例；T5-07 需补部署/运维说明与真实 HSM 配置映射 |
| 设计文档 | `docs/design/{architecture,ca-flow,remote-interface,threat-model,mtls-service,ops-and-audit}.md` | `ops-and-audit.md` 已含 6 类+附加审计项，是 T5-06 基线；无部署运维手册、无 SoftHSM/真实 HSM 差异文档 |
| 示例 | `examples/mtls_client.{c,h}` | 可作为部署/验收客户端示例引用 |

### kms-init 验收映射（第 35-39 条相关）

| kms-init 验收项 | 现有证据/资产 | 阶段 5 缺口/动作 |
|---|---|---|
| 私钥不可导出验证 | `tests/integration/test_nonexportable.c`、`tests/unit/test_key_manager.c`、`src/key_manager.c`（K2-06） | T5-05 验收脚本显式纳入并输出结果；T5-06 记录证据路径 |
| CSR 签发与证书链验证 | `tests/integration/test_cert_issue.c`、`tests/integration/test_crl_chain.c`、`tests/unit/test_cert_chain.c`、`tests/integration/test_csr_policy.c` | T5-05 显式纳入；补充“证书链验证”命名验收条目 |
| CRL 签名验证 | `tests/integration/test_crl_chain.c`、`tests/unit/test_crl_issuer.c` | T5-05 显式纳入；T5-06 记录验证方式 |
| 无客户端证书的远程请求被拒绝 | `tests/integration/test_mtls_sign.c`、`tests/unit/test_tls_transport.c` | T5-05 显式纳入；确认拒绝路径不触发 C_Sign 证据 |
| 错误路径下无会话/对象泄漏 | 多处 `kms_stub_live_object_count` 回基线检查（key_manager/key_rotation/cert_issuer/crl_issuer/sign_request/ops_endpoints/integration 等） | 缺统一验收条目与汇总输出；T5-05/T5-04 补聚合检查或专门回归用例 |
| 并发签名压力下无崩溃 | `tests/integration/test_session_pool.c` 有并发 acquire/release；mTLS/failover 有线程服务端；无并发签名压力验收 | **主要缺口**：T5-03/T5-05 新增并发签名压力用例（stub 口径），记录 N、线程数、失败数、无崩溃/无泄漏 |
| 密钥内存零化检查 | `tests/unit/test_mem_guard.c`（mlock/零化/volatile 回读）、多模块调用 `kms_mem_zeroize` | T5-05 显式纳入；T5-06 记录零化覆盖范围与 ASan/UBSan 证据 |

## 分 sprint 计划

建议拆为 **2 个 sprint**，顺序执行，S5.1 冻结后进入 S5.2。

| Sprint | 目标 | 覆盖 T5 | 交付物 | 依赖 | 验收门禁 |
|---|---|---|---|---|---|
| S5.1 测试与验收闭环 | 盘点并补齐单元/集成/回归缺口，产出可重放验收脚本，覆盖 kms-init 7 项验收 | T5-02、T5-03、T5-04、T5-05 | 测试缺口清单与补测、回归 C 用例、`tests/acceptance/` 或 `tests/acceptance.sh`（由 Makefile 调用）、`make acceptance`/必要 Makefile 目标、验收报告产物路径约定、sprint 契约/评估 | 阶段 1-4 已完成（registry 全 done）；S4.1/S4.2 产物与测试基线 | 独立 evaluator PASS；`make test`、`make acceptance`（或等价 Makefile 目标）可重放；7 项验收有明确 PASS/FAIL 证据；FAIL≤3；涉及密钥/网络/证书的测试变更附安全审计项 |
| S5.2 审计、文档与构建收口 | 固化安全审计清单、交付部署运维文档、明确 SoftHSM/真实 HSM 差异与构建交付，完成阶段 5 文档门禁 | T5-01、T5-06、T5-07、T5-08 | `docs/design/softhsm-vs-hsm.md`（或等价命名）、`docs/security/audit-checklist.md`（或等价命名）、`docs/ops/deployment.md`、`docs/ops/operations.md`、Makefile/CMake 现状与构建说明、必要 Makefile 收口、sprint 契约/评估 | S5.1 PASS（验收证据与测试路径稳定）；阶段 1-4 设计文档 | 独立 evaluator PASS；文档可按步骤执行（至少开发/测试路径可审阅复核）；审计清单覆盖 6 类+专项；构建 `make clean && make build` 通过；未声称真机已验收；FAIL≤3 |

### 顺序与冻结点

1. **S5.1 先行**：先把测试与验收证据固化，避免 S5.2 文档引用不稳定路径或缺失证据。
2. **S5.1 契约冻结点**：冻结前必须明确 7 项 kms-init 验收的命令、输出格式、产物路径、并发压力参数（N/线程/超时）与 stub/真机边界。
3. **S5.1 evaluator PASS 后冻结验收基线**：S5.2 引用的证据路径、Makefile 目标、测试文件名以 S5.1 结果为准；若 S5.2 发现必须改测试，需走契约变更并重验受影响项。
4. **S5.2 契约冻结点**：冻结前必须明确审计清单证据来源（文件/命令/人工确认）、部署文档适用环境（SoftHSM 开发 + 真实 HSM 适配说明）、构建验收命令。
5. **阶段 5 门禁**：S5.2 PASS 后仍需阶段 5 人工确认（AGENTS 路线表：阶段 5 门禁为人工确认），planner 不预写人工确认结论。

## T5 详细规格

### T5-01 SoftHSM 与真实 HSM 差异

- **目标**：明确开发测试使用 SoftHSM/stub 的边界，给出真实 HSM 适配说明，避免把本机 stub 结果误当真机结论。
- **交付物**：
  - `docs/design/softhsm-vs-hsm.md`（主文档）
  - 必要时更新 `docs/design/ops-and-audit.md` 或 `docs/ops/deployment.md` 的交叉引用（仅引用，不改安全语义）
- **验收点**：
  - 包含差异清单：PKCS#11 行为、CKA 属性强制、并发/会话、性能、PIN/认证、密钥备份/恢复、审计能力、固件/厂商方言、时钟/随机数、故障模式。
  - 明确 stub、SoftHSM、真实 HSM 三类环境的测试口径与不可替代性。
  - 给出真实 HSM 适配步骤：厂商库路径（`PKCS11_LIB`）、头文件（`PKCS11_INC`）、token/slot 配置、PIN 注入、mTLS 证书部署、网络区隔离、上线前验收清单。
  - 明确“本机 stub PASS 不等于真机验收”。
- **安全/性能/量化阈值建议**：
  - 安全：文档不得包含 PIN/私钥字面量；必须标注私钥不可导出、CKA 敏感/不可提取在真机需复验。
  - 性能：给出真机基线需重测的指标（签名延迟 P95、并发签名吞吐、会话池耗尽恢复时间）；本机 stub 数值仅作参考，不设生产 SLA。
  - 量化：差异表至少覆盖 10 个维度；真实 HSM 适配清单至少覆盖构建、配置、登录、密钥生成、签名、CRL、mTLS、审计 8 类检查项。
- **依赖**：阶段 2-4 设计/实现；S5.1 验收证据（用于引用）。
- **风险**：厂商 PKCS#11 方言差异导致文档过泛；缓解：写“适配检查项 + 需厂商手册确认”而非假定具体厂商行为。

### T5-02 单元测试

- **目标**：确保函数/模块级行为有可重放单测，补齐阶段 5 验收相关的单测缺口并整理覆盖映射。
- **交付物**：
  - `tests/unit/test_*.c`（仅补缺口，不重复已有覆盖）
  - 必要的 `tests/unit/*.sh` 或现有 harness 单测更新（仅结构性需要）
  - `docs/harness/artifacts/spec-5.md` 中的覆盖映射作为规划基线；实现阶段在 sprint 契约中固定具体新增文件
- **验收点**：
  - `make unit KMS_TEST_STUB=1` 通过。
  - 新增/调整的单测具真实断言，覆盖正常路径与错误路径。
  - 对 kms-init 7 项验收相关模块有明确单测映射（至少：key_manager/mem_guard/tls_transport/cert_chain/crl_issuer/session_pool/crypto_ops/sign_request）。
  - C 单测在 stub 口径下可编译运行；生产口径由 `PKCS11_INC/PKCS11_LIB` 编译检查（环境允许时）。
- **安全/性能/量化阈值建议**：
  - 安全：涉及密钥/网络/证书的单测必须检查 CK_RV 负例、无泄漏（`kms_stub_live_object_count` 回基线）、敏感字段不出现在日志/响应。
  - 性能：单测套件总时长建议 < 120s（本机 stub）；单个测试进程无 hang，超时由 `tests/run.sh`/Makefile 约定控制。
  - 量化：新增缺口单测覆盖率目标按模块行覆盖率 >= 80%（S5.1 契约冻结具体模块列表）；关键安全函数分支覆盖率 >= 90%（建议）。
- **依赖**：`src/` 现有模块；`tests/stub/pkcs11.*`；Makefile/tests/run.sh。
- **风险**：为追求覆盖率写脆弱测试；缓解：以行为/安全契约断言为主，不绑定无关实现细节。

### T5-03 集成测试

- **目标**：验证模块组装后的接口协作，补齐阶段 5 验收缺口，特别是并发签名压力与错误路径泄漏聚合。
- **交付物**：
  - `tests/integration/test_acceptance_kms_init.c` 或按缺口拆分的具体集成测试文件（路径在 S5.1 契约冻结，建议落 `tests/integration/`）
  - 对现有集成测试的最小必要补充（不破坏既有断言）
- **验收点**：
  - `make integration KMS_TEST_STUB=1` 通过。
  - 显式覆盖：无客户端证书拒绝、CSR 签发+链验证、CRL 签名验证、私钥不可导出、错误路径无泄漏、并发签名压力无崩溃、零化检查（可由集成+单测组合，但验收脚本必须汇总）。
  - 并发签名压力用例：stub 口径下多线程并发发起签名请求（建议 >= 8 线程、每线程 >= 20 请求或契约冻结等价值），断言无崩溃、错误可控、`kms_stub_live_object_count` 回基线、C_Sign 调用计数符合预期。
- **安全/性能/量化阈值建议**：
  - 安全：并发测试不得绕过 mTLS/ACL/IP 检查；错误注入后对象/会话/SSL 句柄回基线。
  - 性能：并发签名压力用例在本机 stub 口径建议 30s 内完成；失败率 0（除显式注入错误场景）；无死锁。
  - 量化：7 项 kms-init 验收项 100% 有自动化或脚本化检查；并发场景至少 1 个压力用例 + 1 个错误注入并发用例（建议）。
- **依赖**：T5-02 部分缺口识别；S4.1 mTLS/签名接口；S4.2 配置/审计。
- **风险**：并发测试在 CI/慢机抖动；缓解：参数可配置但有下限，超时明确，失败输出线程/请求编号。

### T5-04 回归测试

- **目标**：功能完成后或后续改动时确认原有功能未被破坏，建立 C 业务回归基线。
- **交付物**：
  - `tests/regression/` 下新增 C 回归用例或回归脚本（具体文件由 S5.1 契约冻结；建议至少 `tests/regression/test_regression_core.c` 或按主题拆分）
  - `tests/regression/harness_stable.sh` 保留
  - `tests/run.sh`/Makefile 回归入口支持 C 回归（如需扩展）
- **验收点**：
  - `make regression KMS_TEST_STUB=1` 通过，且不只包含 harness_stable.sh。
  - 回归集至少覆盖：密钥生成/不可导出、签名、CSR/签发/链/CRL、mTLS 无证书拒绝、配置加载、审计脱敏中的关键稳定行为。
  - 回归用例命名和输出可被验收脚本解析或引用。
- **安全/性能/量化阈值建议**：
  - 安全：回归用例包含至少 1 条私钥不导出、1 条 mTLS 拒绝、1 条审计脱敏负例。
  - 性能：回归套件建议 < 180s（本机 stub）。
  - 量化：回归覆盖 kms-init 7 项验收中至少 7/7 的“烟雾级”检查；关键模块回归用例数 >= 6（建议，契约冻结精确值）。
- **依赖**：T5-02/T5-03 的稳定测试资产；`tests/run.sh`。
- **风险**：回归与集成重复；缓解：回归选稳定高价值路径，避免复制大而脆的场景。

### T5-05 验收脚本

- **目标**：提供一键可重放的阶段 5 验收入口，汇总 kms-init 第 37 条要求，输出可审计结果。
- **交付物**：
  - `tests/acceptance/acceptance.sh`（建议）或 `tests/acceptance.sh`，由 Makefile 调用
  - `Makefile` 新增 `acceptance` 目标（或等价命名，保持 Makefile 唯一入口）
  - 验收输出目录约定：`target/acceptance/`（生成物，不提交）或 `docs/harness/artifacts/acceptance-5.x.md`（如需落盘证据，契约冻结）
- **验收点**：
  - 通过 `make acceptance KMS_TEST_STUB=1` 执行，不直接要求用户调用内部脚本。
  - 覆盖并逐项报告：私钥不可导出验证；CSR 签发与证书链验证；CRL 签名验证；无客户端证书的远程请求被拒绝；错误路径下无会话/对象泄漏；并发签名压力下无崩溃；密钥内存零化检查。
  - 每项输出：名称、命令/测试、PASS/FAIL、证据路径或关键摘要。
  - 失败时返回非 0，且不伪造 PASS。
- **安全/性能/量化阈值建议**：
  - 安全：验收脚本不得输出 PIN、私钥、签名原文敏感材料；日志脱敏。
  - 性能：本机 stub 全量验收建议 < 300s；并发压力子项有独立超时。
  - 量化：7/7 验收项有结果；0 FAIL 才算通过；输出包含时间戳、环境口径（stub/生产）、Git 提交或工作区状态摘要（建议）。
- **依赖**：T5-02/T5-03/T5-04；Makefile；tests/run.sh。
- **风险**：脚本变成“跑一遍 make test”的空壳；缓解：必须逐项映射 7 条验收并产出条目化报告。

### T5-06 安全审计清单

- **目标**：汇总阶段 1-4 已识别的 6 类安全硬指标与专项审计项，形成可复核清单。
- **交付物**：
  - `docs/security/audit-checklist.md`（主清单）
  - 引用现有证据：`docs/design/threat-model.md`、`docs/design/ops-and-audit.md`、`docs/design/mtls-service.md`、相关 evaluation/sprint 产物、测试路径
- **验收点**：
  - 覆盖 AGENTS/process 要求的 6 类：私钥不出 HSM、CKA 属性、CK_RV 全检查、内存锁定与零化、PIN 不硬编码、审计脱敏。
  - 覆盖专项：mTLS 双向校验、TLS 1.2+、证书访问控制拒绝路径、IP 白名单拒绝、请求/响应无私钥、无 SSL/会话对象泄漏、多实例/故障转移、运维接口只读脱敏、配置集中管理、构建/测试口径。
  - 每条包含：检查项、适用范围、验证方式、证据位置、结论/状态、备注（含真机待复验）。
  - 明确标注“本机 stub 验收通过，不代表真实 HSM/真机部署已验收”。
- **安全/性能/量化阈值建议**：
  - 安全：清单不得声称未执行的真机验证；所有“通过”必须有证据路径或命令。
  - 性能：包含性能基线复测提醒（真机 HSM/网络）；不把 stub 数值写成生产承诺。
  - 量化：>= 20 条可检查项（建议）；6 类硬指标 100% 覆盖；每条有证据字段。
- **依赖**：阶段 1-4 产物与 evaluation；S5.1 验收结果。
- **风险**：清单与实际代码脱节；缓解：证据必须指向仓库内真实路径或 Makefile 命令，evaluator 抽查。

### T5-07 部署与运维文档

- **目标**：提供可执行的部署与运维手册，覆盖开发测试与真实 HSM 适配说明。
- **交付物**：
  - `docs/ops/deployment.md`
  - `docs/ops/operations.md`
  - 必要时 `docs/ops/README.md`（索引，可选）
- **验收点**：
  - 部署文档包含：环境准备、依赖安装、SoftHSM 开发测试配置、真实 HSM 适配说明、构建命令、配置文件说明、mTLS 证书准备、启动/停止/健康检查、网络区与 IP 白名单、密钥轮转操作边界、审计日志、备份恢复边界。
  - 运维文档包含：日常巡检、故障转移、会话耗尽/CK_RV 错误处理、证书更新、CRL 更新、日志审计、升级回滚、应急响应边界。
  - 所有命令通过 Makefile 或明确的系统命令给出；不包含 PIN/私钥字面量。
  - 明确备份恢复边界：私钥不可导出，备份对象是配置、证书、公钥元数据、审计与策略，不包含私钥材料。
- **安全/性能/量化阈值建议**：
  - 安全：PIN 仅通过环境变量/受控文件/外部代理；配置样例权限建议（如 0600）；mTLS/TLS1.2+ 强制；审计日志脱敏。
  - 性能：给出容量规划关注项（会话池大小、并发签名、超时、重试）；真机指标需现场基线。
  - 量化：部署文档至少 8 个可执行步骤段落；运维 runbook 至少覆盖 6 类常见事件。
- **依赖**：T5-01 差异文档；T5-06 审计清单；config 样例；Makefile。
- **风险**：文档写成理想化运维；缓解：区分“本机 stub 可验证步骤”和“真实 HSM/生产需现场确认步骤”。

### T5-08 构建脚本

- **目标**：明确并收口构建入口，满足 clean build 验收，不引入重复构建系统。
- **交付物**：
  - `Makefile`（现有，必要时小幅扩展）
  - `docs/ops/build.md` 或部署文档中的构建章节（路径在 S5.2 契约冻结）
  - 可选：`CMakeLists.txt` 仅在明确价值且不替代 Makefile 时考虑；默认不新增
- **验收点**：
  - `make clean && make build` 在 stub 口径下通过（`KMS_TEST_STUB=1`）；生产口径需 `PKCS11_INC/PKCS11_LIB`。
  - `make help`/文档清楚说明库路径、头文件路径、运行时依赖、stub/生产差异。
  - Makefile 仍是唯一操作入口；不要求用户直接调用 `tests/run.sh` 或 checks 脚本。
  - 若补充 CMake，必须说明与 Makefile 的关系且不形成并行强制入口；默认方案为“Makefile 已满足，文档补充说明”。
- **安全/性能/量化阈值建议**：
  - 安全：构建默认启用 `-Wall -Wextra -Werror`；发布/验收建议提供 ASan/UBSan、clang-tidy/cppcheck 目标或命令说明。
  - 性能：`make build` 本机 stub 建议 < 60s；增量构建 < 10s（建议）。
  - 量化：构建文档覆盖 4 类输入（CC/CFLAGS、KMS_TEST_STUB、PKCS11_INC、PKCS11_LIB）和 3 类输出（target/*.o、测试二进制、验收报告）。
- **依赖**：现有 Makefile、`src/*.c`、tests/run.sh。
- **风险**：扩展 Makefile 破坏现有入口；缓解：只增量添加目标，保持现有 `check/test/unit/integration/regression/build/clean/help` 行为兼容。

## 风险与环境验证项

| 类别 | 风险/限制 | 缓解 | 责任阶段 |
|---|---|---|---|
| 环境 | 本机无厂商 PKCS#11 库/SoftHSM，无法做真机验收 | 所有自动化验收以 `KMS_TEST_STUB=1` 为本机口径；真实 HSM 列环境验证项 | S5.1/S5.2 |
| 并发 | 并发签名压力在 stub 下不代表真实 HSM 吞吐/锁竞争 | 契约写明 stub 参数与真机重测要求；记录线程/请求/耗时 | S5.1 |
| 泄漏 | 错误路径泄漏检查分散，易遗漏 | T5-05 聚合 7 项验收；回归增加泄漏基线断言 | S5.1 |
| 文档漂移 | 审计清单/部署文档与代码脱节 | 证据字段必须指向真实路径/命令；evaluator 抽查 | S5.2 |
| 构建 | `make build` 只产出 .o，易被误解为完整交付物 | T5-08 文档明确 build/test/acceptance 产物边界 | S5.2 |
| 真机 | PIN 注入、会话池、厂商方言、证书链/CRL 在真机可能不同 | T5-01/T5-07 标注真机复验清单；不声称已验收 | S5.2 |
| 门禁 | `make check` 未包含 `evidence-check.sh` | S5.1/S5.2 契约评估是否纳入；若纳入需保持兼容并更新文档 | S5.1 |

## 建议的契约冻结检查清单（给后续 generator/evaluator）

- 每个 sprint 契约包含：安全硬指标、性能基线、量化验收阈值、C 代码静态分析+ASan/UBSan+覆盖率命令。
- 涉及密钥/网络/证书的 sprint 附安全审计项。
- 验收证据使用 AGENTS 允许格式：`文件 ...` / `产物 ...` / `命令 make test — 退出码 0` / `人工确认 ...`。
- T5-05 验收脚本输出必须可被 evaluator 重放，不依赖人工口述。
- 任何“真机 HSM”结论只能写为环境验证项，不能写为本机 PASS。

## 状态

- 规格状态：已冻结
- 冻结人：ses_independent_0_2
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
