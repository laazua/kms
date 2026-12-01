# 验收记录：Sprint 5.2

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：T5-01 结论：PASS
关联功能点：T5-06 结论：PASS
关联功能点：T5-07 结论：PASS
关联功能点：T5-08 结论：PASS

> 独立 evaluator（ses_independent_0_2）实跑验收，不采信 `handoff-5.2.md` 自评，仅以冻结契约 `sprint-5.2.md` + `spec-5.md` + 产物 + 测试输出为依据。未改业务代码/文档修复；未改 `sessions.log`；未 `git add -A`。本机口径 `KMS_TEST_STUB=1`，无厂商 PKCS#11 库/SoftHSM/真实 HSM；真实 HSM/SoftHSM/真机行为仅作环境验证项，不在本机判 PASS/FAIL，不声称真机已验收。

## 前置验证（独立重放）

| 命令 | 退出码 | 关键输出/证据 |
|---|---:|---|
| `make check` | 0 | `harness-check 全部通过`；`role-isolation-check 通过`；`evidence-check 通过`；`task-status 通过（功能点 41 个）`；`registry-check 通过（41 个功能点）`；`evaluation-check 通过` |
| `make clean && make build KMS_TEST_STUB=1` | 0 | `src/*.c` 全部编译为 `target/*.o`（含 `tls_transport.o`），无编译错误 |
| `make test KMS_TEST_STUB=1` | 0 | 后台命令完成（background result state=completed）；输出尾部含 `PASS test_regression_core (kms-init 7 smoke)`，集成/单元尾段全 PASS；对完整输出日志 `grep -nE "FAIL|FAILED|error:"` 无命中 |
| `make help` | 0 | 显示 `all/check/test/unit/integration/regression/acceptance/build/clean/help`，Makefile 唯一入口 |

## 敏感串/真机误报扫描

| 检查 | 结果 | 证据 |
|---|---|---|
| 5 个新增文档敏感串扫描（`BEGIN PRIVATE KEY` / `PRIVATE KEY` / `pin=<值>` / `password=` 字面量） | 0 命中 | `grep -RInE 'BEGIN PRIVATE KEY|PRIVATE KEY|pin=[^[:space:]#`"'"'"']+|password=[^[:space:]#`"'"'"']+' docs/design/softhsm-vs-hsm.md docs/security/audit-checklist.md docs/ops/deployment.md docs/ops/operations.md docs/ops/build.md` => `CLEAN` |
| “真机已验收/PASS（真机）”扫描 | 0 个正向 PASS 结论 | `grep -RInE '真机已验收|PASS（真机）|PASS\(真机\)' ...` 命中 2 处，均为边界否定表述：`docs/design/softhsm-vs-hsm.md:5`“不声称真实 HSM/真机已验收”；`docs/ops/build.md:72`“不代表真机已验收；需现场验证”。无“真机已验收/PASS（真机）”结论。 |

## 逐项验收结论（对照 sprint-5.2.md）

| # | 验收项 | 结论 | 证据 |
|---|---|---|---|
|1| SoftHSM/真实 HSM 差异文档存在且完整（T5-01） | PASS | `文件 docs/design/softhsm-vs-hsm.md` 存在；差异表含 10 维（PKCS#11行为与厂商方言/CKA属性强制/并发会话/性能与延迟/PIN认证策略/密钥备份恢复/审计能力/固件厂商方言与版本/时钟随机数/故障模式与恢复）；第 1 节明确 stub/SoftHSM/真实 HSM 三类口径与不可替代性；第 3 节给出 8 类适配检查项（构建/配置/登录/密钥生成/签名/CRL/mTLS/审计）；含“本机 stub PASS 不等于真机验收”；真机项标注“环境验证项/未在本机验收”。 |
|2| 安全审计清单存在且可复核（T5-06） | PASS | `文件 docs/security/audit-checklist.md` 存在；22 条审计项（A-01~A-22，>=20）；6 类硬指标覆盖：A-01/A-02 私钥不出 HSM、A-03/A-04 CKA、A-05/A-06 CK_RV、A-07/A-08 内存锁定与零化、A-09 PIN 不硬编码、A-10 审计脱敏；专项覆盖 mTLS/TLS1.2+（A-11/A-12）、证书访问控制/IP 白名单拒绝（A-13/A-14）、请求响应无私钥（A-15）、无 SSL/会话对象泄漏（A-16/A-17）、并发签名（A-18）、多实例/故障转移（A-19）、运维只读脱敏（A-20）、配置集中管理（A-21）、构建测试口径（A-22）；每条含检查项/适用范围/验证方式/证据位置/结论状态/备注（含真机待复验）；标注“本机 stub 验收通过，不代表真实 HSM/真机部署已验收”。 |
|3| 部署与运维文档存在且可执行审阅（T5-07） | PASS | `文件 docs/ops/deployment.md` 存在，12 个编号章节覆盖部署前提与网络区、依赖安装、SoftHSM 开发测试配置、真实 HSM 适配说明、构建命令、配置文件说明、mTLS 证书准备、启动/停止/健康检查、网络区与 IP 白名单、密钥轮转操作边界、审计日志、备份恢复边界（>=8）；`文件 docs/ops/operations.md` 存在，8 个章节覆盖日常巡检、故障转移、会话耗尽/CK_RV 错误处理、证书更新、CRL 更新、日志审计、升级回滚、应急响应边界（>=6）；两文档明确区分“本机 stub 可验证/生产现场确认（环境验证项）”；无 PIN/口令字面量。 |
|4| 构建说明与 Makefile 唯一入口收口（T5-08） | PASS | `文件 docs/ops/build.md` 存在，说明 4 类输入（CC/CFLAGS、KMS_TEST_STUB、PKCS11_INC、PKCS11_LIB）与 3 类输出（target/*.o、测试二进制、验收报告），说明库路径/头文件/运行时依赖/stub/生产差异，含 `make clean && make build KMS_TEST_STUB=1`；`文件 Makefile` 仍为唯一入口，现有目标行为兼容；`命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0`；`命令 make help — 退出码 0`；仓库未发现 CMake/meson/BUILD.bazel 第二构建入口。 |
|5| 文档无敏感材料字面量（T5-01/T5-06/T5-07/T5-08） | PASS | 5 个新增文档敏感串扫描 0 命中（见扫描表）；配置/命令示例使用环境变量名、受控文件路径或占位符。 |
|6| 真机项仅作环境验证项（T5-01/T5-06/T5-07） | PASS | 5 文档“环境验证项”出现计数：softhsm-vs-hsm 12、audit-checklist 23、deployment 10、operations 5、build 3；真机相关条目含“环境验证项/未在本机验收”标注；无“真机已验收/PASS（真机）”正向结论（2 处命中为否定边界表述）。 |
|7| 既有门禁不回归（T5-08 收口） | PASS | `命令 make check — 退出码 0`；`命令 make test KMS_TEST_STUB=1 — 退出码 0`。 |
|8| 构建验收命令可重放（T5-08） | PASS | `命令 make clean && make build KMS_TEST_STUB=1 — 退出码 0`；`命令 make help — 退出码 0`。 |

## 量化阈值核对

| 指标 | 阈值 | 结果 | 证据 |
|---|---:|---|---|
| T5-01 差异维度 | >=10 | 10 | `softhsm-vs-hsm.md` 差异表 #1-#10 |
| T5-01 真实 HSM 适配检查项类别 | >=8 | 8 | 构建/配置/登录/密钥生成/签名/CRL/mTLS/审计 |
| T5-01 三类口径声明 | 3/3 | 3/3 | stub/SoftHSM/真实 HSM |
| T5-06 审计清单条目 | >=20 | 22 | A-01~A-22 |
| T5-06 6 类硬指标覆盖 | 6/6 | 6/6 | A-01~A-10 映射 |
| T5-06 每条证据字段完整 | 100% | 100% | 表头含检查项/适用范围/验证方式/证据位置/结论状态/备注 |
| T5-07 部署文档可执行步骤段落 | >=8 | 12 | deployment.md 1-12 节 |
| T5-07 运维常见事件覆盖 | >=6 | 8 | operations.md 1-8 节 |
| T5-08 构建输入说明 | 4 类 | 4 | CC/CFLAGS、KMS_TEST_STUB、PKCS11_INC、PKCS11_LIB |
| T5-08 构建输出说明 | 3 类 | 3 | target/*.o、测试二进制、验收报告 |
| 新增文档敏感串命中 | 0 | 0 | grep CLEAN |
| 真机 PASS 误报 | 0 | 0 | 2 命中均为否定边界表述 |
| `make check` | 退出码 0 | 0 | 独立重放 |
| `make test KMS_TEST_STUB=1` | 退出码 0 | 0 | 后台完成，尾部 PASS，无 FAIL 命中 |
| `make clean && make build KMS_TEST_STUB=1` | 退出码 0 | 0 | 独立重放 |
| 并行构建入口 | 0 | 0 | 无 CMake/meson/BUILD.bazel |

## 安全硬指标核对

- **私钥不出 HSM**：文档明确私钥在 HSM 内生成/存储/使用，应用只持句柄与公钥/证书；无私钥导出路径变更；`make test` 不回归。
- **CKA 属性**：文档声明 CKA_SENSITIVE=true、CKA_EXTRACTABLE=false 且真机需复验。
- **mTLS/TLS 1.2+**：文档声明双向校验、TLS 1.2+ 最低版本、不降级；既有 S4.1/S4.2 证据引用。
- **证书访问控制/IP 白名单**：审计清单与运维文档覆盖拒绝路径与证据。
- **CK_RV 全检查**：无 C 变更；审计清单记录既有证据与回归门禁。
- **内存锁定与零化**：无 C 变更；文档声明 mlock/零化/敏感缓冲清理与 ASan/UBSan 证据口径。
- **PIN 不硬编码**：5 个新增文档敏感串扫描 0 命中；文档明确 PIN 通过环境变量/受控文件/外部代理注入。
- **审计脱敏**：文档声明审计白名单字段与禁止记录私钥/PIN/待签原文/签名位串。
- **C 代码静态分析 + ASan/UBSan + 覆盖率**：本 sprint 无 C 代码变更，不适用新增门禁；既有 `make check`、`make test KMS_TEST_STUB=1`、`make build KMS_TEST_STUB=1` 通过。

## 观察 / 环境验证项（非本轮 FAIL）

1. **真实 HSM/SoftHSM 真机未验收**：厂商 PKCS#11 库联调、真实 CKA 读回、真机多实例/故障转移、真机性能基线、HSM 审计落盘均为环境验证项，本机不判 PASS/FAIL。
2. **Makefile 未改动**：`check` 仍未纳入 `evidence-check.sh`（既有现状，本 sprint 未引入）。
3. **`make test` 证据来自后台完成输出**：命令在 120s 超时后转入后台并完成；验收记录基于 completed 通知尾部与完整输出日志无 FAIL 命中。

## 迭代记录

| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---:|---|---|---|
| 1 | PASS | — | — |

## 总体结论

- **PASS**（T5-01/T5-06/T5-07/T5-08）
- 阶段 5 门禁：S5.2 evaluator PASS 后仍需**人工确认阶段 5 门禁**；人工确认前不得将阶段 5 标记完成、不得预写人工确认结论。
- 轮次：1/3
- Git 提交：见本轮 evaluator 提交（含 T5-01/T5-06/T5-07/T5-08 PASS）。
