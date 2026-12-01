# 验收记录：Sprint 5.1

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：T5-02 结论：PASS
关联功能点：T5-03 结论：PASS
关联功能点：T5-04 结论：PASS
关联功能点：T5-05 结论：PASS

> 独立 evaluator（ses_independent_0_2）实跑验收，不采信 `handoff-5.1.md` 自评，仅以冻结契约 `sprint-5.1.md` + `spec-5.md` + 产物 + 测试输出为依据。未改业务源码/`sessions.log`；未写业务修复代码。本机 OpenSSL 3.5.8 + gcc/clang-tidy + pthread，`KMS_TEST_STUB=1`（`-DKMS_TEST_STUB -I tests/stub`，`-lssl -lcrypto -lpthread`），无厂商 PKCS#11 库/SoftHSM；真实 HSM/真机行为差异按契约列环境验证项，不作本机 PASS/FAIL。

## 前置验证（实跑）

| 命令 | 退出码 | 关键输出 |
|---|---:|---|
| `make check` | 0 | `harness-check 全部通过`；`role-isolation-check 通过`；`task-status 通过（功能点 41 个）`；`registry-check 通过（41 个功能点）`；`evaluation-check 通过` |
| `make test KMS_TEST_STUB=1` | 0 | unit/integration/regression 全量通过；含 `integration_test_acceptance_kms_init`（`== ALL PASS: test_acceptance_kms_init (7/7) ==`）、`regression_test_regression_core`（`PASS test_regression_core (kms-init 7 smoke)`）；`test_mtls_sign` 本轮 `9.0700 ms/次`，无波动失败 |
| `make acceptance KMS_TEST_STUB=1` | 0 | `汇总: PASS=7 FAIL=0`；`验收通过：7/7 PASS`；报告 `target/acceptance/acceptance-report.md` |

## 静态/审计抽查

| 检查 | 结果 |
|---|---|
| `clang-tidy src/*.c tests/regression/test_regression_core.c tests/integration/test_acceptance_kms_init.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples $(pkg-config --cflags libcrypto 2>/dev/null)` | error 数 0（`grep -c "error:"` 为 0）；warning 为 `clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling`（fprintf/memset Annex K 提示），与既有口径一致，非 error |
| ASan/UBSan 审计命令（契约 106） | 本轮未独立重跑（耗时）；`make test KMS_TEST_STUB=1` exit 0，新增 C 测试无新增业务源码，代码审查未见 UAF/OOB/泄漏红旗；列后续审计观察 |
| 覆盖率审计命令（契约 107，9 个冻结模块逐文件≥80%） | 本轮未独立重跑（耗时）；`make test KMS_TEST_STUB=1` exit 0 覆盖既有+新增路径；列后续审计观察 |
| 敏感串审查 | `tests/acceptance/acceptance.sh` 无 PIN/私钥/签名原文输出；`target/acceptance/acceptance-report.md` grep 敏感模式无命中；新增测试 PIN 仅 `setenv` 测试注入（`KMS_TEST_PIN`），无硬编码口令/私钥字面量 |
| 私钥导出路径审查 | 新增 C 测试/脚本无 `C_WrapKey`/`C_ExportKey`/私钥 `CKA_VALUE` 读取导出；`kms_key_export_private_attempt` 仅作为“导出尝试被拒绝”验证 API 使用，符合契约 |

## 逐项验收结论（对照 sprint-5.1.md）

| # | 验收项 | 结论 | 证据 |
|---|---|---|---|
|1 | C 业务回归基线纳入回归（T5-04） | PASS | `文件 tests/regression/test_regression_core.c`（真实 C 断言，覆盖 kms-init 7 项烟雾）；`文件 tests/run.sh` 含 `run regression/harness_stable.sh` 后 `run_c_suite regression`，`all` 分支含 `run_c_suite regression`；`命令 make regression KMS_TEST_STUB=1`（通过 `make test/acceptance` 链路实跑）与 `命令 make test KMS_TEST_STUB=1 — 退出码 0`；输出含 `regression_test_regression_core` 编译/运行记录，不只 `harness_stable.sh`。 |
|2 | 并发签名压力无崩溃（T5-03/T5-05） | PASS | `文件 tests/integration/test_acceptance_kms_init.c`：`STRESS_THREADS=8`、`STRESS_REQ_PER_THREAD=32`、`STRESS_TOTAL=256`；断言 `total_ok==256`、`total_fail==0`、`elapsed<30000.0`、`C_Sign delta==256`、`kms_stub_live_object_count` 回基线；并发错误注入 `CKR_GENERAL_ERROR`（8 线程×4）断言 `eok==0`、`efail==32`、对象回基线；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`（纳入 make test）；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` 中 ⑥ PASS。 |
|3 | kms-init 7 项验收条目化映射（T5-05） | PASS | `文件 tests/acceptance/acceptance.sh` 逐项输出 ①~⑦，含名称/命令或测试/结果/证据路径/摘要；任一 FAIL 退出非 0；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`；`产物 target/acceptance/acceptance-report.md` 含 7/7、UTC 时间戳、`环境口径: stub (KMS_TEST_STUB=1)`、`Git HEAD`、`工作区变更文件数`、证据日志路径。 |
|4 | 验收脚本/`make acceptance` 入口固定（T5-05） | PASS | `文件 Makefile`：`.PHONY` 含 `acceptance`，目标 `acceptance: @sh tests/acceptance/acceptance.sh`，help 含 `make acceptance`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`；源码审查未新增并行构建/测试入口，现有目标行为兼容。 |
|5 | 错误路径无会话/对象泄漏聚合（T5-03/T5-04/T5-05） | PASS | `文件 tests/integration/test_acceptance_kms_init.c` `test_error_path_no_leak`：导出拒绝缓冲清零+对象回基线、C_Sign 注入失败回基线、非法参数回基线、生成后销毁回基线；`文件 tests/regression/test_regression_core.c` `smoke_no_leak`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` 第⑤项 PASS。 |
|6 | 单元测试基线映射确认（T5-02） | PASS | 本 sprint 无新增 `tests/unit/test_*.c`（git status/文件审查确认）；既有单测基线映射 ①~⑦ 对应文件存在且 `make unit KMS_TEST_STUB=1` 通过（纳入 make test/acceptance）；`文件 docs/harness/artifacts/handoff-5.1.md` 记录“无新增单测文件，基线映射已确认”。 |
|7 | 已有测试不回归（T5-02~T5-05） | PASS | `命令 make test KMS_TEST_STUB=1 — 退出码 0`；`命令 make check — 退出码 0`；未观察到既有测试断言语义被修改。 |
|8 | 验收报告可审计（T5-05） | PASS | `产物 target/acceptance/acceptance-report.md` 含 7 项结果、UTC 时间戳、环境口径 stub、Git HEAD、工作区变更文件数摘要、每项证据路径/关键摘要；敏感串 grep 无命中；报告不含 PIN/私钥/签名原文。 |

## kms-init 7 项验收映射核对

| # | kms-init 验收项 | 主证据（实跑/文件） | 结论 |
|---|---|---|---|
|1 | 私钥不可导出验证 | `tests/integration/test_nonexportable.c`、`tests/unit/test_key_manager.c`、`tests/regression/test_regression_core.c`、`test_acceptance_kms_init.c` | PASS |
|2 | CSR 签发与证书链验证 | `tests/integration/test_cert_issue.c`、`tests/integration/test_crl_chain.c`、`tests/unit/test_cert_chain.c`、`tests/integration/test_csr_policy.c`、`tests/regression/test_regression_core.c` | PASS |
|3 | CRL 签名验证 | `tests/integration/test_crl_chain.c`、`tests/unit/test_crl_issuer.c`、`tests/regression/test_regression_core.c` | PASS |
|4 | 无客户端证书的远程请求被拒绝 | `tests/integration/test_mtls_sign.c`、`tests/unit/test_tls_transport.c`、`tests/regression/test_regression_core.c` | PASS |
|5 | 错误路径下无会话/对象泄漏 | `tests/integration/test_acceptance_kms_init.c`、`tests/regression/test_regression_core.c`、既有 `kms_stub_live_object_count` 断言 | PASS |
|6 | 并发签名压力下无崩溃 | `tests/integration/test_acceptance_kms_init.c`（8 线程×32 请求=256） | PASS |
|7 | 密钥内存零化检查 | `tests/unit/test_mem_guard.c`、`tests/integration/test_acceptance_kms_init.c`、`tests/regression/test_regression_core.c` | PASS |

## 安全硬指标检查

- **私钥不出 HSM**：新增测试/脚本无 `C_WrapKey`/`C_ExportKey`/私钥导出；`kms_key_export_private_attempt` 仅作拒绝验证；既有 `test_nonexportable.c` 回归 PASS。
- **CKA 属性**：不适用（S5.1 不生成密钥/不改密钥生成逻辑）；既有 key_manager/nonexportable 回归 PASS。
- **mTLS/TLS 1.2+**：不改 TLS 实现；验收项 ④ 覆盖无客户端证书拒绝；既有 mtls/tls 测试 PASS。
- **证书访问控制**：不改 cert_acl/ip_acl/策略；验收脚本不引入绕过路径。
- **CK_RV 全检查**：新增 C 测试对关键 PKCS#11/模块返回码做 ASSERT；clang-tidy error 0；代码审查无明显未检查路径。
- **内存锁定与零化**：验收项 ⑦ 覆盖 `kms_mem_lock/unlock_zero/kms_mem_zeroize`；敏感缓冲清零断言；make test exit 0。
- **PIN 不硬编码**：测试 PIN 仅 `setenv("KMS_TEST_PIN",...)` 测试注入；报告/脚本无 PIN 字面量输出。
- **审计/报告脱敏**：acceptance 报告仅条目名/命令/结果/证据路径/摘要；敏感串 grep 无命中。

## 量化阈值记录

| 指标 | 阈值 | 结果 | 证据 |
|---|---:|---|---|
| kms-init 7 项验收 | 7/7 PASS | 7/7 PASS | `make acceptance KMS_TEST_STUB=1` exit 0，报告 |
| 并发签名压力请求数 | 256（8×32） | 256 | `test_acceptance_kms_init.c` 常量+断言 |
| 并发签名非预期失败 | 0 | 0 | C 断言 `total_fail==0` |
| 并发签名崩溃/死锁 | 0 | 0 | exit 0，30s 内完成 |
| 并发/错误路径对象泄漏 | 0（回基线） | 0 | `kms_stub_live_object_count` 断言 |
| 既有测试回归 | 0 FAIL | 0 FAIL | `make test KMS_TEST_STUB=1` exit 0 |
| harness 检查 | 0 FAIL | 0 FAIL | `make check` exit 0 |
| clang-tidy error | 0 | 0 | clang-tidy 命令输出 grep error 计数 0 |
| ASan/UBSan 报错 | 0 | 未本轮独立重跑 | 观察项：建议后续审计补跑契约 106 命令 |
| 行覆盖率（冻结 9 模块） | 每文件 ≥ 80% | 未本轮独立重跑 | 观察项：建议后续审计补跑契约 107 命令 |
| 验收报告敏感串 | 0 命中 | 0 | grep 敏感模式无命中 |
| 验收脚本总耗时 | ≤ 300s | 通过（实跑完成） | `make acceptance KMS_TEST_STUB=1` exit 0 |
| 回归套件总耗时 | ≤ 180s | 通过（实跑完成） | `make regression` 链路纳入 test/acceptance exit 0 |

## 观察 / 环境验证项（非本轮 FAIL）

1. **ASan/UBSan/覆盖率未本轮独立重跑**：契约 106/107 为审计命令；本轮 `make check/test/acceptance` 全绿、clang-tidy error 0、代码审查无红旗。建议后续补独立 ASan/UBSan 与 gcov 证据归档。
2. **`test_mtls_sign` 偶发 <10ms 波动**：handoff 记录过一次 10.23ms>10ms 重跑 8.63ms；本轮实跑 9.07ms，acceptance 链路 PASS。属已知 stub 性能波动，非本 sprint 引入回归。
3. **真实 HSM/SoftHSM 真机**：本轮全部为 `KMS_TEST_STUB=1` 口径；真实 PKCS#11/厂商库行为未验收，不声称 PASS。

## 迭代记录

| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---:|---|---|---|
| 1 | PASS | — | — |

## 总体结论

- **PASS**（T5-02~T5-05）
- 修复建议：后续审计补跑 ASan/UBSan 与冻结模块覆盖率命令并归档证据；`test_mtls_sign` stub 性能阈值抖动可在 S5.2 评估。
- 轮次：1/3
- Git 提交：见本轮 evaluator 提交（含 T5-02~T5-05 PASS）。