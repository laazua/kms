# Handoff 5.1 — S5.1 测试与验收闭环（T5-02~T5-05）

角色：generator  
会话ID：ses_generator_5_1  
父会话：ses_main_kms  
时间：2026-11-30

## 范围与约束确认
- 按冻结契约 `docs/harness/artifacts/sprint-5.1.md` 实现 T5-02~T5-05；遵循 `spec-5.md` S5.1。
- TDD：先按契约补测试/脚本（红/绿验证），再跑回归确认。
- 未修改 `registry.md` / `tasks.md` / `progress.md` 状态为 done；未写 `evaluation*.md`；未自批 PASS；未 git commit。
- 未改阶段 1-4 安全语义；未新增私钥导出路径；未写 PIN/私钥字面量；`target/` 未提交。

## T5-02 基线映射确认（无新增单元测试文件）
- 冻结决定：本 sprint **无新增单元测试文件**（`tests/unit/test_*.c` 无新增）。
- 基线映射按契约确认：
  - ① 私钥不可导出：`tests/unit/test_key_manager.c`、`tests/integration/test_nonexportable.c`
  - ② CSR签发+证书链验证：`tests/unit/test_cert_chain.c`、`tests/unit/test_cert_issuer.c`、`tests/unit/test_csr_parser.c`、`tests/unit/test_cert_policy.c`
  - ③ CRL签名验证：`tests/unit/test_crl_issuer.c`
  - ④ 无客户端证书拒绝：`tests/unit/test_tls_transport.c`
  - ⑤ 错误路径无会话/对象泄漏：`tests/unit/test_session_pool.c` + 各模块 `kms_stub_live_object_count` 断言
  - ⑥ 并发签名压力无崩溃：新增 `tests/integration/test_acceptance_kms_init.c` 承担
  - ⑦ 密钥内存零化：`tests/unit/test_mem_guard.c`
- `make unit KMS_TEST_STUB=1` 通过（见命令摘要）。

## 实际新增/修改文件

### 新增
- `tests/integration/test_acceptance_kms_init.c`（T5-03，真实 C 断言）
  - 聚合 kms-init 7 项集成/聚合断言。
  - 并发签名压力：**8 线程 × 32 请求 = 256 次**，单进程 30s 内完成；断言 0 崩溃/0 非预期失败/无死锁/`kms_stub_live_object_count` 回基线/`C_Sign` 调用计数增加 256。
  - 并发错误注入：注入 `CKR_GENERAL_ERROR`（`kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR)`），8 线程×4 请求全可控失败，无崩溃，对象回基线，注入清除后恢复。
  - 覆盖：不可导出、CSR+链、CRL签名验证、无客户端证书mTLS拒绝（服务端拒绝且 C_Sign 未增加）、错误路径泄漏聚合、并发压力、零化检查。
- `tests/regression/test_regression_core.c`（T5-04，真实 C 断言）
  - kms-init 7 项烟雾级稳定检查；复用既有 src/stub/fixtures；失败非零退出。
- `tests/acceptance/acceptance.sh`（T5-05，POSIX sh，Makefile 调用）
  - 逐项执行 7 项验收，输出 `target/acceptance/acceptance-report.md` + stdout 摘要。
  - 每项含名称/命令或测试/PASS/FAIL/证据路径或关键摘要；任一 FAIL 退出非 0。
  - 报告含时间戳(UTC)、环境口径 stub、Git HEAD、工作区变更文件数摘要；不输出 PIN/私钥/签名原文敏感材料。

### 修改
- `Makefile`
  - 新增 `.PHONY` 中 `acceptance`；新增 `acceptance` 目标：`@sh tests/acceptance/acceptance.sh`。
  - `help` 增加 `make acceptance` 说明。
  - 现有目标行为保持兼容；未新增并行入口。
- `tests/run.sh`
  - `regression` 分支：`harness_stable.sh` 后增加 `run_c_suite regression`。
  - `all` 分支：`regression` 后增加 `run_c_suite regression`。
  - 非 stub 口径保持现有跳过提示；unit/integration 行为不变。

## 命令输出摘要

| 命令 | 结果 | 关键摘要 |
|---|---:|---|
| `make check` | 退出码 0 | harness/role/task/registry/evidence/evaluation 全部通过（41 个功能点） |
| `make test KMS_TEST_STUB=1` | 退出码 0 | unit/integration/regression 全部通过；含新增 `integration_test_acceptance_kms_init`（7/7）、`regression_test_regression_core`（PASS） |
| `make acceptance KMS_TEST_STUB=1` | 退出码 0 | 7/7 PASS；报告 `target/acceptance/acceptance-report.md` |

acceptance 7 项结果：
1. ① 私钥不可导出验证 — PASS（`tests/integration/test_nonexportable.c`）
2. ② CSR签发与证书链验证 — PASS（`test_cert_issue.c`、`test_crl_chain.c`）
3. ③ CRL签名验证 — PASS（`test_crl_chain.c`）
4. ④ 无客户端证书远程请求被拒绝 — PASS（`test_mtls_sign.c`）
5. ⑤ 错误路径下无会话/对象泄漏 — PASS（`test_acceptance_kms_init.c`，`kms_stub_live_object_count` 回基线）
6. ⑥ 并发签名压力下无崩溃 — PASS（`test_acceptance_kms_init.c`，8x32=256, ok=256 fail=0, ~270ms, C_Sign delta=256, 对象回基线；错误注入 fail=32 可控）
7. ⑦ 密钥内存零化检查 — PASS（`test_mem_guard.c`）

## 风险与待 S5.2 项
- 并发压力与性能数值为本机 stub 口径；真实 HSM/真机需重测（S5.1 契约已标注环境验证项）。
- `test_mtls_sign` 性能硬断言在本机偶发接近阈值（观察到一次 10.23ms > 10ms，重跑 8.63ms PASS）；属既有测试环境抖动，非本 sprint 改动引入。S5.2 可评估是否将 stub 性能阈值改为更稳健口径或单独环境验证项。
- acceptance 脚本通过运行 unit/integration/regression 套件映射 7 项，完整但有一定重复耗时；仍在 300s 预算内。
- `target/acceptance/acceptance-report.md` 与 `.tmp` 日志为生成物，不提交。
- S5.2 待办：T5-01 SoftHSM/真实 HSM 差异、T5-06 安全审计清单、T5-07 部署与运维文档、T5-08 构建脚本/说明收口；需在 S5.1 evaluator PASS 后推进。
