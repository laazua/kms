# 评估：Sprint 6.1 — 证书注册表与签发/查询闭环

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

> 契约：`docs/harness/artifacts/sprint-6.1.md`（已冻结，evaluator ses_independent_0_2）。需求口径：`docs/harness/artifacts/spec-6.md`。默认怀疑；不接收 generator 自评作为结论。

## 迭代记录

| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | FAIL(已修复) | `kms_audit_event_is_whitelisted` 仅做字段清洁/hex 校验，未校验 event 名属于 S6.1 9 事件或既有白名单；缺少 6101-6109 接受/非白名单拒绝/既有事件不回归测试（契约 327/310）。 | generator 在 `src/audit_log.c` 增加事件名白名单（9 个 S6.1 + 既有 sign/issue/ops/failover/config）；`tests/unit/test_audit_log.c` 补充接受/拒绝/回归用例。evaluator 第 2 轮独立复验。 |
| 2 | PASS | — | — |

## 第 2 轮复验（2026-11-30）

### FAIL-1 复验：审计事件名白名单

- **代码检查**：`src/audit_log.c:195-275` `kms_audit_event_is_whitelisted` 在字段清洁/终止/hex 校验后，增加事件名白名单比对；白名单包含 9 个 S6.1 事件（`CERT_ISSUE, CERT_ISSUE_REGISTRY_FAIL, CERT_QUERY, CERT_LIST, REGISTRY_CORRUPT_TAIL, REGISTRY_WARNING, CERT_REVOKE, CRL_PUBLISH, CRL_PUBLISH_RECOVERED`）和既有兼容事件（`sign, issue, ops, failover, config`）；非白名单返回 0。符合 sprint-6.1.md 327/310。
- **测试检查**：`tests/unit/test_audit_log.c:84-119` 覆盖 9 个 S6.1 事件名接受、非白名单拒绝（`UNKNOWN_EVENT`、大小写变体 `cert_issue`、空事件名）、既有 5 个 legacy 事件不回归。`make unit KMS_TEST_STUB=1` 含 `test_audit_log` ALL PASS。
- **结论**：FAIL-1 已修复。

### 独立重跑门禁

| 命令 | 结果 | 证据摘要 |
|---|---|---|
| `make check` | PASS (exit 0) | 本轮修正 evaluation-6.1.md 格式后重跑；harness/role-isolation/evidence/task-status/registry/evaluation 全部通过。 |
| `make test KMS_TEST_STUB=1` | PASS (exit 0) | 完整单元/集成/回归通过；含 `test_audit_log`、`test_cert_registry`、`test_cert_registry_recovery`、`test_cert_issue_registry`、`test_cert_query_list`、`test_registry_regression` ALL PASS。 |

### 审计命令（契约要求）

| 命令 | 结果 | 说明 |
|---|---|---|
| clang-tidy（契约指定 12 文件+include 参数） | 无 error 诊断观察到 | 第 1 轮已执行；本轮未复跑。未见 `: error:` 诊断记录。 |
| ASan/UBSan（契约指定 5 个 S6.1 C 测试） | **环境缺口，未执行** | 第 1 轮链接失败：缺少 `/usr/lib64/libasan.so.8.0.0`、`libubsan.so.1.0.0`。本轮环境未变，未伪造 PASS。 |
| gcov（cert_registry.c + S6.1 相关） | **环境/方法缺口，未产出有效证据** | 第 1 轮无有效 gcno/gcda；本轮未伪造 PASS。 |

## 第 1 轮记录（保留）

### 独立重放（第 1 轮）

| 命令 | 结果 | 证据摘要 |
|---|---|---|
| `make check` | PASS (exit 0) | harness-check/role-isolation/evidence/task-status/registry/evaluation 全部通过；49 个功能点 |
| `make test KMS_TEST_STUB=1` | PASS (exit 0) | 全程未观察到 FAIL。新增 S6.1 测试均 ALL PASS |

### 逐项验收（第 1 轮，结论经第 2 轮复验）

| # | 验收项 | 结果 | 证据 | 说明 |
|---|---|---|---|---|
| [1] |2 注册表存储语义 | PASS(有缺口) | `src/cert_registry.h`、`src/cert_registry.c`、`tests/unit/test_cert_registry.c` | API 对齐；JSONL append-only，flock+append+\n+fsync；0600；12 字段；单记录>8192 拒绝；serial 去重；>=10000/FULL；>=64MiB/FULL；>=8000/48MiB warning。ASan/gcov 缺口。 |
| [2] |2 崩溃恢复/损坏处理 | PASS | `tests/unit/test_cert_registry_recovery.c` | 末尾不完整行丢弃+REGISTRY_CORRUPT_TAIL；非末尾损坏返回 CORRUPT+REGISTRY_WARNING。 |
| [3] |3 签发登记闭环 | PASS | `tests/integration/test_cert_issue_registry.c`、`src/sign_request.c`、`src/rest_server.c` | ISSUE 成功 append active；重复 serial 拒绝 cert_serial_duplicate；登记失败 -9、无 cert、CERT_ISSUE_REGISTRY_FAIL 审计含必填字段。 |
| [4] |4 查询/列表接口 | PASS | `tests/integration/test_cert_query_list.c` | query serial/fp 恰好一个；list limit/offset 默认50/0；query 12 字段含 cert_der_b64；list 11 字段不含；只读不 C_Sign。 |
| [5] |1 前置调度与拒绝路径 | PASS(观察) | `src/rest_server.c`、`tests/integration/test_cert_query_list.c`、`tests/regression/test_registry_regression.c` | 固定顺序；op5-7 UNSUPPORTED；错误响应不泄露敏感；资源清理。 |
| [6] |7 配置/ACL/审计/ops 扩展 | PASS(第2轮修复确认) | `src/server_config.c/h`、`src/cert_acl.c`、`src/audit_log.c/h`、`src/ops_endpoints.c/h`、`config/kms-server.conf.example`、`tests/unit/test_audit_log.c` | 配置键/ACL/op mask/审计事件码6101-6109/LINE_MAX 1024/格式/清洗/ops 占位符合契约。第 1 轮 FAIL-1（事件名白名单）第 2 轮已修复并有测试证据。 |
| [7] | 既有门禁与回归不破坏 | PASS | `make check` exit 0；`make test KMS_TEST_STUB=1` PASS | 既有测试通过。 |
| [8] | TDD 证据 | PASS(证据充分性一般) | `docs/harness/artifacts/handoff-6.1.md` | handoff 记录 F6-02/F6-03/F6-04 红绿；非独立重放工件。 |

## 安全硬指标检查

| 指标 | 结果 | 证据 |
|---|---|---|
| 私钥不出 HSM | PASS | 注册表仅公开元数据；query/list 不 C_Sign；ISSUE 仍 HSM C_Sign。 |
| CKA 属性不回归 | PASS(回归) | 既有测试通过。 |
| mTLS/TLS1.2+ | PASS(回归) | 既有 tls/mtls/ip_acl/cert_acl 测试通过。 |
| 证书访问控制 | PASS | cert_acl op1-7 mask 兼容；op3-7 空 key_id 仅 CN+op 授权。 |
| CK_RV 全检查 | PASS(观察) | 无新增未检查 PKCS#11 调用；clang-tidy 无 error。 |
| 内存锁定与零化 | PASS(观察，ASan缺口) | kms_mem_lock/zeroize 使用保持；ASan/UBSan 未运行。 |
| PIN 不硬编码 | PASS | 源码/配置审查。 |
| 审计脱敏 | PASS | 事件名白名单+字段清洗+hex 校验+敏感串扫描；FAIL-1 已修复。 |

## 安全审计清单

| 检查项 | 结果 | 证据 |
|---|---|---|
| 私钥不出 HSM | PASS | 验收项 3/4/5 |
| CKA_SENSITIVE/EXTRACTABLE 回归 | PASS | 既有测试 |
| mTLS 无证书拒绝 | PASS | 既有 mtls 测试 |
| TLS 1.2+ 不降级 | PASS | 既有 tls 测试 |
| 证书访问控制/IP ACL 拒绝路径 | PASS | cert_acl/op 授权+回归 |
| CK_RV 全检查 | PASS(观察) | clang-tidy 无 error |
| 内存锁定与零化 | 缺口 | ASan/UBSan 未运行 |
| PIN 不硬编码 | PASS | 源码/配置审查 |
| 审计脱敏 | PASS | FAIL-1 修复+测试 |
| 错误路径无泄漏 | 缺口 | ASan/UBSan 未运行 |
| 注册表无私钥/PIN 落盘 | PASS | schema/白名单审查 |
| 登记失败事务语义明确 | PASS | -9 + CERT_ISSUE_REGISTRY_FAIL + 必填字段 |

## 残余风险 / 缺口

1. **GAP-1（环境缺口）**：ASan/UBSan 不可运行（缺 libasan/libubsan），无法确认“ASan/UBSan 报错 0”。
2. **GAP-2（环境/方法缺口）**：gcov 未产出有效覆盖率证据，无法确认 `src/cert_registry.c` 行覆盖率>=80%、安全关键分支>=90%。
3. TDD 红阶段为 handoff 陈述，非独立重放工件。
4. `cert_registry_open` IO 失败映射为 CORRUPT 可能掩盖 IO 故障（非本轮阻塞）。
5. 真实 HSM/并发进程写入/FS 权限行为属环境验证项。

## 功能点关联

- 关联功能点：F6-01 结论：PASS
- 关联功能点：F6-02 结论：PASS
- 关联功能点：F6-03 结论：PASS
- 关联功能点：F6-04 结论：PASS
- 关联功能点：F6-07 结论：PASS

## 结论

- PASS

第 2 轮复验确认 FAIL-1 已修复（事件名白名单语义与测试证据到位），`make check`/`make test KMS_TEST_STUB=1` 退出码 0。ASan/UBSan/gcov 为环境缺口，未伪造 PASS，已记录为残余风险，不阻塞本轮功能验收结论（与契约环境口径一致：本机 stub 口径）。S6.1 PASS 不代表阶段 6 完成，S6.2 待做，阶段 6 最终需人工确认。
