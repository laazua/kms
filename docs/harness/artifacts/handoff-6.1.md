# Handoff 6.1 — 证书注册表与签发/查询闭环

角色：generator
会话ID：ses_generator_6_1
父会话：ses_main_kms
时间：2026-11-30

## 当前进度
- S6.1 按 sprint-6.1.md 实现完成，待独立 evaluator 验收。
- 已执行：`make check` PASS；`make unit KMS_TEST_STUB=1` PASS；`make integration KMS_TEST_STUB=1` PASS；`make regression KMS_TEST_STUB=1` PASS。
- `make test KMS_TEST_STUB=1`：执行中（本次响应时后台运行，需以最终退出码为准）。

## 已完成
- `src/cert_registry.h/.c`：JSONL append-only 注册表，flock+fflush+fsync，0600，按 serial 去重最新有效记录；有效记录/文件硬上限与告警；末尾不完整行丢弃+REGISTRY_CORRUPT_TAIL；非末尾损坏 REGISTRY_CORRUPT；query/list/count/warning API；额外 `kms_cert_registry_append_record` 用于 S6.1 同 serial 追加计数测试。
- `src/sign_request.h/.c`：新增 op 3-7、错误码 -7~-11、serial/fp/limit/offset 字段、json_body；`kms_sign_request_handle` 签名改为 `(session, registry, req, out, err, err_cap)`；op5-7 返回 UNSUPPORTED 无副作用；CERT_QUERY/CERT_LIST 实现；ISSUE 成功后登记，重复 serial 拒绝 `cert_serial_duplicate`，登记失败返回 -9 且 err 附带公开元数据供审计。
- `src/rest_server.h/.c`：KmsServerConfig 扩展 cert_registry_path/audit_log_path/cert_list_*；按契约顺序处理；打开 registry/audit，dispatch 后写审计，json_body 响应；错误码映射到 wire err。
- `src/cert_acl.c`：对 op 3-7 允许空 key_id（CN+op 授权），SIGN/ISSUE 仍要求 key_id。
- `src/server_config.h/.c`：新增 cert_registry_path/crl_output_path/crl_validity_seconds/cert_list_default_limit/cert_list_max_limit；默认值/校验/映射。
- `src/audit_log.h/.c`：LINE_MAX 1024；事件码 6101-6109；追加 serial/fp/subject_cn 字段；格式追加 ` serial=<s> fp=<s> subject_cn=<s>`；清洗/白名单校验。
- `src/ops_endpoints.h/.c`：新增 `kms_ops_registry_status` 暴露 registry_effective_count/registry_warning 与 CRL 固定占位字段。
- `config/kms-server.conf.example`：新增 S6.1 键。
- `tests/run.sh`：编译列表加入 `src/cert_registry.c`。
- 测试：`tests/unit/test_cert_registry.c`、`tests/unit/test_cert_registry_recovery.c`、`tests/integration/test_cert_issue_registry.c`、`tests/integration/test_cert_query_list.c`、`tests/regression/test_registry_regression.c`。

## TDD 证据（红→绿）
- F6-02 注册表：先写 `test_cert_registry.c`/`test_cert_registry_recovery.c`（append/query/list/dup/tail corrupt/non-tail corrupt/同 serial 追加不增有效数）→ 实现 `cert_registry.c` 后 `make unit KMS_TEST_STUB=1` 通过。
- F6-03 登记失败：在 `test_cert_issue_registry.c` 先写“chmod 0000 后 ISSUE 返回 -9、无 cert、err 含 serial/fp/cn”断言→ 实现 handle 登记失败映射后测试通过。
- F6-04 参数校验：在 `test_cert_query_list.c` 先写 both-empty/both-provided/limit=0/op5 unsupported 断言→ 实现 parse/handle 后测试通过。

## 已知风险/未决项
- `kms_sign_request_handle` 签名变更已同步已知调用点（rest_server、test_sign_request、test_ops_audit）；仓库外/未发现调用点需编译验证。
- ISSUE 登记失败的 CERT_ISSUE_REGISTRY_FAIL 审计由 `rest_server` 在收到 -9 时写入；handle 通过 err 附带公开元数据（serial/fp/cn）辅助审计。独立 evaluator 需重点审查该路径是否满足 spec-6:108 全字段。
- CERT_LIST total_count 为去重后有效记录总数，列表顺序为“最新记录出现顺序”；契约未强制排序，若需稳定排序应在 S6.2/评审确认。
- 未做 clang-tidy/ASan/gcov 专项运行（本轮以 make check/test 为主）；契约要求的审计命令由 evaluator 重放。
- 真实 HSM/SoftHSM/真机行为未验收，本机为 stub 口径。

## 环境验证项（不在本机声明 PASS）
- 厂商 PKCS#11 下 ISSUE+登记、C_Sign、CK_RV、会话池行为。
- 注册表文件在生产 FS 权限/备份/损坏恢复/并发进程写入表现。
- 10k 规模查询/列表/append 性能基线重测。

## 修复记录（FAIL-1, ses_generator_6_1, 2026-11-30）
- 问题：`kms_audit_event_is_whitelisted` 仅做字段清洁/hex 校验，未校验 event 名白名单（evaluation-6.1.md FAIL-1）。
- 修复：`src/audit_log.c` 中 `kms_audit_event_is_whitelisted` 增加事件名白名单检查；接受 9 个 S6.1 事件（CERT_ISSUE, CERT_ISSUE_REGISTRY_FAIL, CERT_QUERY, CERT_LIST, REGISTRY_CORRUPT_TAIL, REGISTRY_WARNING, CERT_REVOKE, CRL_PUBLISH, CRL_PUBLISH_RECOVERED）及既有兼容事件（sign, issue, ops, failover, config）；非白名单字段清洁事件返回 0。
- 测试：`tests/unit/test_audit_log.c` 新增 S6.1 事件名白名单接受、非白名单拒绝（UNKNOWN_EVENT/大小写变体/空事件名）、既有事件不回归用例。
- 验证：
  - `make check`：退出码 2，失败点为既有 `docs/harness/artifacts/evaluation-6.1.md` 格式校验（缺“评估时间：/## 迭代记录/FAIL 原因/修复项”、格式非法、轮次超过 3），非本次修改引入；未改 evaluation-6.1.md。
  - `make test KMS_TEST_STUB=1`：退出码 2，同样被既有 evaluation-6.1.md evaluation-check gate 阻塞。
  - 绕过既有 gate 直接运行 C 测试套件（同 `tests/run.sh` run_c_suite 编译参数）：`unit+integration+regression` 全部 PASS，退出码 0；其中 `unit_test_audit_log` ALL PASS。
