# 验收记录：Sprint TLS-FIXTURES-TARGET

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：无（SPRINT-TLS-FIXTURES-TARGET 为路径迁移小 sprint，不新增/不移动功能点） 结论：PASS

## 逐项结论

| 验收项 | 结论 | 证据 |
|---|---|---|
| 1. `target/tls` 8文件；`tests/fixtures/tls` 不被写脏（无 ca.srl/csr/证书覆盖）；`git status` 无 tests/fixtures/tls 生成证书修改；`target/` ignored | PASS | `ls -la target/tls` 共 8 个常规文件：`ca.crt ca.key server.crt server.key client.crt client.key unauthorized.crt unauthorized.key`（总计 36，含 `.` `..`）；`find target -maxdepth 2 -type f` 未见 `ca.srl`/`kms_*.csr`/ext 临时文件。`git status --short tests/fixtures/tls` 仅 `M tests/fixtures/tls/README.md`、`M tests/fixtures/tls/gen_tls_fixtures.sh`，无生成证书改动。`git ls-files tests/fixtures/tls` 显示历史跟踪证书仍在（符合“不从 git 移除已提交证书”）。`git check-ignore -v target/tls/ca.crt target/` 命中 `.gitignore:4:target/`。 |
| 2. `grep -R "tests/fixtures/tls/(ca\|server\|client\|unauthorized)\.(crt\|key)" tests src` 无匹配；`tests/run.sh` 调用源路径保留；gen脚本不写 /tmp、不写 tests/fixtures/tls | PASS | `grep -R "tests/fixtures/tls/(ca\|server\|client\|unauthorized)\.(crt\|key)" tests src` 无输出。`grep -R "tests/fixtures/tls" tests src --include='*.c' --include='*.h' --include='*.sh'` 仅 3 处：`tests/run.sh` 调用 `sh "$ROOT/tests/fixtures/tls/gen_tls_fixtures.sh"`（源路径保留）、`gen_tls_fixtures.sh` 两行注释说明源夹具/不写 `tests/fixtures/tls/`。`gen_tls_fixtures.sh` diff：`OUT="$ROOT/target/tls"`、`WORK="$ROOT/target"`、CSR/CA_SRL/EXT 全在 `$WORK`、输出全在 `$OUT`、`trap cleanup EXIT INT TERM` 清理临时文件；无 `/tmp`、无 `TMPDIR`、无写 `tests/fixtures/tls/` 产物路径。`tests/run.sh` diff：`mkdir -p "$ROOT/target/bin" "$ROOT/target/tls"`，gen 调用源路径不变。 |
| 3. 契约/设计文档措辞按 contract 修改且追加了重签字/修订注记；安全语义不变 | PASS | `sprint-4.1.md`：line 135/167 已按契约替换为 `target/tls/` 运行时产物口径；状态块末尾追加 `追加重签字（SPRINT-TLS-FIXTURES-TARGET，2026-11-30，evaluator ses_independent_0_2）：...不改变 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 任一安全语义`。`sprint-4.2.md`：line 236/255/304 含 `target/tls/` 措辞；line 349 追加重签字行，文本符合契约。`docs/design/mtls-service.md`：line 91 改为源夹具+`target/tls/` 输出；末尾 `## 修订注记` 含 2026-11-30 SPRINT-TLS-FIXTURES-TARGET 注记。`docs/design/ops-and-audit.md`：line 158 改为源夹具+`target/tls/` 输出；`## 修订注记` 含 2026-11-30 注记。`config/*.example`：`grep -rn 'tests/fixtures/tls\|target/tls' config/` 无输出。`tests/fixtures/tls/README.md` 已按契约更新为“生成到 target/tls/，本目录保留源夹具，不是生成输出目录”。所有变更为路径/说明措辞，无 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 语义改动。 |
| 4. `make check`、`make build KMS_TEST_STUB=1`、`make test KMS_TEST_STUB=1` 证据 | PASS（含已知波动说明） | 本轮独立核实：`make check` 退出码 0，末尾 `harness-check 全部通过`、`role-isolation-check 通过`、`evidence-check 通过`、`task-status 通过（功能点 41 个）`、`registry-check 通过（41 个功能点）`、`evaluation-check 通过`。用户提供证据：`make clean && make check` 退出码 0；`make build KMS_TEST_STUB=1` 退出码 0；`make test KMS_TEST_STUB=1` 第一次因既有 flaky `test_mtls_sign` 性能边界 10.3191ms>10ms 失败（S4.2 handoff 已记录该波动），第二次全绿退出码 0。该波动为已知环境边界，非本 sprint 引入；本 sprint 无 C 业务逻辑改动。 |
| 5. 无 PIN/私钥硬编码引入；不改 C 业务逻辑 | PASS | 本 sprint 变更为 gen 脚本路径、run.sh 路径、C 测试夹具路径常量、文档/README 措辞；`git diff` 无 `src/*.c` 业务逻辑修改。`grep -R "tests/fixtures/tls/(ca\|server\|client\|unauthorized)\.(crt\|key)" tests src` 无旧路径残留；新增路径常量仅指向 `target/tls/` 测试夹具。未见 PIN/password/私钥字面量新增；测试私钥仍为运行时生成的测试夹具，位于被忽略的 `target/tls/`，不提交。 |

## 额外核查

| 检查项 | 结论 | 证据 |
|---|---|---|
| C 测试 TLS_DIR/CA/SC/SK/CC/CKF 已改为 `target/tls` | PASS | `grep -rn "target/tls\|TLS_DIR" tests/unit/test_tls_transport.c tests/unit/test_cert_acl.c tests/unit/test_rest_server.c tests/unit/test_rest_server_issue.c tests/integration/test_mtls_sign.c tests/integration/test_ip_acl.c tests/integration/test_failover.c tests/integration/test_config.c` 全部命中 `target/tls`；`test_rest_server_issue.c` 定义 `CA/SC/SK/CC/CKF` 为 `target/tls/...`。 |
| `tests/run.sh` 源路径与 target 目录准备 | PASS | diff 显示 `sh "$ROOT/tests/fixtures/tls/gen_tls_fixtures.sh"` 源路径保留；`mkdir -p "$ROOT/target/bin" "$ROOT/target/tls"`；bin 输出到 `target/bin`。 |
| gen 脚本不写 /tmp、不写 tests/fixtures/tls、trap 清理 | PASS | `ROOT/OUT/WORK` 基于脚本位置计算；`SAN_EXT/CLIENT_EXT/SERVER_CSR/CLIENT_CSR/UNAUTH_CSR/CA_SRL` 全在 `$WORK`；`trap cleanup EXIT INT TERM`；`cleanup` 删除临时文件；最终 `echo` 输出 `$OUT`。 |
| 安全硬指标未回归 | PASS | 未改 `src/` 业务逻辑、未改 PKCS#11 调用、未改 CKA/mem_guard/审计脱敏/pin_provider/ACL/TLS 版本校验逻辑；变更仅测试夹具路径与文档措辞。私钥不出 HSM、CK_RV、零化、PIN 不硬编码、审计脱敏、mTLS TLS1.2+、证书访问控制语义不变。 |
| git worktree 其他未提交 S4.2 文件 | 观察项（不阻塞） | `git status --short` 显示大量与本 sprint 无关的 S4.2 修改/未跟踪文件（如 `src/cluster.*`、`src/ops_endpoints.*`、`docs/harness/artifacts/sprint-4.2.md` 为 `??` 等）；按任务说明不计入本 sprint 失败。 |

## 迭代记录

| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论

- PASS
- 修复建议：无阻塞项。建议主 Agent 在后续提交 S4.2 相关产物时，将 `sprint-4.2.md`、`docs/design/ops-and-audit.md` 的跟踪状态一并整理，避免冻结契约长期处于 untracked 状态（观察项，不由本 sprint 引入）。
- 轮次：1/3
- Git 提交：无（本 sprint 无功能点状态变更，无需 registry/tasks/progress 同步，无 git commit（由主 Agent 决定是否单独提交））
