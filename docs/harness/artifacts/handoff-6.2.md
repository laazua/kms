# Handoff 6.2 — 证书吊销/CRL/运维收口

角色：generator
会话ID：ses_generator_6_2
父会话：ses_main_kms
时间：2026-11-30

## 当前进度
- 按 `docs/harness/artifacts/sprint-6.2.md`、`docs/harness/artifacts/spec-6.md` 实现 S6.2（F6-05~F6-08）核心交付，待独立 evaluator 验收。
- 已执行：`make check` PASS；`make test KMS_TEST_STUB=1` PASS（EXIT:0）；`make acceptance KMS_TEST_STUB=1` PASS（EXIT:0，PASS=10 FAIL=0）。

## 已完成
- `src/cert_registry.h/.c`：新增 `KMS_CERT_REG_ERR_ALREADY_REVOKED/NOT_ACTIVE`、reason 宏、`kms_cert_registry_revoke`、`kms_cert_registry_list_revoked`；revoke 仅 active 最新记录可吊销，flock+加载+校验+追加 revoked 记录+fflush+fsync；reason 0-6 校验。
- `src/crl_issuer.h/.c`：新增 `KmsCrlParamsV2/KmsRevokedEntryV2/kms_crl_issue_v2`；支持 hex serial 与 uint64_t CRL Number；旧 `kms_crl_issue` 行为保留。
- `src/crl_publish.h/.c`：state sidecar（0600,tmp+fsync+rename）、`load_recover`（recovered_published/consumed_not_published，不复用 number）、`mark_stale`、`publish` 5步事务、SHA-256、CRL 原子发布 0644、16MiB 拒绝/12MiB warning 由 ops 按文件大小计算、`kms_crl_read_published`。
- `src/sign_request.h/.c`：新增 -12~-16 错误码、`revoke_reason/has_revoke_reason`、`KmsSignDispatchCtx`、`kms_sign_request_handle_ctx`；保留 6 参数 `kms_sign_request_handle` 包装；op5 白名单/原因码校验、状态机映射、无 C_Sign/无状态变更拒绝；op6 ctx 必填校验、ca_key 查找/算法校验、publish+state 读取返回；op7 只读返回已发布 CRL DER + `crl_der_b64`。
- `src/rest_server.h/.c`：`KmsServerConfig` 尾部追加 `crl_output_path,crl_validity_seconds,ca_key_id,crl_issuer_cn`；dispatch 用 ctx；op6 前恢复钩子并发 `CRL_PUBLISH_RECOVERED`；op5 成功后 `mark_stale`；审计发出 `CERT_REVOKE/CRL_PUBLISH/CRL_PUBLISH_RECOVERED`，含 `who/crl_number/crl_stage/result_code`；`handle_conn` 签名不变。
- `src/server_config.c`：`to_rest` 映射追加 crl_output_path/crl_validity_seconds/ca_key_id=key_label/crl_issuer_cn=NULL；沿用既有校验。
- `src/audit_log.h/.c`：`KMS_AUDIT_LINE_MAX 1536`；新增 `crl_number/crl_stage/who`；固定格式追加 ` crl_number=<lu> crl_stage=<s> who=<s>`；crl_stage/who 清洗与白名单校验。
- `src/ops_endpoints.h/.c`：`kms_ops_registry_status` 填充真实 CRL state/文件存在性/可读性/warning(>=12MiB)。
- `tests/run.sh`：编译列表加入 `src/crl_publish.c`。
- `config/kms-server.conf.example`：S6.2 CRL 注释更新，无 PIN。
- 文档：`docs/design/front-service.md`（新建）、`docs/security/audit-checklist.md`、`docs/ops/deployment.md`、`docs/ops/operations.md` S6.2 增补。
- 测试：`tests/unit/test_cert_registry_revoke.c`、`tests/unit/test_crl_publish.c`、`tests/unit/test_crl_issuer.c`（V2 用例）、`tests/unit/test_config_crl_ops.c`、`tests/integration/test_cert_revoke.c`、`tests/integration/test_crl_publish_ops.c`、`tests/regression/test_registry_crl_regression.c`；`tests/unit/test_audit_log.c` 适配 LINE_MAX/格式；`tests/integration/test_cert_query_list.c` op5 预期更新为 S6.2；`tests/acceptance/acceptance.sh` 增加 S6-A/B/C。

## TDD 证据（红→绿）

1. **F6-05 吊销状态机（红→绿）**
   - 红：新增 `tests/unit/test_cert_registry_revoke.c`、`tests/integration/test_cert_revoke.c` 后首次编译/运行暴露缺失符号与行为未实现（`kms_cert_registry_revoke`/`kms_cert_registry_list_revoked` 未定义、op5 路径未实现）。
   - 绿：实现 registry revoke/list_revoked 与 sign_request op5 ctx 处理后，`make test KMS_TEST_STUB=1` 中对应测试通过；最终全量 `make test KMS_TEST_STUB=1` EXIT:0。

2. **F6-06 CRL 5步事务/恢复（红→绿）**
   - 红：新增 `tests/unit/test_crl_publish.c`、`tests/integration/test_crl_publish_ops.c` 后，首次全量构建失败于编译错误：`src/sign_request.c:1937` `KmsKeyMeta` 无 `private_key`（应为 `private_handle`）；`src/cert_registry.c:1188` 隐式声明 `is_hex_char`。日志：`/tmp/s62_test.log`（首次失败运行）。
   - 绿：修复 `meta.private_key`→`meta.private_handle`，新增 `is_hex_char_local`；修复 crl_publish snprintf 截断告警后，`make test KMS_TEST_STUB=1` EXIT:0。

3. **F6-08 验收脚本 S6 条目（红→绿）**
   - 红：`tests/acceptance/acceptance.sh` 增加 S6-A/B/C 条目前，验收报告不含 S6 条目。
   - 绿：新增 S6-A/B/C（依赖 unit/int/regression 关键测试 PASS 模式）并更新报告标题/结论；`make acceptance KMS_TEST_STUB=1` EXIT:0，PASS=10 FAIL=0，报告 `target/acceptance/acceptance-report.md`。

## 测试记录
- `make check`：PASS
- `make test KMS_TEST_STUB=1`：PASS，EXIT:0（日志 `/tmp/s62_test.log`）
- `make acceptance KMS_TEST_STUB=1`：PASS，EXIT:0，PASS=10 FAIL=0，报告 `target/acceptance/acceptance-report.md`

## 已知风险/未决项
- 真实 HSM/真机行为未验收（stub 口径）。CRL C_Sign、文件系统权限/原子性/备份、并发进程恢复在生产环境需复核。
- `kms_sign_request_handle_ctx` op6 通过 `kms_key_find_by_label` 查找 ca_key 并使用 `meta.private_handle` 签名；rest_server 在 op6 已获取 session。若会话池/密钥查找语义在真机不同，需复核。
- CRL 发布步骤5失败：CRL 已发布但 state 未 finalized，已返回 `crl_state_write` 并写审计；恢复逻辑依赖下次 load_recover。
- `cert_registry`/`sign_request` 新增 `now_utc_iso8601` 辅助函数，存在多处重复定义（各文件 static），功能无影响。
- ASan/UBSan 本机环境缺口：`/usr/lib64/libasan.so.8.0.0`、`/usr/lib64/libubsan.so.1.0.0` 缺失，无法执行契约 7.2 ASan/UBSan 命令；未伪造 PASS，待具备环境 evaluator 复验。
- 未写 `evaluation-6.2.md`，未更新 registry/tasks/progress 为 done，未 git commit（按约束）。

## 第 1 轮阻塞项修复（本会话）

角色：generator ／ 会话ID：ses_generator_6_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

### 变更
- `tests/unit/test_crl_publish.c`：新增覆盖 crl_publish.c 错误路径/恢复分支/边界的测试：`test_state_path_and_read_published_errors`、`test_state_parse_and_corrupt`、`test_recovery_recovered_published`（含 recovered_published、consumed_not_published、坏 CRL/缺 CRL）、`test_publish_invalid_args_and_errors`（非法参数/validity/session/key/alg、corrupt state、只读目录 step1/step4、sign fail）、`test_read_published_read_fail`、`test_branch_boost`、`test_more_coverage`（UINT64_MAX overflow、只读 state、不可读文件、garbage CRL 恢复、err=NULL 路径）。
- `tests/unit/test_crl_issuer.c`：扩展 `test_v2_hex_serial_and_uint64`，覆盖 V2 非法 serial（0X前缀、超长）、revocation_time NULL/空、params/out/session/key/issuer/validity/alg/NULL revoked 校验、空 revoked/无 reason 成功路径、C_Sign CKR_GENERAL_ERROR/CKR_BUFFER_TOO_SMALL 注入、`kms_mem_inject_lock_failure`。

### gcov 覆盖率证据（契约 7.2，S6.2 7 测试聚合）

命令（在干净构建目录，等价可重放；按契约源码列表 + `--coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples`）：

```sh
BDIR=target/gcov_s62
rm -rf "$BDIR" && mkdir -p "$BDIR"/{src,tests/{unit,integration,regression,stub},examples,obj,bin}
cp src/*.c src/*.h "$BDIR/src/"; cp tests/stub/* "$BDIR/tests/stub/"; cp examples/* "$BDIR/examples/"
cp tests/unit/{test_cert_registry_revoke,test_crl_publish,test_crl_issuer,test_config_crl_ops}.c "$BDIR/tests/unit/"
cp tests/integration/{test_cert_revoke,test_crl_publish_ops}.c "$BDIR/tests/integration/"
cp tests/regression/test_registry_crl_regression.c "$BDIR/tests/regression/"
# 编译 src/*.c + examples/mtls_client.c + tests/stub/pkcs11.c 为 obj（--coverage -O0 -g）
# 链接 7 个 S6.2 测试；rm -f $(find obj -name '*.gcda')；逐个运行；gcov -b -o obj src/crl_publish.c src/crl_issuer.c
```

聚合结果（7 测试：test_cert_registry_revoke、test_crl_publish、test_crl_issuer、test_config_crl_ops、test_cert_revoke、test_crl_publish_ops、test_registry_crl_regression）：

| 文件 | 行覆盖率 | 分支执行 | 分支至少执行一次(taken) | 说明 |
|---|---:|---:|---:|---|
| `src/crl_publish.c` | **83.25% (527/633)** | 98.80% (492/498) | 67.67% (337/498) | >=80% 行覆盖达标；未覆盖主要为 malloc/SHA256/fsync/fchmod/close/rename 等难注入 IO/资源失败分支及部分防御性 NULL 守卫 false 分支 |
| `src/crl_issuer.c` | **78.99% (267/338)** | 98.04% (300/306) | 59.15% (181/306) | 整体不低于 S6.1 基线 73.96%；V2 相关函数(serial_hex_to_asn1/add_revoked_entry_v2/kms_crl_issue_v2/add_crl_number_u64) 行/分支执行 97.62% (164/168)，taken 67.26% (113/168) |

安全关键分支说明：crl_publish.c 安全关键路径（状态校验/解析、load_recover 决策、5步发布事务、原子写、错误返回）已由新增测试覆盖；剩余未 taken 分支集中在不可移植注入的系统调用失败与防御性守卫，未发现已覆盖路径上的安全决策分支遗漏。V2 分支覆盖已补充参数校验、0x/0X 前缀、超长/非法 hex、revocation_time 空/NULL、sign/lock 失败注入；仍有部分 OpenSSL 内部错误分支难以确定性触发。

### 测试记录（修复后）
- `make check`：PASS，EXIT:0
- `make test KMS_TEST_STUB=1`：PASS，EXIT:0
- `make acceptance KMS_TEST_STUB=1`：PASS，EXIT:0，PASS=10 FAIL=0，报告 `target/acceptance/acceptance-report.md`

### 环境验证项（不在本机声明 PASS）
- 厂商 PKCS#11 下 CRL C_Sign、CK_RV、会话池、密钥句柄生命周期。
- 生产文件系统：state/CRL 权限、原子 rename、fsync 语义、备份恢复。
- 16MiB CRL 拒绝/12MiB warning 在真实大规模吊销数据下的性能与内存表现。
- ASan/UBSan：本机缺 libasan/libubsan，需具备环境后按契约 7.2 命令重跑并确认 0 报告。
