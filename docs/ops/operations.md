# KMS 运维手册（T5-07）

角色：generator ／ 会话ID：ses_generator_5_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

> 关联：`docs/harness/artifacts/spec-5.md` T5-07、`docs/design/ops-and-audit.md`、`docs/ops/deployment.md`。本手册覆盖日常巡检与常见事件。**本机 stub PASS 不等于真机验收**。

## 1. 日常巡检

**可执行步骤（本机 stub 可验证）**
1. 运行 `make check` 与 `make test KMS_TEST_STUB=1` 确认基线（维护窗口/CI）。
2. 检查 `target/acceptance/acceptance-report.md` 最近一次验收结果为 7/7 PASS。

**生产现场确认（环境验证项）**
1. 检查服务进程存活、监听地址/端口符合独立网络区配置。
2. 调用健康检查（`kms_ops_health`）：`ready==1`、`hsm_session_ok==1`；`degraded/down` 触发告警。
3. 检查 HSM 会话池状态（`kms_ops_hsm_session_status`）：`exhausted==0`；`last_pool_rc` 异常时排查。
4. 检查证书有效期（服务端/客户端 CA/CRL 更新时间）；提前 30 天告警（阈值可按策略调整）。
5. 检查审计日志落盘、脱敏、轮转、存储余量；无私钥/PIN/待签原文/签名位串。

## 2. 故障转移

**可执行步骤（本机 stub 可验证）**
1. 运行 `make test KMS_TEST_STUB=1` 中的 `test_failover` / acceptance 聚合证据确认故障转移逻辑。

**生产现场确认（环境验证项）**
1. 多实例部署：每实例独立 mTLS 证书、独立网络区绑定、同一 HSM 会话池口径。
2. 失效检测：健康检查失败或连接超时后，客户端按 `timeout_ms/max_retries/failover` 策略切换目标。
3. 故障转移期间确认：不传递私钥/PIN；拒绝路径不触发 C_Sign；审计记录 failover 事件（脱敏）。
4. 恢复后执行健康检查与一次签名烟雾验证。

## 3. 会话耗尽/CK_RV 错误处理

**可执行步骤**
1. 观察 `kms_ops_hsm_session_status.exhausted` 与 `last_pool_rc`；出现 `KMS_ERR_POOL_EXHAUSTED` 时限制新请求并告警。
2. 检查应用日志/审计中的 result_code（脱敏后）；按 CK_RV 分类：会话耗尽、token 不可用、PIN 错误、机制不支持、缓冲不足等。
3. 处理原则：不重试会导致副作用的非幂等操作盲目扩散；对会话耗尽实施退避；对 PIN/认证失败停机排查，不自动暴力重试。
4. 恢复后确认 `kms_stub_live_object_count` 类基线检查在测试环境通过；生产通过监控对象/会话指标确认（环境验证项）。

## 4. 证书更新

**可执行步骤**
1. 更新前：准备新证书与私钥文件（私钥文件权限 0600）；在测试环境验证链与 mTLS 握手。
2. 更新：替换 `tls.crt/tls.key/tls.ca` 引用文件，灰度重载/重启服务。
3. 更新后：验证客户端握手、ACL CN 映射、无证书拒绝路径仍有效。
4. 旧证书撤销/过期处理：更新 CRL/吊销状态；审计记录变更（不记录私钥材料）。

## 5. CRL 更新

**可执行步骤**
1. 生成新 CRL：由 CA 私钥在 HSM 内签名（`C_Sign`）；验证 CRL 签名。
2. 发布 CRL 到分发点；更新服务端吊销检查配置（按部署实现）。
3. 验证：被吊销证书请求被拒绝；未吊销证书正常；审计记录拒绝原因码（脱敏）。
4. CRL 过期前自动更新；失败告警。

## 6. 日志审计

**可执行步骤**
1. 审计字段白名单：`timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event`。
2. 禁止记录：私钥、PIN、待签原文、签名位串、CSR 私钥、口令。
3. 定期抽样扫描审计日志敏感串（PEM 私钥起始标记、PIN/口令字面量键值）；命中即告警并隔离日志。
4. 审计日志保留、备份、访问控制按合规要求执行；真机 HSM 审计与应用审计分层（环境验证项）。

## 7. 升级回滚

**可执行步骤**
1. 升级前：备份配置/证书/公钥元数据/审计策略；记录当前版本与 `git rev-parse`。
2. 升级：`make clean && make build KMS_TEST_STUB=1`（或生产构建参数）；运行 `make check`、`make test KMS_TEST_STUB=1`。
3. 发布：灰度实例，观察健康检查、错误率、审计事件。
4. 回滚：恢复旧版本二进制/配置；确认密钥标签与 HSM 对象未被破坏；私钥不可导出，回滚不涉及私钥材料复制。

## 8. 应急响应边界

| 事件 | 即时动作 | 证据保留 | 边界 |
|---|---|---|---|
| PIN/凭据疑似泄露 | 停止相关服务、轮换凭据、吊销受影响证书 | 审计日志、访问日志、变更记录 | 不在聊天/工单粘贴口令；通过受控通道注入 |
| 私钥导出告警/异常 | 立即隔离实例、停用密钥、启动安全事件流程 | HSM 审计、应用审计、网络抓包元数据 | 私钥不可导出是硬指标；任何导出成功视为严重事故 |
| mTLS 异常握手激增 | 启用更严格 IP 白名单/限流、检查证书吊销 | TLS/审计日志 | 不关闭证书校验，不降级 TLS |
| 审计日志异常 | 检查脱敏规则与存储完整性；暂停对外暴露受影响运维接口 | 日志快照哈希 | 不删除原始证据 |

> 以上生产应急动作涉及真实 HSM/网络设备的为**环境验证项/未在本机验收**。

## S6.2 吊销与 CRL 运维（增补）

- **吊销**：仅授权 CN 可通过 op=5 吊销 active 证书；原因码 0-6。拒绝不写状态变更。
- **CRL 发布**：op=6 显式触发；CERT_REVOKE 只置 stale。发布失败不覆盖已有有效 CRL；步骤5失败时 CRL 已发布但 state 未 finalized，审计 `crl_state_write`。
- **CRL_GET**：op=7 只读返回已发布 CRL DER。
- **观测**：ops 暴露 `crl_number/pending/crl_stale/crl_warning/last_this_update/last_next_update/crl_output_exists/readable`。
- **阈值**：CRL >=12MiB warning，>16MiB 拒绝发布。真机性能/FS 行为为**环境验证项**。
