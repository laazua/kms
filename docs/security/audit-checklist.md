# KMS 安全审计清单（T5-06）

角色：generator ／ 会话ID：ses_generator_5_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

> 关联：`docs/harness/artifacts/spec-5.md` T5-06、`docs/harness/artifacts/sprint-5.2.md`、`docs/design/threat-model.md`、`docs/design/ops-and-audit.md`、`docs/design/mtls-service.md`。本清单汇总 6 类安全硬指标与专项条目。**本机 stub 验收通过，不代表真实 HSM/真机部署已验收**。

## 说明

- 结论/状态：`本机stub通过` / `环境验证项` / `待复验`。任何真机项不得标为本机 PASS。
- 证据位置：指向仓库内真实路径、Makefile 命令或阶段评估产物。

## 审计条目

| ID | 检查项 | 适用范围 | 验证方式 | 证据位置 | 结论/状态 | 备注（含真机待复验） |
|---:|---|---|---|---|---|---|
| A-01 | 私钥在 HSM 内生成与使用，私钥不出 HSM | 密钥生成/签名/签发/运维 | 代码审查确认无私钥导出路径；`tests/integration/test_nonexportable.c`；`kms_key_export_private_attempt` 拒绝 | `src/key_manager.c`、`tests/integration/test_nonexportable.c`、`docs/design/threat-model.md` | 本机stub通过 | 真机需复验厂商库不允许私钥导出；**环境验证项** |
| A-02 | 应用仅持有密钥句柄与公钥/证书，不持有私钥材料 | 全模块/API/响应 | 代码审查 `KmsKeyMeta`/响应结构无私钥字段；`kms_sign_wire_no_private_field`；运维 key_list 仅公钥元数据 | `src/key_manager.c`、`src/ops_endpoints.c`、`src/sign_request.c` | 本机stub通过 | 真机复核运维接口与网络响应无私钥材料；**环境验证项** |
| A-03 | CKA_SENSITIVE=true | 密钥生成 | stub/单测断言 CKA 读回；代码审查 key_manager 设置属性 | `src/key_manager.c`、`tests/unit/test_key_manager.c`、`docs/harness/artifacts/evaluation-2.1.md` | 本机stub通过 | 真实 HSM 必须读回 CKA_SENSITIVE=true；**环境验证项** |
| A-04 | CKA_EXTRACTABLE=false | 密钥生成 | stub/单测断言 CKA 读回；不可导出测试 | `src/key_manager.c`、`tests/integration/test_nonexportable.c` | 本机stub通过 | 真实 HSM 必须读回 CKA_EXTRACTABLE=false；**环境验证项** |
| A-05 | 每个 PKCS#11 调用逐条检查 CK_RV | 所有 PKCS#11 调用路径 | 代码审查 + clang-tidy error 0；CK_RV 注入负例测试 | `src/*.c`、`docs/harness/artifacts/evaluation-5.1.md`、`make check` | 本机stub通过 | 真机厂商库 CK_RV 语义差异需复核；**环境验证项** |
| A-06 | CKR_BUFFER_TOO_SMALL 与一般失败区分 | 缓冲查询路径 | 代码审查与单测/集成负例 | `src/key_manager.c`、`src/ops_endpoints.c` | 本机stub通过 | 真机 buffer 行为按厂商手册复核；**环境验证项** |
| A-07 | 内存锁定（mlock）用于敏感缓冲 | PIN/密钥材料/审计敏感缓冲 | `tests/unit/test_mem_guard.c`；代码审查 `kms_mem_lock` 使用 | `src/mem_guard.c`、`tests/unit/test_mem_guard.c` | 本机stub通过 | 真机部署确认系统 mlock 限额与容器权限；**环境验证项** |
| A-08 | 敏感缓冲用后零化 | PIN/请求/响应/签名/密钥元数据/审计缓冲 | `kms_mem_zeroize`/`kms_mem_unlock_zero` volatile 回读测试；代码审查错误路径清理 | `src/mem_guard.c`、`src/pin_provider.c`、`tests/unit/test_mem_guard.c` | 本机stub通过 | 真机需结合 ASan/UBSan 与代码审查复核；**环境验证项** |
| A-09 | PIN 不硬编码 | 源码/配置/文档/测试/审计 | 配置仅 `pin.source/pin.env/pin.file`；`kms_server_config_no_pin_literal`；敏感串扫描 | `src/server_config.c`、`config/kms-server.conf.example`、`tests/unit/test_server_config.c` | 本机stub通过 | 生产部署确认环境变量/受控文件注入；不在配置写入口令字面量；**环境验证项** |
| A-10 | 审计日志脱敏：不记录私钥/PIN/待签原文/签名位串 | 审计输出/运维接口 | `kms_audit_line_is_clean`；白名单字段；测试断言敏感串 0 命中 | `src/audit_log.c`、`tests/unit/test_audit_log.c`、`docs/design/ops-and-audit.md` | 本机stub通过 | 真机审计落盘与集中收集需复核脱敏；**环境验证项** |
| A-11 | mTLS 双向校验 | 远程签名/签发/运维远程暴露 | 服务端 `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`；客户端验服务端证书；无证书拒绝测试 | `src/tls_transport.c`、`tests/integration/test_mtls_sign.c`、`docs/design/mtls-service.md` | 本机stub通过 | 真机需复核真实 CA/证书链/SAN/吊销；**环境验证项** |
| A-12 | TLS 最低版本 1.2+，不可降级 | TLS 传输 | `kms_tls_min_proto_version()==TLS1_2_VERSION`；`tls.min_version=1.2` 校验；禁用低版本 | `src/tls_transport.c`、`src/server_config.c`、`tests/unit/test_tls_transport.c` | 本机stub通过 | 真机复核 TLS 1.2/1.3 协商与弱套件禁用；**环境验证项** |
| A-13 | 证书访问控制拒绝路径 | mTLS 后授权 | 未授权 CN/op/key_id 拒绝；拒绝路径 C_Sign 未增加 | `src/cert_acl.c`、`tests/unit/test_cert_acl.c`、`tests/integration/test_mtls_sign.c` | 本机stub通过 | 真机复核证书身份映射与策略；**环境验证项** |
| A-14 | IP 白名单拒绝路径 | 网络接入前置 | 非白名单 src_ip 拒绝；拒绝路径 C_Sign 未增加 | `src/ip_acl.c`、`tests/unit/test_ip_acl.c`、`tests/integration/test_ip_acl.c` | 本机stub通过 | 真机复核网络区、防火墙与真实对端地址；**环境验证项** |
| A-15 | 请求/响应无私钥材料 | 远程 API/wire | `kms_sign_wire_no_private_field`；私钥类字段拒绝；响应仅公开字段 | `src/sign_request.c`、`tests/unit/test_sign_request.c` | 本机stub通过 | 真机抓包/日志复核无私钥字段；**环境验证项** |
| A-16 | 无 SSL/会话对象泄漏 | TLS/PKCS#11/签发错误路径 | 成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan | `tests/integration/test_acceptance_kms_init.c`、`docs/harness/artifacts/evaluation-5.1.md` | 本机stub通过 | 真机长稳压测复核泄漏；**环境验证项** |
| A-17 | 错误路径无会话/对象泄漏 | 密钥/签名/签发/运维 | 错误注入后对象计数回基线；CK_RV 失败清理 | `tests/integration/test_acceptance_kms_init.c`、`tests/regression/test_regression_core.c` | 本机stub通过 | 真机故障注入复核；**环境验证项** |
| A-18 | 并发签名压力无崩溃 | 签名服务 | 8 线程×32=256 请求，0 非预期失败、0 崩溃、C_Sign 计数符合预期 | `tests/integration/test_acceptance_kms_init.c`、`target/acceptance/acceptance-report.md` | 本机stub通过 | 真机并发/吞吐/会话上限需现场重测；**环境验证项** |
| A-19 | 多实例/故障转移不泄露密钥材料 | cluster/failover | 注入失效切换；无可用实例可控错误；不传递私钥/PIN；对象回基线 | `src/cluster.c`、`tests/integration/test_failover.c`、`docs/design/ops-and-audit.md` | 本机stub通过 | 真机多实例部署与网络故障演练；**环境验证项** |
| A-20 | 运维接口只读脱敏 | ops endpoints | 只读、不调用 C_Sign、无私钥/PIN；key_list 仅元数据+公钥；审计输出脱敏 | `src/ops_endpoints.c`、`tests/unit/test_ops_endpoints.c`、`tests/integration/test_ops_audit.c` | 本机stub通过 | 远程暴露必须经 mTLS+ACL+IP 白名单；真机复核；**环境验证项** |
| A-21 | 配置集中管理且无敏感字面量 | server/client 配置 | 固定键白名单；未知键拒绝；PIN 字面量键拒绝；样例可加载 | `src/server_config.c`、`config/*.example`、`tests/unit/test_server_config.c` | 本机stub通过 | 生产配置权限 0600、密钥路径受控；真机复核；**环境验证项** |
| A-22 | 构建/测试口径明确（stub vs 生产） | 构建/CI/验收 | Makefile 唯一入口；`KMS_TEST_STUB/PKCS11_INC/PKCS11_LIB` 明确；验收报告记录环境口径 | `Makefile`、`docs/ops/build.md`、`tests/acceptance/acceptance.sh` | 本机stub通过 | 真机需用厂商 PKCS11_INC/PKCS11_LIB 重建并复验；**环境验证项** |

## 覆盖性结论

- 6 类硬指标覆盖：A-01/A-02（私钥不出 HSM）、A-03/A-04（CKA）、A-05/A-06（CK_RV）、A-07/A-08（内存锁定与零化）、A-09（PIN 不硬编码）、A-10（审计脱敏），均已覆盖。
- 专项覆盖：mTLS/TLS1.2+（A-11/A-12）、证书访问控制/IP 白名单拒绝（A-13/A-14）、请求响应无私钥（A-15）、无 SSL/会话对象泄漏（A-16/A-17）、并发签名（A-18）、多实例/故障转移（A-19）、运维只读脱敏（A-20）、配置集中管理（A-21）、构建测试口径（A-22）。
- 总条目：22 条。**本机 stub 验收通过，不代表真实 HSM/真机部署已验收**。

## S6.2 增补（吊销/CRL/运维收口）

| ID | 检查项 | 适用范围 | 验证方式 | 证据位置 | 结论/状态 | 备注（含真机待复验） |
|---:|---|---|---|---|---|---|
| S6-01 | 吊销仅 active 允许，拒绝路径不写状态变更、不 C_Sign | CERT_REVOKE | 单元/集成测试；源码审查 | `src/cert_registry.c`、`src/sign_request.c`、`tests/unit/test_cert_registry_revoke.c`、`tests/integration/test_cert_revoke.c` | 本机stub通过 | 真机复核证书状态与审计；**环境验证项** |
| S6-02 | CRL 签名经 HSM C_Sign，number 不复用，5步事务/恢复 | CRL_PUBLISH | 单元/集成测试；state sidecar 故障注入 | `src/crl_publish.c`、`src/crl_issuer.c`、`tests/unit/test_crl_publish.c`、`tests/integration/test_crl_publish_ops.c` | 本机stub通过 | 真机厂商 PKCS#11 C_Sign/会话行为复核；**环境验证项** |
| S6-03 | CRL 原子发布 tmp+fsync+rename，0644；>16MiB 拒绝不覆盖 | CRL 发布 | 单元测试/文件权限检查 | `src/crl_publish.c` | 本机stub通过 | 生产文件系统权限/备份复核；**环境验证项** |
| S6-04 | 审计含 CERT_REVOKE/CRL_PUBLISH/CRL_PUBLISH_RECOVERED，脱敏 | 审计 | 单元测试；敏感串扫描 | `src/audit_log.c`、`tests/unit/test_config_crl_ops.c` | 本机stub通过 | 真机审计落盘/SIEM 对接复核；**环境验证项** |
| S6-05 | ops 只读暴露 CRL state/stale/warning，不暴露私钥/PIN/DER | 运维 | 单元测试；源码审查 | `src/ops_endpoints.c`、`tests/unit/test_config_crl_ops.c` | 本机stub通过 | 远程暴露仍需 mTLS+ACL+IP；**环境验证项** |
