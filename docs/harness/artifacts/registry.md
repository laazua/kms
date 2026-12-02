# 功能点状态注册表（唯一事实来源）

> 所有功能点的状态注册源。tasks.md 是按状态分组的人类视图；两者的 ID / 功能点 / 阶段 / 状态 / 证据必须一致。
> 状态流转：todo → doing → done；done 必须附实体化证据（文件真实存在 / 命令可重放 / 人工确认），FAIL 留在 doing。
> 校验：`sh docs/harness/checks/registry-check.sh`

| ID | 功能点 | 阶段 | 状态 | 证据 |
|---|---|---|---|---|
| H0-01 | AGENTS.md 唯一入口与项目地图 | 0 | done | 文件 AGENTS.md |
| H0-02 | 三角色与 sprint 闭环 | 0 | done | 文件 docs/harness/roles/ |
| H0-03 | 产物模板与三态看板 | 0 | done | 文件 docs/harness/artifacts/ |
| H0-04 | 三层 TDD 测试与结构自检 | 0 | done | 命令 make test — 退出码 0 |
| H0-05 | 人工确认门禁 | 0 | done | 人工确认 2026-11-30 用户确认进入阶段 1 |
| A1-01 | 系统架构与信任边界 | 1 | done | 产物 docs/design/architecture.md |
| A1-02 | 根/子 CA 生命周期与 CSR 传递 | 1 | done | 产物 docs/design/ca-flow.md |
| A1-03 | 远程接口选型 | 1 | done | 产物 docs/design/remote-interface.md |
| A1-04 | 威胁模型与缓解清单 | 1 | done | 产物 docs/design/threat-model.md |
| K2-01 | PKCS#11 库接入与适配层 | 2 | done | 产物 src/pkcs11_adapter.c |
| K2-02 | 会话池与耗尽处理 | 2 | done | 产物 src/session_pool.c |
| K2-03 | HSM 内密钥生成与 CKA 属性 | 2 | done | 产物 src/key_manager.c |
| K2-04 | 密钥检索/禁用/销毁 | 2 | done | 产物 src/key_manager.c |
| K2-05 | 签名解密经 PKCS#11 | 2 | done | 产物 src/crypto_ops.c |
| K2-06 | 私钥不可导出验证 | 2 | done | 产物 src/key_manager.c |
| K2-07 | 内存锁定与零化 | 2 | done | 产物 src/mem_guard.c |
| K2-08 | CK_RV 与资源清理 | 2 | done | 产物 src/key_manager.c |
| K2-09 | 子 CA 密钥轮转 | 2 | done | 产物 src/key_rotation.c |
| K2-10 | PIN 获取配置 | 2 | done | 产物 src/pin_provider.c |
| C3-01 | CSR 解析 | 3 | done | 产物 src/csr_parser.c |
| C3-02 | 证书策略校验 | 3 | done | 产物 src/cert_policy.c |
| C3-03 | 终端证书签发 | 3 | done | 产物 src/cert_issuer.c |
| C3-04 | 子 CA 证书签发 | 3 | done | 产物 src/cert_issuer.c |
| C3-05 | OpenSSL 委托签名 | 3 | done | 产物 src/openssl_p11_signer.c |
| C3-06 | CRL 生成与签名 | 3 | done | 产物 src/crl_issuer.c |
| C3-07 | OCSP 接口预留 | 3 | done | 产物 src/ocsp_sign.h |
| C3-08 | 证书链验证 | 3 | done | 产物 src/cert_chain.c |
| R4-01 | 签名接口请求/响应 | 4 | done | 产物 src/sign_request.c |
| R4-02 | mTLS 与访问控制 | 4 | done | 产物 src/tls_transport.c |
| R4-03 | IP 白名单与网络区 | 4 | done | 产物 src/ip_acl.c |
| R4-04 | 多实例与故障转移 | 4 | done | 产物 src/cluster.c |
| R4-05 | 运维接口与审计 | 4 | done | 产物 src/ops_endpoints.c |
| R4-06 | 配置项集中管理 | 4 | done | 产物 src/server_config.c |
| T5-01 | SoftHSM 与真实 HSM 差异 | 5 | done | 产物 docs/design/softhsm-vs-hsm.md |
| T5-02 | 单元测试 | 5 | done | 命令 make unit KMS_TEST_STUB=1 — 退出码 0 |
| T5-03 | 集成测试 | 5 | done | 文件 tests/integration/test_acceptance_kms_init.c |
| T5-04 | 回归测试 | 5 | done | 文件 tests/regression/test_regression_core.c |
| T5-05 | 验收脚本 | 5 | done | 产物 tests/acceptance/acceptance.sh |
| T5-06 | 安全审计清单 | 5 | done | 产物 docs/security/audit-checklist.md |
| T5-07 | 部署与运维文档 | 5 | done | 产物 docs/ops/deployment.md |
| T5-08 | 构建脚本 | 5 | done | 产物 docs/ops/build.md |
| F6-01 | 前置接口服务统一调度 | 6 | done | 产物 src/rest_server.c |
| F6-02 | 文件型证书注册表 | 6 | done | 产物 src/cert_registry.c |
| F6-03 | 签发登记闭环 | 6 | done | 文件 tests/integration/test_cert_issue_registry.c |
| F6-04 | 证书查询/列表/状态接口 | 6 | done | 文件 tests/integration/test_cert_query_list.c |
| F6-05 | 吊销登记与状态流转 | 6 | done | 文件 tests/integration/test_cert_revoke.c |
| F6-06 | CRL 生成与发布 | 6 | done | 产物 src/crl_publish.c |
| F6-07 | 配置/ACL/审计/运维扩展 | 6 | done | 文件 tests/unit/test_config_crl_ops.c |
| F6-08 | 测试、验收与文档收口 | 6 | done | 产物 tests/acceptance/acceptance.sh |
