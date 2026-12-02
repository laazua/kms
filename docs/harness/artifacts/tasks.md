# 功能点看板（registry.md 的人类视图）

> 状态注册源是 `registry.md`；本文件按状态分组展示，两者 ID / 状态 / 证据必须一致。
> 状态流转：todo → doing → done；done 需 evaluator 验收 PASS 且证据可实体校验（文件真实存在 / 命令可重放 / 人工确认）。
> 阶段 1–5 对应 `docs/kms-init.md` 第六节；阶段 0 是 harness 自身。

## todo（未实现）

（无）

## doing（实现中）

### 阶段 6：前置接口服务（S6.2，契约已冻结）
- F6-05 吊销登记与状态流转 — 当前动作：实现吊销状态机/审计/并发控制 — 证据：—
- F6-06 CRL 生成与发布 — 当前动作：实现 crl_publish/state sidecar/5步事务/恢复 — 证据：—
- F6-07 配置/ACL/审计/运维扩展 — 当前动作：S6.2收口（crl/ops/who(CN)等），S6.1部分已验收PASS — 证据：—
- F6-08 测试、验收与文档收口 — 当前动作：S6.2测试/验收脚本/文档收口 — 证据：—

## done（已完成）

### 阶段 6：前置接口服务（S6.1）
- F6-01 前置接口服务统一调度 — 证据：产物 src/rest_server.c
- F6-02 文件型证书注册表 — 证据：产物 src/cert_registry.c
- F6-03 签发登记闭环 — 证据：文件 tests/integration/test_cert_issue_registry.c
- F6-04 证书查询/列表/状态接口 — 证据：文件 tests/integration/test_cert_query_list.c

### 阶段 5：测试、审计与部署
- T5-01 SoftHSM 开发测试 + 真实 HSM 差异说明 + 厂商适配文档 — 证据：产物 docs/design/softhsm-vs-hsm.md
- T5-02 单元测试（函数/类写完立刻补测） — 证据：命令 make unit KMS_TEST_STUB=1 — 退出码 0
- T5-03 集成测试（模块/服务组装后接口协作） — 证据：文件 tests/integration/test_acceptance_kms_init.c
- T5-04 回归测试（功能完成后/改动后确认旧功能） — 证据：文件 tests/regression/test_regression_core.c
- T5-05 验收脚本：不可导出/CSR+链/CRL/无证书拒绝/无泄漏/并发压测/零化 — 证据：产物 tests/acceptance/acceptance.sh
- T5-06 安全审计清单 — 证据：产物 docs/security/audit-checklist.md
- T5-07 部署文档与运维手册 — 证据：产物 docs/ops/deployment.md
- T5-08 Makefile/CMake：库路径、头文件路径、运行时依赖 — 证据：产物 docs/ops/build.md

### 阶段 4：远程 mTLS 服务与客户端
- R4-01 签名接口：请求含数据/摘要+密钥标识+模板参数，返回签名/证书，不含私钥 — 证据：产物 src/sign_request.c
- R4-02 双向 TLS（mTLS）+ 基于证书访问控制，TLS 1.2+ — 证据：产物 src/tls_transport.c
- R4-03 访问源 IP/网段限制 + 独立网络区配置 — 证据：产物 src/ip_acl.c
- R4-04 多实例/故障转移 + 客户端超时/重试/故障转移 — 证据：产物 src/cluster.c
- R4-05 运维接口：健康检查、HSM 会话状态、密钥列表（元数据）、审计日志（无私钥/PIN） — 证据：产物 src/ops_endpoints.c
- R4-06 配置项：HSM 库路径、令牌标签、密钥标签、证书策略文件、mTLS 证书路径 — 证据：产物 src/server_config.c

### 阶段 0：harness 系统
- H0-01 AGENTS.md 唯一入口与项目地图 — 证据：文件 AGENTS.md
- H0-02 三角色与 sprint 闭环 — 证据：文件 docs/harness/roles/
- H0-03 产物模板与三态看板 — 证据：文件 docs/harness/artifacts/
- H0-04 三层 TDD 测试与结构自检 — 证据：命令 make test — 退出码 0
- H0-05 人工确认门禁 — 证据：人工确认 2026-11-30 用户确认进入阶段 1

### 阶段 1：架构设计与威胁模型
- A1-01 系统架构与信任边界（HSM / 应用 / 网络 / CA） — 证据：产物 docs/design/architecture.md
- A1-02 根 CA 离线保护 + 在线子 CA 生命周期 + CSR 信任传递流程 — 证据：产物 docs/design/ca-flow.md
- A1-03 远程接口选型（REST 签名服务 / PKCS#11 网络代理） — 证据：产物 docs/design/remote-interface.md
- A1-04 威胁模型与缓解清单（mTLS、访问控制、审计、私钥保护） — 证据：产物 docs/design/threat-model.md

### 阶段 2：PKCS#11 适配层与密钥管理闭环
- K2-01 厂商 PKCS#11 头文件/动态库接入 + 方言适配层（条件编译） — 证据：产物 src/pkcs11_adapter.c
- K2-02 会话池：初始化/登录/获取/超时/会话耗尽可控错误 — 证据：产物 src/session_pool.c
- K2-03 HSM 内生成 RSA/ECDSA 密钥对，CKA_SENSITIVE=true、CKA_EXTRACTABLE=false — 证据：产物 src/key_manager.c
- K2-04 密钥检索/禁用/销毁，仅暴露元数据 — 证据：产物 src/key_manager.c
- K2-05 签名与解密统一经 PKCS#11，应用只持句柄与公钥/证书 — 证据：产物 src/crypto_ops.c
- K2-06 私钥不可导出验证（属性校验 + 导出尝试被拒绝） — 证据：产物 src/key_manager.c
- K2-07 密钥内存 mlock + 用后零化，防越界/UAF/长度错误 — 证据：产物 src/mem_guard.c
- K2-08 CK_RV 全检查 + 错误路径 C_CloseSession/C_DestroyObject/C_Finalize — 证据：产物 src/key_manager.c
- K2-09 子 CA 密钥轮转基本流程 — 证据：产物 src/key_rotation.c
- K2-10 PIN 获取配置（环境变量/受控文件/外部代理，禁止硬编码） — 证据：产物 src/pin_provider.c

### 阶段 3：CA 签发、CRL 与策略校验
- C3-01 PKCS#10 CSR 解析 — 证据：产物 src/csr_parser.c
- C3-02 Subject/SAN/KeyUsage/BasicConstraints 策略校验 — 证据：产物 src/cert_policy.c
- C3-03 用 HSM 子 CA 私钥签发终端证书 — 证据：产物 src/cert_issuer.c
- C3-04 签发子 CA 证书：CA:TRUE/FALSE、KeyUsage、CRLDistributionPoints — 证据：产物 src/cert_issuer.c
- C3-05 OpenSSL ENGINE/provider 委托签名，不自行解析证书结构 — 证据：产物 src/openssl_p11_signer.c
- C3-06 CRL 生成 + HSM 保护密钥签名 — 证据：产物 src/crl_issuer.c
- C3-07 OCSP 响应签名接口预留 — 证据：产物 src/ocsp_sign.h
- C3-08 证书链验证 — 证据：产物 src/cert_chain.c
