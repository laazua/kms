# 规格：KMS 阶段 4 — 远程 mTLS 服务与客户端示例

角色：planner
会话ID：ses_planner_4_0
父会话：ses_main_kms
时间：2026-11-30

## 目标
沿用已选 REST 思路，实现远程签名服务与客户端示例：强制 mTLS（TLS 1.2+）、基于证书的访问控制、访问源 IP 限制与独立网络区、审计脱敏；签名/签发能力复用阶段 2 的 HSM 委托签名与会话池、阶段 3 的证书签发与链验证，不在应用层触碰私钥。

## 范围
- 包含：R4-01~06（签名接口、mTLS 与证书访问控制、IP 白名单与网络区、多实例/故障转移、运维与审计、配置集中管理）。
- 不包含：阶段 5 的全量测试/审计清单/部署文档；不指定函数级实现细节；不改动 R4-01~06 状态（保持 todo），不改 registry.md / tasks.md / sessions.log / evaluation*.md，不改阶段 0/1/2/3 产物。

## 交付物
按 2 个 sprint 拆分；源码与头文件落根目录 `src/`，单元测试落 `tests/unit/`，集成测试落 `tests/integration/`，客户端示例落 `examples/`，配置样例落 `config/`。每个 sprint 先写契约再 TDD 实现，交独立 evaluator 验收。复用 OpenSSL 3.5.8 的 SSL_CTX/TLS 传输能力，不自行实现 TLS；签名/签发/会话/PIN/内存保护复用阶段 2 `crypto_ops.h`、`session_pool.h`、`key_manager.h`、`pin_provider.h`、`mem_guard.h` 与阶段 3 `cert_issuer.h`、`cert_chain.h`。设计依据见阶段 1 `docs/design/remote-interface.md` 与 `docs/design/threat-model.md`。

- S4.1 服务与接口（R4-01、R4-02、R4-03）
  - 交付：REST 签名接口（请求含待签数据/摘要、密钥标识、证书模板参数；返回签名结果或证书，请求/响应均不含私钥）；mTLS 双向证书校验（服务端验客户端证书、客户端验服务端证书，TLS 1.2+）、基于证书的访问控制；访问源 IP/网段白名单与独立网络区配置项。
  - 预期路径：`src/rest_server.{h,c}`、`src/sign_request.{h,c}`、`src/tls_transport.{h,c}`、`src/cert_acl.{h,c}`、`src/ip_acl.{h,c}`；`tests/unit/test_sign_request.c`、`tests/unit/test_tls_transport.c`、`tests/unit/test_cert_acl.c`、`tests/unit/test_ip_acl.c`、`tests/integration/test_mtls_sign.c`（无客户端证书请求被拒）、`tests/integration/test_ip_acl.c`（非白名单源被拒）；配置样例 `config/kms-server.conf.example`。
  - 安全审计项写入 `sprint-4.1.md` / `evaluation-4.1.md`：本 sprint 涉及网络与认证，须附安全审计项（mTLS 与证书校验完整、证书访问控制拒绝路径、IP 白名单拒绝、请求/响应字段无私钥、无会话/SSL 对象泄漏）。

- S4.2 安全与运维（R4-04、R4-05、R4-06）
  - 交付：多实例/故障转移与客户端超时/重试/故障转移；运维接口（健康检查、HSM 会话状态、密钥列表仅元数据、审计日志）；配置项集中管理（HSM 库路径、令牌标签、密钥标签、证书策略文件、mTLS 证书路径、PIN 获取方式）。客户端示例落 `examples/`。
  - 预期路径：`src/ops_endpoints.{h,c}`、`src/audit_log.{h,c}`、`src/server_config.{h,c}`、`examples/mtls_client.c`；`tests/unit/test_ops_endpoints.c`、`tests/unit/test_audit_log.c`、`tests/unit/test_server_config.c`、`tests/integration/test_failover.c`（模拟实例失效可切换）、`tests/integration/test_ops_audit.c`（日志脱敏检查）、`tests/integration/test_config.c`（配置样例可用）；配置样例 `config/kms-server.conf.example`、`config/mtls-client.conf.example`。
  - 安全审计项写入 `sprint-4.2.md` / `evaluation-4.2.md`：本 sprint 涉及网络与运维认证，须附安全审计项（审计日志不记录私钥/PIN 且脱敏、密钥列表仅元数据、故障转移不泄露密钥材料、配置中 PIN 非硬编码、错误路径无泄漏）。

## 约束与安全铁律
- 远程接口强制 mTLS：服务端验证客户端证书、客户端验证服务端证书，基于证书做访问控制；网络层 TLS 1.2+（建议支持 TLS 1.3）；访问源 IP/网段白名单，服务部署在独立网络区域。
- 请求/响应不得传输私钥：请求只含数据/摘要、密钥标识、模板参数，响应只含签名或证书；私钥只以句柄引用，签名经阶段 2 `crypto_ops.h` 委托 HSM（C_Sign），签发复用阶段 3 `cert_issuer.h`，不引入任何导出路径。
- 所有 PKCS#11 调用逐条检查 CK_RV，错误路径完整关闭会话/释放对象/清理 SSL 与网络资源，无句柄或对象泄漏；会话获取复用阶段 2 会话池的超时/耗尽可控错误口径，并发签名压力下不崩溃。
- PIN 不硬编码：复用阶段 2 `pin_provider.h` 的环境变量/受控文件/外部代理来源；审计日志不得记录私钥、PIN 或签名材料，输出须脱敏。
- 敏感内存（请求缓冲、摘要、签名输出、PIN）mlock 锁定并用后显式零化；防越界、use-after-free、长度计算错误。
- 服务本身支持多实例/故障转移设计；客户端具备超时、重试与故障转移能力。
- 测试口径：本机 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`；生产路径由 `PKCS11_INC` / `PKCS11_LIB` 指向厂商库。本机无厂商 PKCS#11 头文件/库与 SoftHSM，真机厂商库列为环境验证项，不替代本机 evaluator PASS。
- C 代码必须通过静态分析（clang-tidy / cppcheck）、ASan/UBSan，并达到约定覆盖率阈值；两个 sprint 均涉及网络/认证，均须附安全审计项。

## 验收标准
- 每个 sprint 由独立 evaluator 验收 PASS（evaluation 标注评估者会话 ID，与 `sessions.log` 一致且不等于 generator 会话）；FAIL 带证据回 generator，最多 3 轮后升级人工。
- 验收要点逐项对应 `tasks.md`：请求/响应字段检查无私钥、无客户端证书请求被拒绝、非白名单源被拒绝、模拟实例失效可切换、日志脱敏检查、配置样例可用（对应 kms-init.md 第四节与第五节）。
- C 代码静态分析 + ASan/UBSan + 覆盖率阈值达标；安全审计项覆盖 mTLS 与证书访问控制、IP 白名单、请求/响应无私钥、日志脱敏、故障转移与错误路径无泄漏、内存零化。
- 真机 HSM/厂商库列为环境验证项：本机仅完成 stub 口径下的可测交付；生产构建、真机验签与 mTLS 部署须在具备厂商库/SoftHSM 的环境复验。
- 功能点验收 PASS 转 done 后，由 evaluator 在同一轮按 AGENTS.md 第 6 节第 11 条完成 git 提交（提交信息含功能点 ID 与 PASS 结论）。
