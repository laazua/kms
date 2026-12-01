# 规格：KMS 阶段 3 — CA 签发、CRL 与策略校验

角色：planner
会话ID：ses_planner_3_0
父会话：ses_main_kms
时间：2026-11-30

## 目标
基于阶段 2 的 HSM 密钥能力，实现 CSR 解析与策略校验、终端/子 CA 证书签发（签名委托 HSM）、CRL 生成与 OCSP 预留、证书链验证。

## 范围
- 包含：C3-01~08（CSR 解析与策略校验、终端/子 CA 签发、OpenSSL 委托签名、CRL 生成与签名、OCSP 接口预留、证书链验证）
- 不包含：远程 mTLS 服务（阶段 4）、全量测试/审计清单/部署文档（阶段 5）；不改动 C3-01~08 状态（保持 todo），不改 registry.md / tasks.md / sessions.log / evaluation*.md，不改阶段 0/1/2 产物

## 交付物
按 3 个 sprint 拆分；源码与头文件落根目录 `src/`，单元测试落 `tests/unit/`，集成测试落 `tests/integration/`。每个 sprint 先写契约再 TDD 实现，交独立 evaluator 验收。复用 OpenSSL 3.5.8 解析与构造 X.509 结构（CSR/证书/CRL/链），签名一律经 PKCS#11 委托 HSM，不自行重新实现证书结构解析。

- S3.1 CSR 与策略校验（C3-01、C3-02）
  - 交付：PKCS#10 CSR 解析（样例 CSR 可读）；Subject/SAN/KeyUsage/BasicConstraints 策略校验，违规 CSR 被拒绝。
  - 预期路径：`src/csr_policy.{h,c}`；`tests/unit/test_csr_policy.c`、`tests/integration/test_csr_policy.c`（CSR 样例与违规夹具放 `tests/` 下）。
  - 关键文档：阶段 1 `docs/design/ca-flow.md`（信任传递与策略边界）；安全审计项写入 `sprint-3.1.md` / `evaluation-3.1.md`。
  - 本 sprint 涉及证书请求与策略，须附安全审计项（解析越界/长度校验、策略拒绝完整、无内存与句柄泄漏）。
- S3.2 终端/子 CA 签发 + OpenSSL 委托签名（C3-03、C3-04、C3-05）
  - 交付：用 HSM 子 CA 私钥签发终端证书（证书可验签）；签发子 CA 证书并正确设置 CA:TRUE/FALSE、KeyUsage、CRLDistributionPoints 扩展；通过 OpenSSL ENGINE/provider 将签名委托 PKCS#11，复用阶段 2 `crypto_ops.h` 的签名委托能力，不自行解析证书结构。
  - 预期路径：`src/cert_issuer.{h,c}`、`src/openssl_p11_signer.{h,c}`；`tests/unit/test_cert_issuer.c`、`tests/unit/test_openssl_p11_signer.c`、`tests/integration/test_cert_issue.c`。
  - 关键文档：阶段 1 `docs/design/ca-flow.md`（签发流程与扩展约束）；安全审计项写入 `sprint-3.2.md` / `evaluation-3.2.md`。
  - 本 sprint 涉及证书与签名密钥，须附安全审计项（签名确由 HSM 完成、扩展字段正确、无私钥材料进入应用内存、错误路径无泄漏）。
- S3.3 CRL + OCSP 预留 + 证书链验证（C3-06、C3-07、C3-08）
  - 交付：CRL 生成并由 HSM 保护密钥签名（验签通过）；OCSP 响应签名接口预留（仅接口签名定义存在，不实现服务）；证书链验证（根→子→终端可验证）。
  - 预期路径：`src/crl_issuer.{h,c}`、`src/ocsp_sign.h`（仅接口）、`src/cert_chain.{h,c}`；`tests/unit/test_crl_issuer.c`、`tests/unit/test_cert_chain.c`、`tests/integration/test_crl_chain.c`。
  - 关键文档：阶段 1 `docs/design/ca-flow.md`（吊销与链验证流程）；安全审计项写入 `sprint-3.3.md` / `evaluation-3.3.md`。
  - 本 sprint 涉及 CRL 签名密钥与证书链，须附安全审计项（CRL 验签、链验证信任锚明确、无会话/对象泄漏、审计日志脱敏）。

## 约束与安全铁律
- 私钥永不导出 HSM：CA / CRL / OCSP 签名密钥只以句柄引用，签名经 PKCS#11（C_Sign）委托；CKA_SENSITIVE=true、CKA_EXTRACTABLE=false 沿用阶段 2 `key_manager.h` 校验，签发路径不得引入任何导出接口。
- 所有 PKCS#11 调用逐条检查 CK_RV，错误路径完整清理会话与对象，无句柄泄漏；沿用阶段 2 适配层与会话池口径。
- 敏感内存（策略中间量、摘要、签名输出缓冲）mlock 锁定并用后显式零化；防越界、use-after-free、长度计算错误。
- PIN 不硬编码：复用 `pin_provider` / 环境变量获取；审计日志不得记录私钥、PIN 或签名材料。
- 复用 OpenSSL 构造/解析 X.509 与 ENGINE/provider 委托签名；签名算法与摘要参数由证书模板与 HSM 密钥类型决定，不在应用层拼接私钥结构。
- 测试口径：本机 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`；生产路径由 `PKCS11_INC` / `PKCS11_LIB` 指向厂商库。本机无厂商 PKCS#11 头文件/库与 SoftHSM，真机厂商库列为环境验证项，不替代本机 evaluator PASS。
- C 代码必须通过静态分析（clang-tidy / cppcheck）、ASan/UBSan，并达到约定覆盖率阈值；三个 sprint 均涉及证书/密钥，均须附安全审计项。

## 验收标准
- 每个 sprint 由独立 evaluator 验收 PASS（evaluation 标注评估者会话 ID，且与 `sessions.log` 一致、不等于 generator 会话）；FAIL 带证据回 generator，最多 3 轮后升级人工。
- 验收要点逐项对应 `tasks.md`：解析样例 CSR、违规 CSR 被拒绝、终端证书可验签、子 CA 扩展字段正确、签名由 HSM 完成、CRL 验签通过、OCSP 接口签名定义存在、根→子→终端链可验证（对应 kms-init.md 第五节）。
- C 代码静态分析 + ASan/UBSan + 覆盖率阈值达标；安全审计项覆盖策略拒绝、扩展字段、签名委托、CRL 验签、链验证，以及错误路径无泄漏、内存零化、日志脱敏。
- 真机厂商库列为环境验证项：本机仅完成 stub 口径下的可测交付；生产构建与真机验签须在具备厂商库/SoftHSM 的环境复验。
- 功能点验收 PASS 转 done 后，由 evaluator 在同一轮按 AGENTS.md 第 6 节第 11 条完成 git 提交（提交信息含功能点 ID 与 PASS 结论）。
