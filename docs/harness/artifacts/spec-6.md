# 规格：KMS 阶段 6 — 前置接口服务（CA 签发/吊销 + 远程 mTLS 签名 + 证书管理）

角色：planner（修订，响应 evaluator ses_independent_0_2 冻结阻塞项）
会话ID：ses_planner_6_1
父会话：ses_main_kms
时间：2026-11-30

## 目标

在阶段 1-5 已落地能力之上，新增一个**前置接口服务**，作为远程调用的统一入口：复用现有 mTLS/ACL/IP/审计/配置/会话池能力，提供 CA 证书签发、证书吊销、远程 mTLS 签名服务，以及受控范围内的证书管理（登记、查询、状态、CRL 发布）。阶段 6 只做薄组装与必要的新业务编排，不重写 HSM/CA 核心；真实 HSM 仅作文档化环境验证项，不声称本机真机验收。

## 范围

- 包含：前置服务统一调度、证书注册表持久化、签发登记闭环、吊销与状态流转、CRL 从注册表生成/发布、证书查询/列表/状态接口、配置/ACL/审计/运维扩展、单元/集成/回归/验收测试、安全审计清单更新。
- 不包含：重写 PKCS#11/密钥管理/CA 签名核心、OCSP 响应器实现（C3-07 仍为预留）、真实厂商 HSM 联调结论、复杂 PKI 数据库平台化、多租户计费/审批工作流、浏览器 UI。
- 不改动：阶段 0-5 已冻结安全语义；本轮不修改 `registry.md` / `tasks.md` / `progress.md` 状态，不 git commit，不写实现代码。

## 修订说明（本轮）

- 针对 evaluator ses_independent_0_2 冻结阻塞项修订：存储策略定死为 JSONL append-only + `flock`+`fsync`+末尾不完整行恢复；状态变更仅追加新记录；规模阈值冻结（有效记录数 10,000 条/文件 64 MiB 硬上限，8,000 条/48 MiB 告警，单记录 8192B，有效记录数按 `serial` 去重计数）；ISSUE 登记失败语义冻结为 `KMS_ERR_REGISTRY_WRITE` + `CERT_ISSUE_REGISTRY_FAIL` 审计。CRL `crl_number` 事务语义冻结为“先占用并持久化 pending、后发布、恢复时不复用”的原子规则。`CERT_QUERY` 参数冻结为恰好提供一个。
- 业务语义冻结：重复 serial 拒绝 `KMS_ERR_CERT_SERIAL_DUPLICATE`；吊销仅 active 允许，未知/已吊销/非法原因码/非 active 分别返回明确错误码；原因码固定 RFC 5280 子集 0-6；分页固定 `limit/offset`，默认 50、最大 100；CRL number 单调递增 sidecar 状态文件、`thisUpdate/nextUpdate` 固定策略、仅显式 `CRL_PUBLISH` 发布。
- 量化阈值冻结：各 F6 给出 stub P95/并发/耗时/覆盖率数值或可重放命令判据；移除验收口径中的“建议/契约定死/契约调整”悬空表述。

## 现状基线（已具备 / 新增）

| 能力 | 现状 | 阶段 6 处理 |
|---|---|---|
| 远程 mTLS 签名服务 | 已有：`src/rest_server.c` 单连接 mTLS + IP ACL + cert ACL + `src/sign_request.c` SIGN；`kms_crypto_sign` → `C_Sign` 在 HSM 内完成 | **复用**，作为前置服务签名能力；不重写 TLS/签名核心 |
| CA 签发 | 已有：`sign_request` op=ISSUE、`src/cert_issuer.c`、`src/csr_parser.c`、`src/cert_policy.c`、OpenSSL 委托签名 | **复用**，签发成功后接入证书注册表登记 |
| 证书吊销/CRL | 已有：`src/crl_issuer.c` 可按内存吊销条目生成 CRL；无吊销登记、无证书状态库、无发布接口 | **新增** 吊销登记、状态流转、CRL 从注册表生成/导出/发布接口 |
| 证书管理 | 无持久化证书数据库/注册表；无查询/列表/状态接口 | **新增** 文件型证书注册表与受控查询接口（见边界决策） |
| 访问控制 | 已有：`src/cert_acl.c` 基于 Subject CN + op 位掩码 + key_id；`src/ip_acl.c` 源 IP/CIDR 白名单 | **扩展** op 位掩码支持新操作；保持旧 ACL 行兼容 |
| 配置 | 已有：`src/server_config.c` 键值配置，未知键拒绝，无 PIN 字面量 | **扩展** 注册表路径、CRL 发布路径/策略等新键；保持旧键兼容 |
| 审计 | 已有：`src/audit_log.c` 白名单字段、脱敏、零化 | **扩展** 新事件类型（issue/revoke/query/crl_publish 等）与白名单校验 |
| 运维 | 已有：`src/ops_endpoints.c` 健康/会话/密钥元数据/审计读；只读脱敏 | **扩展** 证书注册表/CRL 状态只读观测（不导出私钥） |
| OCSP | 已有：`src/ocsp_sign.h` 预留 | **不实现** OCSP responder；仅保持预留与文档边界 |

## 关键边界决策（已冻结）

| 决策 | 选择 | 理由 | 冻结规则 |
|---|---|---|---|
| 证书管理存储 | **文件型 JSONL 注册表，append-only 新记录** | 无新 DB 依赖；证书元数据为公开材料；实现小、可审计；符合最小生产级 | 正常路径仅 append 新 JSONL 行；状态变更通过追加同 `serial` 的新记录表达，当前状态以该 `serial` 最新有效记录为准。正常路径不原子重写整文件；离线紧凑化不在 S6 验收范围。写入流程：加文件锁 → append → `fsync` 文件 → 释放锁。崩溃恢复：读取时忽略末尾不完整行并产生日志/审计告警；已 `fsync` 的完整行有效。 |
| 不选 SQLite/外部 DB | S6 不引入 `libsqlite3`/外部服务 | 避免新依赖与部署复杂度；规模超出阈值时后续升级 | SQLite/DB 为后续扩展，不在 S6 实现；S6 验收不依赖 DB。 |
| 证书管理边界 | 仅管理**本服务签发/登记/吊销**的证书元数据 | 避免变成通用 CMDB；与 CA 核心职责一致 | 支持：登记、按 `serial`/`fingerprint_sha256` 查询、状态查询、`limit/offset` 分页列表、吊销登记、CRL 生成输入。不支持：任意第三方证书导入编辑、复杂搜索 DSL、OCSP。 |
| 吊销语义 | 吊销写注册表 + 状态变更 + CRL 由显式发布触发生成 | 保证审计可追踪、CRL 一致 | 仅 `status=active` 可吊销；未知 serial 返回 `KMS_ERR_CERT_NOT_FOUND`；已吊销返回 `KMS_ERR_CERT_ALREADY_REVOKED`；非法原因码返回 `KMS_ERR_INVALID_ARGUMENT`；并发同 serial 仅一个成功，其余按状态返回上述错误。原因码固定为 RFC 5280 子集：`unspecified(0), keyCompromise(1), caCompromise(2), affiliationChanged(3), superseded(4), cessationOfOperation(5), certificateHold(6)`。 |
| CRL 发布 | 生成 CRL DER 到配置路径并提供受控读取接口；不实现公网 CDP 托管 | 生产可由外部 Web/对象存储发布文件；KMS 负责权威生成 | 发布由显式 `CRL_PUBLISH` 操作触发；REVOKE 仅更新注册表并将 CRL 标记为 stale，不自动发布。发布写入采用 `tmp+fsync+rename` 原子替换；目标文件权限 0644（公开材料），目录权限 0755。 |
| 前置服务形态 | 扩展现有 `rest_server`/`sign_request` 为统一调度；保持单连接同步模型 | 复用已验证 mTLS/ACL/IP/审计链路 | 不引入新网络框架；并发模型为单连接同步处理（与现有 R4-01 一致）；S6 不改为多线程并发模型。 |
| OCSP | 不实现 | C3-07 已预留；OCSP responder 超出最小边界 | 文档与接口保持“预留”，验收不包含 OCSP 响应。 |

## 分 sprint 计划

拆为 **2 个 sprint**，顺序执行，S6.1 PASS 后进入 S6.2。

| Sprint | 目标 | 覆盖 F6 | 交付物 | 依赖 | 验收门禁 |
|---|---|---|---|---|---|
| S6.1 证书注册表与签发/查询闭环 | 定义并实现文件型证书注册表；签发成功后登记；提供证书查询/列表/状态接口；扩展前置服务调度、ACL、配置、审计 | F6-01,F6-02,F6-03,F6-04,F6-07(部分) | `src/cert_registry.*`、`src/front_service.*` 或等价扩展、wire/op 扩展、配置/ACL/审计扩展、单元+集成+回归测试、设计文档、sprint 契约/评估 | 阶段 0-5 done；S4.1/S4.2 现有服务能力；C3-03/C3-08 签发与链验证 | 独立 evaluator PASS；`make test KMS_TEST_STUB=1` 退出码 0；签发登记可查；未授权拒绝且不触发敏感操作；FAIL≤3；涉及密钥/网络/证书附安全审计项 |
| S6.2 吊销、CRL 发布与运维收口 | 实现吊销登记与状态流转；从注册表生成 CRL 并发布/导出；扩展运维观测、验收脚本、审计清单与文档 | F6-05,F6-06,F6-07(收口),F6-08 | 吊销/CRL API、CRL 发布文件、ops/config/audit 扩展、验收脚本扩展、审计清单/部署文档增补、sprint 契约/评估 | S6.1 PASS；C3-06 crl_issuer；S5.1 acceptance 基线 | 独立 evaluator PASS；`make test` + `make acceptance`（扩展后）可重放；吊销→CRL→验证链路有证据；FAIL≤3；阶段 6 人工确认前不宣称完成 |

### 顺序与冻结点

1. **S6.1 先行**：先落地注册表 schema/存储语义，再做吊销与 CRL，避免状态模型返工。
2. **S6.1 契约基线**：继承本 spec 冻结的 F6 ID、wire op 名称与数值、ACL 位掩码分配、注册表 JSONL schema、文件锁/fsync/append 策略、查询字段、错误码、规模阈值、分页阈值；sprint 契约可细化字段名/函数签名，但不得放宽或改为 A/B 选择。
3. **S6.2 契约基线**：继承本 spec 冻结的吊销原因码、重复吊销/未知 serial/并发语义、CRL number/thisUpdate/nextUpdate 策略、发布路径权限、发布触发方式、验收命令；sprint 契约不得放宽。
4. **阶段 6 门禁**：S6.2 evaluator PASS 后，需人工确认阶段 6（按 AGENTS 阶段门禁风格）；planner 不预写确认结论。

## F6 功能点详细规格（spec 冻结基线，sprint 契约不得放宽）

### F6-01 前置接口服务统一调度

- **目标**：提供统一前置入口，承载签名、签发、吊销、证书查询、CRL 发布/读取等远程操作。
- **交付物**：`src/front_service.h/.c`（或在 `rest_server`/`sign_request` 上薄扩展，模块边界由 sprint 契约细化）、设计文档 `docs/design/front-service.md`。
- **验收点**：
  - 入口强制 mTLS + IP ACL + cert ACL + 审计；处理顺序固定为：TLS 握手完成 → IP ACL 校验 → 请求解析 → cert ACL/op 授权 → 业务处理 → 审计记录 → 响应。
  - 复用 `tls_transport`、`ip_acl`、`cert_acl`、`session_pool`、`audit_log`，不重写。
  - 未知 op、非法字段、越权、未授权一律拒绝；拒绝路径不调用 `C_Sign`/不写敏感数据。
  - 请求/响应无私钥/PIN/签名原文泄露；错误路径释放 SSL/X509/会话/缓冲。
- **安全硬指标**：私钥不出 HSM；CK_RV 全检查；内存锁定零化；PIN 不硬编码；审计脱敏；mTLS TLS1.2+；证书访问控制。涉及密钥/网络/证书，契约附安全审计项。
- **性能基线/量化阈值**：stub loopback 单请求（不含 CRL 生成/大文件读取）P95 < 20ms；8 个测试客户端串行连接共 160 请求无崩溃、无 ASan/UBSan 报告；`make test KMS_TEST_STUB=1` 中 F6-01 相关验收耗时 < 300s。
- **依赖**：R4-01~R4-06、C3-03/C3-05。
- **风险**：扩展 op 导致 wire/parser 复杂度上升；缓解：固定字段子集、未知字段拒绝；wire 版本字段固定为 `1`，不兼容版本拒绝。

### F6-02 文件型证书注册表

- **目标**：提供证书管理的最小持久化事实源。
- **交付物**：`src/cert_registry.h/.c`、注册表文件格式说明（设计文档内）。
- **存储方案（已冻结）**：
  - 文件：配置键 `cert_registry_path`，默认 `data/cert-registry.jsonl`；父目录由部署创建；注册表文件权限 0600，目录权限 0700。
  - 格式：JSONL，每行一条完整 JSON 对象，UTF-8，换行符 `\n`。字段固定为：`serial`(hex string)、`subject_cn`、`issuer_cn`、`not_before`(UTC ISO8601)、`not_after`(UTC ISO8601)、`fingerprint_sha256`(hex, 64 chars)、`cert_der_b64`(base64 DER)、`status`(`active`|`revoked`|`expired`)、`revoked_at`(UTC ISO8601 或空字符串)、`revoke_reason`(int, 未吊销为 -1)、`key_id`、`issued_at`(UTC ISO8601)。
  - 写入：正常路径仅 append。流程：`flock(LOCK_EX)` → 校验记录大小 → append 一行 JSON + `\n` → `fflush` → `fsync(fd)` → `flock(LOCK_UN)`。不在正常路径重写整文件。
  - 状态变更：采用 **append 新记录** 策略。吊销时追加同一 `serial` 的新记录，`status=revoked`，填充 `revoked_at`/`revoke_reason`，其余证书元数据字段与原 active 记录一致。当前状态以该 `serial` 最新有效完整记录为准。
  - 崩溃恢复：读取/加载时忽略空行；若末尾行 JSON 不完整或解析失败，仅丢弃该末尾不完整行并记录 `AUDIT_REGISTRY_CORRUPT_TAIL` 告警，不 panic，不将其当有效证书；非末尾损坏行导致该文件视为损坏，注册表操作返回 `KMS_ERR_REGISTRY_CORRUPT` 并审计告警，需运维修复。
  - 规模阈值：**有效记录数**定义为注册表中按 `serial` 去重后最新完整记录的条目数（即当前证书条目数）；同一 `serial` 的吊销追加记录不增加有效记录数，但作为 JSONL 行计入文件大小。单条 JSONL 记录硬上限 8192 字节，超限拒绝写入并返回 `KMS_ERR_INVALID_ARGUMENT`；有效记录数硬上限 10,000 条，达到上限后新 `serial` 的 ISSUE 登记返回 `KMS_ERR_REGISTRY_FULL`（对已有 `serial` 的吊销追加不受 10,000 条有效记录数限制，但仍受 64 MiB 文件大小硬上限约束）；注册表文件大小硬上限 64 MiB，达到上限后任何新 append 返回 `KMS_ERR_REGISTRY_FULL`。告警阈值：有效记录数 >= 8,000 或文件 >= 48 MiB 时 ops 状态暴露 `registry_warning=true`。
  - 边界：只存公开证书元数据，**禁止私钥/PIN/CSR 私钥/签名原文**。
- **验收点**：登记/查询/状态更新正确；并发写入无损坏（`flock` 保护）；末尾不完整行恢复行为符合约定；损坏行不被当作有效证书；文件权限 0600 可由测试/部署检查证实。
- **安全硬指标**：无私钥/PIN 落盘；字段白名单写入；错误路径释放/零化临时缓冲；CK_RV 不适用于纯文件操作但文件系统错误必须检查并映射错误码。
- **性能基线/量化阈值**：10,000 条有效记录规模下，按 `serial` 查询 P95 < 50ms（stub 环境，`make test KMS_TEST_STUB=1` 对应 F6-02 性能用例）；单次 append+fsync P95 < 20ms（stub，本地文件系统）。
- **依赖**：F6-01。
- **风险**：JSONL 全量扫描随规模增长变慢；缓解：S6 硬上限 10,000 条/64 MiB，超限显式拒绝；SQLite/索引为后续扩展。

### F6-03 签发登记闭环

- **目标**：通过前置服务签发的证书自动登记到注册表。
- **交付物**：签发路径扩展（`sign_request` ISSUE 或 front_service 编排）、集成测试。
- **验收点**：
  - ISSUE 业务成功（CA 签名生成成功）后，必须将 active 记录 append 到注册表；签发失败不写 active 记录。
  - 登记记录与实际证书 DER 字段一致（`serial`/`subject_cn`/`issuer_cn`/`not_before`/`not_after`/`fingerprint_sha256`/`key_id`）。
  - 重复 `serial`：若注册表已存在该 `serial` 的有效记录，ISSUE 拒绝登记并返回 `KMS_ERR_CERT_SERIAL_DUPLICATE`，记录审计告警；不覆盖已有记录。
  - ISSUE 成功后登记失败的事务语义（已冻结）：因 HSM 签名不可回滚，服务返回 `KMS_ERR_REGISTRY_WRITE`（不返回成功），写审计事件 `CERT_ISSUE_REGISTRY_FAIL`，字段至少含 `op=ISSUE`、`serial`、`fingerprint_sha256`、`subject_cn`、`key_id`、`result=KMS_ERR_REGISTRY_WRITE`；响应不包含证书。运维通过审计日志与注册表对账处置；该行为在部署文档中写明。
  - 不改变现有 C3-03/C3-05 签名语义：签名仍经 HSM `C_Sign`。
- **安全硬指标**：私钥不出 HSM；CKA 不变；CK_RV 全检查；审计记录 issue 结果但不记录私钥/CSR 私钥/签名原文。
- **性能基线/量化阈值**：stub 环境下 ISSUE+登记单请求 P95 < 100ms；以 `make test KMS_TEST_STUB=1` 中 F6-03 性能用例为证据，且相对 S4.1 ISSUE stub 基线回归不超过 30%（基线值由该用例首次运行记录在测试输出中）。
- **依赖**：F6-01,F6-02,C3-03,C3-04。
- **风险**：登记写入失败导致“已签发未登记”；缓解：已冻结为明确失败返回 + `CERT_ISSUE_REGISTRY_FAIL` 审计 + 运维对账，不静默成功。

### F6-04 证书查询/列表/状态接口

- **目标**：提供受控证书管理查询能力。
- **交付物**：wire op 与 handler、测试、文档。
- **验收点**：
  - 支持按 `serial` 查询单条（`CERT_QUERY`），或按 `fingerprint_sha256` 查询单条（同 op）。参数规则固定：`serial` 与 `fingerprint_sha256` 必须恰好提供一个；同时为空或同时提供均返回 `KMS_ERR_INVALID_ARGUMENT`。支持列表（`CERT_LIST`）使用 `limit/offset` 分页。
  - 分页语义固定：`limit` 默认 50，最大 100，`limit<=0` 或 `limit>100` 返回 `KMS_ERR_INVALID_ARGUMENT`；`offset` 默认 0，`offset<0` 返回 `KMS_ERR_INVALID_ARGUMENT`；响应包含 `total_count`、`offset`、`limit`、`items`。
  - 返回公开元数据与状态，不返回私钥/PIN/内部文件路径。
  - 未授权 CN/op/key scope 拒绝；不存在返回 `KMS_ERR_CERT_NOT_FOUND`，不泄露内部路径。
  - 输入校验：`serial` 为 hex 字符串长度 1-64；`fingerprint_sha256` 为 hex 字符串长度 64；非法字符/长度返回 `KMS_ERR_INVALID_ARGUMENT`。
- **安全硬指标**：只读；不调用 `C_Sign`；不导出私钥；审计脱敏。
- **性能基线/量化阈值**：10,000 条有效记录规模下单条查询 P95 < 50ms（stub，`make test KMS_TEST_STUB=1` F6-04 用例）；列表查询（limit=100）P95 < 100ms（stub，同规模）。
- **依赖**：F6-02。
- **风险**：列表接口被滥用造成 IO 放大；缓解：强制 `limit<=100`、ACL、审计；速率限制为后续项。

### F6-05 吊销登记与状态流转

- **目标**：支持 CA 吊销证书并记录状态。
- **交付物**：`CERT_REVOKE` op、注册表状态更新、测试。
- **验收点**：
  - 仅授权主体可吊销；吊销目标存在且 `status=active` 时，append 一条 revoked 记录（含 `revoked_at` UTC ISO8601、`revoke_reason`、`status=revoked`）。
  - 状态/错误码语义固定：未知 `serial` → `KMS_ERR_CERT_NOT_FOUND`；已吊销 `serial` → `KMS_ERR_CERT_ALREADY_REVOKED`；非法原因码 → `KMS_ERR_INVALID_ARGUMENT`；越权 → `KMS_ERR_UNAUTHORIZED`。拒绝路径不写注册表状态变更记录。
  - `status=active` 但当前时间晚于 `not_after` 的证书仍允许吊销（CRL 发布场景需要）；`status` 非 `active/revoked` 的记录视为 `KMS_ERR_CERT_NOT_ACTIVE`。
  - 并发吊销同一 `serial`：`flock` 保护下仅一个请求成功，其余按最新状态返回 `KMS_ERR_CERT_ALREADY_REVOKED` 或对应错误码。
  - 原因码固定为 RFC 5280 子集：`unspecified(0), keyCompromise(1), caCompromise(2), affiliationChanged(3), superseded(4), cessationOfOperation(5), certificateHold(6)`；超出集合返回 `KMS_ERR_INVALID_ARGUMENT`。
  - 吊销不触碰私钥材料；不需要 HSM 签名即可登记（CRL 签名由 F6-06 处理）。
  - 审计记录 `who(CN)`/`serial`/`reason`/`result`，不记录敏感材料。
- **安全硬指标**：访问控制、审计脱敏、文件锁 + 状态检查保证原子状态更新、无私钥泄露。
- **性能基线/量化阈值**：stub 环境单次吊销 P95 < 100ms（`make test KMS_TEST_STUB=1` F6-05 用例）；对同一 `serial` 发起 8 次并发吊销请求仅 1 次成功，其余返回 `KMS_ERR_CERT_ALREADY_REVOKED`，无崩溃/无数据竞争（以测试用例断言为证据）。
- **依赖**：F6-02,F6-04。
- **风险**：重复吊销/并发竞争；缓解：`flock` + 读最新状态后 append + 明确错误码。

### F6-06 CRL 生成与发布

- **目标**：从注册表吊销条目生成 CRL，并提供受控发布/导出。
- **交付物**：CRL 生成编排、发布文件路径、CRL 读取接口（`CRL_PUBLISH`/`CRL_GET`）、测试、文档。
- **验收点**：
  - 复用 `src/crl_issuer.c` 生成 CRL；签名经 HSM `C_Sign`。
  - CRL 输入为注册表中当前状态为 `revoked` 的所有证书条目（按 `serial` 去重取最新记录）。
  - CRL number/state 事务语义固定（禁止复用）：sidecar 状态文件 `<cert_registry_path>.state.json` 存储 `{"crl_number":<uint64>,"pending_crl_number":<uint64|null>,"pending_crl_sha256":<hex64|null>}`，初始 `{"crl_number":0,"pending_crl_number":null,"pending_crl_sha256":null}`。state 文件写入采用 `tmp+fsync+rename`，权限 0600。`CRL_PUBLISH` 流程：1) 计算 `target = max(crl_number, pending_crl_number||0) + 1`，将 state 持久化为 `pending_crl_number=target,pending_crl_sha256=null`（`tmp+fsync+rename`），此后 `target` 视为已占用、**不得复用**；2) 生成含 CRL Number=`target` 的 CRL DER 并经 HSM `C_Sign` 签名，计算 DER SHA-256；3) 将 state 持久化为 `pending_crl_number=target,pending_crl_sha256=<sha256>`；4) 发布 CRL：写 `<crl_output_path>.tmp` → `fsync` → `rename` 覆盖 `<crl_output_path>`，目标权限 0644；5) 将 state 更新为 `crl_number=target,pending_crl_number=null,pending_crl_sha256=null` 并持久化。步骤 1-4 任一步失败返回 `KMS_ERR_CRL_PUBLISH_FAILED`，记录 `CRL_PUBLISH` 审计事件（含 `crl_number=target` 或已知 number、`result`、错误阶段），且不覆盖已有有效 CRL（步骤 4 rename 成功前）；步骤 5 失败时 CRL 已发布但 state 未 finalized，返回 `KMS_ERR_CRL_STATE_WRITE`，审计 `CRL_PUBLISH` result=`KMS_ERR_CRL_STATE_WRITE`，CRL 不回滚。
  - CRL number 恢复规则固定：服务启动加载注册表/CRL state 时，若 `pending_crl_number` 非空，读取已发布 CRL DER 并解析其 CRL Number；若 `pending_crl_sha256` 非空、CRL Number == `pending_crl_number` 且文件 SHA-256 == `pending_crl_sha256`，则补写 finalized state（视为发布成功恢复），记录 `CRL_PUBLISH_RECOVERED` result=`recovered_published`；否则将 `crl_number` 推进为 `pending_crl_number`、清空 pending（视为该号已占用但未确认发布），记录 `CRL_PUBLISH_RECOVERED` result=`consumed_not_published`，CRL 状态保持/置为 `stale`。恢复过程中不得复用已占用 number；后续 `CRL_PUBLISH` 从 `max(crl_number,pending_crl_number||0)+1` 继续。重试行为：调用方收到 `KMS_ERR_CRL_PUBLISH_FAILED` 或 `KMS_ERR_CRL_STATE_WRITE` 后可重试 `CRL_PUBLISH`；重试始终分配新 number，不复用失败/待定 number。
  - 时间策略固定：`thisUpdate` = 生成时刻 UTC；`nextUpdate` = `thisUpdate + crl_validity_seconds`；`crl_validity_seconds` 配置键默认 86400，合法范围 3600-2592000，越界启动/加载配置拒绝。
  - 发布触发固定：仅显式 `CRL_PUBLISH` 操作触发生成与发布；`CERT_REVOKE` 只更新注册表并将 CRL 状态置为 `stale`（ops 可见），不自动发布。`CRL_PUBLISH` 成功后 stale 清除；恢复为 `consumed_not_published` 时 stale 保持。
  - 提供受控接口 `CRL_GET` 读取最新已发布 CRL DER（公开材料）；OCSP 仍不实现。
- **安全硬指标**：CRL 签名私钥不出 HSM；CK_RV 全检查；发布路径不可写入私钥；审计记录发布事件（含 `crl_number`/结果/路径标识，不含私钥）。
- **性能基线/量化阈值**：1,000 条 revoked 记录生成 CRL P95 < 2s（stub 环境，`make test KMS_TEST_STUB=1` F6-06 用例）；发布 CRL 文件大小硬上限 16 MiB，超过返回 `KMS_ERR_CRL_TOO_LARGE` 且不发布；>= 12 MiB 时 ops 暴露 `crl_warning=true`。
- **依赖**：F6-05,C3-06。
- **风险**：CRL 增长；缓解：硬上限 16 MiB + revoked 规模受注册表有效记录数 10,000 条上限约束；delta CRL 为后续项。

### F6-07 配置/ACL/审计/运维扩展

- **目标**：让新能力可配置、可授权、可审计、可观测。
- **交付物**：`server_config` 扩展键、ACL op 扩展、audit event 扩展、ops_endpoints 扩展、样例配置更新。
- **验收点**：
  - 新增配置键固定：`cert_registry_path`（默认 `data/cert-registry.jsonl`）、`crl_output_path`（默认 `data/kms.crl.der`）、`crl_validity_seconds`（默认 86400，范围 3600-2592000）、`cert_list_default_limit`（默认 50，范围 1-100）、`cert_list_max_limit`（固定上限 100，配置值若存在必须等于 100 否则拒绝）。未知键仍拒绝；非法值拒绝加载。
  - ACL op 扩展固定：现有 `KMS_SIGN_OP_SIGN=1`、`KMS_SIGN_OP_ISSUE=2` 不变；新增 `KMS_SIGN_OP_CERT_QUERY=3`、`KMS_SIGN_OP_CERT_LIST=4`、`KMS_SIGN_OP_CERT_REVOKE=5`、`KMS_SIGN_OP_CRL_PUBLISH=6`、`KMS_SIGN_OP_CRL_GET=7`。`op_mask` 继续按 `1u << (op-1)` 匹配。旧 ACL 行（如 mask=3 表示 SIGN+ISSUE）行为不变，回归测试覆盖。
  - 审计白名单扩展新事件类型：`CERT_ISSUE`、`CERT_ISSUE_REGISTRY_FAIL`、`CERT_QUERY`、`CERT_LIST`、`CERT_REVOKE`、`CRL_PUBLISH`、`CRL_PUBLISH_RECOVERED`、`REGISTRY_CORRUPT_TAIL`、`REGISTRY_WARNING`；敏感字段扫描不回归（不出现私钥/PIN/签名原文/CSR 私钥）。CRL 发布/恢复事件至少包含 `op`、`crl_number`（或 `pending_crl_number`）、`result`、错误阶段/恢复类型，不记录私钥/PIN/签名原文。
  - 运维接口只读暴露：注册表有效记录数（按 `serial` 去重）、`registry_warning`、最近 CRL number、`pending_crl_number`（无则为空/0 标识）、`crl_publish_pending`、最近 CRL `thisUpdate/nextUpdate`、CRL stale 状态、`crl_warning`、发布路径状态（存在/可读，不返回路径外敏感内容）；不暴露私钥/PIN。
- **安全硬指标**：PIN 不硬编码；审计脱敏；最小权限；配置非法值拒绝；新增 op 默认不授权。
- **性能基线/量化阈值**：配置加载/校验 P95 < 100ms（stub，`make test KMS_TEST_STUB=1` F6-07 用例）；ops 查询在 10,000 条有效记录规模下 P95 < 100ms，且不返回证书 DER/PIN/私钥字段。
- **依赖**：F6-01~F6-06。
- **风险**：ACL 语义变化破坏旧配置；缓解：旧 op/mask 回归测试 + 配置迁移文档说明。

### F6-08 测试、验收与文档收口

- **目标**：把阶段 6 纳入可重放验收与审计证据。
- **交付物**：单元/集成/回归测试、`make acceptance KMS_TEST_STUB=1` 扩展 S6 用例、审计清单增补、部署/运维文档增补。
- **验收点**：
  - 覆盖：签发登记、重复 serial 拒绝、登记失败错误语义、查询/列表分页、`CERT_QUERY` 同时为空/同时提供 `serial` 与 `fingerprint_sha256` 拒绝、越权拒绝、吊销、重复吊销、并发同 serial 吊销、CRL 生成/验签/发布、CRL stale 状态、crl_number 不复用恢复语义、无证书请求拒绝、错误路径无泄漏、零化检查。
  - 验收命令：`make test KMS_TEST_STUB=1` 退出码 0；`make acceptance KMS_TEST_STUB=1` 退出码 0（包含 S6 验收项）。
  - C 代码静态分析（`clang-tidy` 或 `cppcheck`，契约选定其一并固定命令）0 error；ASan/UBSan 构建运行 S6 相关测试 0 报告。
  - 文档明确 stub/SoftHSM/真实 HSM 边界，不声称真机已验收。
- **安全硬指标**：6 类 + mTLS/ACL/IP/无私钥/无泄漏 全覆盖；涉及密钥/网络/证书的 sprint 附安全审计项。
- **性能基线/量化阈值**：`make acceptance KMS_TEST_STUB=1` 总耗时 < 300s；S6 新增 C 模块行覆盖率 >= 80%，安全关键分支（ACL/鉴权/状态流转/错误路径/CRL 签名校验路径）>= 90%，以覆盖率产物为证据。
- **依赖**：F6-01~F6-07。
- **风险**：验收脚本变成空壳；缓解：逐项映射输出 PASS/FAIL/证据路径，evaluator 可重放命令。

## 风险与环境验证项

| 类别 | 风险/限制 | 影响 | 缓解/验证 |
|---|---|---|---|
| 存储 | JSONL 注册表在大规模下扫描慢、并发写入需严谨 | 证书管理性能与一致性 | 已冻结规模阈值：有效记录数 10,000 条（按 `serial` 去重）/文件 64 MiB 硬上限，8,000 条/48 MiB 告警；同 `serial` 吊销追加不增有效记录数但占文件空间；`flock`+`fsync`+append；后续升级 SQLite 作为独立阶段 |
| 一致性 | 签发成功但登记失败、吊销登记与 CRL 发布不同步 | 审计/运维不一致 | 已冻结事务语义：登记失败返回 `KMS_ERR_REGISTRY_WRITE` + `CERT_ISSUE_REGISTRY_FAIL` 审计，不静默成功；CRL 仅显式发布；运维对账接口；验收覆盖故障注入 |
| 安全 | 新 op 扩展扩大攻击面 | 越权签发/吊销/信息泄露 | mTLS+IP+cert ACL 三道门禁；未知字段拒绝；敏感字段白名单；拒绝路径不调用 C_Sign |
| 兼容 | ACL 位掩码/配置键扩展破坏旧行为 | 现有客户端/配置失效 | 旧 op/旧键兼容测试；回归 S4/S5 验收 |
| OCSP | 用户可能期望 OCSP | 范围误解 | 文档明确“OCSP 仅预留，不在 S6 实现” |
| 真机 | 真实 HSM 并发/延迟/厂商方言差异 | 生产行为偏差 | 仅 stub/SoftHSM 口径做本机 PASS；真机列环境验证项 |
| 构建 | 新模块纳入 Makefile/tests/run.sh | 构建回归 | 保持 `SRC=wildcard src/*.c` 兼容；`make check/test` 通过 |

## 真机/环境验证项（本机不作为 PASS/FAIL）

- 厂商 PKCS#11 库下 ISSUE/REVOKE 后 CRL 签名真实 `C_Sign`、CK_RV、会话池行为。
- 真实 CA/证书链/吊销状态复核，CRL 分发点与外部发布系统集成。
- 注册表文件在生产文件系统权限、备份、损坏恢复、并发进程写入表现。
- 性能基线重测：签发+登记、吊销+CRL、查询 P95/P99。
- 审计日志持久化、脱敏、保留策略与 SIEM 对接。

## 状态

- 规格状态：已冻结（evaluator 复审通过）
- 冻结人：planner（ses_planner_6_1）
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
