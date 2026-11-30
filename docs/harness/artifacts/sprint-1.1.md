# Sprint 1.1：架构设计与威胁模型

角色：generator
会话ID：ses_generator_1_1
父会话：ses_main_kms
时间：2026-11-30

## 交付物
- `docs/design/architecture.md`（A1-01）：系统架构图 + HSM / 应用 / 网络 / CA 四类信任边界说明
- `docs/design/ca-flow.md`（A1-02）：根 CA 离线保护 + 在线子 CA 生命周期 + CSR 传递流程图 + 密钥归属表
- `docs/design/remote-interface.md`（A1-03）：REST 签名服务 vs PKCS#11 网络代理选型结论与理由
- `docs/design/threat-model.md`（A1-04）：威胁—缓解对照表

## 验收项（逐条可测）
1. 四份交付文档全部存在，且各自头部标注对应功能点 ID（A1-01~04） — 验证方式：`test -f` 逐一检查四个路径；`grep` 检查功能点 ID
2. A1-01 `architecture.md` 必需章节齐全：架构图 + HSM / 应用 / 网络 / CA 四边界逐一说明（每类含边界内外与跨越控制点）— 验证方式：evaluator 逐项核对文档标题清单；架构图为文本图或表格，可读即可
3. A1-01 安全铁律落点齐全：HSM 边界写明私钥不出 HSM（CKA_SENSITIVE=true / CKA_EXTRACTABLE=false）、应用只持句柄与公钥/证书；应用边界写明 PKCS#11 调用逐条检查 CK_RV 且错误路径完整清理（C_CloseSession / C_DestroyObject / C_Finalize）、密钥内存 mlock 锁定并用后零化、PIN 不硬编码（环境变量 / 受控文件 / 外部代理）— 验证方式：evaluator 逐条核对上述要点在文档中出现
4. A1-02 `ca-flow.md` 必需章节齐全：根 CA 离线保护方案 + 在线子 CA 生命周期状态 + CSR 信任传递流程图（文本图/表格）+ 密钥归属表（存放位置 / 持有者 / 使用方式 三列）— 验证方式：evaluator 逐项核对章节与表格列
5. A1-02 安全铁律落点齐全：密钥归属表体现私钥存放于 HSM 且不导出、PIN/口令不硬编码、CSR 传递不携带私钥材料 — 验证方式：evaluator 对照归属表逐行核对
6. A1-03 `remote-interface.md` 给出选型结论与理由（REST 签名服务 / PKCS#11 网络代理，可对比 KMIP）— 验证方式：文档含明确的"结论"与"理由"章节；本 sprint 只评审理由充分性与结论一致性，不实现接口
7. A1-03 安全铁律落点齐全：明确强制 mTLS + TLS 1.2+、基于证书访问控制并限制源 IP/网段、部署于独立网络区、请求与响应均不得传输私钥 — 验证方式：evaluator 逐条核对上述要点出现
8. A1-04 `threat-model.md` 含威胁—缓解对照表，且表格为威胁 / 影响 / 缓解三列 — 验证方式：evaluator 核对表头三列齐全
9. A1-04 覆盖四类必选威胁面：mTLS（身份与传输）、访问控制、审计、私钥保护，每类至少一条威胁及对应缓解 — 验证方式：evaluator 逐类核对表中存在对应行
10. A1-04 审计相关条目写明审计日志脱敏、不得记录私钥或 PIN — 验证方式：evaluator 核对审计行含脱敏与禁止项
11. 本 sprint 未产生任何业务代码或测试运行：无 `src/` 新增 C 源文件、未修改 A1-01~04 状态（仍为 todo）、未写 evaluation.md、未改 sessions.log — 验证方式：`git status`/文件清单核对（或 evaluator 核对产物范围仅限上述四份文档）

## 安全硬指标（必填）
- 私钥不出 HSM / CKA 属性 / mTLS / CK_RV / 内存锁定与零化 / PIN 不硬编码 / 审计脱敏：本 sprint 产出设计文档，不实际触碰 HSM 与密钥；上述铁律作为各文档必需要点写入验收项 2~10，由 evaluator 逐条核对（无运行时验证）
- C 代码静态分析（clang-tidy/cppcheck）+ ASan/UBSan + 覆盖率阈值：不适用（本 sprint 不写 C 代码，无编译/运行产物）

## 性能基线（必填）
- 文档类 sprint 无运行性能：不适用（无服务、无 PKCS#11 调用）。以产物评审耗时作为基线：基准=evaluator 通读四份文档；基线=可完成逐项核对；阈值=四份文档齐全率与必需章节覆盖率均达量化阈值

## 量化验收阈值（必填）
- 四份文档齐全率 = 100%（4/4 文件存在，`test -f`）
- A1-01~04 必需章节覆盖率 = 100%（契约逐份列出的必需章节/表格列全部出现，evaluator 逐项核对）
- 安全铁律落点覆盖率 = 100%（7 条铁律在对应文档中均有明确要点，evaluator 逐条核对）

## 依赖
- 阶段 0 门禁已通过（H0-05 done，人工确认进入阶段 1）
- planner 规格：`docs/harness/artifacts/spec-1.md`

## 约定
- generator：先写/完善四份设计文档，落盘后交独立 evaluator；不自批 done、不改 A1-01~04 状态（保持 todo）
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收契约 + 产物 + 评审输出，不接收 generator 自评

## 状态
- 契约：已冻结
- 冻结人：generator；冻结时间：2026-11-30；evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
