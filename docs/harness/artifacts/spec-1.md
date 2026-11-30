# 规格：KMS 阶段 1 — 架构设计与威胁模型

角色：planner
会话ID：ses_planner_1_0
父会话：ses_main_kms
时间：2026-11-30

## 目标
产出可评审的架构与威胁模型设计，不写业务代码。

## 范围
- 包含：A1-01~04（系统架构与信任边界、根/子 CA 生命周期与 CSR 信任传递、远程接口选型、威胁模型与缓解清单）
- 不包含：PKCS#11 适配与业务实现（阶段 2 起）、任何 C 源码、构建配置与测试脚本

## 交付物
全部落盘 `docs/design/`，每份文档头部标注对应功能点 ID：
- A1-01 → `docs/design/architecture.md`：系统架构图 + HSM / 应用 / 网络 / CA 四类信任边界逐一说明（边界内外、跨越控制点）。
- A1-02 → `docs/design/ca-flow.md`：根 CA 离线保护方案、在线子 CA 生命周期状态、CSR 信任传递流程图 + 密钥归属表（存放位置 / 持有者 / 使用方式）。
- A1-03 → `docs/design/remote-interface.md`：远程接口选型结论（REST 签名服务 / PKCS#11 网络代理，可对比 KMIP）与理由；明确 mTLS、TLS 1.2+ 及请求/响应不得传输私钥。
- A1-04 → `docs/design/threat-model.md`：威胁—缓解对照表，覆盖 mTLS、访问控制、审计、私钥保护。

## 约束与安全铁律
- 私钥永不导出 HSM：CKA_SENSITIVE=true、CKA_EXTRACTABLE=false，应用只持句柄与公钥/证书
- 远程访问强制 mTLS + TLS 1.2+，基于证书做访问控制，限制源 IP/网段，部署于独立网络区
- PKCS#11 调用逐条检查 CK_RV，错误路径完整清理会话/对象（C_CloseSession / C_DestroyObject / C_Finalize）
- 密钥内存 mlock 锁定、用后零化；PIN 不硬编码（环境变量 / 受控文件 / 外部代理）
- 审计日志脱敏，不得记录私钥或 PIN
- 本阶段只产出设计文档：不写代码、不跑测试、不改 A1-01~04 状态（保持 todo）、不写 evaluation.md、不改 sessions.log

## 验收标准
- 阶段产物评审（阶段 1 门禁）：四份文档齐全，且分别覆盖 A1-01~04 验收要点（架构图 + 四边界说明 / 流程图 + 密钥归属表 / 选型结论与理由 / 威胁—缓解对照表）
- 上述安全铁律在设计文档中均有对应落点
- 经独立 evaluator 验收 PASS（evaluation 中标注评估者会话 ID）
