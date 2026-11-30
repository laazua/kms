# 验收记录：Sprint 1.1

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：A1-01 结论：PASS
关联功能点：A1-02 结论：PASS
关联功能点：A1-03 结论：PASS
关联功能点：A1-04 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 四份文档存在且头部标注功能点 ID | PASS | test -f 四路径均存在；architecture.md:1,8 标注 A1-01；ca-flow.md:1,8 标注 A1-02；remote-interface.md:1,8 标注 A1-03；threat-model.md:1,8 标注 A1-04 |
| 2 A1-01 架构图 + 四类信任边界（边界内外 + 跨越控制点） | PASS | architecture.md:10-32 文本架构图；:41-48 边界表，表头:43 含边界内/边界外/跨越控制点；:45 HSM、:46 应用、:47 网络、:48 CA 逐类三列齐全 |
| 3 A1-01 安全铁律落点 | PASS | architecture.md:53 私钥不出 HSM（CKA_SENSITIVE=true/CKA_EXTRACTABLE=false）；:54 应用只持句柄与公钥/证书；:57 CK_RV 逐条检查；:58 C_CloseSession/C_DestroyObject/C_Finalize 清理；:59 mlock+零化；:60 PIN 不硬编码（环境变量/受控文件/外部代理） |
| 4 A1-02 离线保护 + 生命周期 + CSR 流程图 + 归属表三列 | PASS | ca-flow.md:10 离线保护；:17-26 子 CA 生命周期状态表；:28-42 CSR 文本流程图；:46-53 归属表，表头:48 含存放位置/持有者/使用方式三列 |
| 5 A1-02 归属表安全铁律逐行 | PASS | ca-flow.md:50 根 CA 私钥 HSM 不导出 + PIN 不硬编码；:51 子 CA 私钥 HSM 不导出；:52 终端私钥不导出；:53 CSR 无私钥材料；:56-58 三条铁律落点 |
| 6 A1-03 选型结论与理由 | PASS | remote-interface.md:10-11 结论章节（选 REST、不选 PKCS#11 代理、KMIP 备选）；:13-20 理由对比表（REST/PKCS#11 网络代理/KMIP） |
| 7 A1-03 安全铁律落点 | PASS | remote-interface.md:25 强制 mTLS+TLS 1.2+；:26 基于证书访问控制；:27 限制源 IP/网段；:28 独立网络区；:29 请求与响应不传输私钥 |
| 8 A1-04 威胁—缓解三列表 | PASS | threat-model.md:10 表标题；:12 表头三列：威胁/影响/缓解 |
| 9 A1-04 四类必选威胁面 | PASS | threat-model.md:14-15 mTLS；:16-17 访问控制；:18-19 审计；:20-22 私钥保护，每类至少一条威胁+缓解；:24 覆盖说明 |
| 10 A1-04 审计脱敏与禁止项 | PASS | threat-model.md:18 审计行写明日志脱敏与“不得记录私钥或 PIN”禁止项 |
| 11 无越界产物 / 未自批 done | PASS | src/ 仅 README.md 无 C 源文件；artifacts/ 无裸 evaluation.md（仅 evaluation-0.2.md）；tests/ 仅阶段 0 harness 脚本；tasks.md:52-55 与 registry.md:14-17 A1-01~04 处 doing（未自批 done，todo→doing 为 AGENTS.md 规定开工动作）；sessions.log:4 评估者会话已登记未新增 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：无
- 轮次：1/3
