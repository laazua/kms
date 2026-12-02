# 进度看板（阶段与 sprint 视图；状态源见 registry.md）

## 当前状态
- 阶段：6 — 前置接口服务（S6.2 evaluator PASS，待阶段 6 人工确认）
- 当前 sprint：S6.2 — 吊销、CRL 发布与运维收口（evaluation-6.2.md 第2轮 PASS）
- 功能点：`registry.md`（注册源）/ `tasks.md`（视图）：todo 0 / doing 0 / done 49
- 下一步：阶段 6 人工确认（S6.2 PASS 不等于阶段 6 完成）
- 当前动作：evaluator ses_independent_0_2 第2轮复验 PASS；F6-05~F6-08 移入 done；等待人工确认阶段 6

## Sprint 列表（阶段 0）
- [x] 0.1 harness 目录、三角色、产物模板、AGENTS.md 唯一入口
- [x] 0.2 tests/ 统一入口 + unit / integration / regression 三层测试 + 结构自检
- [x] 0.2 闭环实例：spec.md / sprint-0.2.md / evaluation-0.2.md / handoff-0.2.md
- [x] 0.3 人工确认门禁（用户 2026-11-30 确认进入阶段 1）

## Sprint 概览（阶段 1-6，planner 进入时细化为契约）
- S1.1 架构与威胁模型：A1-01~04（1 个 sprint）— `docs/design/architecture.md`（A1-01）、`docs/design/ca-flow.md`（A1-02）、`docs/design/remote-interface.md`（A1-03）、`docs/design/threat-model.md`（A1-04）；规格见 `spec-1.md` [已完成，evaluation-1.1.md 11/11 PASS]
- S2.1 PKCS#11 适配与会话池：K2-01~02（厂商头文件/动态库接入 + 方言条件编译适配层、会话池初始化/登录/获取/超时/耗尽可控错误）— 门禁 evaluator PASS；规格见 `spec-2.md` [已完成，evaluation-2.1.md 9/9 PASS]
- S2.2 密钥生成与保护：K2-03~08（HSM 内生成 RSA/ECDSA 密钥对与 CKA 属性校验、检索/禁用/销毁仅元数据、签名解密统一委托、不可导出验证、mlock+零化、CK_RV 全检查与错误路径清理）— 门禁 evaluator PASS，须附安全审计项 [已完成，evaluation-2.2.md 9/9 PASS，commit 00d2f37]
- S2.3 轮转与 PIN：K2-09~10（子 CA 密钥轮转旧停用/新生效、PIN 环境变量/受控文件/外部代理获取禁止硬编码）— 门禁 evaluator PASS，须附安全审计项 [已完成，evaluation-2.3.md 8/8 PASS，commit 464223c]
- S3.1 CSR 解析+策略校验：C3-01~02（PKCS#10 CSR 解析、Subject/SAN/KeyUsage/BasicConstraints 策略校验，违规 CSR 拒绝）— 门禁 evaluator PASS，须附安全审计项；规格见 `spec-3.md`；generator 已领任务（doing） [已完成，evaluation-3.1.md 6/6 PASS，commit 5afb5b3]
- S3.2 终端/子 CA 签发+OpenSSL 委托签名：C3-03~05（HSM 子 CA 私钥签发终端证书、子 CA 扩展 CA:TRUE/FALSE + KeyUsage + CRLDistributionPoints、OpenSSL ENGINE/provider 委托签名不自行解析证书结构）— 门禁 evaluator PASS，须附安全审计项；规格见 `spec-3.md` [已完成，evaluation-3.2.md 10/10 PASS，commit 06d3469]
- S3.3 CRL+OCSP 预留+证书链验证：C3-06~08（CRL 生成并由 HSM 保护密钥签名验签通过、OCSP 响应签名接口预留、根→子→终端链可验证）— 门禁 evaluator PASS，须附安全审计项；规格见 `spec-3.md` [已完成，evaluation-3.3.md 11/11 PASS，commit f6eb304]
- S4.1 远程签名服务与接口：R4-01~03（R4-01 签名接口：请求含数据/摘要+密钥标识+模板参数、返回签名/证书且不含私钥；R4-02 mTLS 双向证书校验+基于证书访问控制、TLS 1.2+；R4-03 源 IP/网段白名单+独立网络区配置）— 门禁 evaluator PASS，须附安全审计项；规格见 `spec-4.md` [已完成，evaluation-4.1.md 3/3 PASS]
- S4.2 安全与运维：R4-04~06（R4-04 多实例/故障转移+客户端超时/重试/故障转移；R4-05 运维接口：健康检查/HSM 会话状态/密钥元数据列表/脱敏审计日志；R4-06 配置集中管理：HSM 库路径/令牌标签/密钥标签/证书策略文件/mTLS 证书路径）— 门禁 evaluator PASS，须附安全审计项；规格见 `spec-4.md` [已完成，evaluation-4.2.md 3/3 PASS]
- S5.1 测试与验收闭环：T5-02~05（单元基线映射、集成并发/7项聚合、C 回归基线、验收脚本 make acceptance）— 门禁 evaluator PASS；规格见 `spec-5.md`，契约见 `sprint-5.1.md` [已完成，evaluation-5.1.md 4/4 PASS]
- S5.2 审计、文档与构建收口：T5-01、T5-06~08（SoftHSM/真机差异、安全审计清单、部署运维文档、构建脚本）— evaluator PASS（ses_independent_0_2，evaluation-5.2.md）；人工确认 2026-11-30 用户确认通过；规格见 `spec-5.md`，契约见 `sprint-5.2.md` [已完成]
- S6.1 证书注册表与签发/查询闭环：F6-01~04,F6-07(部分)（文件型 JSONL 注册表、签发登记、证书查询/列表/状态、前置调度/ACL/配置/审计扩展）— 门禁 evaluator PASS；规格见 `spec-6.md`，契约见 `sprint-6.1.md` [已完成，evaluation-6.1.md 第2轮 PASS]
- S6.2 吊销、CRL 发布与运维收口：F6-05~06,F6-07(收口),F6-08（吊销登记、CRL 生成发布、运维扩展、测试验收文档）— 门禁 evaluator PASS + 人工确认；规格见 `spec-6.md`，契约见 `sprint-6.2.md` [已完成，evaluation-6.2.md 第2轮 PASS；待阶段6人工确认]

## 测试
- 入口：`make test`
- unit：结构完整性 + 闭环产物；integration：产物链 + 状态流转 + 证据/轮次拒绝；regression：既有行为与门禁

## 阻塞
- 无

## 更新规则
每轮迭代结束由 generator 同步 registry.md / tasks.md / 本文件；状态变更需注明时间。
