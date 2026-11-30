# 进度看板（阶段与 sprint 视图；状态源见 registry.md）

## 当前状态
- 阶段：2 — PKCS#11 适配层与密钥管理闭环（已完成）
- 当前 sprint：阶段 2 完成，待 planner 细化阶段 3
- 功能点：`registry.md`（注册源）/ `tasks.md`（视图）：todo 22 / doing 0 / done 19
- 下一步：等待用户指示进入阶段 3（CA 签发、CRL、策略校验，门禁 evaluator PASS）
- 当前动作：S2.1/S2.2/S2.3 均验收 PASS，K2-01~10 全部 done 并已按新规 git 提交

## Sprint 列表（阶段 0）
- [x] 0.1 harness 目录、三角色、产物模板、AGENTS.md 唯一入口
- [x] 0.2 tests/ 统一入口 + unit / integration / regression 三层测试 + 结构自检
- [x] 0.2 闭环实例：spec.md / sprint-0.2.md / evaluation-0.2.md / handoff-0.2.md
- [x] 0.3 人工确认门禁（用户 2026-11-30 确认进入阶段 1）

## Sprint 概览（阶段 1-5，planner 进入时细化为契约）
- S1.1 架构与威胁模型：A1-01~04（1 个 sprint）— `docs/design/architecture.md`（A1-01）、`docs/design/ca-flow.md`（A1-02）、`docs/design/remote-interface.md`（A1-03）、`docs/design/threat-model.md`（A1-04）；规格见 `spec-1.md` [已完成，evaluation-1.1.md 11/11 PASS]
- S2.1 PKCS#11 适配与会话池：K2-01~02（厂商头文件/动态库接入 + 方言条件编译适配层、会话池初始化/登录/获取/超时/耗尽可控错误）— 门禁 evaluator PASS；规格见 `spec-2.md` [已完成，evaluation-2.1.md 9/9 PASS]
- S2.2 密钥生成与保护：K2-03~08（HSM 内生成 RSA/ECDSA 密钥对与 CKA 属性校验、检索/禁用/销毁仅元数据、签名解密统一委托、不可导出验证、mlock+零化、CK_RV 全检查与错误路径清理）— 门禁 evaluator PASS，须附安全审计项 [已完成，evaluation-2.2.md 9/9 PASS，commit 00d2f37]
- S2.3 轮转与 PIN：K2-09~10（子 CA 密钥轮转旧停用/新生效、PIN 环境变量/受控文件/外部代理获取禁止硬编码）— 门禁 evaluator PASS，须附安全审计项 [已完成，evaluation-2.3.md 8/8 PASS，commit 464223c]
- S3 CA 签发与 CRL：C3-01~08（建议 3 个 sprint：CSR 与策略 / 签发 / CRL 与 OCSP）
- S4 远程 mTLS 服务：R4-01~06（建议 2 个 sprint：服务与接口 / 安全与运维）
- S5 测试、审计与部署：T5-01~08（建议 2 个 sprint：测试与验收 / 文档与构建）

## 测试
- 入口：`make test`
- unit：结构完整性 + 闭环产物；integration：产物链 + 状态流转 + 证据/轮次拒绝；regression：既有行为与门禁

## 阻塞
- 无（阶段 2 已完成；阶段 3 待用户指示启动）

## 更新规则
每轮迭代结束由 generator 同步 registry.md / tasks.md / 本文件；状态变更需注明时间。
