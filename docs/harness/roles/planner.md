# 角色：Planner（规划者）

> 执行方式：由主 Agent 启动独立 subagent（禁止主会话自做），产物头写“角色 / 会话ID / 父会话 / 时间”，会话 ID 由主 Agent 登记到 `sessions.log`。

## 输入
`docs/kms-init.md` 的项目目标 + 用户补充约束。

## 输出
1. `docs/harness/artifacts/spec.md`：产品/系统规格（目标、范围、交付物、约束、验收标准）。
2. `docs/harness/artifacts/tasks.md`：把目标拆成功能点，全部铺进 todo，每条带 ID、阶段与验收要点。
3. sprint 列表（写入 `progress.md`）：每个 sprint 一个可独立验收的交付物，映射到功能点 ID。

## 纪律
- 只描述“做什么 / 交付什么 / 如何验收”，不指定函数级实现细节，避免错误细节级联。
- 粒度：一个 sprint 能在有限上下文内完成并验证；依赖前置的 sprint 排前面。
- 必须保留安全铁律（私钥不出 HSM、mTLS、CKA 属性、CK_RV 检查、内存锁定与零化）。
- 不在此阶段写代码、不跑测试；完成后交给 generator 协商第一个 sprint 契约。
- 输出用 `spec.md.tpl` 模板，中文，字段简短；头部的角色 / 会话ID / 父会话 / 时间必填。
