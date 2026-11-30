# 规格：KMS 项目 Harness（阶段 0 闭环实例）

角色：planner
会话ID：ses_planner_0_2
父会话：ses_main_kms
时间：2026-11-30

## 目标
提供一套由 AI Agent 按文件驱动的轻量 harness，支撑阶段 1–5 的 TDD 开发。

## 范围
- 包含：唯一入口、planner/generator/evaluator 三角色、sprint 契约、结构化交接、功能点注册表与看板、三层测试与自检
- 不包含：KMS 业务代码、真实 HSM 适配、外部 Agent SDK 编排

## 交付物
- `docs/harness/` 文档与校验脚本
- `tests/` 三层测试
- 闭环实例：本文件 + `sprint-0.2.md` + `evaluation-0.2.md` + `handoff-0.2.md`

## 约束与安全铁律
- 所有输出中文；测试在根目录 `tests/`；先红后绿
- 后续阶段：私钥不出 HSM、mTLS、CKA 属性、CK_RV 检查、内存零化
- 阶段 0 完成后人工确认

## 验收标准
- `make test` 全绿
- `task-status` / `registry-check` / `evaluation-check` 通过
- 三角色闭环至少演练一次（即本组闭环实例）
