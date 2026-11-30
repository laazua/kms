# 开发闭环（Harness 流程）

## 1. 一次迭代

```
目标/进度 → planner 产出 spec+sprints → 每个 sprint：
  契约协商 → generator TDD 实现 → evaluator 验收 → PASS 交接 / FAIL 修复(≤3 轮)
→ 更新 progress → 下一 sprint
```

产物一律落在 `docs/harness/artifacts/`，用文件传递上下文，不靠聊天记录。

## 2. 角色分工
- 所有角色（含新增角色）必须由主 Agent 启动各自独立 subagent，禁止主会话自做；会话 ID 由主 Agent 登记到 `artifacts/sessions.log`，产物头写角色 / 会话ID / 父会话 / 时间。
- planner：只在阶段/大目标开始时运行；产出 `spec.md` 与 `tasks.md`（功能点铺进 todo），拆出可独立验收的 sprint 列表。
- generator：每个 sprint 的实现者；见 `roles/generator.md`。
- evaluator：每 sprint 结束后由独立 subagent / 新会话验收；见 `roles/evaluator.md`。只收契约 + 产物 + 测试输出，不收 generator 自评，默认怀疑。

## 3. Sprint 契约（动手前必须完成）
1. generator 按 `sprint-contract.md.tpl` 写“要做什么 + 怎么验证”。
2. evaluator 检查契约是否覆盖需求、可测试；不同意就退回，迭代到一致。
3. 契约冻结人 / 冻结时间 / evaluator 签字必填；冻结后才写代码，变更契约必须重走确认。

## 4. TDD（强制）
- 红：先写失败测试，放入 `tests/unit/`（函数/类级）或 `tests/integration/`（跨模块）。
- 绿：写最小实现让测试通过。
- 重构：不改变行为前提下整理。
- 每完成一个函数/类立刻补单元测试；跨模块协作补集成测试；改动后跑 `tests/regression/` 确认旧功能未破坏。
- 测试目录：`tests/unit/`、`tests/integration/`、`tests/regression/`；项目唯一操作入口是根目录 `Makefile`（`make test / unit / integration / regression / check / build`），`tests/run.sh` 只是被 Makefile 调用的内部脚本，不得直接调用。
- C 项目约定：功能测试必须有真实断言（函数级 / 接口级）；shell grep 只用于 harness 结构自检，不得充当功能单元测试。
- C 代码强制：静态分析（clang-tidy / cppcheck）、ASan/UBSan、覆盖率阈值，均写入契约安全硬指标并由 evaluator 验证。
- 每轮先红后绿的顺序要落盘到 `evaluation.md` 的迭代记录中，便于审计。

## 5. 验收与门禁
- evaluator 逐条跑契约中的验收项，输出 `evaluation.md`（PASS/FAIL + 证据 + 修复建议）。
- 任一硬指标 FAIL → 该 sprint 不通过；generator 修复后重验，最多 3 轮，仍 FAIL 则升级人工。
- 阶段 0（Harness）完成后必须人工确认，确认前不得开始阶段 1（人工确认）。
- 人工确认由用户执行；确认后 generator 把 H0-05 移到 done，证据写“人工确认 2026-11-30 用户确认进入阶段 1”（必须含日期 + “用户”，Agent 自写无效），并同步 registry / tasks / progress。
- 每完成一个功能点（转 `done`）必须 git commit：由 evaluator 在同步 `registry.md` / `tasks.md` 后 `git add` 该功能产物与状态文件并提交，提交信息含功能点 ID 与 PASS 结论；未提交不算闭环。

## 6. 上下文与 token 纪律
- 只通过 `AGENTS.md` + `progress.md` + `handoff.md` 恢复上下文；不要重读整个仓库。
- 产物用固定模板、字段简短；聊天中只给结论、路径和差异，不粘贴整份文档。
- 能用一条命令/一个脚本确认的事，不开新 Agent；但所有角色必须由主 Agent 启动独立 subagent 执行（强制），generator 完成后再启动 evaluator，只传契约 + 产物 + 测试输出，不传 generator 自评；evaluation 的会话 ID 必须等于 sessions.log 中 evaluator 记录且不等于 generator 会话。
- 写完 `handoff.md` 才算本轮完成；换会话前必须写好，新会话只读 `AGENTS.md` + handoff 继续。
- 上下文明显膨胀时：写 `handoff.md`（当前进度、已完成、待办、已知风险），开新会话继续。

## 7. 状态看板
- `artifacts/registry.md` 是所有功能点的状态注册源；`tasks.md` 是按状态分组的视图；`progress.md` 记阶段与当前 sprint。每次迭代结束同步三者。
- 状态流转：todo → doing（开工，注明动作）→ done（evaluator PASS + 证据）；FAIL 留在 doing，≤3 轮后升级人工。
- 同一 ID 不得出现在两个状态；证据必须实体可校验（文件/产物真实存在、白名单命令可重放、人工确认含日期 + “用户”）。
- done 必须关联功能点 ID 且有对应 evaluation PASS（人工确认豁免）；doing 行必须写当前动作。
- `role-isolation-check.sh` 校验三角色会话；`task-status.sh` / `registry-check.sh` 校验三态、全列一致、证据与 PASS 门禁；`evaluation-check.sh` 校验会话归属、轮次连续≤3、3 轮 FAIL 升级人工。
- planner 负责把 `kms-init.md` 的功能点铺进 todo；generator / evaluator 负责推动状态变化。
- 每个涉及密钥 / 网络 / 证书的 sprint 必须附安全审计项（不等待阶段 5）；契约必填安全硬指标、性能基线、量化阈值。
