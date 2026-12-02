# Harness 系统总览

本目录是一套由根目录 `AGENTS.md` 驱动的轻量开发 Harness，参考 Anthropic《Harness design for long-running application development》的 planner / generator / evaluator 三角色与结构化交接设计，并针对本项目做了最小化裁剪。

## 为什么需要
- 长任务会上下文膨胀：用 `handoff.md` 做 context reset，新会话只读入口 + 交接文档。
- Agent 自我评估偏乐观：generator 与 evaluator 分离，evaluator 按契约逐条验证、默认怀疑。
- 大目标不可一次实现：拆成 sprint，每 sprint 先定契约再动手。

## 目录
- `process.md`：开发闭环、门禁、TDD 细则、token 规则。
- `roles/planner.md`：把目标展开为 spec 与 sprint 列表。
- `roles/generator.md`：按契约 TDD 实现并自评。
- `roles/evaluator.md`：独立验收，输出 PASS/FAIL 与证据。
- `artifacts/registry.md`：所有功能点的状态注册表（唯一事实来源）。
- `artifacts/tasks.md`：功能点看板（todo / doing / done，注册表的人类视图）。
- `artifacts/*.tpl`：结构化产物模板；`progress.md`：阶段与 sprint 看板。
- `artifacts/spec.md`、`sprint-0.2.md`、`evaluation-0.2.md`、`handoff-0.2.md`：闭环样板（阶段 0 复盘整理，非真实执行记录）。
- `artifacts/sessions.log`：主 Agent 写入的角色会话记录（Agent 产物不可写）。
- `checks/`：结构、角色隔离、三态、注册表一致性、证据实体化、evaluation 会话/轮次校验（被根目录 `tests/` 调用）。

## 最小使用
1. 读根目录 `AGENTS.md` → 本文件 → `process.md`。
2. 当前阶段与下一步只看 `artifacts/progress.md`。
3. 按角色提示词工作；代码实现放 `src/`，所有操作通过根目录 `Makefile`（`make check` / `make test`），测试材料在 `tests/`。
4. 阶段 0-6 已按门禁完成并记录人工确认；后续新需求按 `process.md` 新增 spec/sprint，在 `registry.md` 注册功能点后进入闭环。

## 裁剪说明（相对参考文章）
- 不引入 Claude Agent SDK / 外部编排：本仓库由 AI Agent 直接按文件驱动，省 token 与依赖。
- 不强制每轮 context reset：仅在上下文膨胀时写 handoff 换会话。
- 所有角色都由主 Agent 启动独立 subagent 执行，会话登记在 sessions.log；禁止自评自验。
- evaluator 按 sprint 验收，最多 3 轮修复，超出升级人工。
- 阶段 0 的闭环实例是复盘样例；阶段 1 起必须由独立子代理真实执行契约协商与验收。
