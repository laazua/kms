# Sprint 0.2：三层 TDD 测试与结构自检

角色：generator
会话ID：ses_generator_0_2
父会话：ses_main_kms
时间：2026-11-30

## 交付物
- `tests/run.sh`、`tests/{unit,integration,regression}/`、`docs/harness/checks/`

## 验收项（逐条可测）
1. 统一测试入口支持 unit / integration / regression / all — 验证方式：`make test`
2. 单元覆盖入口、三角色、模板与闭环实例关键字段 — 验证方式：`make unit`
3. 集成验证产物链、状态流转与证据/轮次拒绝 — 验证方式：`make integration`
4. 回归确认既有门禁未被破坏 — 验证方式：`make regression`

## 安全硬指标（必填）
- 本 sprint 为 harness 文档与脚本，不触碰 HSM：不适用（无私钥 / 网络 / C 代码）
- C 代码静态分析 / ASan/UBSan / 覆盖率：不适用（阶段 0 无 C 代码）

## 性能基线（必填）
- 基准命令：`make test`；基线：全绿；阈值：退出码 0

## 量化验收阈值（必填）
- 三层测试通过率 = 100%（命令 `make test`，退出码 0）
- 伪造证据 / 状态冲突 / 超轮次拒绝率 = 100%（集成测试负例）

## 依赖
- Sprint 0.1（AGENTS.md、三角色、模板）

## 约定
- generator：先写失败测试，再实现脚本，最后重构
- evaluator：独立执行上述命令并核对退出码，不采信 generator 自评

## 状态
- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：独立 evaluator（2026-11-30）
- 验收：PASS（见 `evaluation-0.2.md`）
