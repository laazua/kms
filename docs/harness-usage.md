# Harness 使用文档

本仓库用一套文件驱动的轻量 harness 管理 AI Agent 开发。唯一入口是根目录 `AGENTS.md`；所有操作通过根目录 `Makefile`；代码实现放 `src/`；测试材料放 `tests/`。所有回答与思考使用中文。

## 1. 目录与职责

| 路径 | 作用 |
|---|---|
| `AGENTS.md` | 唯一入口与项目地图；每次会话/每个 Agent 先读 |
| `Makefile` | 项目操作的唯一入口；不要直接调用内部脚本 |
| `src/` | 具体代码实现（阶段 1 起放 C 源码 / 头文件 / 构建配置） |
| `tests/` | `unit/`、`integration/`、`regression/` 三层测试 |
| `docs/kms-init.md` | 项目目标、安全铁律与阶段 1–5 路线 |
| `docs/harness/README.md` | harness 总览与裁剪说明 |
| `docs/harness/process.md` | 开发闭环、TDD、门禁、token 纪律 |
| `docs/harness/roles/` | planner / generator / evaluator 三个角色提示词 |
| `docs/harness/artifacts/` | 产物模板、闭环实例、看板与会话记录 |
| `docs/harness/checks/` | 6 个只读校验脚本 |

## 2. 快速开始

```sh
make help          # 查看所有目标
make check         # harness 自检：结构/角色/功能点/证据/轮次
make test          # 全部测试（unit + integration + regression）
make unit          # 单元测试
make integration   # 集成测试
make regression    # 回归测试
make build         # 构建（阶段 1 起扩展，源码在 src/）
```

`tests/run.sh` 与 `docs/harness/checks/*.sh` 是 Makefile 调用的内部脚本，不要直接调用。

## 3. 功能点与状态（驱动核心）

- `docs/harness/artifacts/registry.md` 是状态唯一事实来源，41 个功能点，5 列：ID / 功能点 / 阶段 / 状态 / 证据。
- `tasks.md` 是按 todo / doing / done 分组的人类视图；`progress.md` 记阶段与 sprint。三者每次迭代必须同步。
- 状态流转：`todo → doing`（注明当前动作）`→ done`（独立 evaluator PASS + 实体证据）；FAIL 留在 doing，写入失败原因与修复项，≤3 轮后升级人工。
- `done` 必须关联功能点 ID 且 evaluation 有对应 PASS 行（人工确认项 H0-05 豁免）。
- 涉及密钥 / 网络 / 证书的 sprint 必须附安全审计项，不等待阶段 5。

## 4. 角色驱动流程（强制隔离）

所有角色（含新增角色）必须由主 Agent 启动**各自独立的 subagent** 执行，禁止主会话自做。会话 ID 由主 Agent 登记到 `artifacts/sessions.log`（Agent 产物不可写），各角色产物头部写“角色 / 会话ID / 父会话 / 时间”。会话必须两两不同且不等于父会话。

1. **planner**：产出 `spec.md`、把目标拆成功能点铺进 `tasks.md` 的 todo、在 `progress.md` 写 sprint 列表。
2. **generator**：从 todo 领任务移入 doing；按契约先写失败测试（TDD）再实现；同步 registry / tasks / progress；写完 `handoff.md` 才算完成。**禁止写 `evaluation.md`，禁止自批 done**，只做自检清单供 evaluator 参考。
3. **evaluator**：由主 Agent 在 generator 完成后启动，只接收契约 + 产物 + 测试输出；逐条验证，输出 `evaluation.md`（评估者会话 / 评估时间 / 关联功能点 / 逐项结论 / 迭代记录）。PASS 后同步把任务移到 done；FAIL 留在 doing。

## 5. Sprint 契约

用 `artifacts/sprint-contract.md.tpl`，动手前必须冻结。必填：验收项（逐条可测）、**安全硬指标**、**性能基线**、**量化验收阈值**、冻结人 / 冻结时间 / evaluator 签字。C 代码必须把静态分析（clang-tidy / cppcheck）、ASan/UBSan、覆盖率阈值列为硬指标。

## 6. 证据格式（实体化校验）

| 类型 | 写法 | 校验 |
|---|---|---|
| 文件 / 产物 | `文件 <真实路径>` / `产物 <真实路径>` | 路径必须真实存在 |
| 命令 | `命令 <cmd> — 退出码 0` | 仅白名单：`make …`、`sh tests/run.sh …`、`sh docs/harness/checks/…`；实际重放且退出码 0 |
| 人工确认 | `人工确认 2026-11-30 用户确认进入阶段 1` | 必须含日期与“用户”，Agent 自写无效 |

## 7. 校验脚本

| 脚本 | 校验内容 |
|---|---|
| `harness-check.sh` | 文件结构、模板字段、角色与流程约定、src/Makefile 入口 |
| `role-isolation-check.sh` | 三角色会话存在、`ses_` 前缀、两两不同、不等于父会话、产物头 |
| `task-status.sh` | 三态齐全、ID 唯一、doing 有动作、done 证据实体化且有关联 PASS |
| `registry-check.sh` | registry 与 tasks 的 ID / 阶段 / 状态 / 证据一致、描述非空、done PASS |
| `evidence-check.sh` | 文件/产物存在、命令白名单可重放、人工确认格式 |
| `evaluation-check.sh` | 会话归属 sessions.log、evaluator ≠ generator、轮次从 1 连续且 ≤3、FAIL 原因/修复项、3 轮 FAIL 升级人工、结论一致 |

## 8. 当前状态与门禁

- 阶段 0（harness）已实现；H0-05「人工确认门禁」仍为 doing。
- 功能点：done 4 / doing 1 / todo 36（阶段 1–5）。
- 必须用户确认后，才能把 H0-05 转 done 并进入阶段 1（架构设计与威胁模型，从 A1-01 开始）。
- 当前无 KMS 业务源码、无构建产物；`make build` 只是占位。

## 9. 常见失败处理

| 失败提示 | 处理 |
|---|---|
| ID 重复 / doing 无动作 / done 无 PASS 关联 | 修 `tasks.md` 与 `registry.md` 对应行 |
| registry 与 tasks 状态/阶段/证据不一致 | 同步两处，再跑 `make check` |
| 会话非法 / 与父会话相同 | 由主 Agent 重新启动该角色 subagent，更新 `sessions.log` |
| evaluator 会话不匹配 | 用 sessions.log 中 evaluator 的会话 ID 重写 evaluation 头 |
| 轮次不连续 / 3 轮 FAIL 未升级 | 补齐迭代记录并写“升级人工” |

## 10. 约定

- 只读本文件指向的文件，节约 token；聊天输出只给结论、路径与差异。
- 写 C 代码前加载 `cc-coding-standards` 技能；禁止硬编码 PIN / 口令；私钥永不导出 HSM。
- 所有测试放 `tests/`，先写失败测试再写实现（TDD）。
