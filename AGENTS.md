# KMS — AI Agent 唯一入口

> 本文件是项目的唯一入口与项目地图。每次会话、每个 Agent 开始前先读本文件，再按链接展开所需文件，不要通读仓库。

## 0. 硬性规则
- 所有回答与思考使用中文。
- 任何实现前先看 `docs/harness/artifacts/registry.md` / `tasks.md` 与 `progress.md`：从 todo 领任务，未到门禁不要越阶段。
- 测试全部放在根目录 `tests/`（unit / integration / regression），先写失败测试再写实现（TDD）。
- 写 C 代码前加载 `cc-coding-standards` 技能；每个 PKCS#11 调用检查 CK_RV，错误路径完整清理。
- 节约 token：只读本文件指向的文件；用结构化产物传递上下文，不重复粘贴长文；一轮只输出结论、路径与差异。
- 禁止硬编码 PIN / 口令 / 私钥；私钥永不导出 HSM。
- 每完成一个功能点（状态转 done）必须 git 提交，提交信息含功能点 ID；未提交不算闭环。

## 1. 当前状态
- 阶段：0-6 已完成；阶段 6 人工确认 2026-12-02 用户确认通过。
- 功能点：`registry.md`（源）/`tasks.md`（视图）todo 0 / doing 0 / done 49；看板见 `progress.md`。
- 路线：`docs/kms-init.md` 第六节 + 阶段 6（spec-6）已按 `docs/harness/process.md` 推进闭环。

## 2. Harness 入口
1. 总览：`docs/harness/README.md`
2. 流程：`docs/harness/process.md`
3. 角色：`docs/harness/roles/planner.md`、`generator.md`、`evaluator.md`
4. 状态注册表：`docs/harness/artifacts/registry.md`（所有功能点状态，唯一事实来源）；视图 `tasks.md`（todo / doing / done）
5. 阶段看板：`docs/harness/artifacts/progress.md`；产物模板：`docs/harness/artifacts/*.tpl`
6. 自检：`docs/harness/checks/{harness-check,role-isolation-check,task-status,registry-check,evidence-check,evaluation-check}.sh`（由 `tests/` 调用）
7. 闭环实例：`spec.md`、`sprint-0.2.md`、`evaluation-0.2.md`、`handoff-0.2.md`（后续 sprint 的样板）

## 3. 驱动方式（planner → generator → evaluator）
- 所有角色（含新增角色）必须由主 Agent 启动各自独立 subagent 执行，禁止主会话自做；会话 ID 由主 Agent 登记到 `docs/harness/artifacts/sessions.log`，产物头写角色 / 会话ID / 父会话 / 时间。
- 禁止 generator 写 evaluation.md 或自批 done；角色会话必须两两不同且不等于父会话（`role-isolation-check.sh` 校验）。
- planner：把 `docs/kms-init.md` 目标拆成 spec 与 sprint 列表，写入 artifacts/。
- generator：每个 sprint 先写契约，再 TDD 实现，更新 handoff / progress。
- evaluator：由主 Agent 启动的独立 subagent 执行（强制），只接收契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 上下文膨胀时：写 `handoff.md`，开新会话只读本文件 + handoff 继续。
- 功能点状态流转：见第 6 节；每次领任务/验收后必须同步 `registry.md` + `tasks.md` + `progress.md`。

## 4. 阶段路线
| 阶段 | 内容 | 门禁 |
|---|---|---|
| 0 | harness 系统 | 人工确认 |
| 1 | 架构设计与威胁模型 | 阶段产物评审 |
| 2 | PKCS#11 适配层与密钥管理闭环 | evaluator PASS |
| 3 | CA 签发、CRL、策略校验 | evaluator PASS |
| 4 | 远程 mTLS 服务与客户端示例 | evaluator PASS |
| 5 | 测试、审计清单、部署文档 | 人工确认 |
| 6 | 前置接口服务：CA 签发/吊销 + 远程 mTLS 签名 + 证书管理 | evaluator PASS + 人工确认 |

## 5. 操作入口（唯一：根目录 Makefile）
- 结构自检：`make check`
- 全部：`make test`
- 单元：`make unit`
- 集成：`make integration`
- 回归：`make regression`
- 验收：`make acceptance`
- 构建：`make build` / `make client` / `make server`
- 清理：`make clean`

## 6. 功能点状态流转（registry.md 为源）
1. 开工：把任务从 `todo` 移到 `doing`，并注明当前动作。
2. 完成：先写测试（TDD）再实现，跑三层测试，交独立 evaluator 验收。
3. 验收 PASS：移到 `done`，证据必须实体可校验：`文件 <真实路径>` / `产物 <真实路径>` / `命令 make test — 退出码 0`（仅白名单，脚本可重放）/ `人工确认 <日期> <结论>`。
4. 验收 FAIL：留在 `doing`，写明失败原因与修复项；每轮写入 `evaluation.md`，轮次从 1 连续且 ≤3，超出升级人工。
5. 约束：同一 ID 不得同时出现在两个状态；`registry.md` 与 `tasks.md` 的 ID / 功能点 / 阶段 / 状态 / 证据必须一致。
6. 人工确认：阶段 0 由用户确认；确认后 generator 把 H0-05 移到 done，证据写“人工确认 2026-11-30 用户确认进入阶段 1”（必须含日期 + “用户”，禁止 Agent 自写），并同步 registry / tasks / progress。
7. 功能点驱动：done 必须有关联功能点 ID 且 evaluation 有对应 PASS 行（人工确认豁免）；doing 行必须写当前动作。
8. evaluator 触发：generator 完成后，主 Agent 启动独立 subagent 执行 evaluator，只传契约 + 产物 + 测试输出；evaluation 写“评估者会话：<ses_ID>”且必须等于 sessions.log 中 evaluator 会话、不等于 generator 会话。
9. 校验：`role-isolation-check.sh`（三角色会话）、`task-status.sh`、`registry-check.sh`（全列+证据+PASS）、`evidence-check.sh`、`evaluation-check.sh`（会话/轮次/升级人工）。
10. 契约必填安全硬指标、性能基线与量化阈值；C 代码必须静态分析 + ASan/UBSan + 覆盖率阈值，安全审计清单进入每个涉及密钥 / 网络 / 证书的 sprint。
11. Git 提交：功能点验收 PASS 转 `done` 后，由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(K2-01): <结论> PASS`）；未完成提交不得视为该功能点闭环。

## 7. 代码与构建约定
- 所有具体代码实现放在根目录 `src/`（阶段 1 起的 C 源码 / 头文件 / 构建配置）。
- 项目操作的唯一入口是根目录 `Makefile`：`make check` / `make test` / `make unit` / `make integration` / `make regression` / `make acceptance` / `make build` / `make client` / `make server` / `make clean` / `make help`。
- 不要直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`，它们只是 Makefile 调用的内部脚本。
