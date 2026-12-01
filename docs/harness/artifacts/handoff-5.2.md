# 交接：Sprint 5.2（T5-01/T5-06/T5-07/T5-08）

角色：generator ／ 会话ID：ses_generator_5_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 交付清单

| 功能点 | 交付文件 | 说明 |
|---|---|---|
| T5-01 | `docs/design/softhsm-vs-hsm.md` | SoftHSM vs 真实HSM差异（10维度）、stub/SoftHSM/真实HSM三类口径、8类真实HSM适配检查项（构建/配置/登录/密钥生成/签名/CRL/mTLS/审计）；明确“本机 stub PASS 不等于真机验收”；真机项标注“环境验证项/未在本机验收” |
| T5-06 | `docs/security/audit-checklist.md` | 22条审计项；6类硬指标100%覆盖；专项覆盖mTLS/TLS1.2+/证书访问控制/IP白名单/请求响应无私钥/无SSL会话对象泄漏/并发/故障转移/运维只读脱敏/配置集中管理/构建测试口径；每条含检查项/适用范围/验证方式/证据位置/结论状态/备注；标注“本机 stub 验收通过，不代表真实 HSM/真机部署已验收” |
| T5-07 | `docs/ops/deployment.md` | 部署前提、依赖、SoftHSM开发测试、真实HSM适配、构建命令、配置说明、mTLS证书准备、启停/健康检查、网络区与IP白名单、密钥轮转边界、审计日志、备份恢复边界；区分stub可验证与生产现场确认；无PIN/口令字面量 |
| T5-07 | `docs/ops/operations.md` | 日常巡检、故障转移、会话耗尽/CK_RV错误处理、证书更新、CRL更新、日志审计、升级回滚、应急响应边界；无敏感材料；真机项环境验证项 |
| T5-08 | `docs/ops/build.md` | Makefile唯一入口；4类输入（CC/CFLAGS、KMS_TEST_STUB、PKCS11_INC、PKCS11_LIB）；3类输出（target/*.o、测试二进制、验收报告）；stub/生产差异；含 `make clean && make build KMS_TEST_STUB=1`；无CMake/第二入口 |
| 交接 | `docs/harness/artifacts/handoff-5.2.md` | 本文档 |

## 关键章节满足情况

- **T5-01**：差异维度 10（PKCS#11行为与厂商方言、CKA属性强制、并发/会话、性能与延迟、PIN/认证策略、密钥备份恢复、审计能力、固件/厂商方言与版本、时钟/随机数、故障模式与恢复）；三类口径 3/3；适配检查项 8 类；含“本机 stub PASS 不等于真机验收”。
- **T5-06**：审计条目 22（>=20）；6 类硬指标 100% 覆盖；每条字段完整（检查项/适用范围/验证方式/证据位置/结论状态/备注含真机待复验）；含真机未验收标注。
- **T5-07**：`deployment.md` 12 个步骤段落（>=8）；`operations.md` 覆盖 8 类事件（>=6）；stub/真机边界明确；无 PIN/口令字面量。
- **T5-08**：4 类输入、3 类输出说明齐全；Makefile 唯一入口；无第二构建入口。
- **敏感扫描**：对 5 个新增文档扫描 `BEGIN PRIVATE KEY` / `PRIVATE KEY` / `pin=<值>` / `password=` 字面量，0 命中。
- **真机边界**：所有真实 HSM/SoftHSM 真机/网络/多实例/性能结论标注“环境验证项/未在本机验收”；无“真机已验收/PASS（真机）”结论。

## 命令输出摘要

| 命令 | 退出码 | 摘要 |
|---|---:|---|
| `make check` | 0 | harness-check/role-isolation/task-status/registry/evaluation 全部通过；功能点 41 个 |
| `make test KMS_TEST_STUB=1` | 0 | unit/integration/regression 全量通过；尾部确认含 `test_session_pool` PASS、`PASS test_regression_core (kms-init 7 smoke)`；后台输出 grep FAIL 无命中 |
| `make clean && make build KMS_TEST_STUB=1` | 0 | `src/*.c` 全部编译为 `target/*.o`（含 tls_transport.o 收尾），无编译错误 |
| `make help` | 0 | 目标列表正常，Makefile 仍为唯一入口 |
| 敏感串扫描（5个新增文档） | 0 | grep 无命中 |

## 风险与观察

1. **真机环境验证项未执行**：真实 HSM/SoftHSM 厂商库联调、真实 CKA 读回、真机多实例/故障转移、真机性能基线、HSM 审计落盘均未在本机验收；本文档与审计清单已标注“环境验证项/未在本机验收”。
2. **Makefile 未修改**：本 sprint 无 C 代码变更，Makefile 保持原有目标行为；`check` 仍未纳入 `evidence-check.sh`（既有现状，非本 sprint 引入）。
3. **文档与代码证据绑定**：审计清单证据引用现有路径与 evaluation 产物；后续代码变更需同步更新审计清单证据。
4. **测试时长**：`make test KMS_TEST_STUB=1` 全量耗时较长（本轮后台完成），未超过 600s 宽松上限；具体耗时随机器负载波动。

## 阶段 5 人工确认待办（不预写确认结论）

- S5.2 需独立 evaluator 验收（契约：`docs/harness/artifacts/sprint-5.2.md`，验收项 1-8）。
- evaluator PASS 后，阶段 5 仍需**人工确认**（AGENTS.md 第 4/6 节）；人工确认前不得将阶段 5 标记完成、不得将相关功能点写入 done。
- 本文档不写人工确认结论、不写 PASS/FAIL 裁决。