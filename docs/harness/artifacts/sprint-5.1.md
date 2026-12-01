# Sprint 5.1：测试与验收闭环（T5-02~T5-05）

角色：generator
会话ID：ses_generator_5_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：T5-02（单元测试）、T5-03（集成测试）、T5-04（回归测试）、T5-05（验收脚本）。目标：在阶段 1-4 已落地测试资产之上补齐缺口，固化 kms-init 第 37 条 7 项验收为可执行、可审计、可重放证据；不新增业务功能，不改阶段 1-4 安全语义，不声称真实 HSM/真机验收。
> 路径口径唯一来源为 `docs/harness/artifacts/spec-5.md` 第 S5.1 节与 T5-02~T5-05。本文所有路径、命令、阈值均定死，无“二选一”待定项。
> **本轮只产出契约草稿，不写 C 代码、不改 Makefile / `tests/run.sh`（实现阶段才改）、不跑测试、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`、不 git commit、不把 T5-02~05 从 todo 移动。**

## 交付物

- `tests/regression/test_regression_core.c`（T5-04，新增，C 回归测试，真实断言）：覆盖 kms-init 7 项验收的烟雾级稳定检查（私钥不可导出、CSR 签发+证书链验证、CRL 签名验证、无客户端证书拒绝、错误路径无会话/对象泄漏、并发签名压力无崩溃、密钥内存零化）；复用现有 `src/` 与 `tests/stub/`，不复制业务逻辑；断言失败非零退出。
- `tests/integration/test_acceptance_kms_init.c`（T5-03，新增，C 集成测试，真实断言）：聚合 kms-init 7 项验收的集成级断言，重点补“并发签名压力无崩溃”和“错误路径泄漏聚合”；含 1 个并发签名压力用例 + 1 个并发错误注入用例；使用 `kms_stub_live_object_count` 回基线；断言失败非零退出。
- `tests/unit/`（T5-02，**无新增单元测试文件**）：现有 24 个 C 单测已覆盖 kms-init 7 项相关模块基线；本 sprint 不重复新增单测。冻结基线映射：①`tests/unit/test_key_manager.c`+`tests/integration/test_nonexportable.c`；②`tests/unit/test_cert_chain.c`+`tests/unit/test_cert_issuer.c`+`tests/unit/test_csr_parser.c`+`tests/unit/test_cert_policy.c`；③`tests/unit/test_crl_issuer.c`；④`tests/unit/test_tls_transport.c`；⑤`tests/unit/test_session_pool.c`+各模块 `kms_stub_live_object_count` 断言；⑥由新增 `tests/integration/test_acceptance_kms_init.c` 承担；⑦`tests/unit/test_mem_guard.c`。若实现阶段发现真实缺口，须先修订本契约并经 evaluator 重新签字后再新增文件（默认不触发）。
- `tests/acceptance/acceptance.sh`（T5-05，新增，POSIX sh，由 Makefile 调用）：逐项执行 kms-init 7 项验收，输出条目化报告；失败返回非 0，不伪造 PASS；不输出 PIN/私钥/签名原文敏感材料。
- `Makefile`（T5-04/T5-05，实现阶段扩展）：新增 `acceptance` 目标（`sh tests/acceptance/acceptance.sh`）；保留现有 `all/check/test/unit/integration/regression/build/clean/help` 行为兼容；`help` 增加 `make acceptance` 说明；Makefile 仍是唯一操作入口。
- `tests/run.sh`（T5-04，实现阶段扩展）：`regression` 分支在 `harness_stable.sh` 后、`all` 分支在 regression 后，增加 `run_c_suite regression`（`KMS_TEST_STUB=1` 时编译运行 `tests/regression/test_*.c`）；非 stub 口径保持现有跳过提示。`unit`/`integration` 行为不变。
- `docs/harness/artifacts/handoff-5.1.md`（实现阶段产出）：记录 T5-02 基线映射确认（无新增单测文件）、实际新增测试/脚本文件、命令输出摘要、风险与待 S5.2 项。

## 验收项（逐条可测）

> 本机口径：OpenSSL 3.5.8、gcc/clang/clang-tidy/gcov/make、pthread；无厂商 PKCS#11 头文件/库、无 SoftHSM。自动化验收以 `KMS_TEST_STUB=1` 为本机口径（`-DKMS_TEST_STUB -I tests/stub`、`-lssl -lcrypto -lpthread`、stub 固定测试密钥）；生产口径需 `PKCS11_INC`/`PKCS11_LIB`，本机不判 PASS/FAIL，列环境验证项。`tests/fixtures/tls/` 仅存源夹具 `gen_tls_fixtures.sh` + `README.md`，运行时证书生成到 `target/tls/`，`target/` 不提交。
> 命令入口唯一：根目录 `Makefile`。日常构建/测试/验收使用 `make ...` 目标。下文“量化验收阈值”表中 clang-tidy/ASan/UBSan/覆盖率命令为 **evaluator 审计命令**（可重放、非日常入口），不替代 Makefile 唯一入口；实现阶段不得新增并行构建/测试入口，`make check/test/unit/integration/regression/acceptance` 语义保持兼容。

1. **C 业务回归基线纳入回归（T5-04）**：`tests/regression/test_regression_core.c` 存在且为真实 C 断言；`tests/run.sh` 在 `regression`/`all` 分支执行 `run_c_suite regression`（stub 口径）；`harness_stable.sh` 保留。— 验证方式：`文件 tests/regression/test_regression_core.c`；`文件 tests/run.sh`（含 `run_c_suite regression`）；`命令 make regression KMS_TEST_STUB=1 — 退出码 0`；`命令 make test KMS_TEST_STUB=1 — 退出码 0`；输出包含 C 回归测试编译/运行记录，不只包含 `harness_stable.sh`。
2. **并发签名压力无崩溃（T5-03/T5-05）**：新增并发签名压力用例，固定参数 **8 线程 × 每线程 32 请求 = 256 次签名请求**，单测试进程超时上限 30s；断言 0 崩溃、0 非预期失败、无死锁、`kms_stub_live_object_count` 回基线、`C_Sign` 调用计数符合预期。另含 1 个并发错误注入用例（注入 `CKR_GENERAL_ERROR` 或等价可控失败），断言错误可控、无崩溃、对象/会话回基线。— 验证方式：`文件 tests/integration/test_acceptance_kms_init.c`（含并发参数与断言）；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` 中“并发签名压力下无崩溃”条目 PASS。
3. **kms-init 7 项验收条目化映射（T5-05）**：验收脚本逐项检查并输出以下 7 项，每项含名称、命令/测试、PASS/FAIL、证据路径或关键摘要；任一 FAIL 则脚本退出非 0：①私钥不可导出验证；②CSR 签发与证书链验证；③CRL 签名验证；④无客户端证书的远程请求被拒绝；⑤错误路径下无会话/对象泄漏；⑥并发签名压力下无崩溃；⑦密钥内存零化检查。— 验证方式：`文件 tests/acceptance/acceptance.sh`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`；`产物 target/acceptance/acceptance-report.md`（含 7/7 条目、时间戳、环境口径 `stub`、工作区状态摘要）。
4. **验收脚本/`make acceptance` 入口固定（T5-05）**：Makefile 新增 `acceptance` 目标，调用 `sh tests/acceptance/acceptance.sh`；不直接要求用户调用内部脚本；`make help` 包含 `acceptance`。— 验证方式：`文件 Makefile`（含 `acceptance:` 与 help 行）；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`；源码审查确认不新增并行构建/测试入口。
5. **错误路径无会话/对象泄漏聚合（T5-03/T5-04/T5-05）**：对签名、签发、CRL、mTLS 拒绝、配置/运维关键错误路径，断言 `kms_stub_live_object_count` 回基线或等价句柄/对象计数回基线；验收脚本汇总为第⑤项。— 验证方式：`文件 tests/integration/test_acceptance_kms_init.c`；`文件 tests/regression/test_regression_core.c`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` 第⑤项 PASS。
6. **单元测试基线映射确认（T5-02）**：现有单元测试对 kms-init 7 项相关模块有明确映射；本 sprint **无新增单元测试文件**（冻结决定）。既有单测真实断言、正常/错误路径覆盖不回归；不删除既有单测。— 验证方式：`命令 make unit KMS_TEST_STUB=1 — 退出码 0`；evaluator 按交付物第 4 条基线映射核对 ①~⑦ 对应既有单测存在且通过；`docs/harness/artifacts/handoff-5.1.md` 记录“无新增单测文件，基线映射已确认”。
7. **已有测试不回归（T5-02~T5-05）**：既有单元/集成/回归/harness 检查全部通过；不修改既有测试断言语义（除非为修复明确错误且在 handoff 记录）。— 验证方式：`命令 make test KMS_TEST_STUB=1 — 退出码 0`；`命令 make check — 退出码 0`。
8. **验收报告可审计（T5-05）**：`target/acceptance/acceptance-report.md` 包含 7 项结果、时间戳、环境口径（stub）、Git/工作区状态摘要、每项证据路径/关键摘要；报告不含 PIN/私钥/签名原文敏感材料。— 验证方式：`产物 target/acceptance/acceptance-report.md`；evaluator 审查报告字段完整且无敏感串。

## kms-init 7 项验收映射（固定）

| # | kms-init 验收项 | 主证据（测试/命令） | 验收脚本条目 |
|---|---|---|---|
| 1 | 私钥不可导出验证 | `tests/integration/test_nonexportable.c`、`tests/unit/test_key_manager.c`、`tests/regression/test_regression_core.c` | ① 私钥不可导出验证 |
| 2 | CSR 签发与证书链验证 | `tests/integration/test_cert_issue.c`、`tests/integration/test_crl_chain.c`、`tests/unit/test_cert_chain.c`、`tests/integration/test_csr_policy.c`、`tests/regression/test_regression_core.c` | ② CSR 签发与证书链验证 |
| 3 | CRL 签名验证 | `tests/integration/test_crl_chain.c`、`tests/unit/test_crl_issuer.c`、`tests/regression/test_regression_core.c` | ③ CRL 签名验证 |
| 4 | 无客户端证书的远程请求被拒绝 | `tests/integration/test_mtls_sign.c`、`tests/unit/test_tls_transport.c`、`tests/regression/test_regression_core.c` | ④ 无客户端证书的远程请求被拒绝 |
| 5 | 错误路径下无会话/对象泄漏 | `tests/integration/test_acceptance_kms_init.c`、`tests/regression/test_regression_core.c`、各模块既有 `kms_stub_live_object_count` 断言 | ⑤ 错误路径下无会话/对象泄漏 |
| 6 | 并发签名压力下无崩溃 | `tests/integration/test_acceptance_kms_init.c`（8 线程×32 请求） | ⑥ 并发签名压力下无崩溃 |
| 7 | 密钥内存零化检查 | `tests/unit/test_mem_guard.c`、`tests/integration/test_acceptance_kms_init.c`、`tests/regression/test_regression_core.c` | ⑦ 密钥内存零化检查 |

## 安全硬指标（必填）

- **私钥不出 HSM**：本 sprint 不新增私钥导出路径；不新增 `C_WrapKey`/`C_ExportKey`/私钥 `CKA_VALUE` 读取；验收项 1/2/3/5/6 复用并断言既有不可导出/签名在 HSM 口径。验证方式：验收项 1/5 + 源码审查新增测试不调用导出接口；`tests/integration/test_nonexportable.c` 不回归。
- **CKA 属性**：不适用 + 理由 — S5.1 不生成密钥、不改密钥生成逻辑；CKA_SENSITIVE/CKA_EXTRACTABLE 由阶段 2 实现与既有测试覆盖，本 sprint 只做回归/验收聚合。验证方式：验收项 7 + 既有 `tests/unit/test_key_manager.c`、`tests/integration/test_nonexportable.c` 通过。
- **mTLS / TLS 1.2+**：不适用为新增实现 + 既有行为必须不回归 — 本 sprint 不改 TLS 实现；验收项 4 显式覆盖无客户端证书拒绝。验证方式：验收项 4 + `tests/integration/test_mtls_sign.c`、`tests/unit/test_tls_transport.c` 通过。
- **证书访问控制**：不适用为新增实现 + 既有行为必须不回归 — 不改 `cert_acl`/`ip_acl`/策略；验收聚合不绕过 ACL。验证方式：既有相关测试通过；验收脚本不引入绕过路径。
- **CK_RV 全检查**：本 sprint 新增/修改的 C 代码（测试与验收脚本调用的 C 测试代码）对 PKCS#11 调用检查 `CK_RV`/返回码；错误路径完整清理。验证方式：验收项 15（clang-tidy）+ 源码审查；ASan/UBSan 0。
- **内存锁定与零化**：不复制私钥/PIN；敏感缓冲用后 `kms_mem_zeroize`（复用 `mem_guard`）；验收项 7 覆盖零化。验证方式：验收项 7 + `tests/unit/test_mem_guard.c` + ASan/UBSan 0。
- **PIN 不硬编码**：新增测试/脚本不得包含 PIN/口令/私钥字面量；测试 PIN 仅通过既有测试注入机制（环境变量/测试夹具口径）并在报告中脱敏。验证方式：源码审查 + 验收项 8（报告无敏感串）。
- **审计脱敏**：验收报告与脚本输出不得记录私钥、PIN、待签原文、签名位串、证书私钥材料；只输出条目名、PASS/FAIL、命令/测试路径、摘要。验证方式：验收项 8 + evaluator C/脚本审查。
- **C 代码静态分析 + ASan/UBSan + 覆盖率**：适用范围为 `src/*.c`（clang-tidy）与本 sprint 新增/修改的 C 测试编译产物（ASan/UBSan/覆盖率执行）。命令与阈值见下。

## 安全审计清单（本 sprint 涉及密钥/网络/证书，必填）

| 检查项 | 适用 | 验证方式 | 证据/结论 |
|---|---|---|---|
| 私钥不出 HSM | 是 | 验收项 1/5；源码审查无导出接口 | evaluation-5.1.md |
| CKA_SENSITIVE/EXTRACTABLE | 回归 | 既有 key_manager/nonexportable 测试 | evaluation-5.1.md |
| mTLS 无证书拒绝 | 是 | 验收项 4 | evaluation-5.1.md |
| TLS 1.2+ 不降级 | 回归 | 既有 tls_transport/mtls 测试 | evaluation-5.1.md |
| 证书访问控制拒绝路径 | 回归 | 既有 cert_acl/ip_acl/mtls 测试 | evaluation-5.1.md |
| CK_RV 全检查 | 是（新增 C 代码） | 量化阈值 clang-tidy error=0 + 源码审查 | evaluation-5.1.md |
| 内存锁定与零化 | 是 | 验收项 7 + mem_guard + ASan/UBSan | evaluation-5.1.md |
| PIN 不硬编码 | 是 | 源码/报告审查，无字面量 | evaluation-5.1.md |
| 审计/报告脱敏 | 是 | 验收项 8，报告无敏感串 | evaluation-5.1.md |
| 错误路径无会话/对象泄漏 | 是 | 验收项 5，`kms_stub_live_object_count` 回基线 | evaluation-5.1.md |
| 并发签名无崩溃/无泄漏 | 是 | 验收项 2，8×32，0 崩溃，基线回归 | evaluation-5.1.md |

## 性能基线（必填）

> 本机 stub 口径（非真实 HSM/网络）；数值由实现阶段实测输出，不在本轮运行。真机基线需重测，列 S5.2/T5-01 环境验证项。

- **并发签名压力（验收项 2）**：
  - 基准命令：`命令 make integration KMS_TEST_STUB=1 — 退出码 0`（运行 `tests/integration/test_acceptance_kms_init.c` 中并发子用例）；或 `命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` 第⑥项。
  - 固定参数：8 线程 × 32 请求/线程 = 256 次签名；单测试进程超时 ≤ 30s。
  - 基线：本机 stub 下 256 次并发签名在 30s 内完成。
  - 阈值：**总耗时 ≤ 30s；失败率 = 0（除显式注入错误子用例）；无崩溃；无死锁；`kms_stub_live_object_count` 回基线**。超出判性能/稳定性回退，不予 PASS。
- **回归套件（验收项 1）**：
  - 基准命令：`命令 make regression KMS_TEST_STUB=1 — 退出码 0`。
  - 基线：本机 stub 回归套件（harness_stable + C regression）< 180s。
  - 阈值：**总耗时 ≤ 180s；退出码 0**。
- **验收脚本全量（验收项 3/4/8）**：
  - 基准命令：`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`。
  - 基线：本机 stub 全量验收 < 300s。
  - 阈值：**总耗时 ≤ 300s；7/7 PASS；退出码 0**。

## 量化验收阈值（必填）

| 指标 | 阈值 | 测量方式 |
|---|---:|---|
| kms-init 7 项验收 | 7/7 PASS | `make acceptance KMS_TEST_STUB=1` 报告 |
| 并发签名压力请求数 | 256（8×32） | `test_acceptance_kms_init.c` 固定参数 |
| 并发签名非预期失败 | 0 | C 断言 + 退出码 |
| 并发签名崩溃/死锁 | 0 | 进程退出码 0 + 30s 超时内完成 |
| 并发/错误路径对象泄漏 | 0（回基线） | `kms_stub_live_object_count` C 断言 |
| 既有测试回归 | 0 FAIL | `make test KMS_TEST_STUB=1` 退出码 0 |
| harness 检查 | 0 FAIL | `make check` 退出码 0 |
| clang-tidy error | 0 | 审计命令：`clang-tidy src/*.c tests/regression/test_regression_core.c tests/integration/test_acceptance_kms_init.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples $(pkg-config --cflags libcrypto 2>/dev/null)`；覆盖所有 src C 文件与本 sprint 新增 2 个 C 测试文件。 |
| ASan/UBSan 报错 | 0 | 审计命令（对本 sprint 新增 2 个 C 测试逐个执行，源码列表与 `tests/run.sh` run_c_suite 固定一致）：`gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples <TEST.c> src/pkcs11_adapter.c src/session_pool.c src/key_manager.c src/crypto_ops.c src/mem_guard.c src/key_rotation.c src/pin_provider.c src/csr_parser.c src/cert_policy.c src/openssl_p11_signer.c src/cert_issuer.c src/crl_issuer.c src/cert_chain.c src/sign_request.c src/tls_transport.c src/cert_acl.c src/ip_acl.c src/rest_server.c examples/mtls_client.c src/cluster.c src/ops_endpoints.c src/audit_log.c src/server_config.c tests/stub/pkcs11.c -lssl -lcrypto -lpthread -o target/asan_<name> && ./target/asan_<name>`；其中 `<TEST.c>` 仅取 `tests/regression/test_regression_core.c`、`tests/integration/test_acceptance_kms_init.c` 两个固定值。 |
| 行覆盖率（冻结模块） | 每文件 ≥ 80% | 审计命令：`rm -f $(find . -name '*.gcda')` 后以 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples` + 与 run_c_suite 相同源码列表编译并运行 `make unit KMS_TEST_STUB=1` `make integration KMS_TEST_STUB=1` `make regression KMS_TEST_STUB=1` 覆盖的 C 测试（或等价单次覆盖率运行），再 `gcov -o <objdir> src/<file>.c` 汇总。冻结 9 文件**逐文件行覆盖率均 ≥ 80%**：`src/key_manager.c, src/mem_guard.c, src/tls_transport.c, src/cert_chain.c, src/crl_issuer.c, src/session_pool.c, src/crypto_ops.c, src/sign_request.c, src/cert_issuer.c`；任一文件 < 80% FAIL。 |
| 验收报告敏感串 | 0 命中 | evaluator 审查 `target/acceptance/acceptance-report.md` 无 PIN/private/BEGIN PRIVATE KEY/签名位串原文 |
| 验收脚本总耗时 | ≤ 300s | `make acceptance KMS_TEST_STUB=1` |
| 回归套件总耗时 | ≤ 180s | `make regression KMS_TEST_STUB=1` |

## 依赖

- 阶段 1-4 已完成产物与测试基线（registry 中阶段 1-4 功能点已 done；`make test KMS_TEST_STUB=1` 当前基线通过）。
- S4.1/S4.2 产物：mTLS/签名/ACL/运维/配置/审计模块与测试。
- `docs/harness/artifacts/spec-5.md`（已冻结，ses_independent_0_2，2026-11-30）。
- 现有构建入口：`Makefile`、`tests/run.sh`、`tests/stub/pkcs11.*`、`tests/fixtures/tls/gen_tls_fixtures.sh`。

## 约定

- **generator**：先写失败测试（红）→ 最小实现/补测（绿）→ 重构；TDD。写 C 代码前加载 `cc-coding-standards` 技能。命令仅通过根目录 `Makefile`（`make check/test/unit/integration/regression/acceptance/build KMS_TEST_STUB=1`）；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。不写 `evaluation*.md`、不自批 done、不改 `registry.md`/`tasks.md`/`progress.md`/`sessions.log`。不新增业务功能、不改阶段 1-4 安全语义、不引入私钥导出路径、不伪造验收 PASS。测试夹具仅测试用；`target/` 不提交。真实 HSM/SoftHSM 真机行为差异列环境验证项，不声称本机真机验收。
- **evaluator**：独立 subagent / 新会话；不接收 generator 自评；只基于契约 + 产物 + 测试输出验收；逐条检查验收项 1-8 与量化阈值；核对 7 项 kms-init 映射、报告脱敏、无私钥导出路径；FAIL 带证据回到 generator，≤3 轮后升级人工。
- **Makefile 入口不变原则**：新增 `acceptance` 目标属于扩展，现有目标行为兼容；不引入第二套构建/测试入口。

## 状态

- 契约：已冻结
- 冻结人：generator
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始