# 交接记录 2026-11-30（S2.1）

角色：generator ／ 会话ID：ses_generator_2_1 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：2；sprint：S2.1（PKCS#11 适配与会话池，K2-01~02）
- 状态：K2-01 / K2-02 已按 AGENTS.md 第 6 节从 todo 移入 doing（证据列 `—`），留待独立 evaluator 验收；未写 evaluation*.md、未改 sessions.log、未自批 done。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先落 `tests/stub/pkcs11.h` / `pkcs11.c`、`tests/unit/test_pkcs11_adapter.c`、
   `tests/unit/test_session_pool.c`、`tests/integration/test_session_pool.c`，并扩展 Makefile / tests/run.sh。
   运行 `make unit KMS_TEST_STUB=1` → **退出码 2**，输出：
   `pkcs11_adapter.h：没有那个文件或目录` / `src/pkcs11_adapter.c：没有那个文件或目录` /
   `src/session_pool.c：没有那个文件或目录`（harness 结构测试在红阶段已通过）。
2. **绿（最小实现）**：新增 `src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`，逐条检查 CK_RV、
   锁外调用 PKCS#11。首轮绿测发现 1 个实现 bug：`pool_release_reservation()` 把超时错误码覆盖成
   `KMS_ERR_POOL_FAIL`（`test_pool_timeout_cleanup` 失败，退出码 2）；改为只回退元数据、由调用方返回
   各自错误码后，`make unit KMS_TEST_STUB=1` → **退出码 0**。
3. **集成绿**：首轮 `make integration KMS_TEST_STUB=1` 暴露两处既有 harness 负例构造缺陷（非本次业务代码）：
   - 角色重复用例写死 `ses_planner_0_2`，而 sessions.log 追加新会话后校验取最后一条 planner；
     改为取实际最后一条 planner 会话构造重复 → 用例恢复真实拒绝能力。
   - 状态冲突用例的 `sed` 写入内容与 registry.md 原行相同（空操作）；改为把 registry 的 H0-05 置为
     `todo`（tasks.md 保持 done）→ 用例恢复真实拒绝能力。
   修正后 `make integration KMS_TEST_STUB=1` → **退出码 0**（4 线程并发、耗尽、清理均通过）。
4. **重构**：抽取 `pool_release_reservation()` 统一回退预留名额；补充适配层方言宏打印；新增 `.clang-format`
   并按规范格式化新增 C 文件（`clang-format --dry-run --Werror` 退出码 0）；重跑全部自检通过。

## 产物清单
- 新增：`src/pkcs11_adapter.h`、`src/pkcs11_adapter.c`、`src/session_pool.h`、`src/session_pool.c`
- 新增：`tests/stub/pkcs11.h`（头标注「仅测试用、非生产适配」）、`tests/stub/pkcs11.c`（注入/记录实现）
- 新增：`tests/unit/test_pkcs11_adapter.c`、`tests/unit/test_session_pool.c`、`tests/integration/test_session_pool.c`
- 新增：`docs/design/pkcs11-adapter.md`、本文档 `docs/harness/artifacts/handoff-2.1.md`、`.clang-format`
- 修改：`Makefile`（build/unit/integration 扩展、`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`、
  `PKCS11_INC` / `PKCS11_LIB`）、`tests/run.sh`（编译并运行 C 测试，保留原 harness 三分支）、
  `tests/integration/harness_workflow.sh`（两处负例构造修正）、
  `docs/harness/artifacts/tasks.md` / `registry.md` / `progress.md`（K2-01~02 移入 doing）

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0** |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**；C 单测 8+7 项全过 |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**；4 线程并发 + 耗尽 + 清理全过 |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/状态/注册表/轮次全过） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0** 行（`warning:` 3 行，均为 clang-analyzer 对已做边界检查的 `memcpy` 的 C11 Annex K 提示） |
| ASan/UBSan（`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub`，clang 同标志） | 3 个测试二进制退出码 **0**，`ERROR:/runtime error:/SUMMARY:` **0** 行 |
| 覆盖率（`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` + 运行 2 个单测 + gcov） | `pkcs11_adapter.c` **86.96%**（46 行）、`session_pool.c` **87.58%**（153 行）、合计 **87.44%**（199 行），均 ≥ 80% |
| 性能（N=10000 获取+归还，`clock_gettime(CLOCK_MONOTONIC)`） | 平均 **0.000075 ms/次**（普通，格式化后终值）/ **0.000492 ms/次**（ASan），< 1 ms 基线；stub mock 非真实 HSM |
| 方言分支 | `-DKMS_PKCS11_VENDOR_A` / `-DKMS_PKCS11_VENDOR_B` 分别编译并运行适配层单测，退出码 0 |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（`/usr/lib64/libasan.so.8.0.0`、
`libubsan.so.1.0.0` 不存在，`-static-libasan/-static-libubsan` 同样缺 `.a`），故 ASan/UBSan 用 clang 21.1.8
以相同编译标志重跑；覆盖率与其余命令仍按契约用 gcc。生产链接（PKCS11_INC / PKCS11_LIB）本机不可测，
已列入 `docs/design/pkcs11-adapter.md` 第 5 节环境验证项。

## 逐条对照 9 条验收项
1. 生产路径 Makefile 支持 `PKCS11_INC` / `PKCS11_LIB`，源码包含厂商头（默认 `pkcs11.h`，可由 `KMS_PKCS11_VENDOR_HEADER` 覆盖）；stub `make build KMS_TEST_STUB=1` 退出码 0。生产链接本机不可测，按契约列入环境验证项。
2. 方言宏 `KMS_PKCS11_VENDOR_A` / `KMS_PKCS11_VENDOR_B` 在 `src/pkcs11_adapter.h` 定义、`.c` 落地实际差异（会话标志、`CKR_CRYPTOKI_ALREADY_INITIALIZED` 容忍），两种宏均编译运行通过，文档列明宏名与用途。
3. 会话池覆盖 `C_Initialize` / `C_Login` / 获取 / 归还 / 超时 / `C_Finalize`；stub 可控注入成功/失败/延时，`tests/unit/test_session_pool.c` 逐路径真实断言。
4. 耗尽返回 `KMS_ERR_POOL_EXHAUSTED`；单测（容量 1，工作线程持有会话）与集成测试均断言该错误码，ASan/UBSan 无报错、退出码 0。
5. 每个 PKCS#11 调用逐条检查 CK_RV；stub 记录调用序列，单测注入 `C_Login` / `C_OpenSession` 失败，断言 `C_CloseSession` / `C_Finalize` 清理序列且无句柄泄漏。
6. PIN 仅经 `getenv` 读取（`kms_pkcs11_read_pin_env`），生产源码无 PIN 字面量；单测注入伪环境变量验证读取，并用 `kms_pkcs11_zeroize` 断言用后缓冲区全零，池内 PIN 副本在 finalize 时清零释放。
7. C 单测真实断言（失败即非零退出）；clang-tidy error 0；ASan/UBSan 报错 0；覆盖率见上表（≥80%）。
8. 集成测试 4 线程并发「获取→归还」（各 100 次），断言句柄互不相同且无重复分配，耗尽返回可控错误码，清理后 `C_CloseSession` 计数正确、未关闭句柄 0。
9. 会话为 thread-local（TLS 句柄，同线程复用），mutex 仅护元数据，PKCS#11 调用全在锁外；`src/session_pool.h` 头部写明线程语义，并发断言佐证无重复分配与无竞争。

## 待办 / 遗留问题
- 交独立 evaluator 验收 K2-01~02；PASS 后由主 Agent 按 AGENTS.md 第 6 节把两项移入 done 并同步证据。
- 生产厂商库链接与真实 HSM 行为验证（本 sprint 按契约本机不测）。
- clang-tidy 3 条 `memcpy` 提示为 warning 非 error；若后续要求零 warning，可改用目标厂商的 C11 Annex K 安全函数。
