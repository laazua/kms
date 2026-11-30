# 交接记录 2026-11-30（S2.3）

角色：generator ／ 会话ID：ses_generator_2_3 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：2；sprint：S2.3（轮转与 PIN，K2-09~10）
- 状态：K2-09~10 已按 AGENTS.md 第 6 节从 todo 移入 doing（证据列 `—`，当前动作已注明），留待独立 evaluator 验收；未写 evaluation*.md、未改 sessions.log、未自批 done、未执行任何 git commit。
- 先行动作：`make check` 在状态变更后与交付后均实跑，退出码 0（harness/角色/功能点/证据/轮次全过，41 个功能点一致）。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先按冻结契约扩展 `tests/stub/pkcs11.{h,c}`（按调用点 CK_RV 注入、对象禁用状态查询、SignInit 绑定模拟、`C_SetAttributeValue` 参数记录、签名拒绝计数），再写
   `tests/unit/test_key_rotation.c`、`tests/unit/test_pin_provider.c`、`tests/integration/test_rotation.c`（全部真实 C 断言，失败 `exit(1)`），并更新 `tests/run.sh` 纳入两个新模块。
   - 首轮 `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`cc1: 致命错误：/opt/codes/kms/src/key_rotation.c：没有那个文件或目录` / `.../src/pin_provider.c：没有那个文件或目录`。
   - 写入接口头与空实现后再跑 `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`test_key_rotation.c:(.text+...): undefined reference to 'kms_key_rotate'` / `collect2: 错误：ld 返回 1`。
   - `make integration KMS_TEST_STUB=1` → **退出码 2**，真实输出：`undefined reference to 'kms_pin_acquire'` / `'kms_pin_release'` / `'kms_key_rotate'`。
2. **绿（最小实现）**：新增 `src/key_rotation.{h,c}`（检索→生成→停用→新句柄签名验证→提交，注入点 A/B 失败回退）与
   `src/pin_provider.{h,c}`（ENV/FILE/AGENT 三来源，mlock + 零化 + 可控错误）。
   - `make unit KMS_TEST_STUB=1` → **退出码 0**（新单测轮转 8 项 / PIN 4 项全过，S2.1/S2.2 既有单测全过）；性能输出：`N=1000 生成→停用旧→新签名平均 0.007757 ms/次（stub mock，基线 < 1 ms）`。
   - `make integration KMS_TEST_STUB=1` → **退出码 0**（轮转全流程 + PIN 来源切换跨模块协作 + S2.1/S2.2 既有集成测试全过）。
   - 覆盖率首轮 `pin_provider.c` 79.76%（差 1 行）→ 追加空/超长/不可读文件、代理回调配置错误与 mlock 失败注入等错误路径单测（红→绿小循环）→ 92.86%。
3. **重构**：`clang-format -i` 规范化新增 C/H 与 stub，`clang-format --dry-run --Werror` 退出码 0；抽取 `rotation_map_key_error` / `rotation_enable_old` / `rotation_rollback` 与 `pin_copy_locked` / `pin_acquire_env` / `pin_acquire_file` / `pin_acquire_agent` 统一错误映射、回退与来源处理；修正文件 PIN 读取在 EOF 态调用 `fgetc` 的静态分析告警；重跑全部自检通过（见下表）。

## 产物清单
- 新增：`src/key_rotation.h`、`src/key_rotation.c`、`src/pin_provider.h`、`src/pin_provider.c`
- 修改：`tests/stub/pkcs11.h`、`tests/stub/pkcs11.c`（新增 5 个仅测试用注入/查询接口、SignInit 绑定模拟与属性参数记录；头继续标注「仅测试用、非生产适配」）
- 新增：`tests/unit/test_key_rotation.c`、`tests/unit/test_pin_provider.c`、`tests/integration/test_rotation.c`
- 新增：`docs/design/key-rotation.md`（轮转状态机、PIN 三来源、stub 与生产差异、6 类安全审计清单、真实 HSM 环境验证项与性能基线）
- 新增：`docs/harness/artifacts/handoff-2.3.md`（本文档）
- 修改：`tests/run.sh`（C 测试编译列表纳入两个新模块；`KMS_TEST_STUB=1` 映射与 harness 三分支未变）
- 修改：`docs/harness/artifacts/tasks.md`、`registry.md`、`progress.md`（K2-09~10 移入 doing、注明当前动作，统计 todo 22 / doing 8 / done 11）
- 未改：`Makefile`（`wildcard src/*.c` 已自动纳入新模块，无需第二套变量）、`sessions.log`、任何 `evaluation*.md`

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**；新增 `build/key_rotation.o`、`build/pin_provider.o` |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**；轮转 8 项 + PIN 4 项 + S2.1/S2.2 既有单测全过 |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**；`test_rotation` + S2.1/S2.2 既有集成测试全过 |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0** 行；`warning:` 19 行（沿用 S2.2 的 clang-analyzer 对已做边界检查的 memset/memcpy/snprintf 的 C11 Annex K 提示，非 error） |
| ASan/UBSan（clang 21.1.8，`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub -I src`，编译运行 10 个测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer` / `runtime error:` / `SUMMARY:` **0** 行 |
| 覆盖率（`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -I src`，预编译 src .o 后链接运行全部 10 个测试，`gcov`） | `src/key_rotation.c` **85.71%**（63 行）、`src/pin_provider.c` **92.86%**（84 行）、合计 **89.80%**（147 行），均 ≥ 80% |
| 性能（N=1000 生成→停用旧→新签名，`clock_gettime(CLOCK_MONOTONIC)`） | 平均 **0.007757 ms/次**（stub mock），< 1 ms 阈值；非真实 HSM 性能 |
| `clang-format --dry-run --Werror`（新增 C/H + stub） | 退出码 **0** |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（同 S2.1/S2.2 记录），ASan/UBSan 改用 clang 21.1.8 以相同标志重跑；
覆盖率与其余命令仍按契约用 gcc。生产厂商库链接、真机轮转/属性读回/PIN 注入与逐调用点 CK_RV 核对列入
`docs/design/key-rotation.md` 第 6 节环境验证项，本机不作为 PASS 条件。

## 逐条对照 8 条验收项
1. 轮转基本流程：`test_rotate_basic` 断言新/旧句柄不同、结果状态 `old_disabled=1/new_active=1`、调用序列 `C_GenerateKeyPair → C_SetAttributeValue → C_Sign`，`kms_stub_setattr_log` 断言 `CKA_DISABLED=true` 作用于旧句柄，新句柄 `C_GetAttributeValue` 读回 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`，`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`；真机轮转列为环境验证项。
2. 旧密钥签名拒绝 100%：`test_old_key_sign_rejected` 对停用后的旧句柄连续 100 次 `kms_crypto_sign` 断言全部非 OK，stub 拒绝计数 100、序列含 `C_Sign(rejected)`，新句柄签名成功。
3. PIN 三来源 + 无字面量 + 零化：`test_pin_provider.c` 分别用 `setenv`、受控临时文件、代理回调注入伪 PIN，断言字节/长度与 `locked` 标记，禁用来源/缺失/过长/IO/代理失败返回可控错误；三种来源 `kms_pin_release` 后 volatile 逐字节为 0；`src/` 无 PIN 字面量（伪 PIN 仅由测试注入）。
4. CK_RV 全检查 + 清理：`test_ckrv_injection_matrix` 对 4 个调用点逐个注入失败（属性读回按第 8 次调用点注入）断言统一错误码、`C_DestroyObject` 清理、未关闭会话计数 0；`C_DestroyObject` 失败单独断言 `KMS_ROTATE_ERR_ROLLBACK` 与二次清理；轮转模块不拥有会话，`C_CloseSession`/`C_Finalize` 由集成测试的会话池执行并断言序列。
5. 原子性回退：`test_rollback_before_disable`（生成后停用前）与 `test_rollback_after_disable`（停用后签名验证失败）分别断言旧密钥仍可签名、旧状态恢复、新对象销毁、无半停用中间态与残留对象，回退一致性 100%。
6. 安全审计清单：`docs/design/key-rotation.md` 第 5 节列 6 类条目、验证方式与结论，与验收项 1/2/3/4/5 一一对应。
7. C 真实断言 + clang-tidy + ASan/UBSan + 覆盖率：make unit/integration 退出码 0；clang-tidy error 0；ASan/UBSan 报错 0；两模块覆盖率 85.71% / 92.86%（≥80%）。
8. 集成测试：`test_rotation.c` 经会话池 → ENV PIN 登录 → 轮转 → 新/旧句柄签名断言 → 切换 FILE PIN 重新登录 → 再轮转 → 签名断言 → 清理；断言每步返回值、调用序列顺序、对象/会话句柄无泄漏，退出码 0。

## 待办 / 遗留问题
- 交独立 evaluator（由主 Agent 启动）验收 K2-09~10；PASS 后由 evaluator 按 AGENTS.md 第 6 节第 11 条在同一轮完成 `git add` + `git commit`（提交信息含功能点 ID 与 PASS 结论），generator 本轮未提交。
- 真机轮转、`C_SetAttributeValue(CKA_DISABLED)` 方言差异、真机 PIN 注入与性能基线列入环境验证项，本机不测。
- clang-tidy 19 条 warning 均为 C11 Annex K 提示（其中 S2.2 既有 11 条 + 本轮 8 条），非 error；若后续要求零 warning，需按目标厂商工具链启用安全函数。
- 审计日志实体输出属阶段 5（T5-06 / R4-05），本 sprint 只落清单与验证方式。
