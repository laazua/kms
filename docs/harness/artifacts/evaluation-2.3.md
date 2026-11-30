# 验收记录：Sprint 2.3

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：K2-09 结论：PASS
关联功能点：K2-10 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 子 CA 密钥轮转基本流程（生成新→旧停用→新生效） | PASS | `make unit KMS_TEST_STUB=1` 退出码 0；`tests/unit/test_key_rotation.c:68-112` 断言新旧句柄不同、结果 `old_disabled=1/new_active=1`、stub 对象禁用状态（:82-83）、`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`（:84），`:86-91` 直接 `C_GetAttributeValue` 读回 `CKA_SENSITIVE=true/CKA_EXTRACTABLE=false`；`:93-104` 用 `kms_stub_call_log` 断言顺序 `C_GenerateKeyPair→C_SetAttributeValue→C_Sign`，`kms_stub_setattr_log` 断言 `h=<旧句柄>,t=6,v=1`（CKA_DISABLED 作用于旧句柄）；实现 `src/key_rotation.c:72-124`。真机轮转按契约列为环境验证项（`docs/design/key-rotation.md:71-80`），本机不作 PASS 条件 |
| 2 旧密钥停用后签名拒绝率 = 100% | PASS | `tests/unit/test_key_rotation.c:114-141`：`:122-127` 绑定旧句柄后连续 100 次 `kms_crypto_sign` 全部非 OK，`kms_stub_sign_reject_count()==100`，`C_Sign` 调用计数 101（1 次新密钥验证 + 100 次拒绝），`:130-132` 序列含 `C_Sign(rejected)`；`:134-136` 新句柄签名仍成功。stub 拒绝逻辑 `tests/stub/pkcs11.c:843-853`（禁用/失效句柄返回 CKR_KEY_HANDLE_INVALID）；量化阈值 100% 达成 |
| 3 PIN 三来源 + 无字面量 + 用后零化 | PASS | `tests/unit/test_pin_provider.c:78-97` 用 `setenv` 注入伪 PIN、`:99-122` 用 `mkstemp` 受控文件注入、`:124-140` 用代理回调 `agent_ok` 注入，三路径均断言字节/长度与 `pin.locked==1`；`:68-76` 释放后 volatile 逐字节为 0，三来源均调用 `kms_pin_release`（:93,118,137）；`:142-226` 覆盖禁用来源、缺失、超长、IO 错误、代理失败、mlock 失败注入均返回可控负错误码不崩溃。实现 `src/pin_provider.c:17-35`（长度先校验 + `kms_mem_lock`）、`:37-126`（三来源）、`:149-159`（`kms_mem_unlock_zero`）。源码辅助检查 `grep -rnEi 'pin[[:space:]]*=[[:space:]]*"|"1234"|"0000"|"123456"|"password"' src/*.c src/*.h` 无命中；伪 PIN 字面量仅存在于 tests 注入代码 |
| 4 CK_RV 全检查 + 错误路径 C_CloseSession/C_DestroyObject/C_Finalize 清理 | PASS | 注入矩阵 `tests/unit/test_key_rotation.c:195-241` 对 `C_GenerateKeyPair`/`C_GetAttributeValue`（`:206` 按第 8 次调用点注入，对应新密钥属性读回）/`C_SetAttributeValue`/`C_Sign` 逐个注入 `CKR_GENERAL_ERROR`，断言统一错误码、旧密钥未被停用、`live_object_count==2`（新对象已清理）、`open_handle_count==0`（:216-218），`:223-236` 断言 `C_DestroyObject` 清理后旧密钥仍可签名；`C_DestroyObject` 失败单独见 `:243-266` 断言 `KMS_ROTATE_ERR_ROLLBACK` 与二次清理归零。集成 `tests/integration/test_rotation.c:134-138,151-152` 断言 `C_CloseSession`/`C_Finalize` 由会话池执行、无未关闭会话。evaluator 逐调用点核对：`src/key_rotation.c:39`（CK_RV:40）；`src/key_manager.c:58,82,89,95,107,123,171,189,225,232,238,280,305,309` 与 `src/crypto_ops.c:21,44` 均赋值 rv 并逐条判断；5 处 `(void)C_`（key_manager.c:40,44,92,235,330）均在清理/导出拒绝路径且不依赖返回值，业务调用点检查覆盖率 100% |
| 5 轮转原子性 / 失败回退（旧密钥仍可用、状态一致） | PASS | `tests/unit/test_key_rotation.c:143-166`（注入点 A：生成后停用前，`C_SetAttributeValue` 失败）断言旧密钥禁用状态为 0、`live_object_count==2`、回退后旧句柄签名成功；`:168-193`（注入点 B：停用后新句柄签名失败）断言旧密钥被重新启用（`:181-185` setattr 日志 `h=<旧句柄>,t=6,v=0`）、新对象销毁、无半停用中间态；实现回退 `src/key_rotation.c:34-57`（先恢复旧密钥再销毁新对象）、`:97-116`（两个注入点）。回退一致率 100%（两个注入点均 C 断言） |
| 6 安全审计清单（6 类，含验证方式与结论） | PASS | `docs/design/key-rotation.md:60-69`「安全审计清单」逐条列出私钥不出 HSM、CKA 属性、CK_RV 与错误路径清理、零化、PIN 不硬编码、审计脱敏 6 类，每类含验证方式与结论，并一一对应验收项 1/2/3/4/5；`:48-58` 另列 stub/生产差异、`:71-80` 列真实 HSM 环境验证项。文档存在且条目齐全 |
| 7 C 真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80% | PASS | `make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0，测试断言失败即 `exit(1)`（`tests/unit/test_key_rotation.c:23-31`、`test_pin_provider.c:20-28`）；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` 退出码 0、`error:` 0 行、`warning:` 19 行（全为 clang-analyzer C11 Annex K 对已做边界检查的 memset/memcpy/snprintf 提示，非 error）；ASan/UBSan：gcc 14.3.1 实跑 `gcc -fsanitize=address` 报 `/usr/bin/ld: 找不到 /usr/lib64/libasan.so.8.0.0`，按契约改用 clang 21.1.8 同标志 `-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub -I src` 编译运行 10 个测试二进制，编译/运行均 0，`ERROR: AddressSanitizer`/`runtime error:`/`SUMMARY:` 计数 0；覆盖率：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -I src` 预编译 src .o + 链接运行 10 个测试 + gcov：`key_rotation.c` 85.71%（63 行）、`pin_provider.c` 92.86%（84 行），合计 89.80%（147 行），均 ≥ 80% |
| 8 集成测试覆盖轮转全流程 + PIN 配置切换跨模块协作 | PASS | `tests/integration/test_rotation.c:75-156`：会话池 acquire（:82）→ ENV PIN 获取并登录（:85-89）→ 生成旧密钥（:91-95）→ 轮转（:97-100）→ 新/旧句柄签名断言（:101-104）→ 切换 FILE PIN 重新登录（:106-116，`:116` 断言 `C_Login` 共 3 次）→ 二次轮转与签名断言（:118-126）→ 对象清理（:128-132，`live_object_count==0`）→ 会话归还/关闭/finalize（:134-138，`open_handle_count==0`、`C_Finalize==1`）→ 调用序列顺序断言（:142-152）；`make integration KMS_TEST_STUB=1` 退出码 0 |
| 安全硬指标：私钥不出 HSM / CKA 属性 | PASS | 见项 1/2：`KMS_KEY_META_PRIVATE_FIELD_COUNT=0`（`src/key_manager.h:48`），`KmsRotationResult` 仅含句柄/标签/状态（`src/key_rotation.h:21-30`）；生成模板写死 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`（`src/key_manager.c:157-168`）并读回校验（:185-203）；`kms_key_export_private_attempt`（key_manager.h:69）恒拒绝并零化，无私钥材料入参/出参。真机生成与属性读回列为环境验证项，本机不作 PASS 条件 |
| 安全硬指标：CK_RV 与错误清理 | PASS | 见项 4/5：轮转涉及的全部业务调用点逐条检查，错误注入断言统一错误码、清理调用序列、`live_object_count` 与 `open_handle_count` 归零；mTLS 按契约不适用（远程 mTLS 服务属阶段 4，`spec-2.md:12-13`） |
| 安全硬指标：内存锁定与零化 | PASS | 见项 3/7：`kms_mem_lock` + `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）锁定/零化 PIN；三种来源用后 volatile 逐字节为 0（检查通过率 100%）；轮转临时签名与结果缓冲零化（`src/key_rotation.c:111,133`）；ASan/UBSan 越界/UAF/长度错误报错 0 |
| 安全硬指标：PIN 不硬编码 | PASS | 见项 3：`src/` 源码 grep 无 PIN 字面量；环境变量经 `getenv`（`src/pin_provider.c:43`）、受控文件由配置路径 `fopen` 读取（:57）、外部代理由注入回调提供（:112）；伪 PIN 仅由 `tests/unit/test_pin_provider.c` 与 `tests/integration/test_rotation.c` 注入（如 `:82,105,130`） |
| 安全硬指标：审计脱敏 | PASS | `docs/design/key-rotation.md:69` 清单定义「只记录句柄、标签（可脱敏）、算法、轮转结果与结果码，不记录 PIN、私钥、`CKA_VALUE`/`CKA_PRIVATE_EXPONENT`」；按契约实体日志输出属阶段 5（T5-06 / R4-05），本 sprint 只落清单与验证方式 |
| 性能基线 N=1000 轮转 + 签名 | PASS | `tests/unit/test_key_rotation.c:286-314` 用 `clock_gettime(CLOCK_MONOTONIC)` 计时 N=1000「生成→停用旧→新签名」；`make unit KMS_TEST_STUB=1` 实测输出「N=1000 生成→停用旧→新签名平均 0.008710 ms/次（stub mock，基线 < 1 ms）」，< 1 ms 阈值；`:311` C 断言 `avg_ms < 1.0`；真机基线替换列为环境验证项 |
| 构建与测试命令全绿 | PASS | 实跑 2026-11-30：`make build KMS_TEST_STUB=1`=0、`make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0、`make test KMS_TEST_STUB=1`=0、`make check`=0；Makefile:8-10 将 `KMS_TEST_STUB=1` 映射为 `-DKMS_TEST_STUB -I tests/stub`，与裸 `-DKMS_TEST_STUB` 等价 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：无
- 轮次：1/3
- Git 提交：commit <提交后回填短hash> / feat(K2-09,K2-10): S2.3 轮转与 PIN 配置逐项验收 PASS
- 说明：8 条验收项全部 PASS；安全硬指标（私钥不出 HSM、CKA 属性、CK_RV 全检查与错误清理、内存锁定与零化、PIN 不硬编码、审计脱敏）全部满足；clang-tidy error 0、ASan/UBSan 报错 0、覆盖率 89.80% ≥ 80%、性能 0.008710 ms/次 < 1 ms。真机厂商库链接、真机轮转/属性读回/PIN 注入与真机逐调用点 CK_RV 核对按契约列为环境验证项，本机不作 PASS/FAIL 条件。
