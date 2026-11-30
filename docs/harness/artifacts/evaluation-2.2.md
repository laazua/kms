# 验收记录：Sprint 2.2

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：K2-03 结论：PASS
关联功能点：K2-04 结论：PASS
关联功能点：K2-05 结论：PASS
关联功能点：K2-06 结论：PASS
关联功能点：K2-07 结论：PASS
关联功能点：K2-08 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 HSM 内生成 RSA/ECDSA + CKA 属性读回 | PASS | `make unit KMS_TEST_STUB=1` 退出码 0；tests/unit/test_key_manager.c:43-57 断言 RSA 生成返回有效句柄、公钥字节 0x5a×48、live_object_count=2、KMS_KEY_META_PRIVATE_FIELD_COUNT=0，:66-78 ECDSA 生成/销毁；src/key_manager.c:158-159 模板写死 sensitive=CK_TRUE/extractable=CK_FALSE，:171-174 调 C_GenerateKeyPair，:185-201 C_GetAttributeValue 读回并与模板逐项断言，不符返回 KMS_KEY_ERR_ATTR；test_key_manager.c:55-57 断言调用序列含 C_GenerateKeyPair/C_GetAttributeValue 且 ≥3 次；:95-107 属性不匹配注入→ERR_ATTR 且 C_DestroyObject=2、live_object_count=0。真机属性读回按契约列为环境验证项（docs/design/key-management.md:56-63），本机不作 PASS 条件 |
| 2 检索/禁用/销毁仅暴露元数据 | PASS | src/key_manager.h:35-45 KmsKeyMeta 仅含句柄/标签/算法/密钥类型/公钥字节，:48 `KMS_KEY_META_PRIVATE_FIELD_COUNT 0`；src/key_manager.c:215-254 按标签检索、:256-270 按句柄检索、:272-286 经 C_SetAttributeValue 置 CKA_DISABLED=CK_TRUE 禁用、:288-316 销毁私钥与关联公钥；tests/unit/test_key_manager.c:123-154 断言 FindObjectsInit/FindObjects/FindObjectsFinal 各 4 次且按标签/句柄得到同一句柄，:157-181 断言禁用后按标签 NOT_FOUND、按句柄 disabled=1、销毁后句柄失效且 live_object_count=0 |
| 3 签名/解密统一经 C_Sign/C_Decrypt | PASS | src/crypto_ops.h:27-32 接口仅收密钥句柄与数据/输出缓冲，无私钥入参/出参；src/crypto_ops.c:21 C_Sign、:44 C_Decrypt，逐条查 CK_RV（:22-31/:45-54）；tests/unit/test_crypto_ops.c:40-74 注入预置签名/明文并断言输出一致、C_Sign/C_Decrypt 各 1 次，:76-96 注入 CKR_GENERAL_ERROR 返回统一错误码且不写输出缓冲，:98-117 覆盖缓冲不足与空参数 |
| 4 私钥不可导出（属性校验 + 导出拒绝） | PASS | src/key_manager.c:318-334 `kms_key_export_private_attempt` 先零化出参、探测 CKA_VALUE/CKA_PRIVATE_EXPONENT 后无条件零化并返回 KMS_KEY_ERR_EXPORT_DENIED，永不返回私钥字节；tests/stub/pkcs11.c:237-238,573-585 对私钥 CKA_VALUE/CKA_PRIVATE_EXPONENT 返回 CKR_ATTRIBUTE_SENSITIVE；tests/integration/test_nonexportable.c:44-59,73-79 对 RSA/ECDSA 共 4 次导出尝试断言 100% 被拒、应用缓冲逐字节全零（volatile 读），并验证 CKR_ATTRIBUTE_TYPE_INVALID 分支；`make integration KMS_TEST_STUB=1` 退出码 0 |
| 5 内存锁定与零化 | PASS | src/mem_guard.c:26-41 mlock 锁定（失败返回 KMS_MEM_ERR_LOCK）、:43-55 先零化再 munlock、:57-77 长度先校验后拷贝（src_len>dst_cap 返回 KMS_MEM_ERR_RANGE）；零化复用 kms_pkcs11_zeroize（src/mem_guard.c:21-24）；tests/unit/test_mem_guard.c:38-105 断言锁定成功、失败注入、volatile 逐字节全零、越界/UAF 被安全拒绝；clang 21.1.8 同标志 ASan/UBSan 8 个二进制 run_exit=0、报错 0（见项 8） |
| 6 CK_RV 全检查 + 错误路径清理 | PASS | 逐调用点核对：src/key_manager.c 业务调用点 :58,:82,:89,:95,:107,:123,:171,:189,:225,:232,:238,:280,:305,:309 均赋 rv 并逐条判断；src/crypto_ops.c:21,:44 全检查；src/pkcs11_adapter.c:28,:45,:56,:71,:81 全检查（S2.1 已验收）。另 5 处 (void) 忽略（key_manager.c:40/44 清理用 C_DestroyObject、:92/235 清理用 C_FindObjectsFinal、:330 导出拒绝探测 C_GetAttributeValue）均在清理/拒绝路径且不依赖返回值，不构成未检业务分支。tests/unit/test_key_manager.c:81-121,184-203 逐项注入失败 CK_RV 断言统一错误码与 C_DestroyObject/C_FindObjectsFinal 调用，live_object_count=0；tests/integration/test_key_lifecycle.c:80-100 断言 live_object_count=0、open_handle_count=0 且 C_CloseSession/C_Finalize 在调用序列中 |
| 7 安全审计清单（6 类） | PASS | docs/design/key-management.md:45-54 设「安全审计清单」小节，逐条列出私钥不出 HSM、CKA 属性、CK_RV、零化、PIN 不硬编码、审计脱敏 6 类，每类含验证方式与结论，并一一对应验收项 1/3/4/5/6；:56-63 另列真实 HSM 环境验证项 |
| 8 C 真实断言 + clang-tidy + ASan/UBSan + 覆盖率 | PASS | `make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` / `make test KMS_TEST_STUB=1` / `make check` 退出码均 0，断言失败即 exit(1)（test_key_manager.c:19-27 等）；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` 退出码 0、error 0、warning 11（全为 clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling 对已做边界检查的 memset/memcpy 的 C11 Annex K 提示，非 error）；ASan/UBSan：本机 gcc 14.3.1 缺 libasan/libubsan 运行库，按契约用 clang 21.1.8 同标志 `-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub -I src` 编译运行 8 个测试二进制，compile_exit=0、run_exit=0、ERROR/runtime error/SUMMARY 计数 0；覆盖率：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -I src` 预编译 .o 链接运行 8 个测试 + gcov：key_manager.c 87.76%（196 行）、crypto_ops.c 95.83%（24 行）、mem_guard.c 84.38%（32 行）、pkcs11_adapter.c 86.96%（46 行）、session_pool.c 87.58%（153 行），合计 87.80%（451 行），均 ≥ 80% |
| 9 生命周期集成测试跨模块协作 | PASS | tests/integration/test_key_lifecycle.c:39-103：会话池 acquire → kms_key_generate → find_by_label → crypto_sign/decrypt → disable → destroy → release/cleanup_thread/finalize，每步真实断言；:89-100 用 expect_after 逐项验证 C_GenerateKeyPair→C_FindObjectsInit/Final→C_Sign→C_Decrypt→C_SetAttributeValue→C_DestroyObject→C_CloseSession→C_Finalize 顺序；:80,:84 断言 live_object_count=0、open_handle_count=0；`make integration KMS_TEST_STUB=1` 退出码 0 |
| 安全硬指标：私钥不出 HSM / CKA 属性 | PASS | 见项 1/4：`grep -rnEi 'export_private' src/*.h` 仅命中 kms_key_export_private_attempt（key_manager.h:69，恒拒绝并零化，非导出接口），无私钥材料入参/出参；KMS_KEY_META_PRIVATE_FIELD_COUNT=0（key_manager.h:48）；真机生成与属性读回列为环境验证项（docs/design/key-management.md:56-63），本机不作 PASS 条件 |
| 安全硬指标：CK_RV 与错误清理 | PASS | 见项 6：业务调用点逐条检查；错误注入断言统一错误码、清理调用序列与 live_object_count=0 / open_handle_count=0；mTLS 按契约不适用（阶段 4） |
| 安全硬指标：内存锁定与零化 | PASS | 见项 5/8：mlock + volatile 逐字节零化，零化检查通过率 100%（test_mem_guard.c:46,72），ASan/UBSan 报错 0 |
| 安全硬指标：PIN 不硬编码 | PASS | `grep -rnEi 'pin[[:space:]]*=[[:space:]]*"' src/*.c src/*.h` 无命中（另查 "1234"/"0000"/"123456" 亦无命中）；仅 src/pkcs11_adapter.c:91 经 getenv 读取；test_key_lifecycle.c:42,87 用环境变量 KMS_TEST_PIN 注入伪 PIN 并在结束时 unsetenv；本 sprint 未新增 PIN 读取实现 |
| 安全硬指标：审计脱敏 | PASS | docs/design/key-management.md:54 清单定义「只记录句柄、标签（可脱敏）、算法与结果码，不记录 PIN、私钥、CKA_VALUE / CKA_PRIVATE_EXPONENT」；按契约实体日志输出属阶段 5（T5-06 / R4-05），本 sprint 只落清单 |
| 性能基线 N=10000 签名+解密 | PASS | tests/unit/test_crypto_ops.c:119-143 用 clock_gettime(CLOCK_MONOTONIC) 计时 N=10000 的 C_Sign+C_Decrypt 并断言 <1 ms；`make unit KMS_TEST_STUB=1` 实测输出「性能：10000 次 C_Sign+C_Decrypt 平均 0.000144 ms/次（stub mock，基线 < 1 ms）」，< 1 ms 阈值；真机基线替换列为环境验证项 |
| 构建与测试命令全绿 | PASS | `make build KMS_TEST_STUB=1`=0、`make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0、`make test KMS_TEST_STUB=1`=0、`make check`=0（实跑 2026-11-30）；Makefile:8-10 KMS_TEST_STUB=1 映射到 -DKMS_TEST_STUB -I tests/stub，与裸 -DKMS_TEST_STUB 等价 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：无
- 轮次：1/3
- 说明：9 条验收项全部 PASS；安全硬指标（私钥不出 HSM、CKA 属性、CK_RV 全检查、内存锁定与零化、PIN 不硬编码、审计脱敏）全部满足；clang-tidy error 0、ASan/UBSan 报错 0、覆盖率 87.80% ≥ 80%、性能 0.000144 ms/次 < 1 ms。真机厂商库链接与密钥行为按契约列为环境验证项，本机不作 PASS 条件。
