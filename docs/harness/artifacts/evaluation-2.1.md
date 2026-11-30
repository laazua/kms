# 验收记录：Sprint 2.1

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：K2-01 结论：PASS
关联功能点：K2-02 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 生产路径变量 + stub 编译 | PASS | `make clean && make build KMS_TEST_STUB=1` 退出码 0（实编 2 个 .o：pkcs11_adapter.c / session_pool.c）；Makefile:11-17 定义 PKCS11_INC→-I、PKCS11_LIB→链接参数，:8-10 映射 KMS_TEST_STUB=1→-DKMS_TEST_STUB -I tests/stub；src/pkcs11_adapter.h:11-20 生产包厂商头（可由 KMS_PKCS11_VENDOR_HEADER 覆盖）/测试包 stub 二选一；docs/design/pkcs11-adapter.md:49-55 列真实库链接为环境验证项，按契约本机不作为 PASS 条件 |
| 2 方言条件编译差异 | PASS | src/pkcs11_adapter.h:23-36 `#if defined(KMS_PKCS11_VENDOR_A/B/默认)` 三分支会话标志与 CKR_CRYPTOKI_ALREADY_INITIALIZED 容忍不同；src/pkcs11_adapter.c:29-39 落地差异；clang 以 `-DKMS_PKCS11_VENDOR_A` / `-DKMS_PKCS11_VENDOR_B` 分别编译并运行单测，compile_exit=0、run_exit=0，输出分别为「方言宏：KMS_PKCS11_VENDOR_A」「方言宏：KMS_PKCS11_VENDOR_B」；docs/design/pkcs11-adapter.md:19-28 列宏名与用途 |
| 3 初始化/登录/获取/归还/超时/Finalize 全流程 | PASS | `make unit KMS_TEST_STUB=1` 退出码 0；tests/unit/test_session_pool.c:38-101 以真实断言覆盖 kms_pool_init / acquire / release / 超时 / finalize，:152-159 覆盖缺 PIN 初始化失败；tests/stub/pkcs11.c:73-89 提供 kms_stub_inject（成功/失败 CK_RV）与 kms_stub_set_open_delay_ms（超时注入） |
| 4 耗尽返回可控错误码且不崩溃 | PASS | src/session_pool.h:23 定义 KMS_ERR_POOL_EXHAUSTED=-2；tests/unit/test_session_pool.c:133-150（容量 1 + 持有线程）、tests/integration/test_session_pool.c:106-130 均断言该错误码且句柄无效；clang ASan/UBSan 下 u_pool / i_pool run_exit=0、sanitizer_errors=0 |
| 5 CK_RV 逐条检查 + 错误路径清理 | PASS | src/pkcs11_adapter.c 的全部 5 个 PKCS#11 调用点 :28/:45/:56/:71/:81 均赋 rv 并逐条判断 :30,35/:46/:57/:72/:82，检查率 5/5=100%；tests/unit/test_session_pool.c:61-73 注入 C_Login 失败→C_CloseSession=1、open_handle_count=0，:75-87 注入 C_OpenSession 失败→C_Login=0，:89-101 超时→C_CloseSession=1，:152-159 缺 PIN→C_Initialize=1 且 C_Finalize=1 |
| 6 PIN 来源与用后清零 | PASS | src/pkcs11_adapter.c:91 `getenv(env_name)`，:97 校验 len<buf_cap 后 :101 拷贝；`grep -nEi 'pin[[:space:]]*=[[:space:]]*"\|"1234"\|"0000"\|"123456"' src/*.c src/*.h` 无命中；src/session_pool.c:74,82,86,164,173,181,185,268 对栈缓冲/池内副本显式 kms_pkcs11_zeroize；tests/unit/test_pkcs11_adapter.c:102-118 用环境变量注入伪 PIN 并逐字节断言清零，make unit 退出码 0 |
| 7 C 单测 + 三项分析达阈值 | PASS | `make unit KMS_TEST_STUB=1` 退出码 0（适配层 8 项 + 会话池 7 项真实断言）；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` 退出码 0、error 数 0（warning 3 条均为 memcpy 的 C11 Annex K 提示，非 error）；clang 同标志 ASan/UBSan 三二进制 u_adapter/u_pool/i_pool compile_exit=0、run_exit=0、ERROR/runtime error/SUMMARY 计数 0；`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` + gcov：pkcs11_adapter.c 86.96%（46 行）、session_pool.c 87.58%（153 行）、合计 87.44%（199 行），均 ≥ 80% |
| 8 并发生命周期集成测试 | PASS | `make integration KMS_TEST_STUB=1` 退出码 0；tests/integration/test_session_pool.c:29,33-49,51-85 为 4 线程×100 次「获取→归还」，断言各线程句柄互不相同、C_OpenSession=4、C_Login=4、C_CloseSession=4、open_handle_count=0、C_Finalize=1；:106-130 覆盖耗尽与最终清理；ASan/UBSan i_pool run_exit=0、sanitizer_errors=0 |
| 9 会话粒度与互斥语义 | PASS | src/session_pool.h:4-13 注释明确「每线程一会话（TLS）」「mutex 仅护池元数据」「PKCS#11 调用在锁外」；src/session_pool.c:31-32 为 _Thread_local 句柄，:118-156 仅在锁内读写元数据，PKCS#11 调用 :64/:73/:81/:162/:172/:178/:180/:242/:265 均在解锁后执行；集成测试断言每线程句柄互异且 C_OpenSession=4（无重复分配），ASan/UBSan 0 报错 |
| 安全硬指标：私钥不出 HSM / 本 sprint 边界 | PASS | src/pkcs11_adapter.h/.c、src/session_pool.h/.c 无任何密钥导出/对象接口（grep -Ei 'export\|unwrap\|wrap\|derive\|CKA_EXTRACTABLE\|key' src/*.h 无命中）；docs/design/pkcs11-adapter.md:57-60 写明「私钥永不导出 HSM」铁律及 CKA 校验归 S2.2 的边界 |
| 安全硬指标：CK_RV 全检查与错误清理 | PASS | 见项 5：5/5 调用点检查；tests/unit/test_session_pool.c:152-159 缺 PIN 路径断言 C_Initialize=1 且 C_Finalize=1；:61-73/:89-101 断言 C_CloseSession=1 且 open_handle_count=0，无句柄泄漏 |
| 安全硬指标：PIN 不硬编码与零化 | PASS | 见项 6：仅 getenv 注入，源码无 PIN 字面量，栈缓冲与池内副本用后 zeroize；tests/unit/test_pkcs11_adapter.c:102-118 逐字节断言清零，make unit 退出码 0 |
| 安全硬指标：C 代码静态分析/ASan/UBSan/覆盖率 | PASS | clang-tidy error=0；ASan/UBSan 三二进制 run_exit=0 且报错 0（本机 gcc 14.3.1 缺 libasan.so.8/libubsan.so.1，按契约用 clang 21.1.8 同标志等价路径，工具已在证据中注明）；gcov 合计 87.44% ≥ 80% |
| 性能基线（N=10000 获取+归还） | PASS | tests/unit/test_session_pool.c:162-183 用 clock_gettime(CLOCK_MONOTONIC) 计时并断言 <1 ms；`make unit KMS_TEST_STUB=1` 实测输出「平均 0.000064 ms/次（stub mock，基线 < 1 ms）」 |
| generator 修正 harness 两处既有负例假通过 | PASS | tests/integration/harness_workflow.sh:24-30 改为取 sessions.log 最后一条 planner 会话构造角色重复；:55-62 改为把 registry 的 H0-05 置 todo（tasks.md 保持 done）构造状态冲突。`make integration KMS_TEST_STUB=1` 输出「PASS 角色会话重复被拒」「PASS 状态冲突被拒」，`make check` 退出码 0，三层测试全绿，结构自检未被破坏 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：无
- 轮次：1/3
