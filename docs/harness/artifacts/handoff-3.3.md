# 交接记录 2026-11-30（S3.3）

角色：generator ／ 会话ID：ses_generator_3_3 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：3；sprint：S3.3（CRL + OCSP 预留 + 证书链验证，C3-06~08）
- 状态：C3-06~08 已按 AGENTS.md 第 6 节从 todo 移入 doing（`registry.md` 证据列 `—`，`tasks.md` doing 行注明当前动作，`progress.md` 计数同步为 todo 14 / doing 3 / done 19），留待主 Agent 启动独立 evaluator 验收。
- 未写 `evaluation*.md`、未改 `sessions.log`、未自批 done、未执行任何 git commit；契约 `sprint-3.3.md` 未改。
- 领任务后先跑 `make check` 退出码 0，交付后重跑仍为 0。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先落四个测试文件 `tests/unit/test_crl_issuer.c`、`tests/unit/test_cert_chain.c`、`tests/unit/test_ocsp_sign_decl.c`、`tests/integration/test_crl_chain.c`（全部真实 C 断言，失败 `exit(1)`），此时 `src/crl_issuer.*` / `src/cert_chain.*` / `src/ocsp_sign.h` 尚不存在。
   - `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/unit/test_cert_chain.c:12:10: 致命错误：cert_chain.h：没有那个文件或目录` / `编译中断。` / `make: *** [Makefile:36：unit] 错误 1`。
   - `make integration KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/integration/test_crl_chain.c:12:10: 致命错误：cert_chain.h：没有那个文件或目录` / `编译中断。` / `make: *** [Makefile:39：integration] 错误 1`。
2. **绿（最小实现）**：新增 `src/crl_issuer.{h,c}`（X509_CRL/X509_REVOKED/X509V3_EXT 构造、吊销条目/CRL Number/时间字段、DER/PEM 导出、签名委托）、`src/cert_chain.{h,c}`（X509_STORE 唯一信任锚 + 三类负例）、`src/ocsp_sign.h`（仅接口签名定义）；扩展 `tests/stub/pkcs11.{h,c}` 的 C_Sign 输入长度日志/计数（不记原文与签名位串，`kms_stub_reset` 清零）；`tests/run.sh` 链接链加入两个新模块（保留 `KMS_TEST_STUB=1` 映射与 `-lcrypto`）。
   - 绿阶段小循环修正：① 签发的 issuer 仅 CN 而 CSR subject 含 C/O/OU/CN，DN 不匹配（错误 20 unable to get local issuer certificate）→ 测试视图收敛为仅 CN；② 终端 subject 与 issuer 同为 server.example.com 被判自签（错误 18 self-signed certificate）→ 子 CA/终端使用不同 CN 的视图；③ OpenSSL 3.5 无 `X509_CRL_INFO` 内层签名算法公开 setter → 用仅公钥 SPKI 占位触发算法标识写入（无私钥材料、返回忽略），真实签名仍唯一经 C_Sign。
   - 最终：`make unit` / `make integration` / `make test` / `make check` 退出码均 **0**。
3. **重构（发现并修复真实缺陷）**：ASan/UBSan 发现每次成功生成 CRL 泄漏 2 个 `ASN1_TIME`（`X509_gmtime_adj` 分配、成功路径未释放）→ valgrind 定位 `crl_issuer.c:193/194`，在 `set1_lastUpdate`/`set1_nextUpdate` 后立即释放并置 NULL，重跑全量 sanitizer 报错 0；覆盖率补「中间证书数组含 NULL 节点」负例使 `cert_chain.c` 由 73.68% 升到 81.58%；去掉 `sscanf` 格式告警改为 `strstr`+`strtoul`；`clang-format -i` 后 `--dry-run --Werror` 退出码 0。

## 产物清单
- 新增：`src/crl_issuer.h`、`src/crl_issuer.c`、`src/cert_chain.h`、`src/cert_chain.c`、`src/ocsp_sign.h`（仅头文件、无 `.c`、不入链接链）
- 修改：`tests/stub/pkcs11.h`、`tests/stub/pkcs11.c`（新增 `kms_stub_sign_input_count` / `kms_stub_sign_input_log`，保持「仅测试用、非生产适配」标注；不记录待签原文与签名位串）
- 新增：`tests/unit/test_crl_issuer.c`、`tests/unit/test_cert_chain.c`、`tests/unit/test_ocsp_sign_decl.c`、`tests/integration/test_crl_chain.c`
- 修改：`tests/run.sh`（unit/integration C 编译链增 `src/crl_issuer.c` / `src/cert_chain.c`，未引入第二套变量）
- 新增：`docs/design/crl-and-chain.md`（6 类安全审计清单 + 真机环境验证项）、`docs/harness/artifacts/handoff-3.3.md`（本文档）
- 修改：`docs/harness/artifacts/tasks.md`、`registry.md`、`progress.md`（C3-06~08 todo→doing，当前动作与计数同步）
- 未改：`Makefile`（`wildcard src/*.c` 自动纳入新模块）、`sessions.log`、任何 `evaluation*.md`、契约文件、阶段 0/1/2 与 S3.1/S3.2 产物；未执行 git commit。

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**（新增 `build/crl_issuer.o`、`build/cert_chain.o`） |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**（CRL 生成/验签/字段/导出/C_Sign 委托/CKA/禁用句柄/CK_RV/零化/性能、链验证正例与三类负例、OCSP 编译期声明全过） |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**（`test_crl_chain` 全流程 + 既有集成测试全过） |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-format --dry-run --Werror`（新增/修改 C/H + 测试 + stub） | 退出码 **0** |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0** 行；`warning:` 56 行（沿用 S2.x/S3.1/S3.2 的 C11 Annex K 提示，非 error） |
| ASan/UBSan（clang 21.1.8，`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -Itests/stub -Isrc`，逐条编译运行全部 unit + integration C 测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer` / `runtime error:` / `SUMMARY: AddressSanitizer` / `LeakSanitizer` **0** 行 |
| 覆盖率（`gcc 14.3.1 --coverage -O0 -g -DKMS_TEST_STUB -Itests/stub -Isrc` 编译被测源 + `-lcrypto` 链接运行全部 C 测试 + `gcov -o build/cov` 汇总） | `src/crl_issuer.c` **80.11%**（181 行）、`src/cert_chain.c` **81.58%**（38 行）、合计 **80.63%**（222 行），均 ≥ 80% |
| 性能（N=1000，`clock_gettime(CLOCK_MONOTONIC)`，stub 固定测试密钥） | CRL 生成+验签平均 **1.143859 ms/次**（真实输出：`性能：1000 次 CRL 生成+验签平均 1.143859 ms/次（stub mock，阈值 < 5 ms）`）；链验证平均 **0.263737 ms/次**（真实输出：`性能：1000 次链验证平均 0.263737 ms/次（纯 OpenSSL，阈值 < 2 ms）`） |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（沿用 S2.1/S2.2/S2.3/S3.1/S3.2 记录），ASan/UBSan 改用 clang 21.1.8 以相同标志重跑；覆盖率与其余命令仍按契约用 gcc。覆盖率脚本运行时 `test_session_pool` 出现一条 `libgcov profiling error: ... overwriting an existing profile data with a different checksum`（该既有测试的并发线程写 `.gcda` 所致，退出码仍 0），不影响本模块汇总行覆盖率。生产厂商库链接、真机 CRL 验签、真机 CKA/禁用句柄与性能基线、阶段 5 审计日志实体输出脱敏均列入 `docs/design/crl-and-chain.md` 第 4 节环境验证项，本机不作为 PASS/FAIL 条件。

## 逐条对照 11 条验收项
1. CRL 生成与验签（C3-06）：`test_issue_verify_fields_and_export` 断言 `kms_crl_issue` 返回 `KMS_CRL_OK`、`X509_CRL_verify(crl, kms_stub_get_test_pubkey())==1`；DER（`d2i_X509_CRL`）与 PEM（`PEM_read_bio_X509_CRL`）两条导出路径均回读并再验签通过。
2. 必要字段与吊销条目：`X509_CRL_get_issuer` CN 与参数一致；`ASN1_TIME_diff` 断言 `nextUpdate - thisUpdate == validity_days`；`X509_CRL_get_ext_d2i(NID_crl_number)` 读回一致；逐条 `X509_CRL_get0_by_serial` + `X509_REVOKED_get0_revocationDate`（与入参 ASN1_TIME 逐字节一致）+ `NID_crl_reason` 扩展读回一致；字段/条目正确率 100%。
3. 签名经 C_Sign 委托：`test_sign_delegation` 在 `kms_stub_reset` 后生成一次，断言 `kms_stub_call_count("C_Sign")>=1`、调用日志含 `C_Sign`、`kms_stub_sign_input_count()==1`、`kms_stub_sign_input_log` 格式 `sess=<n>,in=<n>,out=<n>` 且 `in>0`；再生成 3 次断言次数为 4 线性递增；验签成功。源码审查签名唯一经 `kms_p11_signer_sign`→`kms_crypto_sign`→`C_Sign`。说明：`in=<n>` 按契约记录真实 `C_Sign` 待签数据（RSA SHA-256 DigestInfo，51 字节），非 TBS 原文长度——因现有委托架构先由 OpenSSL 计算摘要，详见设计文档第 1 节。
4. 私钥不出 HSM：`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；CRL 接口只含公开参数 + 私钥句柄；源码无 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT` 读取与导出接口；算法占位公钥仅公开 SPKI、无私钥；固定测试私钥只在 stub 内。
5. CKA 与禁用句柄：`test_cka_and_disabled` 断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`CKA_EXTRACTABLE==0`（方案 a）；`kms_key_disable` 后 `kms_crl_issue` 返回 `KMS_CRL_ERR_PKCS11` 且 `kms_stub_sign_reject_count()>=1`。
6. OCSP 接口声明：`test_ocsp_sign_decl.c` 用 `_Static_assert` + `__builtin_types_compatible_p(__typeof__(&kms_ocsp_sign_response), ...)` 与 `sizeof(&kms_ocsp_sign_response)`（未求值上下文、无外部符号）校验声明与签名一致；`src/ocsp_sign.h` 唯一函数声明、无 `.c`、无服务/响应字节逻辑，头注释含阶段 4/5 预留说明。
7. 链验证正例：`test_chain_ok` 运行时构造三级链（根经 C_Sign 自签、子 CA/终端经 S3.2 签发接口），`kms_chain_verify(leaf, &subca, 1, root, err, cap)==KMS_CHAIN_OK` 且 `err` 空；源码审查 `X509_STORE` 只 `add_cert(trust_anchor)`。
8. 链验证负例：`test_negative_missing_intermediate`（count=0）、`test_negative_tampered_node`（翻转终端 DER 末字节后 `d2i_X509`）、`test_negative_wrong_anchor`（另一张自签根）逐条断言 `KMS_CHAIN_ERR_VERIFY` 且 `err` 非空；`test_invalid_args` 追加中间节点为 NULL 等参数负例。
9. CK_RV 全检查与无泄漏：`test_ckrv_zeroize_and_leaks` 注入 `CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL` 断言 `KMS_CRL_ERR_PKCS11` / `KMS_CRL_ERR_BUF`、`kms_stub_live_object_count` 回基线、`kms_crl_sig_buffer_zeroized()==1`；ASan/UBSan 全量 0 报错（含修复的 `ASN1_TIME` 泄漏）。
10. 安全审计清单：`docs/design/crl-and-chain.md` 第 5 节 6 类条目（私钥不出 HSM、CKA、CK_RV、内存锁定与零化、PIN 不硬编码、审计脱敏）逐条列验证方式与结论，与验收项 3/4/5/7/8/9/11 对应；mTLS 不适用理由在第 1/5 节。
11. C 断言 + clang-tidy + ASan/UBSan + 覆盖率 + 集成全流程：make unit/integration 退出码 0；clang-tidy error 0；ASan/UBSan 报错 0；两模块覆盖率 80.11% / 81.58%（合计 80.63%）；`test_crl_chain.c` 断言策略加载→CSR 解析→策略校验→子 CA/终端签发→CRL 生成并验签→链验证成功→OCSP 声明编译期存在，逐步断言、`C_Sign` 次数 >=4 且等于 4、对象/会话完整释放，退出码 0。

## 待办 / 遗留问题
- 交主 Agent 启动独立 evaluator 验收 C3-06~08；PASS 后由 evaluator 按 AGENTS.md 第 6 节第 11 条在同一轮完成 `git add` + `git commit`（信息含功能点 ID 与 PASS 结论），generator 本轮未提交、未把 C3-06~08 移到 done。
- clang-tidy 56 条 warning 均为 C11 Annex K 提示（含既有 S2.x/S3.1/S3.2 项），非 error；若要零 warning 需按目标厂商工具链启用安全函数。
- 覆盖率脚本中既有 `test_session_pool` 的 `libgcov ... different checksum` 提示属并发 `.gcda` 写入，退出码 0，不影响本 sprint 模块覆盖率。
- 签名委托架构下 `C_Sign` 输入是摘要封装而非 TBS 原文，契约验收项 3 的「in=<n> 与 CRL TBS 长度一致」按真实 C_Sign 输入长度口径记录并在设计文档说明；若 evaluator 要求字面一致，需主 Agent 裁决是否调整架构或契约口径。
- 真机厂商库构建、`C_Sign` 真机 CRL 验签、真机 CKA 读回、真机性能基线与阶段 5 审计日志实体输出均属后续范围，本机不测。
