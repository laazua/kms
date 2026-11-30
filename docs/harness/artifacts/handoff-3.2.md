# 交接记录 2026-11-30（S3.2）

角色：generator ／ 会话ID：ses_generator_3_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：3；sprint：S3.2（终端/子 CA 签发 + OpenSSL 委托签名，C3-03~05）
- 状态：C3-03~05 已按 AGENTS.md 第 6 节从 todo 移入 doing（`registry.md` 证据列 `—`，`tasks.md` doing 行注明当前动作，`progress.md` 计数同步为 todo 17 / doing 5 / done 19），留待主 Agent 启动独立 evaluator 验收。
- 未写 `evaluation*.md`、未改 `sessions.log`、未自批 done、未执行任何 git commit；契约 `sprint-3.2.md` 未改。
- 领任务后先跑 `make check` 退出码 0（41 个功能点一致），交付后重跑仍为 0。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先落三个测试文件 `tests/unit/test_cert_issuer.c`、`tests/unit/test_openssl_p11_signer.c`、`tests/integration/test_cert_issue.c`（全部真实 C 断言，失败 `exit(1)`），此时 `src/cert_issuer.*` / `src/openssl_p11_signer.*` 尚不存在。
   - `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/unit/test_cert_issuer.c:11:10: 致命错误：cert_issuer.h：没有那个文件或目录` / `编译中断。`
   - `make integration KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/integration/test_cert_issue.c:11:10: 致命错误：cert_issuer.h：没有那个文件或目录` / `编译中断。`
2. **绿（最小实现）**：新增 `src/cert_issuer.{h,c}`（X509/X509V3 构造、SAN/KU/BC/CRL DP 扩展、DER/PEM 导出、签名委托）与 `src/openssl_p11_signer.{h,c}`（SHA-256 摘要 + PKCS#1 v1.5 DigestInfo / ECDSA 裸摘要，`kms_crypto_sign`→`C_Sign`）；扩展 `tests/stub/pkcs11.{h,c}`（真实签名钩子、CKA 读回、仅公钥获取）；`tests/fixtures/cert-policy.conf` 增 `crl.uri` 唯一来源；`tests/run.sh` 纳入两个新模块的编译链；`Makefile` 的 `wildcard src/*.c` 自动纳入新模块无需改动。
   - 绿阶段小循环修正：`GENERAL_NAMES_pop_free` 未声明 → 改用 `sk_GENERAL_NAME_pop_free`；OpenSSL 3.5 `DIST_POINT` 字段为 `distpoint->name.fullname` → 修正读回断言；性能计时除数写错（误得 1049.9 ms/次）→ 修正为 N=1000 口径。
   - 最终：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` / `make test KMS_TEST_STUB=1` / `make check` 退出码均 **0**。
3. **重构（发现并修复真实缺陷）**：clang 编译下发现 DER/PEM 往返验签偶发失败，根因为 `X509_new` 预置签名 BIT_STRING 的 bits-left 标志导致 DER 写入随机「未用位数」；写入签名后显式置 `ASN1_STRING_FLAG_BITS_LEFT` 且低三位为 0，DER 未用位恒为 0，跨编译器稳定（gcc/clang 各重复运行 3~8 次全过）。随后 `clang-format -i` / `--dry-run --Werror` 退出码 0；补 `kms_cert_export_*` 空参、mlock 失败注入等负例，覆盖率由 79.34% 提升至 81.82%。

## 产物清单
- 新增：`src/cert_issuer.h`、`src/cert_issuer.c`、`src/openssl_p11_signer.h`、`src/openssl_p11_signer.c`
- 修改：`tests/stub/pkcs11.h`、`tests/stub/pkcs11.c`（`kms_stub_get_attribute` / `kms_stub_get_test_pubkey` / `kms_stub_enable_real_sign` 等仅测试用钩子，保持「仅测试用、非生产适配」标注）
- 新增：`tests/unit/test_cert_issuer.c`、`tests/unit/test_openssl_p11_signer.c`、`tests/integration/test_cert_issue.c`
- 修改：`tests/fixtures/cert-policy.conf`（`crl.uri=http://crl.example.com/issuer.crl`，CRL DP 唯一夹具来源）、`tests/run.sh`（C 测试链接链增两个新模块，保留 `KMS_TEST_STUB=1` 映射与 `-lcrypto`）
- 新增：`docs/design/cert-issuance.md`（签发流程/扩展约束/签名委托边界/6 类安全审计清单/真机环境验证项）、`docs/harness/artifacts/handoff-3.2.md`（本文档）
- 修改：`docs/harness/artifacts/tasks.md`、`registry.md`、`progress.md`（C3-03~05 todo→doing，当前动作与计数同步）
- 未改：`Makefile`（wildcard 自动纳入）、`sessions.log`、任何 `evaluation*.md`、契约文件、阶段 0/1/2 与 S3.1 产物；未执行 git commit。

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**（新增 `build/cert_issuer.o`、`build/openssl_p11_signer.o`） |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**（终端 DER/PEM 验签、子 CA 扩展、CKA/禁用句柄、CK_RV 注入、零化、性能全过） |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**（`test_cert_issue` 跨模块全流程 + 既有集成测试全过） |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0** 行；`warning:` 47 行（沿用 S2.x 的 clang-analyzer C11 Annex K 提示，非 error） |
| `clang-format --dry-run --Werror`（新增/修改 C/H + 测试 + stub） | 退出码 **0** |
| ASan/UBSan（clang 21.1.8，`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -Itests/stub -Isrc`，逐条编译运行全部 unit + integration 测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer` / `runtime error:` / `SUMMARY: AddressSanitizer` / `LeakSanitizer` **0** 行 |
| 覆盖率（`gcc 14.3.1 --coverage -O0 -g -DKMS_TEST_STUB -Itests/stub -Isrc` 编译被测源 + `-lcrypto` 链接运行全部 C 测试 + `gcov -o <objdir>` 汇总） | `src/cert_issuer.c` **81.82%**（242 行）、`src/openssl_p11_signer.c` **82.67%**（75 行）、合计 **82.24%**（321 行），均 ≥ 80% |
| 性能（N=1000 次签发+验签，`clock_gettime(CLOCK_MONOTONIC)`，stub 固定测试密钥） | 平均 **1.066260 ms/次**（真实输出：`性能：1000 次签发+验签平均 1.066260 ms/次（stub mock，阈值 < 5 ms）`），< 5 ms 阈值 |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（沿用 S2.1/S2.2/S2.3/S3.1 记录），ASan/UBSan 改用 clang 21.1.8 以相同标志重跑；覆盖率与其余命令仍按契约用 gcc。生产厂商库链接、真机验签与性能基线列入 `docs/design/cert-issuance.md` 第 4 节环境验证项，本机不作为 PASS/FAIL 条件。

## 逐条对照 10 条验收项
1. 终端签发与验签（C3-03）：`test_terminal_der` / `test_terminal_pem` 断言签发返回 0、`X509_verify(cert, ca_pubkey)==1`、Subject C/O/OU/CN 与 CSR 逐项一致、SAN 条目数一致、`X509_check_ca(cert)==0`；DER 与 PEM 两条导出路径均往返验签通过。
2. 子 CA 扩展（C3-04）：`test_subca_extensions` 断言 `X509_check_ca==1`、BC `ca==1` 且 `pathLen==1` 与模板一致、KU 含 `KU_KEY_CERT_SIGN|KU_CRL_SIGN`、CRLDistributionPoints URI 与 `tests/fixtures/cert-policy.conf` 的 `crl.uri` 逐字节一致（从策略读入，不从 CSR 取）；终端断言 CA:FALSE 与策略 KU，扩展字段正确率 100%。
3. 签名委托经 `C_Sign`（C3-05）：`test_rsa_delegation` / `test_call_count_growth` 断言 `kms_stub_call_count("C_Sign")>=1` 且随签发次数递增、调用日志含 `C_Sign`、`kms_stub_get_test_pubkey()` 验签成功；源码审查桥接只持句柄/摘要/签名缓冲，无私钥字段与导出接口。
4. 不自行解析证书结构：`src/cert_issuer.c` / `src/openssl_p11_signer.c` 只用 OpenSSL `X509` / `X509V3_EXT` / `X509_SIG` 等 API，无手写 TLV/DER 解析；单测用 `X509_get_ext_d2i` / `X509_get0_pubkey` 读回写入值逐项断言一致。
5. 私钥不出 HSM：`KMS_KEY_META_PRIVATE_FIELD_COUNT==0` 断言；调用日志无 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 读取；签发接口无私钥入参/出参；stub 固定测试私钥只存在 stub 内并标注仅测试用。
6. CKA 与句柄校验：`test_cka_and_disabled` 断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`CKA_EXTRACTABLE==0`、未知句柄返回 -1；`kms_key_disable` 后签发返回 `KMS_ISSUE_ERR_PKCS11` 且 `kms_stub_sign_reject_count()>=1`。
7. CK_RV 全检查与无泄漏：`test_ckrv_and_leaks` 注入 `CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL` 断言可控错误码、`kms_stub_live_object_count` 回基线；签名字节缓冲 volatile 回读为零；ASan/UBSan 报错 0。
8. 安全审计清单：`docs/design/cert-issuance.md` 第 5 节列 6 类条目、验证方式与结论，与验收项 1/2/3/5/6/7/9 对应；明确固定测试密钥仅测试用、签名委托 HSM、无私钥进入应用内存；mTLS 不适用理由见第 1 节。
9. C 断言 + clang-tidy + ASan/UBSan + 覆盖率：make unit/integration 退出码 0；clang-tidy error 0；ASan/UBSan 报错 0；两模块覆盖率 81.82% / 82.67%（合计 82.24%，≥80%）。
10. 集成全流程：`test_cert_issue.c` 加载策略 → 解析合法 CSR → 策略校验 → 终端/子 CA 签发 → 各自 `X509_verify==1` → `C_Sign` 次数较基线增加 ≥2 → 释放 X509 / 元数据 / 会话，逐步断言退出码 0，无内存/句柄泄漏（ASan/UBSan 0 报错）。

## 待办 / 遗留问题
- 交主 Agent 启动独立 evaluator 验收 C3-03~05；PASS 后由 evaluator 按 AGENTS.md 第 6 节第 11 条在同一轮完成 `git add` + `git commit`（信息含功能点 ID 与 PASS 结论），generator 本轮未提交、未把 C3-03~05 移到 done。
- clang-tidy 47 条 warning 均为 C11 Annex K 提示（含 S2.x/S3.1 既有与新增 5 条），非 error；若要零 warning 需按目标厂商工具链启用安全函数。
- 真机厂商库构建、`C_Sign` 真机验签、真机 CKA 读回、真机性能基线与阶段 5 审计日志实体输出均属后续范围，本机不测。
- CRLDistributionPoints 的 URI 只来自策略夹具的 `crl.uri`，未在 CSR 视图中引入同名字段，避免来源冲突；正式配置归阶段 5 的 `config/`。
