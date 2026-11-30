# 验收记录：Sprint 3.1

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：C3-01 结论：PASS
关联功能点：C3-02 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 PKCS#10 CSR 解析（PEM/DER + Subject/SAN/KeyUsage/BasicConstraints） | PASS | `openssl req -in tests/fixtures/csr_valid.pem -noout -text` 实读输出 `subject=C=CN, O=Example Corp, OU=Engineering, CN=server.example.com`、`DNS:server.example.com, DNS:www.example.com, IP Address:127.0.0.1, email:admin@example.com, URI:spiffe://example.com/svc`、`Digital Signature, Key Encipherment`、`CA:FALSE, pathlen:0`；PEM/DER 公钥 sha256 同为 `84d81804b8137701e127b83c4d05b75637f2ead1b0f2bb66be758f31cb2a2b9e`；`tests/unit/test_csr_parser.c:93-148` 逐项 C 断言（:105-117 Subject/SAN/IP、:119-124 KU/BC、:137-146 DER 路径），`make unit KMS_TEST_STUB=1` rc=0 且输出 `PASS test_parse_pem_fields` / `PASS test_parse_der_fields`；实现 `src/csr_parser.c:345-400`（`PEM_read_bio_X509_REQ` :379、`d2i_X509_REQ` :385、自签名校验 :341），成功返回 `KMS_CSR_OK=0` |
| 2 策略校验合法通过、违规拒绝且错误信息可读 | PASS | 唯一策略路径 `tests/fixtures/cert-policy.conf:6-22`（全仓 `find . -name cert-policy.conf` 仅此一份，无 `config/`）；`tests/unit/test_cert_policy.c:69-77` 合法通过；`:81-92` 五类违规逐类断言 `KMS_POLICY_ERR_VIOLATION` 且错误含字段 token；实跑输出 5 条：`Subject.CN not in allowed list: evil.attacker.org` / `SubjectAltName.DNS suffix not allowed: evil.attacker.org` / `KeyUsage forbidden bit set: keyCertSign` / `BasicConstraints.CA not allowed: TRUE` / `BasicConstraints.pathLen exceeds max: 1 > 0`；`openssl req -noout -subject/-text` 核对 5 个违规夹具字段与断言一致（evil.attacker.org CN/DNS、keyCertSign+CRL Sign、CA:TRUE、pathlen:1），拒绝率 5/5=100%；实现 `src/cert_policy.c:162-363`（SAN 类型拒绝分支 :263-267 已实现，本轮夹具覆盖 SAN 后缀类，符合契约 5 类口径） |
| 3 畸形/空/截断/超大/非法字符 CSR 负例返回可控错误不崩溃 | PASS | `tests/unit/test_csr_parser.c:150-170` 四类负例；实跑（unit 与 ASan/UBSan 两次）输出 `csr_empty.pem rc=-1`、`csr_truncated.der rc=-2`、`csr_oversized.pem rc=-4`、`csr_badchars.der rc=-1` 且 err 非空；夹具实体：空 0 字节、截断 48 字节、超大 2604800 字节 > `KMS_CSR_MAX_INPUT=1048576`（`src/csr_parser.h:28`）、badchars 为嵌入 NUL/非 ASCII 的 DER；边界实现 `src/csr_parser.c:59-73`（可打印 ASCII 校验）、`:75-90`（字段长度/数量上限）、`:359-363`（输入长度）；ASan/UBSan 下 `test_csr_parser` rc=0、报错 0 |
| 4 安全审计清单 6 类及「本 sprint 不签名、归 S3.2」边界 | PASS | `docs/design/cert-policy.md:51-60`「安全审计清单」6 行齐全：私钥不出 HSM（:55）、CKA 属性不适用+理由（:56）、CK_RV 不适用+理由（:57）、内存锁定与零化（:58）、PIN 不硬编码（不涉及，:59）、审计脱敏（:60），每行含落点/验证方式/结论并与验收项 1/2/3/5/6 对应；`:13-14` 明确「不签名、不签发证书、不接触私钥」「签名委托归 S3.2 / C3-05」，`:49` 列真机环境验证项 |
| 5 C 单测真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80% | PASS | ASSERT 宏失败即 `exit(1)`：`tests/unit/test_csr_parser.c:19-27`、`test_cert_policy.c:21-29`、`tests/integration/test_csr_policy.c:18-26`；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` rc=0、`error:` 0 行、`warning:` 42 行（全部 `clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling`，对已做边界检查的 `snprintf`/`memcpy`/`memset` 的 C11 Annex K 提示，含 S2.x 既有 19 条，非 error）；ASan/UBSan 用 clang 21.1.8（gcc 14.3.1 缺 `/usr/lib64/libasan.so.8.0.0`）同标志 `-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub -I src -lcrypto` 编译运行 14 个测试二进制，全部 rc=0，`ERROR: AddressSanitizer`/`runtime error:`/`SUMMARY:`/`LeakSanitizer` 命中 0；覆盖率用 gcc 14.3.1 `--coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -I src` + `-lcrypto` 链接运行全部 C 测试 + `gcov -o`：csr_parser.c 81.72%（279 行）、cert_policy.c 86.92%（237 行）、合计 84.26%（521 行），均 ≥ 80% |
| 6 集成测试覆盖「加载策略→解析 CSR→校验（合法/违规）」跨模块协作 | PASS | `tests/integration/test_csr_policy.c:61` 加载 `tests/fixtures/cert-policy.conf` → `:64` PEM 合法解析+零化回读+校验通过（辅助 `:30-42`）→ `:65-69` 五类违规解析后被拒且错误含字段（辅助 `:44-54`）→ `:70` DER 合法 CSR 走同一策略通过；每步 C 断言返回值，`make integration KMS_TEST_STUB=1` rc=0、输出 `test_csr_policy 集成测试全部通过（策略→解析→合法/违规校验→零化）`；ASan/UBSan 下同一二进制 rc=0、无泄漏报错 |
| 安全硬指标：私钥不出 HSM / 本 sprint 无签名 / 无 PIN 字面量 | PASS | `grep -nEi 'C_Sign\|CKA_\|PRIVATE KEY\|private_key\|pin\|password\|1234\|0000\|123456' src/csr_parser.{h,c} src/cert_policy.{h,c}` 无命中；`grep -ril 'PRIVATE KEY' tests/fixtures/` 无匹配（夹具仅公钥与身份信息）；接口 `src/csr_parser.h:82-89`、`src/cert_policy.h:38-45` 无私钥入参/出参；仅 `X509_REQ_verify`（`src/csr_parser.c:341`）做自签名校验，无证书签发与 `C_Sign`；归属与 `docs/design/cert-policy.md:13-15` 一致 |
| 安全硬指标：内存锁定与零化、缓冲区用后清零 | PASS | `src/csr_parser.c:449` `kms_mem_lock`、`:467-477` `kms_mem_unlock_zero` + volatile 逐字节回读 + `free`/置 NULL（复用 mem_guard 的 `kms_pkcs11_zeroize`）；`tests/unit/test_csr_parser.c:187-198` 断言 `kms_csr_file_buffer_zeroized()==1`，集成 `:38`、`:50` 同断言，检查通过率 100%；长度先校验再拷贝（`:75-90`）；ASan/UBSan 报错 0、无越界/UAF |
| 安全硬指标：CKA / CK_RV / mTLS 不适用 | PASS | `grep -nE '\bC_[A-Z]' src/csr_parser.c src/cert_policy.c` 无命中（本 sprint 无 PKCS#11 调用）；不适用理由写入 `docs/design/cert-policy.md:56-57`（CKA/CK_RV）、`:16`（mTLS 属阶段 4）；阶段 2 逐调用点 CK_RV 口径在 S3.2 签名委托时沿用 |
| 性能基线：N=1000 次解析 + 校验平均 < 1 ms | PASS | `tests/unit/test_cert_policy.c:120-151` 用 `clock_gettime(CLOCK_MONOTONIC)`，合法/违规夹具交替各半；实跑输出 `perf N=1000 解析+校验平均 0.128743 ms/次（本地 OpenSSL 内存路径，基线 < 1 ms）`，`:148` C 断言 `avg_ms < 1.0`；本地 OpenSSL mock 非真机，真机基线替换列 `docs/design/cert-policy.md:49` 环境验证项 |
| 构建、测试与状态自检全绿 | PASS | 2026-11-30 实跑：`make build KMS_TEST_STUB=1`=0、`make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0、`make test KMS_TEST_STUB=1`=0、`make check`=0（harness-check/role-isolation-check/task-status/registry-check/evidence-check/evaluation-check 全通过，41 个功能点一致）；evaluator 会话 `ses_independent_0_2` 与 `sessions.log` 一致且不等于 generator `ses_generator_3_1` |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：无；真机厂商库链接、S3.2 签名委托、真机性能与阶段 5 审计日志实体输出按契约列为环境验证项，本机不作 PASS/FAIL 条件。
- 轮次：1/3
- Git 提交：commit <提交后回填短hash> / feat(C3-01,C3-02): S3.1 CSR 解析与策略校验逐项验收 PASS
- 说明：6 条验收项全部 PASS；安全硬指标（私钥不出 HSM、无签名、CKA/CK_RV/mTLS 不适用、内存锁定与零化、PIN 不硬编码、审计脱敏清单）全部满足；clang-tidy error 0、ASan/UBSan 报错 0、覆盖率合计 84.26% ≥ 80%、性能 0.128743 ms/次 < 1 ms。
