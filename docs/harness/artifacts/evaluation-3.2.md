# 验收记录：Sprint 3.2

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：C3-03 结论：PASS
关联功能点：C3-04 结论：PASS
关联功能点：C3-05 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 终端证书签发与验签（C3-03） | PASS | `make unit KMS_TEST_STUB=1` rc=0，输出 `PASS test_terminal_der` / `PASS test_terminal_pem`；`tests/unit/test_cert_issuer.c:147-180` 断言签发返回 0、`X509_verify(cert,ca_pubkey)==1`、Subject C/O/OU/CN 与 SAN 逐项一致、`X509_check_ca==0`、DER 往返验签==1；`:191-203` PEM 往返验签==1；探针实跑 `issue_rc=0 verify=1`；gcc 与 clang 各编译 10 次运行，DER/PEM 验签 20/20 通过 |
| 2 子 CA 扩展与 CRL URI 唯一来源（C3-04） | PASS | `tests/unit/test_cert_issuer.c:214-227` 断言 `X509_check_ca==1`、BC `ca==1` 且 `pathlen==1`、KU 第 5/6 位为 1、`expect_crl_uri` 读回与策略键逐字节一致；`expect_crl_uri` 实现 `:123-139`；源码 `src/cert_issuer.c:252` 仅 `policy_find(...,"crl.uri")`、`:292-294` 写入、`:192-221` 经 `X509V3_EXT_conf_nid` 编码；唯一夹具 `tests/fixtures/cert-policy.conf:17`；全仓 grep `crl.example.com` 除文档/夹具无第二来源，`src/` 无硬编码；探针 `crl_uri=http://crl.example.com/issuer.crl` |
| 3 签名委托经 PKCS#11 `C_Sign`（C3-05） | PASS | `tests/unit/test_openssl_p11_signer.c:53-63` 断言单次签名 `kms_stub_call_count("C_Sign")==1` 且 call_log 含 `C_Sign`；`:78-84` 5 次签名次数递增；探针实跑 `C_Sign_count=1`、`call_log=...,C_Sign`；源码 `src/openssl_p11_signer.c:126` → `src/crypto_ops.c:21-29` 唯一 `C_Sign` 委托点，验签用 `kms_stub_get_test_pubkey()` 成功；说明：stub 日志只记函数名（`tests/stub/pkcs11.c:172-185`），未含会话/数据长度，属非阻断可观测性缺口，验收证据由次数+日志+验签三者满足 |
| 4 不自行解析证书结构（C3-05） | PASS | `grep -nEi 'tlv\|d2i_\|der_parse\|asn1_parse' src/cert_issuer.c src/openssl_p11_signer.c` 无命中；`src/cert_issuer.c:60-222`、`:264-298` 全部用 `X509`/`X509_NAME`/`GENERAL_NAMES`/`X509V3_EXT_i2d`/`X509V3_EXT_conf_nid` 构造；`:224-233`、`:327-345` 经 `X509_get0_*` 写签名算法与 BIT_STRING，结构仍由 OpenSSL 管理；测试用 `X509_get_ext_d2i`/`X509_get0_pubkey` 读回（`test_cert_issuer.c:107,125,159,166`）与写入值一致 |
| 5 私钥不出 HSM | PASS | 接口 `src/cert_issuer.h:43-52`、`src/openssl_p11_signer.h:29-30` 只含会话/句柄与公开缓冲，`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`（`src/key_manager.h:48`）由 `test_cert_issuer.c:303`、`test_openssl_p11_signer.c:201` 断言；`grep -nE 'CKA_VALUE\|CKA_PRIVATE_EXPONENT\|export_private\|PRIVATE KEY' src/cert_issuer.* src/openssl_p11_signer.*` 无命中；集成 `test_nonexportable` PASS；探针 call_log 无私钥读取；固定测试私钥仅在 `tests/stub/pkcs11.c:120-125,304-336` 且标注仅测试用；说明：日志不含属性名，`test_openssl_p11_signer.c:61-62` 的字符串断言为空断言，已用源码审查+既有导出拒绝回归补齐 |
| 6 CKA 属性与句柄校验（方案 a） | PASS | `tests/unit/test_cert_issuer.c:237-247` 直接断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`...CKA_EXTRACTABLE)==0`、未知句柄 `-1`，`kms_key_disable` 后签发返回 `KMS_ISSUE_ERR_PKCS11` 且 `kms_stub_sign_reject_count()>=1`；钩子实现 `tests/stub/pkcs11.c:338-350`（方案 a 落地，非方案 b）；探针 `CKA_SENSITIVE=1 CKA_EXTRACTABLE=0` |
| 7 CK_RV 全检查与错误路径无泄漏 | PASS | `tests/unit/test_cert_issuer.c:256-266` 注入 `CKR_GENERAL_ERROR`→`KMS_ISSUE_ERR_PKCS11`、`CKR_BUFFER_TOO_SMALL`→`KMS_ISSUE_ERR_BUF`，`kms_stub_live_object_count` 回基线；`test_openssl_p11_signer.c:129-140` 同类负例；源码 `src/crypto_ops.c:22-29` 逐条判断 CK_RV，`src/cert_issuer.c:318-346` 失败路径零化签名缓冲并 `X509_free`；clang ASan/UBSan 下同一负例 rc=0、报错 0 |
| 8 安全审计清单 6 类 | PASS | `docs/design/cert-issuance.md:38-47`「安全审计清单」6 行齐全（私钥不出 HSM、CKA、CK_RV、内存锁定与零化、PIN 不硬编码、审计脱敏），每行含落点/验证方式/结论并与验收项 1/2/3/5/6/7/9 对应；`:9` 注明 mTLS 属阶段 4 不适用；`:36` 列真机环境验证项；文中明确固定测试密钥仅测试用、签名委托 HSM、无私钥进入应用内存 |
| 9 C 断言 + clang-tidy + ASan/UBSan + 覆盖率 | PASS | ASSERT 失败即 `exit(1)`（`test_cert_issuer.c:29-37` 等）；`make unit`/`make integration`/`make test KMS_TEST_STUB=1` rc=0；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` rc=0、`error:` 0 行、`warning:` 47 行（均 C11 Annex K 对 snprintf/memset/memcpy 的提示）；clang 21.1.8 以 `-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -Itests/stub -Isrc` 编译运行 17 个测试二进制，全部 rc=0，`ERROR: AddressSanitizer`/`runtime error:`/`SUMMARY:`/`LeakSanitizer` 命中 0；gcc 14.3.1 `--coverage -O0 -g` + `-lcrypto` + gcov：`src/cert_issuer.c` 81.82%（242 行）、`src/openssl_p11_signer.c` 82.67%（75 行）、合计 82.24%（321 行），均 ≥80% |
| 10 集成全流程（CSR 解析→策略校验→签发→验签） | PASS | `tests/integration/test_cert_issue.c:41-107` 逐步 C 断言：加载策略（含 crl.uri）→解析合法 CSR→策略校验→终端/子 CA 签发→各自 `X509_verify==1`→`C_Sign` 次数差 ≥2→释放 X509/元数据/会话；`make integration KMS_TEST_STUB=1` rc=0，输出 `test_cert_issue 集成全流程通过（CSR 解析 → 策略校验 → 签发 → 验签，C_Sign 委托）`；ASan/UBSan 下 rc=0 无报错 |
| 安全硬指标：私钥不出 HSM / 无导出接口 | PASS | 见验收项 3/5：接口只句柄，签名唯一经 `C_Sign`，`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`，新模块 grep 无私钥字段/导出接口，`test_nonexportable` 回归 PASS；探针 call_log 仅 `C_Sign` 等公开操作 |
| 安全硬指标：CKA / CK_RV / mTLS | PASS | CKA 方案 a 读回 1/0（验收项 6）；CK_RV 逐条检查并注入负例（验收项 7）；`docs/design/cert-issuance.md:9` 说明 mTLS 属阶段 4 不适用 |
| 安全硬指标：内存锁定与零化 | PASS | `src/cert_issuer.c:38-49,306-347`、`src/openssl_p11_signer.c:37-48,66-138` 先 `kms_mem_lock` 后 `kms_mem_unlock_zero` 并 `volatile` 逐字节回读；探针 `sig_zeroized=1 digest_zeroized=1`；ASan/UBSan 报错 0 |
| 安全硬指标：PIN 不硬编码 / 审计脱敏 | PASS | `grep -nEi 'pin\|password\|passwd\|1234\|0000\|123456' src/cert_issuer.* src/openssl_p11_signer.*` 无命中，会话由阶段 2 `session_pool` 提供；审计脱敏清单见 `docs/design/cert-issuance.md:47`，实体日志输出归阶段 5（T5-06/R4-05） |
| 构建、测试与状态自检全绿 | PASS | 2026-11-30 实跑：`make build KMS_TEST_STUB=1`=0、`make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0、`make test KMS_TEST_STUB=1`=0、`make check`=0（harness/角色/功能点/证据/轮次全过，41 个功能点一致）；`grep -c '^PASS' make test` 输出 252 行；评估者会话 `ses_independent_0_2` 与 `sessions.log:4` 一致且不等于 generator `ses_generator_3_2` |
| 性能基线：N=1000 次签发+验签平均 < 5 ms | PASS | `tests/unit/test_cert_issuer.c:322-343` 用 `clock_gettime(CLOCK_MONOTONIC)`，`:341` C 断言 <5.0；实跑输出 `性能：1000 次签发+验签平均 1.027940 ms/次（stub mock，阈值 < 5 ms）`；gcc/clang 各 10 次 DER/PEM 验签 20/20 稳定；stub mock 口径，真机性能基线列 `docs/design/cert-issuance.md:36` 环境验证项 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：非阻断改进两项：① stub 的 `C_Sign` 调用日志可补记会话句柄、数据长度与属性名（当前只记函数名），使可观测性断言非空洞；② 真机厂商库链接/验签、真机 CKA 与性能基线、阶段 5 审计日志实体输出按契约属后续环境验证项，本机不作 PASS/FAIL 条件。全部 10 条验收项与安全硬指标均 PASS。
- 轮次：1/3
- Git 提交：commit PENDING_HASH / feat(C3-03,C3-04,C3-05): S3.2 签发与 OpenSSL 委托签名逐项验收 PASS
