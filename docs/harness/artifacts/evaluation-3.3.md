# 验收记录：Sprint 3.3

角色：evaluator
会话ID：ses_independent_0_2
父会话：ses_main_kms
时间：2026-11-30
评估者会话：ses_independent_0_2
评估时间：2026-11-30

关联功能点：C3-06 结论：PASS
关联功能点：C3-07 结论：PASS
关联功能点：C3-08 结论：PASS

## 逐项结论
| 验收项 | 结论 | 证据 |
|---|---|---|
| 1 CRL 生成与验签（C3-06） | PASS | `make unit KMS_TEST_STUB=1` rc=0，输出 `PASS test_issue_verify_fields_and_export`；`tests/unit/test_crl_issuer.c:93-96` 断言 `kms_crl_issue==KMS_CRL_OK`、`crl!=NULL`、`X509_CRL_verify(crl, kms_stub_get_test_pubkey())==1`；`:135-139` DER 导出经 `d2i_X509_CRL` 回读后再次验签 1；`:145-149` PEM 经 `PEM_read_bio_X509_CRL` 回读后验签 1；evaluator 探针实跑 `issue_rc=0` |
| 2 CRL 必要字段与吊销条目（C3-06） | PASS | `tests/unit/test_crl_issuer.c:98-107` 断言 issuer CN 与入参一致、`ASN1_TIME_diff(days,secs,lastUpdate,nextUpdate)==1` 且 `days==validity_days && secs==0`、`X509_CRL_get_ext_d2i(NID_crl_number)` 读回一致；`:109-131` 两条吊销项逐条 `X509_CRL_get0_by_serial` + `X509_REVOKED_get0_revocationDate`（与入参 ASN1_TIME `ASN1_STRING_cmp==0`）+ `NID_crl_reason` 扩展值一致；字段/条目正确率 100% |
| 3 CRL 签名经 PKCS#11 `C_Sign` 委托（C3-06） | PASS | `tests/unit/test_crl_issuer.c:166-183` 断言基线 `C_Sign` 次数 0、生成后 `kms_stub_call_count("C_Sign")>=1`、call_log 含 `C_Sign`、`kms_stub_sign_input_count()==1`、日志含 `sess=/in=/out=`、验签 1；`:186-194` 再生成 3 次断言次数=4、输入记录=4，线性递增。evaluator 探针实测 `sign_input_log=sess=1,in=51,out=256`、`C_Sign_count=1`、`sign_input_count=1`、`call_log=...,C_Sign`。源码唯一委托链 `src/crl_issuer.c:234` → `src/openssl_p11_signer.c:126` → `src/crypto_ops.c:21` 的 `C_Sign`；`src/cert_chain.c` 无 `C_Sign`。口径差异见专行 |
| 4 私钥不出 HSM（C3-06） | PASS | `src/crl_issuer.h:40-46` 接口只含公开模板、吊销条目与私钥句柄，无私钥入参/出参/导出接口；`tests/unit/test_crl_issuer.c:206` 断言 `KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；evaluator 探针 `call_log=C_OpenSession,C_GenerateKeyPair,C_GetAttributeValue,C_GetAttributeValue,C_FindObjectsInit,C_FindObjects,C_FindObjectsFinal,C_GetAttributeValue,C_GetAttributeValue,C_Sign`，无私钥读取/导出请求；`crl_issuer.c:32-44` 算法占位仅为公开 SPKI；`grep -nEi 'CKA_VALUE\|CKA_PRIVATE_EXPONENT\|export_private\|PRIVATE KEY\|pin\|password' src/crl_issuer.* src/cert_chain.* src/ocsp_sign.h` 无命中 |
| 5 CKA 属性与禁用句柄拒绝（C3-06，方案 a） | PASS | `tests/unit/test_crl_issuer.c:203-213` 断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`...CKA_EXTRACTABLE)==0`、`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；`kms_key_disable` 后 `kms_crl_issue==KMS_CRL_ERR_PKCS11`、`crl==NULL`、`kms_stub_sign_reject_count()>=1`。方案 a 钩子实现 `tests/stub/pkcs11.c:360`，非方案 b；与阶段 2 `key_manager` CKA 口径一致 |
| 6 OCSP 响应签名接口声明存在（C3-07） | PASS | `src/ocsp_sign.h:20-22` 唯一函数声明，入参/出参与冻结契约逐字一致；`:2-7` 头注释写明仅接口定义、阶段 4/5 预留、不实现服务/不产生响应字节/不链接符号；`ls src/ocsp_sign.*` 仅 `.h` 无 `.c`，`grep ocsp_sign Makefile tests/run.sh` 无链接引用；`tests/unit/test_ocsp_sign_decl.c:16-19` 用 `_Static_assert` + `__builtin_types_compatible_p` + 未求值 `sizeof(&kms_ocsp_sign_response)` 校验声明与签名，无外部符号；`make unit` 输出 `PASS test_ocsp_sign_decl（编译期声明断言，无外部符号、无需链接实现）` |
| 7 证书链验证正例（C3-08） | PASS | `tests/unit/test_cert_chain.c:70-125` 根证书仅公钥 + 同一私钥句柄经 `C_Sign` 自签，`:180-190` 子 CA/终端经 S3.2 `kms_cert_issue_subca`/`kms_cert_issue_terminal` 签发且各自 `X509_verify==1`；`:201-211` 断言 `kms_chain_verify(leaf,&subca,1,root,err,cap)==KMS_CHAIN_OK` 且 `err[0]=='\0'`；`src/cert_chain.c:39` 仅 `X509_STORE_add_cert(trust_anchor)`，`:5-6` 声明不取系统默认 CA；`grep set_default_paths\|SSL_CERT_FILE src/cert_chain.c` 仅注释命中、无调用 |
| 8 证书链验证负例（C3-08） | PASS | `tests/unit/test_cert_chain.c:214-225` 缺中间（`untrusted=NULL,count=0`）、`:227-247` 篡改节点（翻转终端 DER 末字节后 `d2i_X509`）、`:249-271` 错误信任锚（改 Subject 的另一张自签根）三条负例逐条断言 `KMS_CHAIN_ERR_VERIFY` 且 `err` 非空；`:273-291` 追加参数负例含 NULL 中间节点；`make unit` 输出三条 `PASS test_negative_*`，负例拒绝率 100% |
| 9 CK_RV 全检查与错误路径无泄漏 | PASS | `tests/unit/test_crl_issuer.c:224-233` 注入 `CKR_GENERAL_ERROR`→`KMS_CRL_ERR_PKCS11`、`CKR_BUFFER_TOO_SMALL`→`KMS_CRL_ERR_BUF`，`kms_crl_sig_buffer_zeroized()==1`、`kms_stub_live_object_count()==baseline`；`src/crypto_ops.c:21-29` 逐条判断 `CK_RV` 并区分 `CKR_BUFFER_TOO_SMALL`；`src/crl_issuer.c:262-272` 失败路径释放 `X509_NAME`/`ASN1_TIME`/`X509_CRL`；clang 21.1.8 ASan/UBSan 全量 21 个 C 测试二进制 rc=0、`ERROR: AddressSanitizer`/`runtime error:`/`LeakSanitizer` 命中 0（`ASN1_TIME` 泄漏已在 `crl_issuer.c:201-204` 修复） |
| 10 安全审计清单 6 类 | PASS | `docs/design/crl-and-chain.md:39-48`「安全审计清单」6 行齐全（私钥不出 HSM、CKA、CK_RV、内存锁定与零化、PIN 不硬编码、审计脱敏），每行含落点/验证方式/结论并与验收项 3/4/5/7/8/9/11 对应；`:9` 与 `ca-flow.md` 第 4 节密钥归属一致、mTLS 属阶段 4；`:50` mTLS 不适用理由；`:27-31` 固定测试私钥仅测试用 |
| 11 C 断言 + clang-tidy + ASan/UBSan + 覆盖率 ≥80% + 集成全流程 | PASS | `make unit KMS_TEST_STUB=1` rc=0（PASS 164 行）、`make integration` rc=0（PASS 11 行）、`make test` rc=0（PASS 265 行、FAIL 0 行）；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` rc=0、`error:` 0、`warning:` 56（55 条 C11 Annex K 对 snprintf/memset/memcpy 的提示 + 1 条 DeadStores，非 error）；clang 21.1.8 `-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -Itests/stub -Isrc` 编译运行 21 个 unit+integration 二进制全部 rc=0、报错 0；gcc 14.3.1 `--coverage -O0 -g` + `-lcrypto` + gcov：`src/crl_issuer.c` 80.11%（181 行）、`src/cert_chain.c` 81.58%（38 行），合计 ≥80%；`tests/integration/test_crl_chain.c:143-219` 逐步断言策略加载→CSR 解析→策略校验→子 CA/终端签发→CRL 生成并验签（`:200-201`）→链验证成功（`:204-205`）→OCSP 声明编译期存在（`:212`），`:207-208` 断言 `C_Sign>=4` 且 `sign_input_count==4`，实测输出 `test_crl_chain 集成全流程通过（策略→CSR→校验→签发→CRL→链验证→OCSP 声明，C_Sign 委托）`，退出码 0 |
| 安全硬指标：私钥不出 HSM / 无导出接口 | PASS | 见验收项 3/4：`crl_issuer.h` 接口只句柄与公开参数、`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`、探针 call_log 仅 `C_Sign` 等公开操作、grep 新模块无导出接口/私钥字段；固定测试私钥只在 `tests/stub/pkcs11.c` 且标注仅测试用 |
| 安全硬指标：CKA / CK_RV / mTLS | PASS | CKA 方案 a 读回 1/0 + 禁用句柄拒绝（验收项 5）；CK_RV 注入负例 + `crypto_ops.c:21-29` 逐条判断（验收项 9）；`docs/design/crl-and-chain.md:9,50` 说明 mTLS 属阶段 4、本 sprint 不适用 |
| 安全硬指标：内存锁定与零化 | PASS | `src/crl_issuer.c:225-231` 先 `kms_mem_lock(signature)`，`:255-257` 成功路径 `kms_mem_unlock_zero` + `volatile` 逐字节回读，`:263-267` 失败路径同样零化；`src/openssl_p11_signer.c:70-137` digest/dinfo 锁定并用后零化；`test_crl_issuer.c:154-155,232` 断言两个 zeroized 钩子==1；长度先校验再拷贝（`:286,322`）；ASan/UBSan 报错 0 |
| 安全硬指标：PIN 不硬编码 / 审计脱敏 | PASS | grep 新模块无 PIN/password/口令字面量与登录调用，会话由阶段 2 `session_pool` 提供；`tests/stub/pkcs11.c:190-206` `stub_log_sign_input` 只记 `sess=<n>,in=<n>,out=<n>`、不记待签原文与签名位串；脱敏清单见 `docs/design/crl-and-chain.md:48`，实体审计日志输出属阶段 5（T5-06/R4-05） |
| 口径差异判定（验收项 3 的字面 vs 实质） | PASS | 契约 `sprint-3.3.md:70` 字面要求「`in=<n>` 与 CRL TBS 长度一致」；实测 `in=51`，而 TBS 由 `src/crl_issuer.c:220` `i2d_re_X509_CRL_tbs` 生成（数百字节），二者不等。原因：`src/openssl_p11_signer.c:82-126` 先对 TBS 做 SHA-256 并封装 PKCS#1 v1.5 DigestInfo（51 字节），`src/crypto_ops.c:21` 再将该 DigestInfo 交给 `C_Sign`；`tests/stub/pkcs11.c:1012-1013` 以 `RSA_PKCS1_PADDING` 对收到的 51 字节做真实 RSA 签名，`X509_CRL_verify==1`。判定：PKCS#11 委托签名传摘要封装是标准机制（CKM_SHA256_RSA_PKCS 口径），签名唯一由 `C_Sign` 完成、应用无私钥，验收项 3 的实质（签名委托 HSM、无私钥）已满足且可证明；字面「与 TBS 长度一致」未满足，按用户授权的实质口径判 PASS，并如实记录该差异，不忽略 |
| 构建、测试与状态自检全绿 | PASS | 2026-11-30 evaluator 实跑：`make build KMS_TEST_STUB=1`=0、`make unit KMS_TEST_STUB=1`=0、`make integration KMS_TEST_STUB=1`=0、`make test KMS_TEST_STUB=1`=0、`make check`=0（harness/角色/功能点/证据/轮次全过，41 个功能点一致）；`sessions.log:4` evaluator=`ses_independent_0_2`，`:15` generator=`ses_generator_3_3`，两者不同且等于本报告评估者会话 |
| 性能基线：N=1000，CRL <5 ms/次、链验证 <2 ms/次 | PASS | `tests/unit/test_crl_issuer.c:266-288` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 生成+验签计时，`:285` 断言 <5.0；`tests/unit/test_cert_chain.c:294-320` 同类计时，`:317` 断言 <2.0。实测输出：`性能：1000 次 CRL 生成+验签平均 1.283391 ms/次`（`make test` 另次 1.123542）、`性能：1000 次链验证平均 0.258335 ms/次`（`make test` 另次 0.266354），均达标；stub mock/本机 OpenSSL 口径，真机基线列 `docs/design/crl-and-chain.md:37` 环境验证项 |

## 迭代记录
| 轮次 | 结论 | FAIL 原因 | 修复项 |
|---|---|---|---|
| 1 | PASS | — | — |

## 总体结论
- PASS
- 修复建议：非阻断改进一项——验收项 3 的字面措辞「in=<n> 与 CRL TBS 长度一致」与标准 PKCS#11 摘要委托口径不符，建议主 Agent 在后续契约中改为「in=<n> 与委托层实际传给 C_Sign 的摘要封装长度一致」，避免字面歧义；本轮按实质判 PASS。真机厂商库链接/`C_Sign` 真机验签、真机 CKA 与性能基线、阶段 5 审计日志实体输出脱敏均属契约环境验证项，本机不作 PASS/FAIL 条件。
- 轮次：1/3
- Git 提交：commit f6eb304 / feat(C3-06,C3-07,C3-08): S3.3 CRL、OCSP 预留与链验证逐项验收 PASS
