# CRL 生成与证书链验证设计（S3.3 / C3-06~08）

角色：generator
会话ID：ses_generator_3_3
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-06（CRL 经 HSM 保护密钥签发、`X509_CRL_verify` 验签通过）、C3-07（OCSP 响应签名接口签名定义预留，仅头文件）、C3-08（根→子 CA→终端证书链验证）。
> 本文描述 CRL 构造与签名委托边界、证书链信任锚口径、stub 固定测试密钥说明、6 类安全审计清单与真机环境验证项；与 `docs/design/ca-flow.md` 第 4 节密钥归属表一致（CRL 签名密钥属在线子 CA 私钥，留 HSM 不导出）。mTLS 属阶段 4，本 sprint 不适用。

## 1. CRL 构造与签名委托边界（`src/crl_issuer.{h,c}`）

- 接口只接受公开模板 `KmsCrlParams`（issuer_cn / crl_number / validity_days / key_algorithm）、吊销条目 `KmsRevokedEntry`（serial / revocation_time / reason_code）与 HSM 私钥句柄 `CK_OBJECT_HANDLE`；不设任何私钥材料入参/出参，不提供导出接口。
- CRL 结构全部由 OpenSSL 3.5.8 的 `X509_CRL` / `X509_NAME` / `X509_REVOKED` / `X509V3_EXT_i2d` 构造编码：issuer CN、`thisUpdate`、`nextUpdate = thisUpdate + validity_days`、逐条吊销项（序列号 + ASN.1 吊销时间 + 可选 `CRLReason`）、`CRLNumber` 扩展（CRL v2）。不手写 TLV/DER、不自行解析证书或 CRL 结构。
- 签名算法标识：OpenSSL 3.5 不提供 `X509_CRL_INFO` 内层签名算法的公开 setter，而 `i2d_re_X509_CRL_tbs` 要求该字段存在。实现用**仅含公开 SubjectPublicKeyInfo 的算法占位公钥**（RSA/EC 各一，源码内常量，无私钥材料）调用 `X509_CRL_sign` 触发 OpenSSL 写入内层/外层算法标识；该调用因占位公钥无私钥而失败，返回码与 OpenSSL 错误队列均忽略，**不产生任何签名字节**，随后 `ERR_clear_error()`。最终签名唯一经 `kms_p11_signer_sign` → `kms_crypto_sign` → `C_Sign` 在 HSM 内完成并写回签名位串（显式置 `ASN1_STRING_FLAG_BITS_LEFT` 且未用位为 0，保证 DER 往返稳定）。
- 摘要口径：RSA 为 SHA-256 + PKCS#1 v1.5 `DigestInfo`（51 字节），ECDSA 为裸摘要；因此 `C_Sign` 收到的 `data_len` 是摘要封装长度而**非 TBS 原文长度**。stub 的 `kms_stub_sign_input_log` 按契约记录真实的 `C_Sign` 输入长度 `in=<n>`（不记原文/签名位串），TBS 长度由 `i2d_re_X509_CRL_tbs` 独立校验为正数；这两者不是同一个值，源码与测试均按此口径实现。
- 签名临时缓冲用 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero` 先锁后用后零化，并以 `volatile` 逐字节回读确认（`kms_crl_sig_buffer_zeroized`）；摘要缓冲同理（`kms_signer_buffers_zeroized`）。
- 导出为公开材料：`kms_crl_export_der`（`i2d_X509_CRL`）/ `kms_crl_export_pem`（`PEM_write_bio_X509_CRL`）；成功与错误路径均释放 `X509_CRL` / `X509_REVOKED` / `X509_EXTENSION` / `X509_NAME` / `ASN1_TIME` / `BIO`。

## 2. 证书链验证与信任锚（`src/cert_chain.{h,c}`）

- 纯公开材料验证：`X509_STORE` **只** `X509_STORE_add_cert(trust_anchor)`，唯一信任锚为显式传入的根 CA 证书；不调用 `X509_STORE_set_default_paths`、不依赖 `SSL_CERT_FILE`、不从待验链自选锚点。`untrusted` 仅提供中间 CA（子 CA）证书，借用指针、不释放元素。
- 用 `X509_STORE_CTX` + `X509_verify_cert` 验证根→子 CA→终端三级链；缺中间证书、篡改节点（签名失配）、错误信任锚、`CA:FALSE`、pathLen 越界、不在有效期等均返回 `KMS_CHAIN_ERR_VERIFY` 并写非空可读 `err`。参数非法返回 `KMS_CHAIN_ERR_INVALID`，分配失败返回 `KMS_CHAIN_ERR_ALLOC`。
- 本模块无 PKCS#11 调用、无私钥入参、不重复实现 X.509 解析；`X509_STORE` / `X509_STORE_CTX` / `STACK_OF(X509)` 在成功与错误路径完整释放。
- 构造器口径：测试中的根证书用同一 HSM 私钥句柄经 `C_Sign` 自签，子 CA/终端经 `kms_cert_issue_subca` / `kms_cert_issue_terminal` 签发，不引入第二套私钥来源；签发接口只写 issuer CN，因此测试视图收敛为仅 CN 且子 CA/终端 CN 不同，避免 DN 不匹配或终端被误判为自签。

## 3. stub 固定测试密钥（仅测试用、非生产适配）

- `tests/stub/pkcs11.{h,c}` 只提供可测性钩子：`kms_stub_get_test_pubkey()` 只返回经 `i2d_PUBKEY`/`d2i_PUBKEY` 导出的**仅公钥** `EVP_PKEY*`，用于 `X509_CRL_verify` / `X509_verify`；`kms_stub_enable_real_sign(1)` 让 `C_Sign` 对摘要封装做真实 RSA 签名，使验签可测。固定测试私钥只存在 stub 内，不向应用暴露任何私钥字节。
- 本轮扩展 `kms_stub_sign_input_count()` 与 `kms_stub_sign_input_log()`：逐次记录 `C_Sign` 的会话句柄、待签数据长度、输出签名长度（`sess=<n>,in=<n>,out=<n>`，**不记录原文与签名位串**），长度探测不计入，`kms_stub_reset` 一并清零。
- 上述接口与预置输出均为**仅测试用、非生产适配**；生产构建不包含 tests/stub。

## 4. stub / 生产差异与真机环境验证项

- 本机口径：`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -Itests/stub`，C 测试链接 `-lcrypto`；无厂商 PKCS#11 头/库与 SoftHSM，生产构建不因缺厂商库在本机判 PASS/FAIL。
- 生产路径：Makefile 的 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头与动态库；CRL 签名经厂商库 `C_Sign` 在 HSM 内完成，应用只持句柄。
- 真机环境验证项（不构成本机 PASS/FAIL 条件）：① 厂商库下重跑 `make build` / `make test`，确认 CRL 签名由 HSM `C_Sign` 执行且 `X509_CRL_verify` 用真机子 CA 证书公钥通过；② 真机 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false` 与禁用句柄拒绝复核；③ 真机 CRL 签名与链验证性能基线替换本机 stub mock（1.14 ms / 0.26 ms）；④ 仅公钥算法占位机制在厂商 provider 下的兼容性复核（若厂商库支持直接设置 CRL 内层算法，可替换该占位机制）；⑤ 阶段 5 审计日志实体输出脱敏复核。

## 5. 安全审计清单（涉及 CRL 签名密钥与证书链必填，6 类）

| 条目 | 本 sprint 落点 | 验证方式 | 结论 |
|---|---|---|---|
| 私钥不出 HSM | CRL 接口只接收公开模板、吊销条目与私钥句柄；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`；签名唯一经 `kms_crypto_sign`→`C_Sign`；算法占位公钥仅公开材料、无私钥；链验证无私钥入参；固定测试私钥只在 stub 内 | `test_crl_issuer.c` / `test_crl_chain.c` 断言调用日志含 `C_Sign`、`kms_stub_get_test_pubkey()` 验签成功；源码审查无 CKA_VALUE/CKA_PRIVATE_EXPONENT 读取请求、无导出接口（对应验收项 3/4/11） | 符合 |
| CKA 属性与禁用句柄 | CRL 签名前读回 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；`kms_key_disable` 后 HSM 拒绝签名 | `test_crl_issuer.c` 断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`CKA_EXTRACTABLE==0`、禁用句柄返回 `KMS_CRL_ERR_PKCS11` 且 `kms_stub_sign_reject_count()>=1`（对应验收项 5） | 符合 |
| CK_RV 全检查 | CRL 路径 `C_Sign` 逐条判断 `CK_RV`，区分 `CKR_BUFFER_TOO_SMALL` 与一般失败；链验证模块无 PKCS#11 调用（不适用） | `test_crl_issuer.c` 注入 `CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL` 断言可控错误码、`kms_stub_live_object_count` 回基线；源码审查（对应验收项 9） | 符合 |
| 内存锁定与零化 | 签名字节缓冲 mlock + 用后零化 + `volatile` 回读；长度先校验再拷贝；所有 `X509_CRL`/`X509_REVOKED`/扩展/`X509_STORE`/`X509_STORE_CTX`/`BIO`/`ASN1_TIME` 在成功与错误路径释放 | `kms_crl_sig_buffer_zeroized()==1` / `kms_signer_buffers_zeroized()==1` 断言；ASan/UBSan 报错 0；CLANG 下重复运行无泄漏（对应验收项 9/11） | 符合 |
| PIN 不硬编码 | 不引入 PIN 获取/登录逻辑，会话由阶段 2 `session_pool` 提供，复用 `pin_provider` 口径 | 源码审查新模块无 PIN/password 字面量与登录调用；夹具无口令字面量（对应验收项 11） | 符合（不涉及登录） |
| 审计脱敏 | `kms_stub_sign_input_log` 只记会话句柄与输入/输出长度，不记摘要原文与签名位串；清单定义日志只记 CRL 序列号、吊销条目序列号、证书/密钥句柄、结果码与时间戳 | 清单与验证方式已落；实体审计日志输出属阶段 5（T5-06 / R4-05），不构成本 sprint 功能验收项（对应验收项 10） | 清单已落，实体输出归阶段 5 |

mTLS 不适用：远程 mTLS 服务属阶段 4（spec-3 范围声明），本 sprint 不涉及网络接口与客户端证书校验。

## 6. 性能基线

- `tests/unit/test_crl_issuer.c` 以 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「构造 CRL → `C_Sign` 委托 → `X509_CRL_verify`」计时，本机 stub mock 实测约 **1.14 ms/次**，阈值 < 5 ms/次。
- `tests/unit/test_cert_chain.c` 对 N=1000 次「构造三级链副本 → `kms_chain_verify` → 释放」计时，纯 OpenSSL 路径实测约 **0.26 ms/次**，阈值 < 2 ms/次。
- 耗时与 `C_Sign` 调用次数线性相关，无对象/句柄累积泄漏；数值为本机 stub/OpenSSL 测量，真机基线替换列入第 4 节环境验证项。
