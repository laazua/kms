# 终端/子 CA 签发与 OpenSSL 签名委托设计（S3.2 / C3-03~05）

角色：generator
会话ID：ses_generator_3_2
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-03（HSM 子 CA 私钥签发终端证书，证书可验签）、C3-04（子 CA 证书 CA:TRUE/FALSE + KeyUsage + BasicConstraints + CRLDistributionPoints 扩展正确）、C3-05（OpenSSL ↔ PKCS#11 签名委托，不自行解析证书结构）。
> 本文描述签发流程、扩展约束、签名委托边界、安全审计清单与真机环境验证项；与 `docs/design/ca-flow.md` 第 4 节密钥归属表一致。CRL 生成/链验证归 S3.3，mTLS 归阶段 4。

## 1. 签发流程与扩展约束

- 输入只接受 `KmsCsrView`（S3.1 结构化视图，含 Subject C/O/OU/CN、SAN DNS/IP/EMAIL/URI、KeyUsage、BasicConstraints）、`KmsCertPolicy`、签发者 CN/序列号/有效期/pathLen 等公开模板参数，以及 HSM 中的**子 CA 私钥句柄**。接口不设任何私钥材料入参/出参；`subject_pubkey` 仅公钥，用于填入 SubjectPublicKeyInfo。
- X.509 结构全部用 OpenSSL 3.5.8 的 `X509` / `X509_NAME` / `GENERAL_NAMES` / `ASN1_BIT_STRING` / `BASIC_CONSTRAINTS` / `X509V3_EXT_i2d` / `X509V3_EXT_conf_nid` 构造与编码；不手写 TLV、不拼接 ASN.1/DER、不自行解析证书结构。
- 扩展来源：Subject / SAN / KeyUsage / BasicConstraints 写入值来自 `KmsCsrView`；子 CA 的 KeyUsage 在视图位上追加 `keyCertSign | cRLSign`，BasicConstraints 按模板设 `ca=1` 与 pathLen；终端设 `ca=0`。**CRLDistributionPoints 不从 CSR 视图取**（视图无该字段），**唯一来源**是 `tests/fixtures/cert-policy.conf` 的 `crl.uri` 键（值 `http://crl.example.com/issuer.crl`），由 `kms_policy_load` 读入后经 `X509V3_EXT_conf_nid` 以 `URI:<value>` 写入；源码与夹具外无第二来源、无私自硬编码。
- 签名算法由模板的 `key_algorithm` 决定：RSA → `sha256WithRSAEncryption`，ECDSA → `ecdsa-with-SHA256`；摘要统一 SHA-256。签名算法 OID 同时写入 TBS 内层与证书外层（OpenSSL 3.5 无公开 setter，经 `X509_get0_tbs_sigalg` / `X509_get0_signature` 指针写入，结构仍由 OpenSSL 管理）。
- 导出为公开材料：`kms_cert_export_der`（`i2d_X509`）/ `kms_cert_export_pem`（`PEM_write_bio_X509`）；不对私钥做任何导出尝试。

## 2. OpenSSL ↔ PKCS#11 签名委托边界（`src/openssl_p11_signer.{h,c}`）

- 等价 ENGINE/provider 的轻量委托点：OpenSSL 侧只用 `EVP_Digest` 计算待签 TBS 的 SHA-256 摘要；RSA 另经 `X509_SIG` 按 PKCS#1 v1.5 封装 `DigestInfo`，ECDSA 传裸摘要。
- 签名唯一经阶段 2 的 `kms_crypto_sign(session, handle, ...)` → `C_Sign` 在 HSM 内完成；桥接只持有会话句柄、私钥句柄、摘要缓冲与签名缓冲，不接收、不缓存、不导出私钥字节。
- 摘要与 DigestInfo 缓冲用 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero` 先锁后用后零化，并以 `volatile` 逐字节回读确认（测试钩子 `kms_signer_buffers_zeroized`）；签发侧签名临时缓冲同理（`kms_cert_sig_buffer_zeroized`）。
- 每个 PKCS#11 调用逐条检查 `CK_RV`：`CKR_BUFFER_TOO_SMALL` 与一般失败区分处理，错误路径释放 TBS / X509 / 扩展对象并零化临时缓冲，返回统一负错误码。

## 3. stub 固定测试密钥（仅测试用、非生产适配）

- `tests/stub/pkcs11.{h,c}` 在 `KMS_TEST_STUB=1` 下用 OpenSSL 在 stub 内生成一对固定测试 RSA 密钥：私钥只在 stub 内，用于让 `C_Sign` 对 DigestInfo 做真实 RSA 签名、使 `X509_verify` 可测；`kms_stub_get_test_pubkey()` 只返回经 `i2d_PUBKEY`/`d2i_PUBKEY` 导出的**仅公钥** `EVP_PKEY*`，不返回任何私钥材料。
- `kms_stub_enable_real_sign(1)` 开启真实签名；`kms_stub_reset` 清理调用记录、绑定、拒绝计数与测试密钥状态；`kms_stub_get_attribute(session, handle, CKA_SENSITIVE/CKA_EXTRACTABLE)` 读回 1/0（失败 -1），用于直接核对 HSM 对象属性。
- 上述接口与预置签名输出仅为可测性钩子，**仅测试用、非生产适配**；生产构建不包含 tests/stub，签名由厂商库 `C_Sign` 在真机 HSM 内完成。

## 4. stub / 生产差异与真机环境验证项

- 本机口径：`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -Itests/stub`，C 测试链接 `-lcrypto`；无厂商 PKCS#11 头/库与 SoftHSM，本机只判定 stub 口径下的可测交付，生产构建不因缺厂商库在本机判 PASS/FAIL。
- 生产路径：Makefile 的 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头与动态库；签发与签名委托不依赖 tests/stub。
- 真机环境验证项（不构成本机 PASS/FAIL 条件）：① 厂商库下重跑 `make build` / `make test`，确认 `C_Sign` 由 HSM 执行且 `X509_verify` 用真机子 CA 证书公钥通过；② 真机 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false` 与禁用句柄拒绝复核；③ 真机签名性能基线替换本机 stub mock 的 1.07 ms/次；④ 阶段 5 审计日志实体输出脱敏复核；⑤ 本 sprint 未实现 CRL/OCSP/链验证，真机需结合 S3.3 复验完整信任链。

## 5. 安全审计清单（涉及证书/签名密钥必填，6 类）

| 条目 | 本 sprint 落点 | 验证方式 | 结论 |
|---|---|---|---|
| 私钥不出 HSM | 签发接口只接收公钥与私钥句柄；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`；签名唯一经 `kms_crypto_sign`→`C_Sign`；固定测试私钥只在 stub 内 | `test_openssl_p11_signer.c` / `test_cert_issuer.c` / `test_cert_issue.c` 的 C 断言：调用日志含 `C_Sign`、无 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT` 读取请求；`test_nonexportable` 回归（对应验收项 3/5/10） | 符合 |
| CKA 属性 | `kms_key_generate` 生成密钥置 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；签发前读回断言；`kms_key_disable` 后签名被 HSM 拒绝 | `test_cert_issuer.c` 断言 `kms_stub_get_attribute(...,CKA_SENSITIVE)==1`、`...CKA_EXTRACTABLE)==0`、禁用句柄签发返回 `KMS_ISSUE_ERR_PKCS11` 且 `kms_stub_sign_reject_count()>=1`（对应验收项 6） | 符合 |
| CK_RV 全检查 | 签发路径每个 PKCS#11 调用点逐条判断 `CK_RV`，区分 `CKR_BUFFER_TOO_SMALL` 与一般失败 | `test_cert_issuer.c` / `test_openssl_p11_signer.c` 注入 `CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL`，断言可控错误码与 `kms_stub_live_object_count` 回到基线；源码审查（对应验收项 7） | 符合 |
| 内存锁定与零化 | 摘要 / DigestInfo / 签名临时缓冲 mlock + 用后零化 + `volatile` 回读；长度先校验再拷贝；X509 / 扩展 / BIO 在成功与错误路径释放 | `kms_signer_buffers_zeroized()==1`、`kms_cert_sig_buffer_zeroized()==1` 的 C 断言；ASan/UBSan 报错 0（对应验收项 7/10） | 符合 |
| PIN 不硬编码 | 不引入 PIN 获取/登录逻辑，会话由阶段 2 `session_pool` 提供，复用 `pin_provider` 口径 | 源码审查新模块无 PIN/password 字面量与登录调用；夹具无口令（对应验收项 5） | 符合（不涉及登录） |
| 审计脱敏 | 日志只记证书/密钥句柄、扩展字段名、结果码与时间戳，不记 PIN、私钥、摘要原文与签名位串 | 清单与验证方式已落；实体审计日志输出属阶段 5（T5-06 / R4-05），不构成本 sprint 功能验收项（对应验收项 8） | 清单已落，实体输出归阶段 5 |

## 6. 性能基线

- `tests/unit/test_cert_issuer.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「构造证书 → `C_Sign` 委托签名 → `X509_verify` 验签」循环计时，本机 stub mock 实测约 **1.07 ms/次**，阈值 < 5 ms/次。
- 签发耗时与 `C_Sign` 调用次数线性相关，无对象/句柄累积泄漏；该数值为本地 stub 测量，真机 HSM 性能基线替换列入第 4 节环境验证项。
