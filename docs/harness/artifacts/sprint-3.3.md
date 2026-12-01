# Sprint 3.3：CRL + OCSP 预留 + 证书链验证

角色：generator
会话ID：ses_generator_3_3
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-06（CRL 生成并由 HSM 保护密钥签名，验签通过）、C3-07（OCSP 响应签名接口签名定义存在，仅预留，不实现服务）、C3-08（根→子→终端证书链可验证）。本 sprint 复用 S3.1 的 CSR/策略与 S3.2 的签发/签名委托能力，负责 CRL 构造与签名、OCSP 签名接口预留、证书链验证；不实现完整 OCSP 服务/响应器（归阶段 4/5），不实现远程 mTLS（阶段 4）。
> 路径口径唯一来源为 `docs/harness/artifacts/spec-3.md` 第 S3.3 节的「预期路径」，全文只采用该组文件名，无第二命名、无二选一待定项。

## 交付物

- `src/crl_issuer.h` / `src/crl_issuer.c`（C3-06）：CRL 生成。入参只含公开参数、吊销条目与 HSM **私钥句柄**，不设任何私钥材料入参/出参。接口定稿：

  ```c
  typedef struct KmsCrlParams { const char* issuer_cn; long crl_number; int validity_days; int key_algorithm; } KmsCrlParams;
  typedef struct KmsRevokedEntry { long serial; const char* revocation_time; int reason_code; } KmsRevokedEntry;
  int kms_crl_issue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                    const KmsCrlParams* params, const KmsRevokedEntry* revoked, size_t revoked_count,
                    X509_CRL** out_crl);
  int kms_crl_export_der(const X509_CRL* crl, unsigned char* out, size_t cap, size_t* out_len);
  int kms_crl_export_pem(const X509_CRL* crl, char* out, size_t cap, size_t* out_len);
  int kms_crl_sig_buffer_zeroized(void); /* 仅测试用 */
  ```

  `revocation_time` 为 OpenSSL 可解析的 ASN.1 时间字符串（`YYMMDDHHMMSSZ` 或 GeneralizedTime），`reason_code = -1` 表示不写 CRLReason。X.509/CRL 结构全部用 OpenSSL 3.5.8 的 `X509_CRL` / `X509_CRL_INFO` / `X509_REVOKED` / `X509V3_EXT` 构造与解析，不手写 ASN.1/DER、不自行解析证书结构；写入 issuer、`thisUpdate` / `nextUpdate`（`nextUpdate = thisUpdate + validity_days`）、吊销条目（序列号 + 吊销时间 + 可选 reason）、CRL Number 扩展；生成 TBS 后经 `src/openssl_p11_signer` → `src/crypto_ops` 的 `kms_crypto_sign` → `C_Sign` 在 HSM 内签名，写回签名得到完整 CRL（DER/PEM 输出，公开材料）。错误码统一为负整数（参数非法/分配失败/扩展失败/PKCS#11 失败/缓冲不足/签名失败），成功返回 0。

- `src/ocsp_sign.h`（C3-07，**仅头文件、无对应 .c、无服务实现**）：OCSP 响应签名接口签名定义，为阶段 4/5 预留。接口定稿：

  ```c
  int kms_ocsp_sign_response(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                             const unsigned char* tbs, size_t tbs_len, int key_algorithm, int digest_nid,
                             unsigned char* out_sig, size_t sig_cap, size_t* out_len);
  ```

  头 `#include "key_manager.h"` 取 `CK_SESSION_HANDLE` / `CK_OBJECT_HANDLE`，沿用 `KMS_KEY_ALG_RSA` / `KMS_KEY_ALG_ECDSA` 与 `NID_sha256` 口径，返回码沿用 `KMS_SIGNER_*`（见 `src/openssl_p11_signer.h`）。文件头注释写明「仅接口签名定义、供阶段 4/5 实现 OCSP 响应器时接入，本 sprint 不实现 OCSP 服务、不产生响应字节、不链接符号」。不新增 `.c`，不进入 `Makefile` 的链接链。

- `src/cert_chain.h` / `src/cert_chain.c`（C3-08）：证书链验证。接口定稿：

  ```c
  #define KMS_CHAIN_OK 0
  #define KMS_CHAIN_ERR_INVALID (-1)
  #define KMS_CHAIN_ERR_VERIFY (-2)
  #define KMS_CHAIN_ERR_ALLOC (-3)
  int kms_chain_verify(X509* leaf, X509* const* untrusted, size_t untrusted_count,
                       X509* trust_anchor, char* err, size_t err_cap);
  ```

  用 OpenSSL `X509_STORE` / `X509_STORE_CTX` / `X509_verify_cert` 验证；**唯一信任锚为显式传入的根 CA 证书 `trust_anchor`**（根公钥来自该证书，不取系统默认 CA 库、不从待验链自选锚点），`untrusted` 仅提供中间 CA（子 CA）证书。验签成功返回 `KMS_CHAIN_OK`；缺失中间证书、链节点被篡改、信任锚不匹配、CA:FALSE/pathLen 越界、证书不在有效期等均返回 `KMS_CHAIN_ERR_VERIFY` 并写非空可读 `err`。本模块**无 PKCS#11 调用、无私钥入参**（纯公开材料验证），不重复实现 X.509 解析。

- `tests/stub/pkcs11.h` / `tests/stub/pkcs11.c`（扩展，仅测试用、非生产适配）：在现有 `C_Sign` / `kms_stub_call_log` / `kms_stub_call_count` / `kms_stub_set_sign_output` / `kms_stub_enable_real_sign` / `kms_stub_get_test_pubkey` / `kms_stub_get_attribute` / `kms_stub_bind_sign_key` / `kms_stub_sign_reject_count` 基础上扩展 CRL 签名调用记录：① `size_t kms_stub_sign_input_count(void)`；② `size_t kms_stub_sign_input_log(char* out, size_t cap)`，逐次记录 `C_Sign` 的会话句柄、待签数据长度、输出签名长度（格式 `sess=<n>,in=<n>,out=<n>`，**不记录待签数据原文与签名位串**）；③ `kms_stub_reset` 一并清零该记录。固定测试 RSA 私钥仍只在 stub 内、`kms_stub_get_test_pubkey()` 只返回仅公钥 `EVP_PKEY*`，用于 `X509_CRL_verify` / `X509_verify` 验签；源码与 `docs/design/crl-and-chain.md` 均标注「仅测试用、非生产适配」，不向应用暴露任何私钥字节。

- `tests/unit/test_crl_issuer.c`：C 单元测试，真实断言（失败即非零退出，不以 shell `grep` 充当功能单元测试）：CRL 生成 + `X509_CRL_verify` 验签、字段与吊销条目读回、DER/PEM 双输出、`C_Sign` 调用次数与输入长度日志、CK_RV 注入负例、禁用句柄拒绝、CKA 属性读回、零化回读、对象/句柄无泄漏。
- `tests/unit/test_cert_chain.c`：C 单元测试，真实断言：根→子 CA→终端三级链正例验证成功；缺失中间证书、篡改链节点、错误信任锚三类负例拒绝；链节点全部由运行时签发接口配合 stub 固定测试密钥构造（根为自签证书、用根私钥句柄经 `C_Sign` 自签；子 CA/终端用 `kms_cert_issue_subca` / `kms_cert_issue_terminal`），不引入第二套私钥来源；成功/错误路径完整释放 `X509` / `X509_STORE` / `X509_STORE_CTX` / `BIO`。
- `tests/unit/test_ocsp_sign_decl.c`：C 编译期断言文件，`#include "src/ocsp_sign.h"` 后用 `_Static_assert` 校验 `kms_ocsp_sign_response` 声明存在且函数指针类型与约定签名一致（`__builtin_types_compatible_p` / `sizeof(&kms_ocsp_sign_response)` 处于未求值上下文，**不产生外部符号、无需链接实现**）；配合 evaluator 源码核对头文件含完整入参/出参与阶段 4/5 预留说明。
- `tests/integration/test_crl_chain.c`：C 集成测试，真实 C 断言，覆盖「加载策略 → 解析合法 CSR → 策略校验 → 签发子 CA/终端 → 生成 CRL 并验签 → 证书链验证 → OCSP 声明编译期存在」跨模块全流程；逐步断言返回值，`C_Sign` 调用次数与签发+CRL 次数一致，成功与错误路径无内存/句柄泄漏。
- `Makefile` 与 `tests/run.sh`（实现阶段扩展，本轮不改）：`Makefile` 的 `SRC := $(wildcard src/*.c)` 自动纳入 `src/crl_issuer.c` / `src/cert_chain.c`（`src/ocsp_sign.h` 为纯头文件、无 `.c`，不入链接链）；`tests/run.sh` 的 `run_c_suite` 编译链在实现阶段加入这两个 `.c`（沿用 `-DKMS_TEST_STUB -I tests/stub` 映射、`PKCS11_INC` / `PKCS11_LIB` 变量与 `-lcrypto`，不引入第二套变量）。
- `docs/design/crl-and-chain.md`（安全审计项，涉及 CRL 签名密钥与证书链必填）：CRL 构造与签名委托边界、证书链信任锚与负例口径、stub 固定测试密钥仅测试用说明、6 类安全审计条目及验证方式、stub/生产差异与真机环境验证项；与 `docs/design/ca-flow.md` 第 4 节密钥归属表一致（CRL 签名密钥属在线子 CA 私钥，留 HSM 不导出）。
- 不改动 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`，不把 C3-06~08 从 todo 移到 doing，本轮不写 C 代码、不改 Makefile/stub、不跑测试。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1/S2.2/S2.3、S3.1、S3.2，主 Agent 已探查）：有 OpenSSL 3.5.8（`x509.h` / `pem.h` / `x509_vfy.h`、`libcrypto.so.3`）与 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件与库、无 SoftHSM。本 sprint 用 OpenSSL 构造/解析 CRL 与证书链，CRL 签名经 PKCS#11 `C_Sign` 委托，stub 用固定测试密钥完成可验签的真实签名。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头文件与动态库；CRL 签名经厂商库 `C_Sign` 在 HSM 内完成，应用只持句柄。本机无厂商库，生产构建不因缺库在本机判定 PASS/FAIL，列环境验证项。
> - stub 测试构建路径：`KMS_TEST_STUB=1` 追加 `-DKMS_TEST_STUB -I tests/stub`；CRL/链测试链接 `-lcrypto`。stub 内固定测试密钥仅用于使验签可测，不替代真机验签；证书链验证不调用 PKCS#11。
> - 构建与测试命令口径（唯一，本契约全文适用）：`make build KMS_TEST_STUB=1`；`make unit KMS_TEST_STUB=1`；`make integration KMS_TEST_STUB=1`；`make test KMS_TEST_STUB=1`。凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指 `KMS_TEST_STUB=1` 的编译期展开；分析命令只在同一 CFLAGS 上追加对应 flag 与 `-lcrypto`，不引入第二套变量。

1. CRL 生成与验签（C3-06）：用 HSM 子 CA 私钥句柄签发 CRL，签出 CRL 用 stub 测试公钥/CA 证书 `X509_CRL_verify` 验签通过 — 验证方式：`tests/unit/test_crl_issuer.c` 构造 `KmsCrlParams` 与吊销条目数组，经 `kms_crl_issue` 生成 CRL（DER 与 PEM 两条导出路径均覆盖），断言返回 0、`X509_CRL_verify(crl, ca_pubkey) == 1`（`ca_pubkey = kms_stub_get_test_pubkey()`）；断言 `kms_crl_export_der` / `kms_crl_export_pem` 输出非空且可被 OpenSSL 回读（`d2i_X509_CRL` / `PEM_read_bio_X509_CRL`）。对应 C3-06。
2. CRL 必要字段与吊销条目正确（C3-06）：CRL 含 issuer、`thisUpdate` / `nextUpdate`、吊销条目、CRL Number 扩展，字段逐项可回读 — 验证方式：`tests/unit/test_crl_issuer.c` 用 `X509_CRL_get_issuer` / `X509_CRL_get0_lastUpdate` / `X509_CRL_get0_nextUpdate` / `X509_CRL_get0_by_serial` / `X509_REVOKED_get0_revocationDate` / `X509_CRL_get_ext_d2i(NID_crl_number)` 读回，断言 issuer CN 与参数一致、`nextUpdate > thisUpdate` 且差值等于 `validity_days`、每个吊销条目的序列号与时间与入参逐项一致、`reason_code != -1` 时 reason 扩展存在且值一致；字段与条目正确率 = 100%（见量化阈值）。
3. CRL 签名经 PKCS#11 `C_Sign` 委托（C3-06）：OpenSSL 只构造 CRL 与计算摘要，签名唯一经 `kms_crypto_sign` → `C_Sign` — 验证方式：`tests/unit/test_crl_issuer.c` 在 `kms_stub_reset` 后生成一次 CRL，断言 `kms_stub_call_count("C_Sign") >= 1`、`kms_stub_call_log` 含 `C_Sign` 记录、`kms_stub_sign_input_count() == 1` 且 `kms_stub_sign_input_log` 的 `in=<n>` 与委托层实际传给 `C_Sign` 的摘要封装（SHA-256 DigestInfo）长度一致，签名唯一经 `C_Sign` 完成；再生成 N 次断言次数随生成次数递增；`kms_stub_get_test_pubkey()` 验签成功。源码审查 `src/crl_issuer.c` 只使用会话/私钥句柄、公开参数与签名缓冲，无私钥字段与导出接口；`src/cert_chain.c` 无 `C_Sign`（纯公开验证）。签名委托率 = 100%（见量化阈值）。
4. 私钥不出 HSM（C3-06）：CRL 签名全程无私钥材料进入应用内存 — 验证方式：`tests/unit/test_crl_issuer.c` 断言 `KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`、`kms_crl_issue` 输出仅为 CRL；stub 调用日志证明应用侧只调用 `C_Sign`、无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 读取私钥的请求；源码审查 CRL 路径接口无私钥入参/出参、无导出接口调用。固定测试私钥只在 stub 内、标注仅测试用。
5. CKA 属性与禁用句柄拒绝（C3-06）：CRL 签名前读回 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`，禁用/失效句柄签名被拒绝 — 验证方式：`tests/unit/test_crl_issuer.c` 经 `kms_stub_bind_sign_key` 绑定有效句柄断言生成+验签成功；绑定被 `kms_key_disable` 禁用的句柄后断言 `kms_crl_issue` 返回可控错误码且 `kms_stub_sign_reject_count() >= 1`；用 `kms_stub_get_attribute(session, handle, CKA_SENSITIVE)` 断言返回 1、`kms_stub_get_attribute(session, handle, CKA_EXTRACTABLE)` 断言返回 0，与阶段 2 `key_manager` 生成/检索时内部校验的 CKA 口径一致。本项写死采用**方案 a**（stub 扩展 CKA 读回钩子，直接断言属性值）；**不采用方案 b**（仅断言内部校验返回 0 + `meta.disabled`），后者无法独立核对 HSM 对象实际属性值、证据强度更低。
6. OCSP 响应签名接口签名定义存在（C3-07）：`src/ocsp_sign.h` 含 `kms_ocsp_sign_response` 的完整入参/出参声明，为阶段 4/5 预留，不实现服务 — 验证方式：`tests/unit/test_ocsp_sign_decl.c` 编译期 `_Static_assert` 声明存在且签名类型与约定一致（未求值上下文、不需链接实现）；evaluator 源码核对 `src/ocsp_sign.h` 存在唯一函数声明、无 `.c` 实现、无 OCSP 服务/响应字节生成逻辑，头注释含阶段 4/5 预留说明。源文件与接口签名唯一口径见「交付物」，无二选一。
7. 证书链验证正例（C3-08）：根→子 CA→终端三级链可验证，信任锚明确 — 验证方式：`tests/unit/test_cert_chain.c` 运行时构造三级链（根自签证书经 `C_Sign` 自签、子 CA/终端经 S3.2 签发接口），调用 `kms_chain_verify(leaf, intermediates, 1, root, err, cap)` 断言返回 `KMS_CHAIN_OK` 且 `err` 为空；断言仅传根为信任锚、不从系统默认 CA 库取锚点（源码审查 `X509_STORE` 只 `X509_STORE_add_cert(trust_anchor)`，无 `X509_STORE_set_default_paths` / `SSL_CERT_FILE` 依赖）。链验证成功率 = 100%（见量化阈值）。
8. 证书链验证负例（C3-08）：缺失中间证书、篡改链节点、错误信任锚时验证失败 — 验证方式：`tests/unit/test_cert_chain.c` 三条负例逐条断言 `kms_chain_verify` 返回 `KMS_CHAIN_ERR_VERIFY` 且 `err` 非空：① `untrusted` 传空/`untrusted_count=0`（缺子 CA）；② 篡改终端证书字节后重新 `d2i_X509` 再验（签名失配）；③ 用另一张自签根作 `trust_anchor`（锚点不匹配）。可追加 `CA:FALSE` 中间节点与 pathLen 越界负例。负例拒绝率 = 100%（见量化阈值）。
9. CK_RV 全检查与错误路径无泄漏：`C_Sign` 注入失败时 CRL 生成返回可控错误码，X509_CRL/扩展/BIO/会话对象完整释放 — 验证方式：`tests/unit/test_crl_issuer.c` 用 `kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR)` 与 `CKR_BUFFER_TOO_SMALL` 逐条注入，断言返回负错误码、`kms_stub_live_object_count` 回到基线、`kms_crl_sig_buffer_zeroized() == 1`；同一负例在 `-fsanitize=address,undefined` 下运行报错数 = 0；源码审查 CRL 路径每个 PKCS#11 调用逐条判断 `CK_RV`（检查覆盖率 100%）。证书链模块无 PKCS#11 调用，负例同样在 sanitizer 下验证对象/会话释放（验收项 8）。
10. 安全审计项（涉及 CRL 签名密钥与证书链必填）：列出 6 类条目及验证方式 — 验证方式：`docs/design/crl-and-chain.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论（6 类见「安全硬指标」）；evaluator 核对文档存在、条目齐全，并与验收项 3/4/5/7/8/9/11 一一对应；文中明确固定测试私钥仅测试用、CRL 签名委托 HSM、无私钥进入应用内存、链验证信任锚仅根 CA。
11. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 `-lcrypto`）+ 集成全流程 — 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 汇总 `src/crl_issuer.c` / `src/cert_chain.c` 行覆盖率 ≥ 80%；`tests/integration/test_crl_chain.c` 断言「策略加载 → CSR 解析 → 策略校验 → 子 CA/终端签发 → CRL 生成并验签 → 链验证成功 → OCSP 声明编译期存在」全流程，逐步断言返回值并清理所有对象/会话，退出码 0、无内存/句柄泄漏（同验收项 9 的 sanitizer 口径）。

## 安全硬指标（必填）

- 私钥不出 HSM：CRL 签名接口只接受公开参数、吊销条目与私钥**句柄**，不设私钥材料入参/出参；签名唯一经 `kms_crypto_sign` → `C_Sign` 在 HSM 内完成，应用只持句柄与公开材料（CRL/证书/公钥）；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 断言接口未暴露私钥；CRL 路径不得引入任何导出接口，`kms_key_export_private_attempt` 仅存在于阶段 2 测试路径、不进入 CRL 路径。证书链验证为纯公开材料操作、无私钥入参。验证方式：验收项 3/4/11 的 C 断言 + 源码审查；固定测试私钥只在 stub 内、标注仅测试用。
- CKA 属性：CRL 签名密钥（`key_manager` 生成/检索）满足 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`，签名前断言；禁用（`CKA_DISABLED=true`）句柄签名必须由 HSM 拒绝，CRL 生成返回可控错误码。验证方式：验收项 5 的 C 断言（`kms_stub_get_attribute` 直接读回 `CKA_SENSITIVE`/`CKA_EXTRACTABLE` 并断言 1/0 + `kms_stub_bind_sign_key` + `kms_key_disable` + `kms_stub_sign_reject_count`）。本项写死采用**方案 a**（stub 扩展 CKA 读回钩子，可直接断言属性值）；**不采用方案 b**（仅断言内部校验返回 0 + `meta.disabled`），理由同验收项 5。
- mTLS：不适用（远程 mTLS 服务属阶段 4，spec-3 范围声明）；理由写入 `docs/design/crl-and-chain.md`。
- CK_RV：CRL 签名路径每个 PKCS#11 调用（本 sprint 主要是 `C_Sign`）逐条检查 `CK_RV`，`CKR_BUFFER_TOO_SMALL` 与一般失败区分处理；注入失败时错误路径完整清理对象/会话并返回可控错误码；证书链模块无 PKCS#11 调用，在文档中注明「不适用 + 理由」。验证方式：验收项 9 的注入负例 C 断言 + 源码审查逐条判断（检查覆盖率 100%）。
- 内存锁定与零化：CRL 摘要缓冲、TBS 临时量、签名输出缓冲用 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）锁定并用后显式零化；长度先校验再拷贝；所有 `X509_CRL` / `X509_REVOKED` / `X509V3_EXT` / `X509_STORE` / `X509_STORE_CTX` / `BIO` 在成功与错误路径完整释放，杜绝越界/UAF/句柄泄漏。验证方式：`kms_crl_sig_buffer_zeroized() == 1` 的 `volatile` 逐字节回读断言（验收项 9/11），ASan/UBSan 报错数 = 0。
- PIN 不硬编码：不引入 PIN 获取与登录逻辑，复用阶段 2 `pin_provider` / `pkcs11_adapter` 口径（会话由 `session_pool` 提供），源码与夹具无任何口令字面量。验证方式：源码审查新模块无 PIN / password 字面量与登录调用；理由写入 `docs/design/crl-and-chain.md`。
- 审计脱敏：安全审计清单定义「日志不记录 PIN、私钥、CRL/OCSP 签名摘要原文与签名位串，只记录 CRL 序列号、吊销条目序列号、证书/密钥句柄、结果码与时间戳」；`kms_stub_sign_input_log` 只记长度不记数据；本 sprint 只落清单与验证方式，审计日志实体输出属阶段 5，不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto && ./<test_bin> && gcov src/crl_issuer.c src/cert_chain.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_crl_issuer.c` 与 `tests/unit/test_cert_chain.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 各对 N=1000 次循环计时：「构造 CRL → `C_Sign` 委托签名 → `X509_CRL_verify` 验签」与「构造三级链 → `kms_chain_verify` → 释放对象」，输出单次平均耗时（本机 stub 固定测试密钥，非真实 HSM；链验证为纯 OpenSSL 路径）。
- 基线：单次 CRL 生成 + 验签平均 < 5 ms（本机 stub mock 口径，与 S2.1/S2.2/S2.3/S3.1/S3.2 基线口径一致）；单次链验证平均 < 2 ms（纯 OpenSSL 验证，无 HSM 签名）；耗时与 `C_Sign` 调用次数成线性，无对象/句柄泄漏累积。
- 阈值：CRL 生成 + 验签 < 5 ms/次、链验证 < 2 ms/次；超出判定性能回退，不予 PASS。注明该数值为 stub mock / 本机 OpenSSL 测量、真机 HSM 签名性能不同；真机基线替换列入 `docs/design/crl-and-chain.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + `-lcrypto` 链接 + 运行 C 单测 + `gcov` 汇总 `src/crl_issuer.c` / `src/cert_chain.c`
- CRL 验签成功率 = 100%：`X509_CRL_verify == 1`（验收项 1/11）
- CRL 字段与吊销条目正确率 = 100%：issuer、`thisUpdate`/`nextUpdate`、序列号/吊销时间/reason、CRL Number 读回与入参逐项一致（验收项 2）
- 签名委托率 = 100%：每次 CRL 生成 `kms_stub_call_count("C_Sign")` 与 `kms_stub_sign_input_count()` 各增加 ≥ 1，签名唯一经 `C_Sign`（验收项 3/11）
- OCSP 接口声明检查通过率 = 100%：`test_ocsp_sign_decl.c` 编译期断言通过 + 源码核对头文件存在唯一完整声明、无实现（验收项 6）
- 链验证成功率 = 100%：根→子→终端正例 `kms_chain_verify == KMS_CHAIN_OK` 且信任锚仅根 CA（验收项 7）
- 链验证负例拒绝率 = 100%：缺中间证书、篡改节点、错误信任锚均返回 `KMS_CHAIN_ERR_VERIFY` 且 `err` 非空（验收项 8）
- CK_RV 检查覆盖率 = 100%：CRL 签名路径每个 PKCS#11 调用点逐条判断，注入失败负例返回可控错误码（验收项 9）
- 敏感缓冲零化检查通过率 = 100%：CRL 摘要/TBS/签名缓冲用后 `volatile` 逐字节读取为 0，`kms_crl_sig_buffer_zeroized() == 1`，OpenSSL 对象与会话全部释放（验收项 9/11）
- 禁用/失效句柄拒绝率 = 100%：绑定被禁用句柄的 CRL 生成均被拒绝且 `kms_stub_sign_reject_count() >= 1`（验收项 5）
- CKA 属性读回断言通过率 = 100%：`CKA_SENSITIVE == 1`、`CKA_EXTRACTABLE == 0`（验收项 5）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- 性能：N=1000 次 CRL 生成 + 验签平均 < 5 ms/次、链验证平均 < 2 ms/次（见「性能基线」）
- stub 编译退出码 = 0（`make build KMS_TEST_STUB=1`）；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- S3.2（C3-03~05 done）：`src/cert_issuer.{h,c}`（`kms_cert_issue_terminal` / `kms_cert_issue_subca` / `KmsIssueParams`）、`src/openssl_p11_signer.{h,c}`（`kms_p11_signer_sign` / `KMS_SIGNER_*`）、`docs/design/cert-issuance.md`；本 sprint 复用其签发与签名委托能力，链验证测试用其运行时构造三级链，不修改其接口。
- S3.1（C3-01~02 done）：`src/csr_parser.{h,c}`（`KmsCsrView` / `kms_csr_parse`）、`src/cert_policy.{h,c}`（`kms_policy_load` / `kms_policy_validate`）、`tests/fixtures/cert-policy.conf`（含 `crl.uri` 键）、合法 CSR 夹具；集成测试复用「加载策略 → 解析 → 校验」链路，不修改其接口。
- 阶段 2（K2-01~10 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`、`src/key_manager.{h,c}`（`kms_key_generate` / `kms_key_disable` / `KMS_KEY_META_PRIVATE_FIELD_COUNT`）、`src/crypto_ops.{h,c}`（`kms_crypto_sign`）、`src/mem_guard.{h,c}`、`src/key_rotation.{h,c}`、`src/pin_provider.{h,c}`、`tests/stub/pkcs11.{h,c}`、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量；复用其锁定/零化与签名委托能力，不重复造实现。
- 阶段 1 `docs/design/ca-flow.md`（A1-02）：第 4 节密钥归属表（在线子 CA 私钥经 PKCS#11 签发终端证书与 CRL；私钥留 HSM 不导出）、吊销与链验证流程；本 sprint 不得引入导出接口、信任锚仅根 CA。
- 本机环境：OpenSSL 3.5.8（`x509.h` / `pem.h` / `x509_vfy.h`、`libcrypto.so.3`），测试链接 `-lcrypto`；不自行实现 X.509/CRL/ASN.1 结构解析。
- planner 规格 `docs/harness/artifacts/spec-3.md`（S3.3 / C3-06~08，预期路径为本契约路径唯一来源）与 `docs/harness/artifacts/tasks.md` 中 C3-06~08（保持 todo）。

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；加载 `cc-coding-standards` 技能写 C 代码；不写 `evaluation*.md`、不自批 done、不改 C3-06~08 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；不自行实现证书/CRL 结构解析、不引入私钥导出、不实现 OCSP 服务。本契约当前为草稿，冻结信息见状态区，冻结后按口径执行。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮（轮次 1 连续编号且 ≤ 3）后升级人工。
- 功能点转 done 后的 git 提交（AGENTS.md 第 6 节第 11 条）：由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(C3-06): <结论> PASS`、`feat(C3-07): <结论> PASS`、`feat(C3-08): <结论> PASS`）；未完成提交不得视为该功能点闭环。
- 本机无真实厂商库：验收仅在本机 OpenSSL / stub 可测范围内判定；生产 `C_Sign` 真机 CRL 验签、真机 CKA 与禁用句柄复核、真机性能基线替换，以及阶段 5 审计日志实体输出脱敏，均列环境验证项写入 `docs/design/crl-and-chain.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
