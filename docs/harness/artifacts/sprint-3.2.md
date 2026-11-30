# Sprint 3.2：终端/子 CA 签发 + OpenSSL 委托签名

角色：generator
会话ID：ses_generator_3_2
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-03（用 HSM 子 CA 私钥签发终端证书，证书可验签）、C3-04（签发子 CA 证书，CA:TRUE/FALSE、KeyUsage、CRLDistributionPoints 扩展正确）、C3-05（OpenSSL ENGINE/provider 委托签名经 PKCS#11 由 HSM 完成，不自行解析证书结构）。本 sprint 复用 S3.1 的 CSR 解析/策略校验，负责证书结构构造与签名委托；不实现 CRL/OCSP/链验证（归 S3.3）。

## 交付物

- `src/cert_issuer.h` / `src/cert_issuer.c`（C3-03、C3-04）：终端证书签发与子 CA 证书签发。入参只接受 `KmsCsrView`（S3.1 结构化视图）、签发策略与 HSM 私钥**句柄**，不设任何私钥材料入参/出参。用 OpenSSL 3.5.8 的 `X509` / `X509V3_EXT` 构造证书：Subject / SAN / KeyUsage / BasicConstraints **来自 `KmsCsrView`**（S3.1 结构化视图，该视图字段清单中**无** CRLDistributionPoints）；CRLDistributionPoints **不从 CSR 视图取**，而是来自签发策略/证书模板提供的**预设 CRL URI**（唯一夹具来源为 `tests/fixtures/cert-policy.conf` 的 `crl.uri` 键，见验收项 2）；生成 TBS 后按证书模板与 HSM 密钥类型决定签名算法与摘要，签名经 `src/openssl_p11_signer` 桥接委托 HSM，写回签名得到完整证书（DER/PEM 输出，公开材料）。不自行实现 ASN.1 / DER / X.509 证书结构解析。
- `src/openssl_p11_signer.h` / `src/openssl_p11_signer.c`（C3-05）：OpenSSL ↔ PKCS#11 签名委托桥接（等价 ENGINE/provider 委托点）。OpenSSL 负责构造证书与计算摘要（如 SHA-256，RSA 按 PKCS#1 v1.5 `DigestInfo` 封装，EC 按 ECDSA 裸摘要）；最终签名**唯一**经阶段 2 `crypto_ops.h` 的 `kms_crypto_sign(session, private_handle, digest, ...)` → `C_Sign` 在 HSM 内完成。桥接只持有会话句柄、私钥句柄、摘要与签名缓冲，不接收、不缓存、不导出私钥字节。
- `tests/stub/pkcs11.h` / `tests/stub/pkcs11.c`（扩展，仅测试用）：在现有 `C_Sign` 与 `kms_stub_call_log` / `kms_stub_call_count` / `kms_stub_set_sign_output` 基础上扩展：① `C_Sign` 调用序列记录（含每次调用的会话/数据长度，可经调用日志回读），证明签发路径确走 `C_Sign`；② 用**固定测试 RSA 密钥**在 stub 内对 `DigestInfo` 做真实签名，使签出的证书可用对应公钥 `X509_verify` 验签通过——该测试密钥只存在于 stub 内部、模拟 HSM 内私钥，**仅测试用、非生产适配**，源码注释与 `docs/design/cert-issuance.md` 均标注；③ `kms_stub_reset` 清理调用记录与测试密钥状态；④ **CKA 属性读回钩子** `kms_stub_get_attribute(session, handle, CKA_SENSITIVE / CKA_EXTRACTABLE)`，返回对应布尔属性的读回值（1/0，读取失败返回 -1），供验收项 6 直接断言 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；⑤ **测试公钥获取接口** `kms_stub_get_test_pubkey()`，返回 stub 内固定测试 RSA 公钥对应的 OpenSSL `EVP_PKEY*`（仅公开公钥，供验收项 3 的 `X509_verify` 使用），不返回任何私钥材料。以上 ④⑤ 在本 sprint 的 `tests/stub/pkcs11.h` 声明、`tests/stub/pkcs11.c` 实现，均仅测试用、非生产适配。不向应用暴露任何私钥字节。
- `tests/unit/test_cert_issuer.c`、`tests/unit/test_openssl_p11_signer.c`：C 单元测试，真实断言（断言失败即非零退出），不以 shell `grep` 充当功能单元测试；覆盖终端/子 CA 签发字段正确性、`X509_verify` 验签、`C_Sign` 调用次数与序列、CK_RV 注入失败负例、禁用句柄拒绝、扩展读回与零化检查。
- `tests/integration/test_cert_issue.c`：C 集成测试，真实 C 断言，覆盖「加载 `tests/fixtures/cert-policy.conf` → 解析合法 CSR → 策略校验 → 终端/子 CA 签发 → 证书验签」跨模块协作，逐条断言返回值并在成功/错误路径完整释放 X509/扩展/BIO/会话对象，无内存与句柄泄漏。
- `Makefile` 与 `tests/run.sh`（实现阶段扩展，本轮不改）：将新增 `src/cert_issuer.c` / `src/openssl_p11_signer.c` 纳入 `SRC` 与 `tests/run.sh` 的 C 测试编译链，沿用 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub` 映射、`PKCS11_INC` / `PKCS11_LIB` 变量与 `-lcrypto`（本机 libcrypto.so.3）链接；不引入第二套变量。
- `docs/design/cert-issuance.md`（安全审计项，涉及证书/密钥必填）：签发流程与扩展约束、OpenSSL ↔ PKCS#11 签名委托边界、stub 固定测试密钥仅测试用说明、6 类安全审计条目及验证方式、stub/生产差异与真机环境验证项；与 `docs/design/ca-flow.md` 的密钥归属表一致。
- 不改动 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`，不把 C3-03~05 从 todo 移到 doing，本轮不写 C 代码、不改 Makefile/stub、不跑测试。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1/S2.2/S2.3 与 S3.1，主 Agent 已探查）：有 OpenSSL 3.5.8（`x509.h` / `pem.h`、`libcrypto.so.3`）与 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件与库、无 SoftHSM。本 sprint 用 OpenSSL 构造/解析 X.509 证书结构，签名经 PKCS#11 `C_Sign` 委托，stub 用固定测试密钥完成可验签的真实签名。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头文件与动态库；生产签名经厂商库 `C_Sign` 在 HSM 内完成，应用只持句柄。本机无厂商库，生产构建不因缺库在本机判定 PASS/FAIL，列环境验证项。
> - stub 测试构建路径：`KMS_TEST_STUB=1` 追加 `-DKMS_TEST_STUB -I tests/stub`；签发测试链接 `-lcrypto`。stub 内固定测试密钥仅用于使验签可测，不替代真机验签。
> - 构建与测试命令口径（唯一，本契约全文适用）：`make build KMS_TEST_STUB=1`；`make unit KMS_TEST_STUB=1`；`make integration KMS_TEST_STUB=1`；`make test KMS_TEST_STUB=1`。凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指 `KMS_TEST_STUB=1` 的编译期展开；分析命令只在同一 CFLAGS 上追加对应 flag 与 `-lcrypto`，不引入第二套变量。

1. 终端证书签发与验签（C3-03）：用 HSM 子 CA 私钥句柄签发终端证书，签出证书用子 CA 公钥/证书 `X509_verify` 验签通过 — 验证方式：`tests/unit/test_cert_issuer.c` 加载合法 CSR 视图与策略，经 `src/cert_issuer` 签发终端证书（DER 与 PEM 两条输出路径均覆盖），断言签发返回 0、`X509_verify(cert, ca_pubkey) == 1`、证书 Subject/SAN 与 CSR 视图逐项一致、`X509_check_ca(cert) == 0`（终端 CA:FALSE）。对应 C3-03。
2. 子 CA 证书签发与扩展字段（C3-04）：正确设置 CA:TRUE/FALSE、KeyUsage、BasicConstraints、CRLDistributionPoints 等扩展 — 验证方式：`tests/unit/test_cert_issuer.c` 签发子 CA 证书后用 `X509_check_ca` 断言 CA:TRUE、`X509_get_ext_d2i` 读回 BasicConstraints 断言 `ca == 1` 且 `pathlen` 与模板一致、读回 KeyUsage 断言含 `KU_KEY_CERT_SIGN | KU_CRL_SIGN`、读回 CRLDistributionPoints 断言含预设 URI；该预设 URI 的**唯一夹具来源**为 `tests/fixtures/cert-policy.conf` 的 `crl.uri` 键（值 `http://crl.example.com/issuer.crl`，与 S3.1 复用同一策略文件、经 `kms_policy_load` 读入，源码与夹具外均不硬编码、无第二来源），断言读回值与该键逐字节一致；**不从 CSR 视图取**（`KmsCsrView` 无此字段），避免来源冲突；终端证书断言 CA:FALSE 与策略指定 KeyUsage。扩展字段正确率 = 100%（见量化阈值）。对应 C3-04。
3. 签名委托经 PKCS#11 `C_Sign`（C3-05）：OpenSSL 只构造证书与计算摘要，签名唯一经 `kms_crypto_sign` → `C_Sign` 由 HSM 完成 — 验证方式：`tests/unit/test_openssl_p11_signer.c` 在 `kms_stub_reset` 后签发一次，断言 `kms_stub_call_count("C_Sign") >= 1`、`kms_stub_call_log` 含 `C_Sign` 记录；再签发 N 次断言 `C_Sign` 次数随签发次数递增；对比用 `kms_stub_get_test_pubkey()` 返回的 stub 测试公钥 `X509_verify` 验签成功。源码审查：`src/openssl_p11_signer.c` 只使用会话/私钥句柄、摘要与签名缓冲，无私钥字段与导出接口。对应 C3-05。
4. 不自行解析证书结构（C3-05）：复用 OpenSSL `X509` / `X509V3` 构造与解析 — 验证方式：源码审查 `src/cert_issuer.c` / `src/openssl_p11_signer.c` 无手写 ASN.1/DER 解析函数（无自定义 TLV 解析/位串拼接私钥结构）；`tests/unit/test_cert_issuer.c` 用 `X509_get_ext_d2i` / `X509_get0_pubkey` 读回字段并与写入值逐项断言一致，证明构造经 OpenSSL、读回经 OpenSSL。
5. 私钥不出 HSM：签名全程无私钥材料进入应用内存 — 验证方式：`tests/unit/test_openssl_p11_signer.c` 断言 `KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`、`kms_crypto_sign` 签名输出仅为签名值；stub 调用序列证明应用侧只调用 `C_Sign`、无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 等读取私钥的请求；源码审查签发路径接口无私钥入参/出参。固定测试密钥只在 stub 内、标注仅测试用。
6. CKA 属性与句柄校验：签发前读回 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`，禁用/失效私钥句柄签名被拒绝 — 验证方式：`tests/unit/test_cert_issuer.c` 经 `kms_stub_bind_sign_key` 绑定有效句柄断言签发+验签成功；绑定被 `kms_key_disable` 禁用的句柄后断言签发返回可控错误码且 `kms_stub_sign_reject_count() >= 1`；用 `kms_stub_get_attribute(session, handle, CKA_SENSITIVE)` 断言返回 1、`kms_stub_get_attribute(session, handle, CKA_EXTRACTABLE)` 断言返回 0，与阶段 2 `key_manager` 生成/检索时内部校验的 CKA 口径一致。
7. CK_RV 全检查与错误路径无泄漏：`C_Sign` 注入失败（如 `CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL`）时签发返回可控错误码，X509/扩展/BIO/会话对象完整释放 — 验证方式：`tests/unit/test_cert_issuer.c` 用 `kms_stub_set_rv("C_Sign", ...)` 注入失败，逐条断言签发错误码；同一负例在 `-fsanitize=address,undefined` 下运行报错数 = 0，`kms_stub_live_object_count` 回到基线（无句柄泄漏）；源码审查签发路径每个 PKCS#11 调用逐条判断 `CK_RV`。CK_RV 检查覆盖率 = 100%（见量化阈值）。
8. 安全审计项（涉及证书/密钥必填）：列出 6 类条目及验证方式 — 验证方式：`docs/design/cert-issuance.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论（6 类见「安全硬指标」）；evaluator 核对文档存在、条目齐全，并与验收项 1/2/3/5/6/7/9 一一对应；文中明确固定测试密钥仅测试用、签名委托 HSM、无私钥进入应用内存。
9. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 `-lcrypto`）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 汇总 `src/cert_issuer.c` / `src/openssl_p11_signer.c` 行覆盖率 ≥ 80%（见「量化验收阈值」）。
10. 集成测试覆盖「CSR 解析 → 策略校验 → 终端/子 CA 签发 → 证书验签」跨模块全流程，真实 C 断言 — 验证方式：`tests/integration/test_cert_issue.c` 依次加载策略文件 → 解析合法 CSR → 策略校验通过 → 签发出终端证书与子 CA 证书 → 各自 `X509_verify == 1` → 断言 C_Sign 调用次数 ≥ 签发次数 → 清理所有 OpenSSL 对象与会话；逐步断言返回值，退出码 0，无内存/句柄泄漏（同验收项 7 的 sanitizer 口径）。

## 安全硬指标（必填）

- 私钥不出 HSM：签发接口只接受 CSR 视图、策略与私钥**句柄**，不设私钥材料入参/出参；签名唯一经 `kms_crypto_sign` → `C_Sign` 在 HSM 内完成，应用只持句柄与公开材料（证书/公钥）；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 断言接口未暴露私钥；签发路径不得引入任何导出接口，`kms_key_export_private_attempt` 仅存在于阶段 2 测试路径、不进入签发路径。验证方式：验收项 3/5/10 的 C 断言 + 源码审查；固定测试密钥只在 stub 内、标注仅测试用。
- CKA 属性：`key_manager` 生成/检索的签名密钥满足 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`，签发前断言；禁用（`CKA_DISABLED=true`）句柄签名必须被 HSM 拒绝，签发返回可控错误码。验证方式：验收项 6 的 C 断言（`kms_stub_get_attribute` 直接读回 `CKA_SENSITIVE`/`CKA_EXTRACTABLE` 并断言 1/0 + `kms_stub_bind_sign_key` + `kms_key_disable` + `kms_stub_sign_reject_count`）。本项写死采用**方案 a**（stub 扩展 CKA 读回钩子，可直接断言属性值）；**不采用方案 b**（仅断言内部校验返回 0 + `meta.disabled`），因为后者只证明内部流程走通、无法独立核对 HSM 对象实际属性值，证据强度更低。
- mTLS：不适用（远程 mTLS 服务属阶段 4，spec-3 范围声明）；理由写入 `docs/design/cert-issuance.md`。
- CK_RV：签发路径每个 PKCS#11 调用（本 sprint 主要是 `C_Sign`）逐条检查 `CK_RV`，`CKR_BUFFER_TOO_SMALL` 与一般失败区分处理；注入失败时错误路径完整清理对象/会话并返回可控错误码。验证方式：验收项 7 的注入负例 C 断言 + 源码审查逐条判断（检查覆盖率 100%）。
- 内存锁定与零化：摘要缓冲、签名输出缓冲等敏感临时量用 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）锁定并用后显式零化；长度先校验再拷贝；所有 `X509` / `X509V3_EXT` / `BIO` / 扩展对象在成功与错误路径完整释放，杜绝越界/UAF/句柄泄漏。验证方式：用后 `volatile` 逐字节读取为 0（C 断言，验收项 7/10），ASan/UBSan 报错数 = 0。
- PIN 不硬编码：不引入 PIN 获取与登录逻辑，复用阶段 2 `pin_provider` / `pkcs11_adapter` 口径（会话由 `session_pool` 提供），源码与夹具无任何口令字面量。验证方式：源码审查新模块无 PIN / password 字面量与登录调用；理由写入 `docs/design/cert-issuance.md`。
- 审计脱敏：安全审计清单定义「日志不记录 PIN、私钥、签名摘要原文与签名位串，只记录证书句柄、密钥句柄、扩展字段名、结果码与时间戳」；本 sprint 只落清单与验证方式，审计日志实体输出属阶段 5，不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto && ./<test_bin> && gcov src/cert_issuer.c src/openssl_p11_signer.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_cert_issuer.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「构造证书 → `C_Sign` 委托签名 → `X509_verify` 验签」循环计时，输出单次平均耗时（本机 stub 固定测试密钥，非真实 HSM）。
- 基线：单次签发 + 验签平均耗时 < 5 ms（本机 stub mock 口径，与 S2.1/S2.2/S2.3/S3.1 基线口径一致）；签发耗时与 `C_Sign` 调用次数成线性，无对象/句柄泄漏累积。
- 阈值：平均 < 5 ms/次；超出判定性能回退，不予 PASS。注明该数值为 stub mock 测量、真机 HSM 签名性能不同；真机基线替换列入 `docs/design/cert-issuance.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + `-lcrypto` 链接 + 运行 C 单测 + `gcov` 汇总 `src/cert_issuer.c` / `src/openssl_p11_signer.c`
- 证书验签成功率 = 100%：终端与子 CA 证书 `X509_verify == 1`（验收项 1/10）
- 扩展字段正确率 = 100%：CA:TRUE/FALSE、KeyUsage、BasicConstraints（含 pathLen）读回与 CSR 视图逐项一致；CRLDistributionPoints 读回与 `tests/fixtures/cert-policy.conf` 的 `crl.uri` 预设 URI 逐字节一致（不从 CSR 视图取，验收项 2）
- 签名委托率 = 100%：每次签发 `kms_stub_call_count("C_Sign")` 增加 ≥ 1，签名唯一经 `C_Sign`（验收项 3/10）
- CK_RV 检查覆盖率 = 100%：签发路径每个 PKCS#11 调用点逐条判断，注入失败负例返回可控错误码（验收项 7）
- 敏感缓冲零化检查通过率 = 100%：摘要/签名缓冲用后 `volatile` 逐字节读取为 0，OpenSSL 对象与会话全部释放（验收项 7/10）
- 禁用/失效句柄拒绝率 = 100%：绑定被禁用句柄的签发均被拒绝且 `kms_stub_sign_reject_count() >= 1`（验收项 6）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- 性能：N=1000 次签发 + 验签平均 < 5 ms/次（见「性能基线」）
- stub 编译退出码 = 0（`make build KMS_TEST_STUB=1`）；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- S3.1（C3-01~02 done）：`src/csr_parser.{h,c}`（`KmsCsrView` / `kms_csr_parse` / `kms_csr_parse_file`）、`src/cert_policy.{h,c}`（`kms_policy_load` / `kms_policy_validate`）、`tests/fixtures/cert-policy.conf`（含本 sprint 新增的 `crl.uri` 预设 CRL URI 键，作为 CRLDistributionPoints 的唯一夹具来源）与合法 CSR 夹具；本 sprint 复用结构化视图与策略判定，不修改其接口（仅扩展该策略夹具数据）。
- 阶段 2（K2-01~10 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`、`src/key_manager.{h,c}`、`src/crypto_ops.{h,c}`（`kms_crypto_sign`）、`src/mem_guard.{h,c}`、`src/key_rotation.{h,c}`、`src/pin_provider.{h,c}`、`tests/stub/pkcs11.{h,c}`、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量；复用其锁定/零化与签名委托能力，不重复造实现。
- 阶段 1 `docs/design/ca-flow.md`（A1-02）：签发流程与密钥归属表（根 CA 只签子 CA、在线子 CA 签终端；私钥留 HSM 不导出）；本 sprint 不得引入导出接口。
- 本机环境：OpenSSL 3.5.8（`x509.h` / `pem.h`、`libcrypto.so.3`），测试链接 `-lcrypto`；不自行实现 X.509 / ASN.1 证书结构解析。
- planner 规格 `docs/harness/artifacts/spec-3.md`（S3.2 / C3-03~05）与 `docs/harness/artifacts/tasks.md` 中 C3-03~05（保持 todo）。

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；加载 `cc-coding-standards` 技能写 C 代码；不写 `evaluation*.md`、不自批 done、不改 C3-03~05 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；不自行实现证书结构解析、不引入私钥导出。本契约当前为草稿，冻结信息见状态区，冻结后按口径执行。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 功能点转 done 后的 git 提交（AGENTS.md 第 6 节第 11 条）：由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(C3-03): <结论> PASS`、`feat(C3-04): <结论> PASS`、`feat(C3-05): <结论> PASS`）；未完成提交不得视为该功能点闭环。
- 本机无真实厂商库：验收仅在本机 OpenSSL / stub 可测范围内判定；生产 `C_Sign` 真机验签与真机性能基线列环境验证项写入 `docs/design/cert-issuance.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
