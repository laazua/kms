# 远程 mTLS 服务与访问控制设计（R4-01~03 / S4.1）

阶段：4 ／ sprint：S4.1 ／ 功能点：R4-01（签名接口）、R4-02（mTLS + 证书访问控制）、R4-03（IP 白名单 + 独立网络区）
不修改阶段 1 冻结产物 `docs/design/remote-interface.md`（本设计以其为输入）；安全审计与真机验证项唯一落本文。
复用阶段 2 `src/pkcs11_adapter` / `session_pool` / `key_manager` / `crypto_ops`（`kms_crypto_sign`→`C_Sign`）/ `mem_guard` / `pin_provider`，
阶段 3 `src/cert_issuer`（`kms_cert_issue_terminal` / `kms_cert_export_der`）/ `cert_policy` / `csr_parser` / `openssl_p11_signer`。
不自行实现 TLS（OpenSSL 3.5.8 `SSL_CTX`/`SSL`），不引入第三方 JSON/curl 依赖，不在应用层触碰私钥。

## 1. mTLS 双向校验边界

- **不自行实现 TLS**：传输层完全由 OpenSSL 3.5.8 `SSL_CTX`/`SSL` 提供；`src/tls_transport.c` 只做参数校验、返回值逐条检查、可读 `err` 与完整释放。
- **最低版本 TLS 1.2**：两端 `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`，`kms_tls_min_proto_version() == TLS1_2_VERSION`（C 断言）；TLS 1.3 由 OpenSSL 3.5.8 自动支持；禁用低版本；依赖 OpenSSL 安全默认禁用弱套件，禁用压缩（`SSL_OP_NO_COMPRESSION`）与重协商（`SSL_OP_NO_RENEGOTIATION`）。
- **服务端强制验客户端证书**：`SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, ...)`；`SSL_CTX_load_verify_locations` 加载测试/生产 CA；`SSL_CTX_set_client_CA_list` 下发可信 CA；`kms_tls_accept` 握手后再 `SSL_get1_peer_certificate` 确认客户端证书存在；无客户端证书/验证失败 → `SSL_accept` 失败返回 `KMS_TLS_ERR_VERIFY`/`KMS_TLS_ERR_SSL`，**不能调用签名接口**。
- **客户端验服务端证书 + 主机名**：`SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ...)`；`kms_tls_connect` `SSL_set1_host(ssl, expect_host)` 校验服务端证书与主机名（SAN/CN，服务端证书 CN=`localhost` + SAN `DNS:localhost,IP:127.0.0.1`）；`SSL_get_verify_result == X509_V_OK`；错误 CA/过期/主机名不符握手失败。
- **边界**：mTLS 边界在 `kms_rest_server_handle_conn` 入口；握手成功后才进入 IP/ACL/签名；任一拒绝返回负码并完整释放 `SSL`/`SSL_CTX`/`X509`/会话。客户端私钥仅由调用方提供路径供 OpenSSL 加载，不进入 HSM 应用层，不输出。

## 2. TLS 最低版本与套件口径

- 最低 `TLS1_2_VERSION`；支持 TLS 1.3；无 `SSLv2/SSLv3/TLS1.0/TLS1.1`；无压缩；无重协商；依赖 OpenSSL 默认安全套件，不显式放宽弱套件。
- 源码可核对：`SSL_CTX_set_min_proto_version(...TLS1_2_VERSION)`（两端）、`kms_tls_min_proto_version()`。

## 3. 证书身份 → ACL 映射（R4-02）

- 取客户端证书 Subject CN：`X509_get_subject_name` + `X509_NAME_get_index_by_NID(NID_commonName)` + `X509_NAME_get_entry` + `X509_NAME_ENTRY_get_data`；CN 缺失/过长/非可打印/含内嵌 NUL → `KMS_ACL_ERR_DENIED`。
- 简单行格式 `allow <subject_cn> <ops> <key_id,...>`；`#` 注释；`ops` 十进制位掩码位 `1<<(op-1)`（`KMS_SIGN_OP_SIGN=1`→1、`KMS_SIGN_OP_ISSUE=2`→2、均可→3）；`key_id,...` 逗号列表；最大 `KMS_ACL_MAX_ENTRIES=64`、`KMS_ACL_MAX_KEY_IDS=16`；非法行拒绝加载。
- **最小权限**：`kms_acl_authorize(entries,count,peer_cert,op,key_id)` 仅对表中明确 (CN ∧ op位 ∧ key_id) 放行；未授权 CN、越权 op、越权 key_id、字段异常、空表一律 `KMS_ACL_ERR_DENIED`；**拒绝路径不调用 `C_Sign`**（`kms_stub_call_count("C_Sign")` 未增加，C 断言）。
- 服务端顺序：mTLS → 源 IP → （结构化解析取 op/key_id）→ 证书 ACL → HSM 会话 → 签名/签发；签名始终在全部检查通过后发起。

## 4. IP / 网络区隔离（R4-03）

- 源 IP 白名单：简单行格式 `allow <IPv4 点分十进制|CIDR>`；`#` 注释；IPv4 严格解析；CIDR `/0-32`；最大 `KMS_IP_ACL_MAX_RULES=64`；非法格式拒绝加载。
- `kms_ip_acl_check(acl, src_ip)` 逐条精确/CIDR 掩码匹配；命中 `KMS_IP_ACL_OK`，否则 `KMS_IP_ACL_ERR_DENIED`；非法/非 IPv4/空表源拒绝；**拒绝路径不调用 `C_Sign`**。
- 源 IP 由调用方注入 `kms_rest_server_handle_conn(..., src_ip, ...)`（配置模拟口径唯一，不依赖真实 IP 欺骗）；允许路径同时使用 loopback `127.0.0.1` 取真实对端地址。
- **独立网络区**：`config/kms-server.conf.example` `listen_addr=127.0.0.1`（独立网络区绑定地址）、`port`、`network_zone=dmz-kms`；服务部署在独立网络区，源地址不在白名单一律拒绝；本 sprint 不实现多实例/故障转移（归 S4.2）。

## 5. 请求/响应无私钥边界（R4-01）

- wire 固定字段子集小 JSON：`op`/`digest`/`data_b64`/`key_id`/`alg`/`template`；**未知字段（尤其私钥类字段 `privateKey`/`private`/`pin`/`seed`/`secret`/`private_key`/…）一律拒绝**；`data_b64` 用 OpenSSL `EVP_DecodeBlock` 解码，不引入第三方 JSON；`0 < data_len <= KMS_SIGN_REQ_MAX_DATA(1MiB)`；`key_id < 64`；长度先校验再拷贝。
- 请求只含公开待签数据/摘要、密钥标识、模板参数；`KmsSignRequest`/`KmsSignResponse` 无任何私钥材料字段；响应只含 `sig`/`cert_der`（线上 `sig_b64`/`cert_der_b64`）；`kms_sign_wire_no_private_field` 断言私有字段被拒；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 沿用阶段 2。
- `op=SIGN`：OpenSSL 只准备摘要，签名唯一经 `src/openssl_p11_signer` → `kms_crypto_sign` → **`C_Sign` 在 HSM 内完成**；应用只持句柄；`kms_stub_call_count("C_Sign")` +1、`kms_stub_sign_input_count()` +1；N 次线性递增。
- `op=ISSUE`：`key_id` 经 `kms_key_find_by_label` 取子 CA 私钥句柄；复用 `kms_cert_issue_terminal` + `kms_cert_export_der`；CSR（公开）+ 模板公开标量子集（`issuer_cn`/`serial`/`validity_days`/`pathlen`/`crl_uri`/`key_algorithm`，可空）；签发经 `kms_p11_signer_sign`→`C_Sign`；输出公开证书 DER。
- **无私钥导出**：源码无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 读私钥、无导出接口进入服务路径；`kms_key_export_private_attempt` 不在本 sprint 服务路径。

## 6. 内存锁定与零化

- 请求 wire 缓冲、`data_b64` 解码缓冲、CSR、签名临时缓冲、证书 DER 临时缓冲、响应 sig/cert、PIN 副本经 `mem_guard` `kms_mem_lock`/`kms_mem_unlock_zero`/`kms_mem_zeroize` 锁定并用后显式零化；`volatile` 逐字节回读；长度先校验再拷贝；无越界/UAF/长度错误。
- 所有 `SSL_CTX`/`SSL`/`X509`/`KmsKeyMeta`/`KmsSignRequest`/`KmsSignResponse`/会话（`kms_pool_release`）在成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan 报错数 0。

## 7. CK_RV 全检查

- 签名路径每个 PKCS#11 调用（`C_Sign`、`C_FindObjectsInit`/`C_FindObjects`/`C_FindObjectsFinal`、`C_GetAttributeValue`、`C_GenerateKeyPair` 等）逐条检查 `CK_RV`；`CKR_BUFFER_TOO_SMALL` 与一般失败区分；错误路径完整关闭会话/释放对象/SSL 并返回可控错误码。
- `C_Sign` 注入 `CKR_GENERAL_ERROR`/`CKR_BUFFER_TOO_SMALL`（`kms_stub_set_rv`）返回负错误码，对象数回基线；`op=SIGN` 失败 `KMS_SIGN_REQ_ERR_SIGN`/`KMS_SIGN_REQ_ERR_PKCS11`；`op=ISSUE` 失败 `KMS_SIGN_REQ_ERR_PKCS11`/`KMS_SIGN_REQ_ERR_SIGN`；C_Sign 检查覆盖率 100%。
- `src/tls_transport.c` 每个 OpenSSL 调用逐条检查返回值并写可读 `err`。

## 8. PIN 口径

- PIN 不硬编码；复用阶段 2 `pin_provider`（环境变量 / 受控文件 / 外部代理）+ `session_pool`（`kms_pool_init(pin_env_name...)` 仅环境变量名）；PIN 经 `mem_guard` 锁定用后零化；配置样例只写环境变量名（`pin.env=KMS_PIN`），无任何口令字面量；源码/测试夹具无 PIN/password 字面量；PIN 不进请求/响应/日志。
- `config/kms-server.conf.example` 含 `tls.*`/`acl.file`/`ip_acl.file`/`listen_addr`/`port`/`network_zone` 等键，无 PIN 字面量。

## 9. CKA 属性：不适用 + 理由

本 sprint **不生成任何密钥**；签名/签发所用子 CA 私钥由阶段 2 `key_manager` 在 HSM 内生成并已校验 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；本 sprint 仅按标签/句柄检索复用（`kms_key_find_by_label`），不重复造 CKA 校验、不新增生成路径；验证复用阶段 2/3 已有 CKA 断言与 `kms_stub_get_attribute` 读回。

## 10. 审计脱敏字段白名单

允许记录：密钥标识 `key_id`、操作类型 `op`、结果码、时间戳、会话/对象句柄（数字）、`C_Sign` 记录仅记 `sess=<n>,in=<n>,out=<n>` 长度（`kms_stub_sign_input_log` 只记长度不记原文）。
**禁止记录**：私钥、PIN、待签原文、签名位串、CSR 私钥、任何私钥类字段；请求/响应/日志不含私钥或 PIN；C 断言测试日志不含 `PIN=`/`private`/`BEGIN PRIVATE KEY` 等敏感串。审计日志实体输出属阶段 5/S4.2，本 sprint 不构成功能验收。

## 11. 安全审计清单（6 类 + mTLS/访问控制，逐条验证方式与结论）

1. **私钥不出 HSM**：请求 wire/`KmsSignRequest`/`KmsSignResponse` 无私钥材料；签名唯一经 `kms_crypto_sign`→`C_Sign`；签发复用 `kms_cert_issue_terminal`；`kms_sign_wire_no_private_field`；源码无 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT` 私钥读取与导出；固定测试密钥仅 stub/测试夹具、标注仅测试用。验证：验收 2/3/10 + 源码审查 + C 断言。**结论 PASS**。
2. **CKA 属性**：不适用 + 理由（见第 9 节）；本 sprint 不生成密钥；`CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false` 由阶段 2 保证。**结论 PASS（不适用）**。
3. **CK_RV 全检查**：见第 7 节；注入负例 + 对象数回基线。**结论 PASS**。
4. **内存锁定与零化**：见第 6 节；`volatile` 回读 + `kms_stub_live_object_count` 回基线 + ASan/UBSan 0。**结论 PASS**。
5. **PIN 不硬编码**：见第 8 节；配置样例核对 + 源码审查。**结论 PASS**。
6. **审计脱敏**：见第 10 节；C 断言 + 字段白名单。**结论 PASS**。

附加（mTLS/访问控制，本 sprint 涉及网络/认证必填）：

7. **mTLS 双向校验**：服务端 `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、客户端 `SSL_VERIFY_PEER`+`SSL_set1_host`；无客户端证书握手失败且 C_Sign 未增加（验收 4/5/9）。**结论 PASS**。
8. **TLS 1.2+ 最低版本**：两端 `TLS1_2_VERSION`；`kms_tls_min_proto_version()==TLS1_2_VERSION`；TLS 1.3；禁用低版本/弱套件。**结论 PASS**。
9. **证书访问控制拒绝路径**：未授权 CN / 越权 op / 越权 key_id / 字段异常 → `KMS_ACL_ERR_DENIED` 且 C_Sign 未增加（验收 6）。**结论 PASS**。
10. **IP 白名单拒绝**：非白名单 src_ip → `KMS_IP_ACL_ERR_DENIED` 且 C_Sign 未增加（验收 7）。**结论 PASS**。
11. **请求/响应无私钥**：见第 5 节（验收 2/10）。**结论 PASS**。
12. **无 SSL/会话对象泄漏**：`SSL_CTX`/`SSL`/`X509`/会话成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan 0（验收 11/13）。**结论 PASS**。

## 12. stub/生产差异与真机环境验证项（本机不作为 PASS/FAIL 条件）

本机无厂商 PKCS#11 库/SoftHSM；本机仅在 stub 口径（`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`、`-lssl -lcrypto -lpthread`、stub 固定测试密钥使 mTLS/验签可测）判定；生产构建 `PKCS11_INC`/`PKCS11_LIB` 指向厂商头文件与动态库，不因缺库在本机判定。

**stub/生产差异**：stub `C_Sign` 用一次性测试密钥对摘要/DigestInfo 做真实 PKCS#1 v1.5 签名使验签可测，不模拟真实 HSM 隔离/访问控制/性能；生产 `C_Sign` 在厂商 HSM 内完成，应用只持句柄；mTLS 测试证书为一次性测试密钥，源夹具 `tests/fixtures/tls/gen_tls_fixtures.sh` + `README.md`，运行时生成输出 `target/tls/`（仅测试用、不进生产构建、不写 `tests/fixtures/tls/`、`target/` 不提交）。

**真机环境验证项**（具备厂商库/SoftHSM 与真实证书的环境复验）：
- 生产 `PKCS11_INC`/`PKCS11_LIB` 厂商库真实 `C_Sign` 在 HSM 内签名验签、CK_RV 口径、`C_FindObjects*` 检索真实标签。
- 真实 CKA 读回 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`、禁用句柄拒签、私钥不可导出尝试被拒。
- 真机 mTLS 部署：真实 CA/证书链/吊销状态复核、主机名/SAN、TLS 1.2/1.3 协商、禁用弱套件、独立网络区绑定与防火墙、真实对端地址取 IP。
- 真机性能基线替换：本机 stub loopback 数值（握手+签名+验签/纯握手，N=100）不代表真实 HSM/网络延迟；契约本机阈值（纯握手 <5ms、全流程 <10ms）在本机慢速口径下逐项诚实输出，真机基线重测。本机实测纯握手 ~5–6ms（本机 4 核 OpenSSL 3.5.8 + stub + socketpair/TCP loopback）边界，全流程 ~8–10ms/次 <10ms。
- 审计日志实体输出与脱敏落地、配置集中管理、多实例/故障转移、客户端超时/重试/故障转移、运维接口属 S4.2/阶段 5。

## 修订注记

- 2026-11-30 SPRINT-TLS-FIXTURES-TARGET：evaluator ses_independent_0_2 复核，仅将运行时 TLS 测试夹具产物路径由 `tests/fixtures/tls/` 生成证书改为 `target/tls/`，源夹具 `tests/fixtures/tls/gen_tls_fixtures.sh`+`README.md` 保留；不改变 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 任一安全语义。
