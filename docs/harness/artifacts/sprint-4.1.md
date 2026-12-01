# Sprint 4.1：远程签名服务与 mTLS 接口

角色：generator
会话ID：ses_generator_4_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：R4-01（签名接口：请求含数据/摘要 + 密钥标识 + 模板参数，返回签名/证书，不含私钥）、R4-02（双向 TLS mTLS + 基于证书访问控制，TLS 1.2+）、R4-03（访问源 IP/网段限制 + 独立网络区配置）。本 sprint 复用阶段 2 的 HSM 委托签名/会话池/密钥管理与阶段 3 的签发/链验证能力，不自行实现 TLS，不在应用层触碰私钥；不实现多实例/故障转移、运维接口与配置集中管理（归 S4.2），不实现阶段 5 的全量测试/审计清单/部署文档。
> 路径口径唯一来源为 `docs/harness/artifacts/spec-4.md` 第 S4.1 节的「预期路径」，全文只采用该组文件名，无第二命名、无二选一待定项。客户端示例 `examples/mtls_client.c` 在 spec-4.md 中列于 S4.2；本 sprint 定稿为：S4.1 先提供**最小可连接/签名/验签版本**供本 sprint 集成测试驱动，S4.2 在该文件上扩展超时/重试/故障转移，路径不新增、不改名。安全审计与真机验证项唯一落 `docs/design/mtls-service.md`（新建，不修改阶段 1 冻结产物 `docs/design/remote-interface.md`；后者作为设计输入）。

## 交付物

- `src/sign_request.h` / `src/sign_request.c`（R4-01）：REST 签名请求解析与响应构造。wire 格式为固定字段子集的小 JSON（`op`、`digest`、`data_b64`、`key_id`、`alg`、`template`），`data_b64` 用 OpenSSL `EVP_DecodeBlock` 解码，不引入第三方 JSON 依赖；未知字段（尤其私钥类字段）一律拒绝。请求只含公开待签数据/摘要、密钥标识与模板参数，响应只含签名或证书，均不含私钥。接口定稿：

  ```c
  #define KMS_SIGN_REQ_OK 0
  #define KMS_SIGN_REQ_ERR_INVALID (-1)
  #define KMS_SIGN_REQ_ERR_PARSE   (-2)
  #define KMS_SIGN_REQ_ERR_RANGE   (-3)
  #define KMS_SIGN_REQ_ERR_DENIED  (-4)
  #define KMS_SIGN_REQ_ERR_SIGN    (-5)
  #define KMS_SIGN_REQ_ERR_PKCS11  (-6)
  #define KMS_SIGN_OP_SIGN 1
  #define KMS_SIGN_OP_ISSUE 2
  #define KMS_SIGN_REQ_MAX_DATA 1048576u
  #define KMS_SIGN_REQ_MAX_KEY_ID 64u

  typedef struct KmsSignRequest {
      int op;                       /* KMS_SIGN_OP_SIGN / KMS_SIGN_OP_ISSUE */
      int digest_nid;               /* NID_sha256 等 OpenSSL 摘要 NID */
      const unsigned char* data;    /* 待签数据或摘要（公开材料） */
      size_t data_len;              /* 0 < data_len <= KMS_SIGN_REQ_MAX_DATA */
      char key_id[KMS_SIGN_REQ_MAX_KEY_ID]; /* 密钥标识/标签，非私钥 */
      int key_algorithm;            /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
      const char* template_json;    /* 模板参数（KmsIssueParams 公开字段子集），可空 */
  } KmsSignRequest;

  typedef struct KmsSignResponse {
      unsigned char* sig;           /* 签名结果，调用方 kms_sign_response_free 释放 */
      size_t sig_len;
      unsigned char* cert_der;      /* ISSUE 响应：证书 DER，调用方释放 */
      size_t cert_der_len;
  } KmsSignResponse;

  int kms_sign_request_parse(const char* wire, size_t len, KmsSignRequest* out, char* err, size_t err_cap);
  int kms_sign_request_handle(CK_SESSION_HANDLE session, const KmsSignRequest* req,
                              KmsSignResponse* out, char* err, size_t err_cap);
  void kms_sign_response_free(KmsSignResponse* resp);
  int kms_sign_wire_no_private_field(const char* wire, size_t len); /* 仅测试用 */
  ```

  `op=SIGN` 时 `kms_sign_request_handle` 经 `src/openssl_p11_signer` → `src/crypto_ops` 的 `kms_crypto_sign` → `C_Sign` 委托 HSM 签名；`op=ISSUE` 时用 `key_id` 经 `kms_key_find_by_label` 取私钥句柄，复用阶段 3 `kms_cert_issue_terminal` / `kms_cert_export_der` 签发证书。成功返回 `KMS_SIGN_REQ_OK`，参数/解析/范围/拒绝/签名/PKCS#11 失败分别返回对应负码。请求缓冲与响应临时量经 `src/mem_guard` 锁定并用后零化。

- `src/tls_transport.h` / `src/tls_transport.c`（R4-02）：基于 OpenSSL 3.5.8 `SSL_CTX` 的 mTLS 传输封装，不自行实现 TLS。服务端 `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`、`SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, ...)`（无客户端证书握手即失败）；客户端 `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`、`SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ...)` + `SSL_set1_host` 校验服务端证书与主机名。TLS 1.3 由 OpenSSL 3.5.8 自动支持，最低版本恒为 TLS 1.2。接口定稿：

  ```c
  #define KMS_TLS_OK 0
  #define KMS_TLS_ERR_INVALID (-1)
  #define KMS_TLS_ERR_CONFIG  (-2)
  #define KMS_TLS_ERR_SSL     (-3)
  #define KMS_TLS_ERR_VERIFY  (-4)

  int kms_tls_server_ctx(const char* ca_file, const char* cert_file, const char* key_file,
                         SSL_CTX** out, char* err, size_t err_cap);
  int kms_tls_client_ctx(const char* ca_file, const char* cert_file, const char* key_file,
                         const char* expect_host, SSL_CTX** out, char* err, size_t err_cap);
  int kms_tls_accept(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap);
  int kms_tls_connect(SSL_CTX* ctx, int fd, SSL** out, char* err, size_t err_cap);
  int kms_tls_peer_cert(SSL* ssl, X509** out);        /* 增加引用，调用方 X509_free */
  int kms_tls_min_proto_version(void);                /* 返回 TLS1_2_VERSION，供 C 断言 */
  ```

- `src/cert_acl.h` / `src/cert_acl.c`（R4-02）：基于客户端证书 Subject CN 的访问控制。`kms_acl_load` 解析简单行格式 `allow <subject_cn> <ops> <key_id,...>`（`ops` 为十进制位掩码，位 `1<<(op-1)` 对应 `KMS_SIGN_OP_*`）；`kms_acl_authorize` 用 `X509_get_subject_name` + `X509_NAME_get_index_by_NID(NID_commonName)` 取 CN，仅对表中明确授权的操作与密钥标识放行，未授权/不在表/字段异常一律 `KMS_ACL_ERR_DENIED`。接口定稿：

  ```c
  #define KMS_ACL_OK 0
  #define KMS_ACL_ERR_DENIED  (-1)
  #define KMS_ACL_ERR_INVALID (-2)
  #define KMS_ACL_ERR_ALLOC   (-3)
  #define KMS_ACL_SUBJECT_MAX 128
  #define KMS_ACL_MAX_ENTRIES 64
  #define KMS_ACL_MAX_KEY_IDS 16

  typedef struct KmsAclEntry {
      char subject_cn[KMS_ACL_SUBJECT_MAX];
      unsigned int allowed_ops;     /* 位 1<<(op-1) */
      char key_ids[KMS_ACL_MAX_KEY_IDS][KMS_SIGN_REQ_MAX_KEY_ID];
      size_t key_id_count;
  } KmsAclEntry;

  int kms_acl_load(const char* acl_file, KmsAclEntry* out, size_t cap,
                   size_t* out_count, char* err, size_t err_cap);
  int kms_acl_authorize(const KmsAclEntry* entries, size_t count, X509* peer_cert,
                        int op, const char* key_id);
  ```

- `src/ip_acl.h` / `src/ip_acl.c`（R4-03）：访问源 IP/网段白名单。`kms_ip_acl_load` 解析简单行格式 `allow <IPv4 点分十进制或 CIDR>`，`kms_ip_acl_check` 对十进制点分 IPv4 逐条精确/CIDR 掩码匹配，命中返回 `KMS_IP_ACL_OK`，未命中返回 `KMS_IP_ACL_ERR_DENIED`。接口定稿：

  ```c
  #define KMS_IP_ACL_OK 0
  #define KMS_IP_ACL_ERR_DENIED  (-1)
  #define KMS_IP_ACL_ERR_INVALID (-2)
  #define KMS_IP_ACL_ERR_ALLOC   (-3)
  #define KMS_IP_ACL_MAX_RULES 64
  #define KMS_IP_STR_MAX 64

  typedef struct KmsIpAcl {
      char rules[KMS_IP_ACL_MAX_RULES][KMS_IP_STR_MAX];
      size_t count;
  } KmsIpAcl;

  int kms_ip_acl_load(const char* path, KmsIpAcl* out, char* err, size_t err_cap);
  int kms_ip_acl_check(const KmsIpAcl* acl, const char* src_ip);
  ```

- `src/rest_server.h` / `src/rest_server.c`（R4-01~03 装配）：单连接同步处理函数，供集成测试驱动全流程。`kms_rest_server_handle_conn` 顺序执行：mTLS 握手（要求客户端证书）→ `src/ip_acl` 源 IP 校验 → `src/cert_acl` 证书授权 → `src/sign_request` 解析与签名/签发 → 写回响应；任一步拒绝即返回对应负错误码并完整释放 SSL/对象/会话。接口定稿：

  ```c
  typedef struct KmsServerConfig {
      const char* ca_file;
      const char* server_cert;
      const char* server_key;
      const char* acl_file;
      const char* ip_acl_file;
      const char* listen_addr;   /* 独立网络区绑定地址，config 样例为 127.0.0.1 */
      int port;
  } KmsServerConfig;

  int kms_rest_server_handle_conn(const KmsServerConfig* cfg, int fd, const char* src_ip,
                                  char* err, size_t err_cap);
  ```

- `examples/mtls_client.c`：最小 mTLS 客户端（OpenSSL `SSL_*` API，不用 curl CLI，保证 C 可断言），提供 `int kms_mtls_client_call(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file, const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, char* err, size_t err_cap)` 供集成测试链接调用；`main` 置于 `#ifdef KMS_CLIENT_MAIN` 下，供人工演示。本 sprint 只覆盖连接→签名→验签；超时/重试/故障转移由 S4.2 在同一文件扩展。

- `tests/fixtures/tls/`：保留已提交源夹具 `gen_tls_fixtures.sh` + `README.md`，全部标注「仅测试用、非生产适配」。`gen_tls_fixtures.sh`（调用 `openssl req`/`openssl x509` CLI 生成）固定产出到 `target/tls/`：自签 `ca.crt`/`ca.key`、服务端 `server.crt`/`server.key`（CN=`localhost`，SAN DNS:localhost + IP:127.0.0.1）、授权客户端 `client.crt`/`client.key`（CN=`client-ok`）、未授权客户端 `unauthorized.crt`/`unauthorized.key`（CN=`client-bad`，由同一测试 CA 签发但不在 ACL 白名单）；运行后不写 `tests/fixtures/tls/`；生成证书位置唯一 `target/tls/`、仅测试用、不进入生产构建、`target/` 不提交；`README.md` 写明仅测试用、私钥为测试密钥、不进入生产构建。

- `tests/unit/test_sign_request.c`：C 单元测试，真实断言（失败即非零退出，不以 shell `grep` 充当功能单元测试）：请求解析正例/非法字段/超长拒绝、`op=SIGN` 验签成功、`op=ISSUE` 证书可回读、`kms_sign_wire_no_private_field` 私有字段拒绝、CK_RV 注入负例、零化回读、缓冲无泄漏。
- `tests/unit/test_tls_transport.c`：C 单元测试，真实断言：`kms_tls_min_proto_version() == TLS1_2_VERSION`、服务端 `SSL_CTX` 设 `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、客户端验服务端证书与 `SSL_set1_host`、无客户端证书握手失败、过期/错误 CA 证书握手失败、SSL_CTX/SSL 对象释放。
- `tests/unit/test_cert_acl.c`：C 单元测试，真实断言：授权 CN + 授权操作 + 授权 key_id 放行；未授权 CN、越权操作、越权 key_id、字段异常四类拒绝；`X509_get_subject_name` 取 CN 路径正确。
- `tests/unit/test_ip_acl.c`：C 单元测试，真实断言：`127.0.0.1` 与白名单网段命中允许；`192.0.2.10` 等非白名单源拒绝；非法格式/空表拒绝；CIDR 边界正确。
- `tests/integration/test_mtls_sign.c`：C 集成测试，真实断言，覆盖「客户端 mTLS 连接 → 签名请求 → 响应验签通过 → **无客户端证书请求被拒**（握手失败/服务端拒绝）」全流程，逐步断言返回值，SSL/会话/X509 全部释放。
- `tests/integration/test_ip_acl.c`：C 集成测试，真实断言，覆盖「授权客户端 + 白名单源 IP 成功 → **非白名单源 IP 被拒**」；源 IP 以 `src_ip` 字符串注入 `kms_rest_server_handle_conn`（配置模拟口径唯一，不依赖真实 IP 欺骗），允许路径同时使用 loopback 监听地址 `127.0.0.1` 取真实对端地址。
- `config/kms-server.conf.example`：配置样例（路径按 spec-4.md S4.1），含 `listen_addr=127.0.0.1`、`port`、`tls.ca/crt/key`、`acl.file`、`ip_acl.file`、`network_zone=dmz-kms`（独立网络区标识）等键；PIN 来源只写环境变量名，不含任何口令字面量。
- `docs/design/mtls-service.md`（安全审计项 + 真机验证项，涉及网络/认证必填）：mTLS 双向校验边界、TLS 最低版本与套件口径、证书身份→ACL 映射、IP/网络区隔离、请求/响应无私钥边界、审计脱敏字段白名单、6 类安全审计条目及验证方式、mTLS/TLS 1.2+ 与证书访问控制条目、stub/生产差异与真机厂商库环境验证项。
- `Makefile` 与 `tests/run.sh`（实现阶段扩展，本轮不改）：`Makefile` 的 `SRC := $(wildcard src/*.c)` 自动纳入 5 个新模块 `.c`；`tests/run.sh` 的 `run_c_suite` 在实现阶段加入这 5 个 `.c` 与 `examples/mtls_client.c`，并在链接链加入 `-lssl`（当前为 `-pthread -lcrypto`，本轮不改），沿用 `-DKMS_TEST_STUB -I tests/stub` 映射与 `PKCS11_INC`/`PKCS11_LIB` 变量，不引入第二套变量。
- 不改动 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`，不把 R4-01~03 从 todo 移到 doing，本轮不写 C 代码、不改 Makefile、不跑测试、不生成真实证书。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1~S3.3，主 Agent 已探查）：OpenSSL 3.5.8（`ssl.h` / `x509.h`、`libssl.so.3` / `libcrypto.so.3`）、`curl`、`gcc` / `clang` / `clang-tidy` / `gcov` / `make`、`pthread`；无厂商 PKCS#11 头文件/库、无 SoftHSM。本 sprint 用 OpenSSL `SSL_CTX` / TLS 传输能力实现 mTLS，签名/签发经 PKCS#11 `C_Sign` 委托，stub 用固定测试密钥完成可验签的真实签名。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头文件与动态库；签名经厂商库 `C_Sign` 在 HSM 内完成，应用只持句柄。本机无厂商库，生产构建不因缺库在本机判定 PASS/FAIL，列环境验证项。
> - stub 测试构建路径：`KMS_TEST_STUB=1` 追加 `-DKMS_TEST_STUB -I tests/stub`；C 测试链接 `-lssl -lcrypto -lpthread`（实现阶段在 `tests/run.sh` 链路加入 `-lssl`）。固定测试密钥只用于使 mTLS 握手与验签可测，不替代真机。
> - 构建与测试命令口径（唯一，本契约全文适用）：`make build KMS_TEST_STUB=1`；`make unit KMS_TEST_STUB=1`；`make integration KMS_TEST_STUB=1`；`make test KMS_TEST_STUB=1`。凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指 `KMS_TEST_STUB=1` 的编译期展开；分析命令只在同一 CFLAGS 上追加对应 flag 与 `-lssl -lcrypto -lpthread`，不引入第二套变量。

1. 签名接口正例与验签成功（R4-01）：请求含待签数据/摘要、密钥标识、模板参数，响应含签名/证书且验签通过 — 验证方式：`tests/unit/test_sign_request.c` 构造 `KmsSignRequest`（`op=KMS_SIGN_OP_SIGN`、`digest_nid=NID_sha256`、`data`/`data_len`、`key_id`、`template_json`），经 `kms_sign_request_handle` 得 `KmsSignResponse`，断言返回 `KMS_SIGN_REQ_OK`、`sig_len>0`，用 `kms_stub_get_test_pubkey()` 对 `data` 验签 `EVP_DigestVerify == 1`；`op=KMS_SIGN_OP_ISSUE` 时断言 `cert_der_len>0` 且 `d2i_X509` 可回读、`X509_verify` 通过。`tests/integration/test_mtls_sign.c` 覆盖同一路径（验收项 9）。对应 R4-01。
2. 请求/响应字段无私钥材料（R4-01）：wire 与响应结构均不含私钥/PIN 字段 — 验证方式：`tests/unit/test_sign_request.c` 断言 `kms_sign_wire_no_private_field` 对含 `privateKey`/`private`/`pin`/`seed` 等字段的 wire 返回拒绝、对合法 wire 返回通过；断言 `KmsSignResponse` 仅有 `sig` / `cert_der` 两类公开输出字段；源码审查 `src/sign_request.c` 与 `src/rest_server.c` 无私钥材料入参/出参、无私钥导出接口调用、`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 口径沿用阶段 2。对应 R4-01。
3. 签名委托 HSM（R4-01）：OpenSSL 只准备摘要，签名唯一经 `kms_crypto_sign` → `C_Sign` — 验证方式：`tests/unit/test_sign_request.c` 在 `kms_stub_reset` 后调用一次 `op=SIGN`，断言 `kms_stub_call_count("C_Sign") >= 1`、`kms_stub_sign_input_count() == 1`、`kms_stub_sign_input_log` 含 `C_Sign` 记录且 `in=<n>` 与委托层实际摘要封装长度一致；N 次调用后签名次数线性递增；`kms_stub_get_test_pubkey()` 验签成功。签名委托率 = 100%（见量化阈值）。对应 R4-01。
4. mTLS 双向证书校验与最低版本（R4-02）：服务端验客户端证书、客户端验服务端证书，最低 TLS 1.2 — 验证方式：`tests/unit/test_tls_transport.c` 断言 `kms_tls_min_proto_version() == TLS1_2_VERSION`；用 loopback  socketpair 做握手，服务端用 `kms_tls_server_ctx` + `kms_tls_accept`、客户端用 `kms_tls_client_ctx` + `kms_tls_connect`，断言握手 `SSL_is_init_finished` 为真、双方 `kms_tls_peer_cert` 取到对端证书、服务端读回客户端 CN=`client-ok`；源码审查服务端 `SSL_CTX_set_verify` 含 `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、两端 `SSL_CTX_set_min_proto_version(TLS1_2_VERSION)`、客户端 `SSL_set1_host`。TLS 最低版本 ≥ 1.2（见量化阈值）。对应 R4-02。
5. 无客户端证书请求被拒（R4-02）：未出示客户端证书的 TLS 连接握手失败，不能调用签名接口 — 验证方式：`tests/integration/test_mtls_sign.c` 用 `kms_tls_client_ctx` 但**不加载**客户端证书/密钥发起连接，断言 `kms_tls_connect` 返回负错误码或服务端 `kms_rest_server_handle_conn` 返回拒绝、`kms_stub_call_count("C_Sign")` 未增加（无签名发生）；`tests/unit/test_tls_transport.c` 追加同口径握手负例。无证书请求拒绝率 = 100%（见量化阈值）。对应 R4-02。
6. 基于证书的访问控制（R4-02）：只有被信任的客户端证书可调用签名接口，未授权证书被拒 — 验证方式：`tests/unit/test_cert_acl.c` 断言 `kms_acl_authorize(client_ok, op=SIGN, key_id=允许值) == KMS_ACL_OK`；`unauthorized.crt`（CN=`client-bad`）断言 `KMS_ACL_ERR_DENIED`；越权 op 与越权 key_id 两类负例逐条断言拒绝。`tests/integration/test_mtls_sign.c` 以未授权客户端证书走完整流程，断言 `kms_rest_server_handle_conn` 返回 `KMS_ACL_ERR_DENIED`、`kms_stub_call_count("C_Sign")` 未增加。未授权证书拒绝率 = 100%（见量化阈值）。对应 R4-02。
7. IP 白名单拒绝（R4-03）：非白名单源 IP 被拒绝 — 验证方式：`tests/unit/test_ip_acl.c` 断言 `kms_ip_acl_check(acl, "127.0.0.1") == KMS_IP_ACL_OK`、`kms_ip_acl_check(acl, "192.0.2.10") == KMS_IP_ACL_ERR_DENIED`，CIDR 边界与非法格式逐条断言；`tests/integration/test_ip_acl.c` 以授权客户端证书 + 非白名单 `src_ip` 注入 `kms_rest_server_handle_conn`，断言返回 `KMS_IP_ACL_ERR_DENIED`、`kms_stub_call_count("C_Sign")` 未增加；白名单源 + 合法证书时返回 0。非白名单 IP 拒绝率 = 100%（见量化阈值）。对应 R4-03。
8. 独立网络区配置项（R4-03）：配置样例含监听地址/端口/网络区标识，且不含 PIN 字面量 — 验证方式：evaluator 源码核对 `config/kms-server.conf.example` 含 `listen_addr=127.0.0.1`、`port`、`network_zone=dmz-kms`、`tls.*`、`acl.file`、`ip_acl.file`，全部键唯一口径；断言无 PIN/password 字面量，PIN 只以环境变量名出现；`tests/unit/test_ip_acl.c` 断言样例中白名单规则可被 `kms_ip_acl_load` 正确加载。对应 R4-03。
9. 集成全流程（R4-01~03）：客户端 mTLS 连接 → 签名请求 → 响应验签 → 三类拒绝全流程，真实 C 断言 — 验证方式：`tests/integration/test_mtls_sign.c` 用 `examples/mtls_client.c` 的 `kms_mtls_client_call` 驱动「连接→签名→验签成功」并逐步断言返回值；同文件断言「无客户端证书拒绝」（验收项 5）、「未授权证书拒绝」（验收项 6）；`tests/integration/test_ip_acl.c` 断言「非白名单源拒绝」（验收项 7）；所有 SSL_CTX / SSL / X509 / KmsSignResponse / 会话在成功与错误路径完整释放，退出码 0。
10. 请求/响应无私钥材料与审计脱敏：审计/日志不记录私钥、PIN、待签原文与签名位串 — 验证方式：源码审查日志输出仅含密钥标识、操作类型、结果码、时间戳与句柄；`tests/unit/test_sign_request.c` 断言 `kms_sign_wire_no_private_field`（验收项 2）与 `kms_stub_sign_input_log` 只记长度不记原文；evaluator 核对 `docs/design/mtls-service.md` 审计脱敏字段白名单，并断言测试日志缓冲不含 `PIN=`、`private`、`BEGIN PRIVATE KEY` 等敏感串（C 断言）。
11. CK_RV 全检查与错误路径无泄漏：`C_Sign` 与 PKCS#11 调用失败时返回可控错误码，SSL/对象/会话完整清理 — 验证方式：`tests/unit/test_sign_request.c` 用 `kms_stub_set_rv("C_Sign", CKR_GENERAL_ERROR)` 与 `CKR_BUFFER_TOO_SMALL` 逐条注入，断言返回负错误码、`kms_stub_live_object_count` 回到基线；`tests/unit/test_tls_transport.c` 注入错误证书路径断言 `SSL_CTX`/`SSL` 释放；同一负例在 `-fsanitize=address,undefined` 下运行报错数 = 0；源码审查签名路径每个 PKCS#11 调用逐条判断 `CK_RV`（检查覆盖率 100%）。
12. 安全审计项（涉及网络/认证必填）：列出 6 类条目 + mTLS/TLS 1.2+ 与证书访问控制条目及验证方式 — 验证方式：`docs/design/mtls-service.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论（6 类见「安全硬指标」），另列 mTLS 双向校验、TLS 1.2+ 最低版本、证书访问控制拒绝路径、IP 白名单拒绝、请求/响应无私钥、无 SSL/会话对象泄漏；evaluator 核对文档存在、条目齐全，并与验收项 2/4/5/6/7/10/11 一一对应；文中明确固定测试密钥仅测试用、签名委托 HSM、真机验证项清单。
13. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 `-lssl -lcrypto -lpthread`）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread` 编译 + 运行 C 单测 + `gcov` 汇总 `src/sign_request.c` / `src/tls_transport.c` / `src/cert_acl.c` / `src/ip_acl.c` / `src/rest_server.c` 行覆盖率 ≥ 80%；源夹具 `tests/fixtures/tls/`（`gen_tls_fixtures.sh` + `README.md`）仅测试用、不进入生产构建；运行时生成证书输出 `target/tls/`、不写 `tests/fixtures/tls/`、`target/` 不提交。

## 安全硬指标（必填）

- 私钥不出 HSM：请求 wire 与 `KmsSignRequest` / `KmsSignResponse` 只含公开数据、密钥标识/句柄与签名/证书，不设私钥材料入参/出参；签名唯一经 `kms_crypto_sign` → `C_Sign` 在 HSM 内完成，签发复用阶段 3 `kms_cert_issue_terminal`；`kms_sign_wire_no_private_field` 断言私有字段被拒，`kms_stub_sign_input_log` 只记长度不记原文；源码审查无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 读取私钥的请求、无导出接口进入服务路径。验证方式：验收项 2/3/10/13 的 C 断言 + 源码审查；固定测试密钥只在 stub/测试夹具内、标注仅测试用。
- CKA 属性：不适用 + 理由 — 本 sprint 不生成任何密钥，签名/签发所用子 CA 私钥由阶段 2 `key_manager` 生成并已校验 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；本 sprint 只按标签/句柄检索复用（沿用阶段 3 口径，不重复造校验）。验证方式：复用阶段 2/3 已有 CKA 断言与 `kms_stub_get_attribute` 读回结果，本 sprint 不新增生成路径；理由写入 `docs/design/mtls-service.md`。
- mTLS（强制）：服务端 `SSL_CTX_set_verify(SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)` 验证客户端证书，客户端 `SSL_VERIFY_PEER` + `SSL_set1_host` 验证服务端证书与主机名；最低版本 `TLS1_2_VERSION`（TLS 1.3 由 OpenSSL 3.5.8 支持），禁用低版本与弱套件；无有效客户端证书请求在握手层即拒绝。验证方式：验收项 4/5/9 的 C 断言 + 源码审查；`docs/design/mtls-service.md` 列 mTLS 与 TLS 1.2+ 条目及真机部署验证项。
- 证书访问控制（强制）：`kms_acl_authorize` 以客户端证书 Subject CN 映射授权身份，按操作类型与密钥标识最小权限放行，未授权证书/越权操作/越权密钥一律 `KMS_ACL_ERR_DENIED`；无证书请求在 mTLS 层已拒绝。验证方式：验收项 5/6 的 C 断言（含 `kms_stub_call_count("C_Sign")` 未增加断言）。
- CK_RV：签名路径每个 PKCS#11 调用（本 sprint 主要是 `C_Sign`、`C_FindObjects*` 检索）逐条检查 `CK_RV`，`CKR_BUFFER_TOO_SMALL` 与一般失败区分处理；错误路径完整关闭会话/释放 X509/SSL 对象并返回可控错误码；`src/tls_transport.c` 的 OpenSSL 调用逐条检查返回值并写可读 `err`。验证方式：验收项 11 的注入负例 C 断言 + 源码审查逐条判断（检查覆盖率 100%）。
- 内存锁定与零化：请求 wire 缓冲、摘要/签名临时量、PIN 副本经 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero` 锁定并用后显式零化；长度先校验再拷贝；所有 `SSL_CTX` / `SSL` / `X509` / `SSL_CTX`/会话对象在成功与错误路径完整释放，杜绝越界 / UAF / 句柄泄漏。验证方式：`kms_sign_request` 零化 `volatile` 回读断言 + `kms_stub_live_object_count` 回基线 + ASan/UBSan 报错数 = 0（验收项 11/13）。
- PIN 不硬编码：复用阶段 2 `pin_provider` / `session_pool` 口径，PIN 只经环境变量/受控文件/外部代理注入，配置样例只写环境变量名；源码与测试夹具无任何口令字面量。验证方式：验收项 8 的配置样例核对 + 源码审查新模块无 PIN / password 字面量与登录调用；理由写入 `docs/design/mtls-service.md`。
- 审计脱敏：审计/日志不得记录私钥、PIN、待签原文与签名位串，只记录密钥标识、操作类型、结果码、时间戳与句柄；`kms_stub_sign_input_log` 只记长度不记数据。验证方式：验收项 10 的 C 断言 + `docs/design/mtls-service.md` 字段白名单；审计日志实体输出属阶段 5，不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread && ./<test_bin> && gcov src/sign_request.c src/tls_transport.c src/cert_acl.c src/ip_acl.c src/rest_server.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/integration/test_mtls_sign.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=100 次循环计时「loopback mTLS 握手 → 签名请求 → 响应验签」单次平均耗时，输出单次平均值；另计 100 次纯 mTLS 握手（无签名）平均耗时作为对照。本机 stub 固定测试密钥，非真实 HSM。
- 基线：单次 loopback mTLS 握手平均 < 5 ms；单次「握手 + 签名请求 + 验签」平均 < 10 ms（本机 OpenSSL 3.5.8 + stub mock 口径，与 S2.x/S3.x 基线口径一致）；耗时随调用次数线性，无 SSL/会话/对象泄漏累积。
- 阈值：握手 < 5 ms/次、握手+签名+验签 < 10 ms/次；超出判定性能回退，不予 PASS。注明该数值为本机 loopback + stub mock 测量，真机网络延迟与 HSM 签名性能不同；真机基线替换列入 `docs/design/mtls-service.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + `-lssl -lcrypto -lpthread` 链接 + 运行 C 单测 + `gcov` 汇总 5 个新模块（验收项 13）
- 无证书请求拒绝率 = 100%：无客户端证书的连接握手失败/服务端拒绝且 `C_Sign` 调用未增加（验收项 5/9）
- 未授权证书拒绝率 = 100%：未授权 CN / 越权 op / 越权 key_id 均返回 `KMS_ACL_ERR_DENIED` 且 `C_Sign` 未增加（验收项 6/9）
- 非白名单 IP 拒绝率 = 100%：非白名单 `src_ip` 均返回 `KMS_IP_ACL_ERR_DENIED` 且 `C_Sign` 未增加（验收项 7/9）
- TLS 最低版本 ≥ 1.2：`kms_tls_min_proto_version() == TLS1_2_VERSION`（验收项 4）
- 签名委托率 = 100%：每次签名 `kms_stub_call_count("C_Sign")` 与 `kms_stub_sign_input_count()` 各增加 ≥ 1（验收项 3/9）
- 签发出错可控率 = 100%：`CKR_GENERAL_ERROR` / `CKR_BUFFER_TOO_SMALL` 注入均返回负错误码且对象数回基线（验收项 11）
- CK_RV 检查覆盖率 = 100%：签名路径每个 PKCS#11 调用点逐条判断，注入失败负例可控（验收项 11）
- 敏感缓冲零化检查通过率 = 100%：请求/摘要/签名缓冲用后 `volatile` 逐字节为 0，SSL/X509/会话全部释放（验收项 11/13）
- 请求/响应无私钥率 = 100%：私有字段 wire 全部被拒、响应仅含 sig/cert（验收项 2/10）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0（验收项 13）
- 性能：N=100 次 loopback 握手平均 < 5 ms/次、握手+签名+验签平均 < 10 ms/次（见「性能基线」）
- stub 编译退出码 = 0（`make build KMS_TEST_STUB=1`）；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- 阶段 3（C3-01~08 已 done）：`src/cert_issuer.{h,c}`（`kms_cert_issue_terminal` / `kms_cert_export_der` / `KmsIssueParams`）、`src/openssl_p11_signer.{h,c}`（`kms_p11_signer_sign` / `KMS_SIGNER_*`）、`src/csr_parser.{h,c}`、`src/cert_policy.{h,c}`、`src/cert_chain.{h,c}`（`kms_chain_verify`）、`src/crl_issuer.{h,c}`、`docs/design/cert-issuance.md`、`docs/design/crl-and-chain.md`；本 sprint 复用签发与签名委托能力，不修改其接口。
- 阶段 2（K2-01~10 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`（`kms_pool_acquire` / `kms_pool_release` / `KMS_ERR_POOL_*`）、`src/key_manager.{h,c}`（`kms_key_find_by_label` / `KMS_KEY_META_PRIVATE_FIELD_COUNT` / `KMS_KEY_ALG_*`）、`src/crypto_ops.{h,c}`（`kms_crypto_sign`）、`src/mem_guard.{h,c}`（`kms_mem_lock` / `kms_mem_unlock_zero` / `kms_mem_zeroize`）、`src/pin_provider.{h,c}`（`kms_pin_acquire` / `kms_pin_release`）、`tests/stub/pkcs11.{h,c}`（`kms_stub_set_rv` / `kms_stub_call_count` / `kms_stub_sign_input_count` / `kms_stub_sign_input_log` / `kms_stub_get_test_pubkey` / `kms_stub_live_object_count` / `kms_stub_get_attribute`）、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量；复用锁定/零化、会话与签名委托能力，不重复造实现。
- 阶段 1：`docs/design/remote-interface.md`（A1-03，选定 REST 签名服务、强制 mTLS + TLS 1.2+、证书访问控制、IP 白名单、独立网络区、请求/响应无私钥、审计脱敏）与 `docs/design/threat-model.md`（A1-04，mTLS / 访问控制 / 审计 / 私钥保护四类威胁及缓解）；`docs/design/ca-flow.md`（A1-02）第 4 节密钥归属表（在线子 CA 私钥留 HSM 不导出）。本 sprint 不修改这些冻结产物，真机验证项写入新文档 `docs/design/mtls-service.md`。
- 本机环境：OpenSSL 3.5.8（`ssl.h` / `x509.h`、`libssl.so.3` / `libcrypto.so.3`）、`curl`、`gcc` / `clang` / `clang-tidy` / `gcov` / `make`、`pthread`；C 测试链接 `-lssl -lcrypto -lpthread`；不自行实现 TLS、不引入第三方 JSON/curl 依赖。
- planner 规格 `docs/harness/artifacts/spec-4.md`（S4.1 / R4-01~03，预期路径为本契约路径唯一来源）与 `docs/harness/artifacts/tasks.md` 中 R4-01~03（保持 todo）。

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；写 C 代码前加载 `cc-coding-standards` 技能；不写 `evaluation*.md`、不自批 done、不改 R4-01~03 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；不自行实现 TLS、不引入私钥导出、不实现多实例/故障转移/运维接口/配置集中管理（归 S4.2）。本契约已冻结，冻结信息见状态区。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮（轮次从 1 连续编号且 ≤ 3）后升级人工。
- 功能点转 done 后的 git 提交（AGENTS.md 第 6 节第 11 条）：由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(R4-01): <结论> PASS`、`feat(R4-02): <结论> PASS`、`feat(R4-03): <结论> PASS`）；未完成提交不得视为该功能点闭环。
- 本机无真实厂商库：验收仅在本机 OpenSSL / stub 可测范围内判定；生产 `C_Sign` 真机签名验签、真机 mTLS 部署与证书链/吊销状态复核、真机性能基线替换，以及 S4.2 的审计日志实体输出与配置集中管理，均列环境验证项写入 `docs/design/mtls-service.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
- 追加重签字（SPRINT-TLS-FIXTURES-TARGET，2026-11-30，evaluator ses_independent_0_2）：仅测试夹具运行时产物路径 `tests/fixtures/tls` 生成证书 → `target/tls`，源夹具保留；不改变 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 任一安全语义。
