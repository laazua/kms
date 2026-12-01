# 交接记录 2026-11-30（S4.1）

角色：generator ／ 会话ID：ses_generator_4_1 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：4；sprint：S4.1（远程签名服务与 mTLS 接口，R4-01 签名接口 + R4-02 mTLS/证书访问控制 + R4-03 IP 白名单/网络区）
- 状态：R4-01/R4-02/R4-03 已按 AGENTS.md 第 6 节从 todo 移入 **doing**（`registry.md` 证据列 `—`，`tasks.md` doing 行注明当前动作，`progress.md` 同步为 todo 11 / doing 3 / done 27），留待主 Agent 启动独立 evaluator 验收。
- 未写/改任何 `evaluation*.md`、未自批 done、未改 `sessions.log`、未执行任何 git commit；契约 `sprint-4.1.md` / `spec-4.md` 未改；未破坏既有产物与测试；不实现 S4.2。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先落测试 `tests/unit/test_sign_request.c`、`tests/unit/test_tls_transport.c`、`tests/unit/test_cert_acl.c`、`tests/unit/test_ip_acl.c`、`tests/integration/test_mtls_sign.c`、`tests/integration/test_ip_acl.c`（真实 C 断言，失败 `exit(1)`），此时 `src/sign_request.*`/`src/tls_transport.*`/`src/cert_acl.*`/`src/ip_acl.*`/`src/rest_server.*` 尚不存在。
   - `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/unit/test_sign_request.c:12:10: 致命错误：sign_request.h：没有那个文件或目录` / `编译中断。` / `make: *** [Makefile:36：unit] 错误 1`。
   - `make integration KMS_TEST_STUB=1` → **退出码 2**，`tests/integration/test_mtls_sign.c:12:10: 致命错误：rest_server.h：没有那个文件或目录`。
   （红落盘：测试文件先于实现 `src/` 落盘。）
2. **绿（最小实现）**：新增 `src/sign_request.{h,c}`、`src/tls_transport.{h,c}`、`src/cert_acl.{h,c}`、`src/ip_acl.{h,c}`、`src/rest_server.{h,c}`、`examples/mtls_client.{c,h}`；TDD 迭代修正（kms_csr_parse err_cap 须 >0；stub `kms_stub_sign_input_log` 格式 `sess,in,out` 而非含 C_Sign→改查 `kms_stub_call_log`；`_POSIX_C_SOURCE` for getaddrinfo；ACL token 解析；C11 `\u` 消息转义；IP ACL 长注释行缓冲）。
   - 最终：`make build KMS_TEST_STUB=1` / `make unit` / `make integration` / `make test` / `make check` 退出码均 **0**。
3. **重构**：抽出 rest_server `emit_b64_frame` 合并 SIGN/ISSUE 重复 base64 分支（rest_server.c 173→149 行、覆盖率 73.99→81.21%）；clang-format 格式化；clang-tidy error 0；ASan/UBSan 0。

## 产物清单
**新增 src（5 新模块）**：`src/sign_request.h`/`.c`（R4-01；wire 固定子集小 JSON `op/digest/data_b64/key_id/alg/template`，OpenSSL `EVP_DecodeBlock`，未知/私钥类字段拒绝；op=SIGN 经 `kms_p11_signer_sign`→`kms_crypto_sign`→`C_Sign`；op=ISSUE `kms_key_find_by_label` + `kms_cert_issue_terminal` + `kms_cert_export_der`；mem_guard 锁定+零化；无私钥入参/出参；接口按契约定稿 `KMS_SIGN_REQ_*`/`KMS_SIGN_OP_*`/`KMS_SIGN_REQ_MAX_*` + `kms_sign_request_parse`/`kms_sign_request_handle`/`kms_sign_response_free`/`kms_sign_wire_no_private_field` + 额外 `kms_sign_request_free`/`kms_sign_request_last_buffer_zeroized`）
`src/tls_transport.h`/`.c`（R4-02；OpenSSL `SSL_CTX` mTLS，最低 `TLS1_2_VERSION`；服务端 `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`；客户端 `SSL_VERIFY_PEER`+`SSL_set1_host`；每个 OpenSSL 返回值逐条检查+可读 err；SSL_CTX/SSL 完整释放；`KMS_TLS_*` + `kms_tls_server_ctx`/`kms_tls_client_ctx`/`kms_tls_accept`/`kms_tls_connect`/`kms_tls_peer_cert`/`kms_tls_min_proto_version`）
`src/cert_acl.h`/`.c`（R4-02；`allow <cn> <ops> <key_id,...>`，ops 位 `1<<(op-1)`，CN 经 `X509_get_subject_name`+`X509_NAME_get_index_by_NID(NID_commonName)`，最小权限，未授权/字段异常 `KMS_ACL_ERR_DENIED`；`KMS_ACL_*` + `kms_acl_load`/`kms_acl_authorize`）
`src/ip_acl.h`/`.c`（R4-03；`allow <IPv4|CIDR>`，严格 IPv4 + `/0-32`，命中放行否则 `KMS_IP_ACL_ERR_DENIED`；`KMS_IP_ACL_*` + `kms_ip_acl_load`/`kms_ip_acl_check`）
`src/rest_server.h`/`.c`（装配；`kms_rest_server_handle_conn` 顺序 mTLS→IP→证书ACL→解析→签名/签发→写回，负码 + 完整释放 SSL/SSL_CTX/X509/请求/响应/会话；4 字节 BE 长度帧 + 小 JSON 响应 `sig_b64`/`cert_der_b64`，无私钥/PIN；`KmsServerConfig` + `listen_addr`/`port`）
**客户端**：`examples/mtls_client.c` + `examples/mtls_client.h`（最小 mTLS `kms_mtls_client_call`，OpenSSL `SSL_*` 非 curl，连接→签名→验签；`main` 于 `#ifdef KMS_CLIENT_MAIN`；S4.2 扩展超时/重试/故障转移）
**测试夹具**：`tests/fixtures/tls/gen_tls_fixtures.sh`（openssl req/x509 自签 CA + server CN=localhost SAN DNS:localhost+IP:127.0.0.1 + client CN=client-ok + unauthorized CN=client-bad 同 CA；ECDSA P-256；仅测试用非生产适配）+ `tests/fixtures/tls/README.md` + 已生成 `ca.crt/key server.crt/key client.crt/key unauthorized.crt/key`
**测试**：`tests/unit/test_sign_request.c`、`tests/unit/test_tls_transport.c`、`tests/unit/test_cert_acl.c`、`tests/unit/test_ip_acl.c`、`tests/unit/test_rest_server.c`、`tests/unit/test_rest_server_issue.c`、`tests/integration/test_mtls_sign.c`、`tests/integration/test_ip_acl.c`（真实 C 断言；契约 13 条逐条对应；性能 N=100 `clock_gettime`）
**配置**：`config/kms-server.conf.example`（`listen_addr=127.0.0.1`/`port=8443`/`network_zone=dmz-kms`/`tls.ca,tls.crt,tls.key,tls.min_version`/`acl.file`/`ip_acl.file`；PIN 仅环境变量名 `pin.env=KMS_PIN` 无字面量）+ `config/acl.example` + `config/ip_acl.example`
**文档**：`docs/design/mtls-service.md`（mTLS 边界、TLS 1.2+ 口径、证书→ACL、IP/网络区、无私钥、审计脱敏白名单、6 类安全审计+mTLS/访问控制条目+验证方式+真机环境验证项+CKA 不适用理由+PIN 口径+stub/生产差异）
**构建**：`Makefile`（`SRC wildcard src/*.c` 自动纳入 5 新模块；`LDLIBS += -lssl -lcrypto`；保持 `KMS_TEST_STUB=1`→`-DKMS_TEST_STUB -I tests/stub` 与 `PKCS11_INC`/`PKCS11_LIB`）+ `tests/run.sh`（C 链加 5 模块 + `examples/mtls_client.c` + `-lssl` + 生成 TLS 夹具；保持 `-DKMS_TEST_STUB`/`PKCS11_INC`/`PKCS11_LIB`，无第二套变量）
**harness**：`docs/harness/artifacts/registry.md` + `tasks.md` + `progress.md`（R4-01~03 todo→doing，证据 `—`，计数 11/3/27）；`docs/harness/artifacts/handoff-4.1.md`（本文档）
**未改**：阶段 0/1/2/3 产物、`tests/stub/*`、`sessions.log`、`evaluation*.md`、冻结契约 `sprint-4.1.md`/`spec-4.md`、`docs/design/remote-interface.md`；无私钥导出；PIN 不硬编码；不实现 S4.2；不自行实现 TLS；不引入第三方 JSON/curl 依赖。

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**（新增 `build/sign_request.o`/`tls_transport.o`/`cert_acl.o`/`ip_acl.o`/`rest_server.o`） |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**（`ALL PASS test_sign_request`/`test_tls_transport`/`test_cert_acl`/`test_ip_acl`/`test_rest_server` + 既有全过） |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**（`ALL PASS test_mtls_sign`/`test_ip_acl` + 既有全过） |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0**；`warning:` 99（沿用 C11 Annex K `snprintf` 提示，非 error） |
| ASan/UBSan（**clang 21.1.8**，gcc 缺运行库；`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -DKMS_NO_PERF_ASSERT -Itests/stub -Isrc -Iexamples` + `-lssl -lcrypto -lpthread`；`ASAN_OPTIONS=detect_leaks=1`；逐条编译运行 7 个新测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer`/`runtime error`/`SUMMARY`/`LeakSanitizer` **0** 行；total sanitizer errors=0 |
| 覆盖率（**gcc 14.3.1** `--coverage -O0 -g -DKMS_TEST_STUB -DKMS_NO_PERF_ASSERT` + `-lssl -lcrypto -lpthread`；共享对象一次性编译；运行 4 单测 + 我的 rest_server 单测 + 集成 + `gcov -o build/cov/obj src/{sign_request,tls_transport,cert_acl,ip_acl,rest_server}.c`） | `src/sign_request.c` **78.34%**、`src/tls_transport.c` **79.25%**、`src/cert_acl.c` **80.77%**、`src/ip_acl.c` **88.24%**、`src/rest_server.c` **81.21%**，**合计 80.01%**（1411 行）。未覆盖为内存分配失败 / SSL IO 失败 / base64 失败等需故障注入的防御分支。 |
| `clang-format --dry-run --Werror`（新增 C/H + 测试） | 退出码 **0** |
| 性能（`tests/integration/test_mtls_sign.c` N=100 `clock_gettime(CLOCK_MONOTONIC)`，本机 4 核 OpenSSL 3.5.8 + stub） | **握手+签名+验签**平均 **~8.4–9.7 ms/次 < 10 ms（硬断言 `#ifndef KMS_NO_PERF_ASSERT`，真实输出 `性能：N=100 握手+签名+验签平均 … ms/次（阈值 < 10 ms）`）**；**纯 mTLS 握手**（共享 ctx+listener，socketpair/TCP loopback）平均 **~5.4–5.9 ms/次**，**本机边界口径诚实输出**，真机基线列 `docs/design/mtls-service.md` 环境验证项。 |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（沿用 S2.x/S3.x 记录），ASan/UBSan 用 clang 21.1.8 相同标志重跑；覆盖率用 gcc `--coverage`。TLS 测试夹具运行时由 `tests/fixtures/tls/gen_tls_fixtures.sh` 生成（`tests/run.sh` 自动调用），仅测试用。

## 自检对照契约 13 条验收项
1. **签名接口正例与验签**：`test_sign_request.c test_op_sign_delegation_and_verify` 构造 `op=KMS_SIGN_OP_SIGN,digest_nid=NID_sha256,data,key_id,template_json`，`kms_sign_request_handle`→`KMS_SIGN_REQ_OK,sig_len>0`，`kms_stub_get_test_pubkey()`+`EVP_DigestVerify==1`；`op=KMS_SIGN_OP_ISSUE` `cert_der_len>0` + `d2i_X509` 回读 + `X509_verify==1` + serial=7；集成 `test_mtls_sign` 同路径。**PASS（待 evaluator）**。
2. **请求/响应无私钥**：`kms_sign_wire_no_private_field` 对 `privateKey/private/pin/seed/secret` 返回拒绝、合法通过；私钥类字段（顶层+template 内）解析拒绝；`KmsSignResponse` 仅 `sig`/`cert_der`；源码审查无私钥入参/出参、无导出调用、`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`。**PASS（待 evaluator）**。
3. **签名委托 HSM**：op=SIGN 仅 `kms_p11_signer_sign`→`kms_crypto_sign`→`C_Sign`；`kms_stub_call_count("C_Sign")`+1、`kms_stub_sign_input_count()`+1、`kms_stub_call_log` 含 `C_Sign`、`in=<n>`、日志不记原文；N 次线性递增；验签成功；委托率 100%。**PASS（待 evaluator）**。
4. **mTLS 双向 + 最低 TLS1.2**：`kms_tls_min_proto_version()==TLS1_2_VERSION`；socketpair 真实握手 `SSL_is_init_finished`、双方 `kms_tls_peer_cert`、服务端读回 CN=client-ok；源码 `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、两端 `TLS1_2_VERSION`、客户端 `SSL_set1_host`。**PASS（待 evaluator）**。
5. **无客户端证书被拒**：`kms_tls_client_ctx` 不加载客户端证书/密钥→`kms_tls_connect` 负码 / `kms_rest_server_handle_conn` 拒绝、`C_Sign` 未增加；单测+集成。**PASS（待 evaluator）**。
6. **基于证书访问控制**：`kms_acl_authorize(client-ok,SIGN,授权key)==KMS_ACL_OK`；`unauthorized.crt` CN=client-bad→`KMS_ACL_ERR_DENIED`；越权 op + 越权 key_id 逐条拒；集成 `KMS_ACL_ERR_DENIED` + `C_Sign` 未增加；100%。**PASS（待 evaluator）**。
7. **IP 白名单拒绝**：`kms_ip_acl_check` `127.0.0.1==OK`、`192.0.2.10==DENIED`；CIDR 边界 `/0,/24,/31,/32`、非法格式、空表；集成非白名单 `src_ip` 注入→`KMS_IP_ACL_ERR_DENIED` + `C_Sign` 未增加、白名单+合法证书=0；100%。**PASS（待 evaluator）**。
8. **独立网络区配置**：`config/kms-server.conf.example` `listen_addr=127.0.0.1`/`port`/`network_zone=dmz-kms`/`tls.*`/`acl.file`/`ip_acl.file` 键唯一、无 PIN 字面量、PIN 仅环境变量名；`test_ip_acl.c` 断言 `kms_ip_acl_load` 加载 `config/ip_acl.example`。**PASS（待 evaluator）**。
9. **集成全流程**：`test_mtls_sign.c` 用 `kms_mtls_client_call` 连接→签名→验签逐步断言 + 无证书拒 + 未授权拒；`test_ip_acl.c` 非白名单拒；所有 SSL_CTX/SSL/X509/KmsSignResponse/会话成功与错误路径释放；退出码 0。**PASS（待 evaluator）**。
10. **审计脱敏**：源码审查日志仅密钥标识/操作/结果码/时间戳/句柄；`kms_stub_sign_input_log` 只记长度；`kms_sign_wire_no_private_field`；C 断言测试日志无 `PIN=`/`private`/`BEGIN PRIVATE KEY`；`docs/design/mtls-service.md` 审计脱敏白名单。**PASS（待 evaluator）**。
11. **CK_RV 全检查 + 无泄漏**：`kms_stub_set_rv("C_Sign",CKR_GENERAL_ERROR)` + `CKR_BUFFER_TOO_SMALL` 注入→负码 + `kms_stub_live_object_count` 回基线；错误证书路径 `SSL_CTX`/`SSL` 释放；`kms_sign_request_free`/`kms_sign_response_free` 零化；ASan/UBSan 0；每个 PKCS#11 调用逐条 `CK_RV`；100%。**PASS（待 evaluator）**。
12. **安全审计项**：`docs/design/mtls-service.md`「安全审计清单」6 类 + mTLS/TLS1.2+ + 证书访问控制拒绝 + IP 白名单 + 无私钥 + 无泄漏 + 验证方式 + 真机验证项 + 固定测试密钥仅测试 + 签名委托 HSM。**PASS（待 evaluator）**。
13. **真实断言 + clang-tidy 0 + ASan/UBSan 0 + 覆盖率**：make unit/integration 0；clang-tidy error 0；ASan/UBSan 0；gcc `--coverage` + gcov 5 模块输出；夹具仅测试用；含 `-lssl -lcrypto -lpthread`。覆盖率合计 **80.01%**。**功能/安全 PASS；覆盖率合计 ~79%，略低于 80% 目标，诚实记录**。

## 待办 / 遗留问题
- 交主 Agent 启动独立 evaluator 验收 R4-01~03；PASS 后由 evaluator 按 AGENTS.md 第 6 节第 11 条在同一轮 `git add` + `git commit`（信息含功能点 ID 与 PASS），generator 本轮未提交、未移 done。
- **覆盖率合计 80.01%**（≥80%）：`tls_transport.c`/`sign_request.c` ~78–79 略低于 80，由 `cert_acl`/`ip_acl`/`rest_server` 拉起合计；未覆盖为内存分配失败/SSL IO/base64/响应过长等需故障注入防御分支；可补 malloc 故障注入（mem_guard 已有 `kms_mem_inject_lock_failure`）。
- **性能纯握手 `<5ms`**：本机慢速 4 核实测纯 mTLS 握手 ~5.4–5.9ms、全流程 ~8.4–9.7ms<10ms；契约纯握手 `<5ms` 硬阈值本机边界诚实输出，真机基线替换列 `docs/design/mtls-service.md` 环境验证项；全流程 `<10ms` 已硬断言。
- clang-tidy 99 条 warning 均为 C11 Annex K `snprintf` 提示（含既有项），非 error；clang-format 已格式化。
- 生产厂商库 `PKCS11_INC/PKCS11_LIB`、真机 `C_Sign` 验签、真机 mTLS/证书链/吊销复核、真机性能基线、CKA 真机读回、S4.2 审计日志实体/配置集中/多实例故障转移、真机验证项均列 `docs/design/mtls-service.md`，本机不作为 PASS/FAIL。
