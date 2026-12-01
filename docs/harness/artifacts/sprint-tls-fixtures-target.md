# Sprint TLS-FIXTURES-TARGET：TLS 测试夹具生成产物迁移到 `target/tls`

角色：generator ／ 会话ID：ses_generator_tls_target ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 交付物

本 sprint 编号：`SPRINT-TLS-FIXTURES-TARGET`。小 sprint；不新增功能点；不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`；不改任何功能点状态；本轮只产出本契约草稿，不实现、不跑测试、不改其他文件、不 git 提交。

### 范围（唯一）

- 只迁移**运行时生成的 TLS 测试产物**到 `target/`；**不迁移**已提交源夹具。
- 保留已提交源夹具：`tests/fixtures/tls/gen_tls_fixtures.sh` 与 `tests/fixtures/tls/README.md`。
- 生成输出目录唯一为 `target/tls/`（项目根下 `target/tls`，不叫 `build/`、不另开第二生成目录）。
- 生成的 8 个文件唯一为：`target/tls/ca.crt`、`target/tls/ca.key`、`target/tls/server.crt`、`target/tls/server.key`、`target/tls/client.crt`、`target/tls/client.key`、`target/tls/unauthorized.crt`、`target/tls/unauthorized.key`。
- 临时 CSR `kms_server.csr` / `kms_client.csr` / `kms_unauth.csr`、序列 `ca.srl`、临时扩展 `kms_tls_san.ext` / `kms_tls_client.ext` 输出到 `target/`（`WORK=$ROOT/target`，其中 CSR/序列即 `target/kms_server.csr`、`target/kms_client.csr`、`target/kms_unauth.csr`、`target/ca.srl`），不再输出 `/tmp` / `${TMPDIR}`，不再输出 `tests/fixtures/tls/`；所有临时文件成功/失败均清理，成功后 `target/tls/` 恰好 8 个文件。
- 任何运行后**不再写/覆盖** `tests/fixtures/tls/`；生成语义只落 `target/tls/`。
- **已提交生成证书处理（写死，无二选一）**：`tests/fixtures/tls/{ca,server,client,unauthorized}.{crt,key}` 当前虽已提交，但视为历史遗留生成物；本 sprint 不再读取、不再依赖其生成语义、不再覆盖、不作为验收输入；测试统一读 `target/tls/...`。**不从 git 移除已提交证书；本轮不动 git 历史**（不 `git rm`，不改 `.gitignore` 去放行 `tests/fixtures/tls` 生成证书；不提交 `target/`）。
- `.gitignore`：已有 `target/`（`git check-ignore target/tls/ca.crt` 命中），`target/tls/` 被忽略；本 sprint **不新增忽略规则、不放行 `target/`、不放行 `tests/fixtures/tls` 生成证书**。实现轮“改 `.gitignore`”口径即保留 `target/` 既有规则并核对，无内容改动。

### 实现轮具体改动（本轮不执行）

1. `tests/fixtures/tls/gen_tls_fixtures.sh`：保留源夹具位置不动；改 `DIR` 仍指 `tests/fixtures/tls` 但不 `cd "$DIR"` 输出；新增 `ROOT`；`OUT="$ROOT/target/tls"`；`WORK="$ROOT/target"`；`mkdir -p "$OUT" "$WORK"`；所有 `-keyout` / `-out` / `-CA` / `-CAkey` / `-CAcreateserial` / `-CAserial` / `-extfile` 产物路径改 `$OUT` / `$WORK`；CSR 改 `$WORK/kms_*.csr`；序列 `$WORK/ca.srl`；不写 `tests/fixtures/tls`；不写 `/tmp`；`trap` 清理临时 CSR/序列/扩展；最终 `echo` 改 `$OUT`；仍调用 `openssl req` / `openssl x509`；固定产出同 8 文件、CN/SAN/ACL 语义不变。
2. `tests/run.sh`：`run_c_suite` 在 KMS_TEST_STUB=1 时调用源脚本 `sh "$ROOT/tests/fixtures/tls/gen_tls_fixtures.sh"`（源路径不变；输出改由脚本落 `target/tls/`；保留失败重试形式）；`mkdir -p "$ROOT/target/bin" "$ROOT/target/tls"`；不再引用任何 `tests/fixtures/tls/*.crt` / `*.key` 生成证书路径；不改其他源文件路径。
3. C 测试引用：把 `tests/fixtures/tls/(ca|server|client|unauthorized).(crt|key)` 全部改 `target/tls/(ca|server|client|unauthorized).(crt|key)`；`TLS_DIR "tests/fixtures/tls"` 改 `TLS_DIR "target/tls"`。涉及 `tests/unit/test_tls_transport.c`、`tests/unit/test_cert_acl.c`、`tests/unit/test_rest_server.c`、`tests/unit/test_rest_server_issue.c`、`tests/integration/test_mtls_sign.c`、`tests/integration/test_ip_acl.c`、`tests/integration/test_failover.c`、`tests/integration/test_config.c`。`tests/unit/test_rest_server_issue.c` 的 `CA`/`SC`/`SK`/`CC`/`CKF` 分别改 `target/tls/ca.crt`、`target/tls/server.crt`、`target/tls/server.key`、`target/tls/client.crt`、`target/tls/client.key`。
4. `.gitignore`：保留 `target/`；不忽略/不提交 `tests/fixtures/tls` 生成证书修改；不把 `target/tls/` 加入 git。
5. `src/` 与 `Makefile`：当前无 `tests/fixtures/tls` 引用；不改 C 逻辑、不改构建变量、不改 `make check` / `make test` 入口。

### 契约措辞修改（经 evaluator 重新签字的小改动，不改变任何安全语义）

本改动仅改测试夹具生成产物路径；不改变 mTLS / CKA / CK_RV / 内存锁定与零化 / PIN 不硬编码 / 审计脱敏 / 私钥不出 HSM / 证书访问控制 / TLS 1.2+ 任一语义；测试证书仍仅测试用、非生产、仅测试密钥、不进生产构建。以下为**可执行逐句替换清单**（文件 + 原文完整句子/行号 + 改后完整句子）；实现轮由本 sprint 改契约，再由独立 evaluator `ses_independent_0_2` 重新签字；本轮不实际修改这些冻结文件。

#### 1. `docs/harness/artifacts/sprint-4.1.md`（已冻结，追加重签字）
- **line 135 原文**：`- `tests/fixtures/tls/`：测试用证书夹具与生成脚本，全部标注「仅测试用、非生产适配」。`gen_tls_fixtures.sh`（调用 `openssl req`/`openssl x509` CLI 生成）固定产出：自签 `ca.crt`/`ca.key`、服务端 `server.crt`/`server.key`（CN=`localhost`，SAN DNS:localhost + IP:127.0.0.1）、授权客户端 `client.crt`/`client.key`（CN=`client-ok`）、未授权客户端 `unauthorized.crt`/`unauthorized.key`（CN=`client-bad`，由同一测试 CA 签发但不在 ACL 白名单）；`README.md` 写明仅测试用、私钥为测试密钥、不进入生产构建。`
- **line 135 改后**：`- `tests/fixtures/tls/`：保留已提交源夹具 `gen_tls_fixtures.sh` + `README.md`，全部标注「仅测试用、非生产适配」。`gen_tls_fixtures.sh`（调用 `openssl req`/`openssl x509` CLI 生成）固定产出到 `target/tls/`：自签 `ca.crt`/`ca.key`、服务端 `server.crt`/`server.key`（CN=`localhost`，SAN DNS:localhost + IP:127.0.0.1）、授权客户端 `client.crt`/`client.key`（CN=`client-ok`）、未授权客户端 `unauthorized.crt`/`unauthorized.key`（CN=`client-bad`，由同一测试 CA 签发但不在 ACL 白名单）；运行后不写 `tests/fixtures/tls/`；生成证书位置唯一 `target/tls/`、仅测试用、不进入生产构建、`target/` 不提交；`README.md` 写明仅测试用、私钥为测试密钥、不进入生产构建。`
- **line 167 原文**：`13. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 \`-lssl -lcrypto -lpthread\`）— 验证方式：\`make unit KMS_TEST_STUB=1\` / \`make integration KMS_TEST_STUB=1\` 退出码 0，断言失败即非零退出；\`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB\` error 数 0；\`-fsanitize=address,undefined\` 运行报错数 0；\`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread\` 编译 + 运行 C 单测 + \`gcov\` 汇总 \`src/sign_request.c\` / \`src/tls_transport.c\` / \`src/cert_acl.c\` / \`src/ip_acl.c\` / \`src/rest_server.c\` 行覆盖率 ≥ 80%；夹具 \`tests/fixtures/tls/\` 仅测试用、不进入生产构建。`
- **line 167 改后**：`13. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 \`-lssl -lcrypto -lpthread\`）— 验证方式：\`make unit KMS_TEST_STUB=1\` / \`make integration KMS_TEST_STUB=1\` 退出码 0，断言失败即非零退出；\`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB\` error 数 0；\`-fsanitize=address,undefined\` 运行报错数 0；\`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread\` 编译 + 运行 C 单测 + \`gcov\` 汇总 \`src/sign_request.c\` / \`src/tls_transport.c\` / \`src/cert_acl.c\` / \`src/ip_acl.c\` / \`src/rest_server.c\` 行覆盖率 ≥ 80%；源夹具 \`tests/fixtures/tls/\`（\`gen_tls_fixtures.sh\` + \`README.md\`）仅测试用、不进入生产构建；运行时生成证书输出 \`target/tls/\`、不写 \`tests/fixtures/tls/\`、\`target/\` 不提交。`
- **重签字位置**：保留原冻结信息；在 `## 状态` 块末尾追加一行：`- 追加重签字（SPRINT-TLS-FIXTURES-TARGET，2026-11-30，evaluator ses_independent_0_2）：仅测试夹具运行时产物路径 `tests/fixtures/tls` 生成证书 → `target/tls`，源夹具保留；不改变 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 任一安全语义。`

#### 2. `docs/harness/artifacts/sprint-4.2.md`（已冻结，追加重签字）
- **line 236 原文**：`> 本机环境口径（沿用 S4.1/S2.x/S3.x）：OpenSSL 3.5.8、\`gcc\` / \`clang\` / \`clang-tidy\` / \`gcov\` / \`make\`、\`pthread\`；无厂商 PKCS#11 头文件/库、无 SoftHSM；本机 \`KMS_TEST_STUB=1\` → \`-DKMS_TEST_STUB -I tests/stub\`、\`-lssl -lcrypto -lpthread\`、stub 固定测试密钥；\`tests/fixtures/tls/\` 一次性测试证书仅测试用。`
- **line 236 改后**：`> 本机环境口径（沿用 S4.1/S2.x/S3.x）：OpenSSL 3.5.8、\`gcc\` / \`clang\` / \`clang-tidy\` / \`gcov\` / \`make\`、\`pthread\`；无厂商 PKCS#11 头文件/库、无 SoftHSM；本机 \`KMS_TEST_STUB=1\` → \`-DKMS_TEST_STUB -I tests/stub\`、\`-lssl -lcrypto -lpthread\`、stub 固定测试密钥；\`tests/fixtures/tls/\` 仅存源夹具 \`gen_tls_fixtures.sh\` + \`README.md\`，运行时生成一次性测试证书输出 \`target/tls/\`、仅测试用、不写 \`tests/fixtures/tls/\`、\`target/\` 不提交。`
- **line 255 原文**：`15. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 \`-lssl -lcrypto -lpthread\`）— 验证方式：\`make unit KMS_TEST_STUB=1\` / \`make integration KMS_TEST_STUB=1\` 退出码 0，断言失败即非零退出；\`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples\` error 数 0；\`-fsanitize=address,undefined\` 报错数 0；\`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread\` 编译 + 运行 C 单测 + \`gcov\` 汇总 \`src/cluster.c\` / \`src/ops_endpoints.c\` / \`src/audit_log.c\` / \`src/server_config.c\`（及复用 S4.1 模块不回归）行覆盖率 ≥ 80%；夹具仅测试用。`
- **line 255 改后**：`15. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 \`-lssl -lcrypto -lpthread\`）— 验证方式：\`make unit KMS_TEST_STUB=1\` / \`make integration KMS_TEST_STUB=1\` 退出码 0，断言失败即非零退出；\`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples\` error 数 0；\`-fsanitize=address,undefined\` 报错数 0；\`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread\` 编译 + 运行 C 单测 + \`gcov\` 汇总 \`src/cluster.c\` / \`src/ops_endpoints.c\` / \`src/audit_log.c\` / \`src/server_config.c\`（及复用 S4.1 模块不回归）行覆盖率 ≥ 80%；夹具仅测试用；源夹具 \`tests/fixtures/tls/\`（\`gen_tls_fixtures.sh\` + \`README.md\`），运行时生成证书 \`target/tls/\`，不写 \`tests/fixtures/tls/\`，\`target/\` 不提交。`
- **line 304 原文**：`- **S4.1（R4-01~03 done）**：\`src/rest_server.{h,c}\`（\`kms_rest_server_handle_conn\` / \`KmsServerConfig\`，不改接口）、\`src/sign_request.{h,c}\`、\`src/tls_transport.{h,c}\`、\`src/cert_acl.{h,c}\`（\`kms_acl_authorize\` / \`KmsAclEntry\`）、\`src/ip_acl.{h,c}\`、\`examples/mtls_client.c\` + \`examples/mtls_client.h\`（\`kms_mtls_client_call\`，不改名不改签名）、\`config/kms-server.conf.example\`、\`tests/fixtures/tls/\`、\`docs/design/mtls-service.md\`（审计白名单 + 环境验证项输入）；本 sprint 在其上扩展，不改其接口。`
- **line 304 改后**：`- **S4.1（R4-01~03 done）**：\`src/rest_server.{h,c}\`（\`kms_rest_server_handle_conn\` / \`KmsServerConfig\`，不改接口）、\`src/sign_request.{h,c}\`、\`src/tls_transport.{h,c}\`、\`src/cert_acl.{h,c}\`（\`kms_acl_authorize\` / \`KmsAclEntry\`）、\`src/ip_acl.{h,c}\`、\`examples/mtls_client.c\` + \`examples/mtls_client.h\`（\`kms_mtls_client_call\`，不改名不改签名）、\`config/kms-server.conf.example\`、\`tests/fixtures/tls/\`（源夹具 \`gen_tls_fixtures.sh\` + \`README.md\`，运行时生成 \`target/tls/\`）、\`docs/design/mtls-service.md\`（审计白名单 + 环境验证项输入）；本 sprint 在其上扩展，不改其接口。`
- **重签字位置**：保留原冻结信息；在 `## 状态` 块末尾追加一行：`- 追加重签字（SPRINT-TLS-FIXTURES-TARGET，2026-11-30，evaluator ses_independent_0_2）：仅测试夹具运行时产物路径改为 \`target/tls/\`，源夹具保留；不改变任何安全语义。`

#### 3. `docs/design/mtls-service.md`（设计文档，追加重签字注记）
- **line 91 原文**：`**stub/生产差异**：stub \`C_Sign\` 用一次性测试密钥对摘要/DigestInfo 做真实 PKCS#1 v1.5 签名使验签可测，不模拟真实 HSM 隔离/访问控制/性能；生产 \`C_Sign\` 在厂商 HSM 内完成，应用只持句柄；mTLS 测试证书为一次性测试密钥（\`tests/fixtures/tls/\`，仅测试用、不进生产构建）。`
- **line 91 改后**：`**stub/生产差异**：stub \`C_Sign\` 用一次性测试密钥对摘要/DigestInfo 做真实 PKCS#1 v1.5 签名使验签可测，不模拟真实 HSM 隔离/访问控制/性能；生产 \`C_Sign\` 在厂商 HSM 内完成，应用只持句柄；mTLS 测试证书为一次性测试密钥，源夹具 \`tests/fixtures/tls/gen_tls_fixtures.sh\` + \`README.md\`，运行时生成输出 \`target/tls/\`（仅测试用、不进生产构建、不写 \`tests/fixtures/tls/\`、\`target/\` 不提交）。`
- **重签字位置（无冻结块，写死）**：在文档末尾追加新小节 `## 修订注记`（若已存在则追加条目），内容固定为：`- 2026-11-30 SPRINT-TLS-FIXTURES-TARGET：evaluator ses_independent_0_2 复核，仅将运行时 TLS 测试夹具产物路径由 \`tests/fixtures/tls/\` 生成证书改为 \`target/tls/\`，源夹具 \`tests/fixtures/tls/gen_tls_fixtures.sh\`+\`README.md\` 保留；不改变 mTLS/CKA/CK_RV/零化/PIN/审计/私钥不出 HSM/TLS1.2+ 任一安全语义。`

#### 4. `docs/design/ops-and-audit.md`（设计文档，追加重签字注记）
- **line 158 原文**：`**stub/生产差异**：本机 \`KMS_TEST_STUB=1\` stub 固定测试密钥（仅测试用），stub \`C_Sign\` 用一次性测试密钥真实签名使验签可测；不模拟真实 HSM 隔离/访问控制/性能；mTLS 测试证书为一次性测试密钥（\`tests/fixtures/tls/\`，仅测试用、不进生产）；生产 \`C_Sign\`/\`C_FindObjects*\`/CKA 在厂商 HSM 内完成，应用只持句柄。`
- **line 158 改后**：`**stub/生产差异**：本机 \`KMS_TEST_STUB=1\` stub 固定测试密钥（仅测试用），stub \`C_Sign\` 用一次性测试密钥真实签名使验签可测；不模拟真实 HSM 隔离/访问控制/性能；mTLS 测试证书为一次性测试密钥，源夹具 \`tests/fixtures/tls/gen_tls_fixtures.sh\` + \`README.md\`，运行时生成输出 \`target/tls/\`（仅测试用、不进生产、不写 \`tests/fixtures/tls/\`、\`target/\` 不提交）；生产 \`C_Sign\`/\`C_FindObjects*\`/CKA 在厂商 HSM 内完成，应用只持句柄。`
- **重签字位置（无冻结块，写死）**：在文档末尾追加 `## 修订注记`（若已存在则追加条目），内容固定为：`- 2026-11-30 SPRINT-TLS-FIXTURES-TARGET：evaluator ses_independent_0_2 复核，仅将运行时 TLS 测试夹具产物路径由 \`tests/fixtures/tls/\` 生成证书改为 \`target/tls/\`，源夹具保留；不改变任何安全语义。`

#### 5. `config/*.example`
- `config/kms-server.conf.example`、`config/mtls-client.conf.example`：当前无 `tests/fixtures/tls/` 引用（已核实）。本 sprint **不改生产路径、不把 `target/tls/` 写入生产配置、不新增 PIN/私钥字面量**。验收时 `grep -n "tests/fixtures/tls\|target/tls" config/*.example` 结果为空（或仅注释说明“测试夹具不进生产配置”）作为证据。

#### 6. `tests/fixtures/tls/README.md`（源夹具，保留位置）
- **line 3 原文**：`**仅测试用、非生产适配。** 本目录由 \`gen_tls_fixtures.sh\`（调用 \`openssl req\` / \`openssl x509\` CLI）生成一次性测试密钥：`
- **line 3 改后**：`**仅测试用、非生产适配。** \`gen_tls_fixtures.sh\`（调用 \`openssl req\` / \`openssl x509\` CLI）生成一次性测试密钥到 \`target/tls/\`；本目录保留源夹具 \`gen_tls_fixtures.sh\` + \`README.md\`，不是生成输出目录，运行后不写本目录：`
- **line 5 原文**：`- \`ca.crt\` / \`ca.key\`：自签测试 CA（CN=KMS Test CA）`  
  **line 5 改后**：`- \`target/tls/ca.crt\` / \`target/tls/ca.key\`：自签测试 CA（CN=KMS Test CA）`
- **line 6 原文**：`- \`server.crt\` / \`server.key\`：服务端证书 CN=\`localhost\`，SAN \`DNS:localhost,IP:127.0.0.1\``  
  **line 6 改后**：`- \`target/tls/server.crt\` / \`target/tls/server.key\`：服务端证书 CN=\`localhost\`，SAN \`DNS:localhost,IP:127.0.0.1\``
- **line 7 原文**：`- \`client.crt\` / \`client.key\`：已授权客户端证书 CN=\`client-ok\``  
  **line 7 改后**：`- \`target/tls/client.crt\` / \`target/tls/client.key\`：已授权客户端证书 CN=\`client-ok\``
- **line 8 原文**：`- \`unauthorized.crt\` / \`unauthorized.key\`：未授权客户端证书 CN=\`client-bad\`（同一测试 CA 签发但不在 ACL 白名单）`  
  **line 8 改后**：`- \`target/tls/unauthorized.crt\` / \`target/tls/unauthorized.key\`：未授权客户端证书 CN=\`client-bad\`（同一测试 CA 签发但不在 ACL 白名单）`
- **line 10 原文**：`所有私钥均为本地 mTLS 测试密钥，**不进入生产构建**，不接触真实 HSM 私钥，不含任何生产口令/PIN 字面量。`
- **line 10 改后**：`所有私钥均为本地 mTLS 测试密钥，生成产物位于 \`target/tls/\`（\`target/\` 不提交），**不进入生产构建**，不接触真实 HSM 私钥，不含任何生产口令/PIN 字面量。`
- **line 12 原文**：`重新生成：\`sh tests/fixtures/tls/gen_tls_fixtures.sh\`。`
- **line 12 改后**：`重新生成：\`sh tests/fixtures/tls/gen_tls_fixtures.sh\`；生成产物位于 \`target/tls/\`。`

#### 7. `.gitignore`
- 当前 `target/` 已忽略（`git check-ignore target/tls/ca.crt` 成功）；不改 `tests/fixtures/tls` 规则；无内容改动。

## 引用点扫描与生成产物/源夹具区分

扫描命令：`grep -R "tests/fixtures/tls" tests src docs Makefile`。

### 源夹具（不迁移、不改为 target）

- `tests/fixtures/tls/gen_tls_fixtures.sh`：源脚本；行内注释 `tests/fixtures/tls/gen_tls_fixtures.sh` 可保留；输出改 `target/tls/`。
- `tests/fixtures/tls/README.md`：源文档；改措辞到 `target/tls/`；不迁移到 `target/`。
- `tests/run.sh` 调用 `tests/fixtures/tls/gen_tls_fixtures.sh`：源脚本路径不变。
- `docs/.../sprint-4.1.md` / `sprint-4.2.md` / `handoff-4.1.md` / `handoff-4.2.md` / `evaluation-4.1.md` / `docs/design/*` 中“源夹具在 `tests/fixtures/tls/`”语义保留；本轮不改历史 evaluator/handoff 产物，只改本 sprint 要求的冻结契约措辞与设计文档生成位置。历史产物中已提交证书描述不构成运行时读取路径。
- `src/`：无 `tests/fixtures/tls` 引用。
- `Makefile`：无 `tests/fixtures/tls` 引用。
- `config/*.example`：无 `tests/fixtures/tls` 引用；不改生产 `/etc/kms/tls/...`。

### 运行时生成产物（迁移到 `target/tls`）

- `gen_tls_fixtures.sh` 当前输出 `ca.crt`/`ca.key`、`server.crt`/`server.key`、`client.crt`/`client.key`、`unauthorized.crt`/`unauthorized.key` → `target/tls/...`。
- 临时 `kms_server.csr` / `kms_client.csr` / `kms_unauth.csr`、`ca.srl`、`kms_tls_san.ext` / `kms_tls_client.ext` → `target/`，清理。
- `tests/fixtures/tls/{ca,server,client,unauthorized}.{crt,key}` → 不再读取/不再覆盖；测试读 `target/tls/{ca,server,client,unauthorized}.{crt,key}`。
- `tests/run.sh` `run_c_suite` 调用 → 输出 `target/tls/`。
- `tests/unit/test_tls_transport.c` `TLS_DIR` → `target/tls`。
- `tests/unit/test_cert_acl.c` `TLS_DIR` → `target/tls`。
- `tests/unit/test_rest_server.c` `TLS_DIR` → `target/tls`。
- `tests/unit/test_rest_server_issue.c` `CA`/`SC`/`SK`/`CC`/`CKF` → `target/tls/...`。
- `tests/integration/test_mtls_sign.c` `TLS_DIR` → `target/tls`。
- `tests/integration/test_ip_acl.c` `TLS_DIR` → `target/tls`。
- `tests/integration/test_failover.c` `TLS_DIR` → `target/tls`。
- `tests/integration/test_config.c` `TLS_DIR` → `target/tls`。

## 验收项（逐条可测）

1. `make clean && make test KMS_TEST_STUB=1` 退出码 0；清理 `target/` 后仍自动生成 `target/tls/` 并通过全部 unit/integration/regression。
2. `make check` 退出码 0。
3. `make build KMS_TEST_STUB=1` 退出码 0；C 既有测试不回归。
4. `make test KMS_TEST_STUB=1` 生成后 `target/tls/` 恰好 8 个文件：`ca.crt ca.key server.crt server.key client.crt client.key unauthorized.crt unauthorized.key`；无遗留 CSR/`ca.srl`/扩展临时文件；夹具生成成功率 100%。
5. `tests/fixtures/tls/` 运行前后不被写脏：`git status --porcelain tests/fixtures/tls` 为空；无 `tests/fixtures/tls/ca.srl` / CSR / 新增证书 / 覆盖 `ca.crt|ca.key|server.crt|server.key|client.crt|client.key|unauthorized.crt|unauthorized.key`；`gen_tls_fixtures.sh` + `README.md` 保留。
6. `git status` 不出现对 `tests/fixtures/tls` 生成证书的修改；本 sprint 不改 git 历史、不 `git rm` 已提交证书、不提交 `target/`。
7. 不再写/覆盖 `tests/fixtures/tls/`；不再读取 `tests/fixtures/tls/(ca|server|client|unauthorized).(crt|key)`；不再输出临时 CSR/序列到 `/tmp` 或 `tests/fixtures/tls/`；`target/` 已忽略。
8. 源脚本仍在 `tests/fixtures/tls/gen_tls_fixtures.sh`；`tests/run.sh` 源路径不变；`tests/fixtures/tls/README.md` 保留；`src/` 与 `Makefile` 无需改动。
9. `grep -R "tests/fixtures/tls" tests src docs Makefile` 后，生成证书引用不再指向 `tests/fixtures/tls/(ca|server|client|unauthorized).(crt|key)`；C 测试 `TLS_DIR` / `CA`/`SC`/`SK`/`CC`/`CKF` 均 `target/tls...`；`tests/unit/test_rest_server_issue.c` 不残留 `tests/fixtures/tls`。
10. `.gitignore` 含 `target/`；`git check-ignore target/tls/ca.crt` 成功；不放行 `tests/fixtures/tls` 生成证书；`git status` 不含 `target/tls`。
11. `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples` error 数 0；ASan/UBSan 报错数 0；`make test KMS_TEST_STUB=1` / `make build KMS_TEST_STUB=1` 退出码 0。本 sprint 无新 C 逻辑、不新增覆盖率阈值；覆盖率/回归门槛（可检验）：不强制重跑全量 gcov，但若实现轮改动触及 C 源码则必须对改动模块跑 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread` + `gcov`，行覆盖率 ≥80%；若无 C 源码改动（预期），以 `make test KMS_TEST_STUB=1` 全绿 + ASan/UBSan 0 作为回归门槛，并在 handoff 记录“无 C 源码改动，覆盖率沿用 S4.2 基线不回归”。
12. 无 PIN / 口令 / 生产私钥硬编码；测试私钥仅 `target/tls/` 运行时一次性测试密钥、非生产、不进生产构建、`target/` 不提交；不向生产 `config/*.example` 写 `target/tls/`；私钥不出 HSM / CKA / CK_RV / mTLS TLS1.2+ / 证书访问控制 / 内存零化 / 审计脱敏不变。
13. 契约措辞已改：`sprint-4.1.md`、`sprint-4.2.md`、`docs/design/mtls-service.md`、`docs/design/ops-and-audit.md`、`config/*.example` 相应位置、`tests/fixtures/tls/README.md` 中 `tests/fixtures/tls/` 生成证书位置改 `target/tls/`，源夹具 `tests/fixtures/tls/gen_tls_fixtures.sh` + `README.md` 说明保留；注明经 evaluator 重新签字；不改变任何安全语义。
14. 本轮不实现、不跑测试、不改其他文件、不改状态、不 git 提交。

## 安全硬指标（必填）

- **私钥不出 HSM**：本 sprint 不生成/不触碰 HSM 私钥；不新增私钥导出；不改 `C_Sign` 委托、`kms_crypto_sign`、`kms_key_export_private_attempt` 不调用口径；测试 TLS 私钥仅本地测试密钥、仅 `target/tls/`、不进生产构建、不提交。验证：源码扫描 + `make test KMS_TEST_STUB=1` + `make build KMS_TEST_STUB=1`。
- **CKA 属性**：不适用 + 理由——不新增密钥生成、不改 `key_manager`、不改 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；mTLS 测试证书是 OpenSSL 测试夹具，不是 HSM 密钥；既有 CKA 断言必须继续通过。验证：`make test KMS_TEST_STUB=1` + 源码审查。
- **mTLS TLS1.2+**：不降级；`TLS1_2_VERSION`、`SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、`SSL_set1_host` 不变；只换测试证书路径 `target/tls/`。验证：`tests/unit/test_tls_transport.c` + `tests/integration/test_mtls_sign.c` + `tests/integration/test_failover.c` + `tests/integration/test_config.c`。
- **证书访问控制**：不改 `kms_acl_authorize` / `config/acl.example`；`unauthorized` 仍 CN=`client-bad` 同 CA 但不在 ACL；只换 `unauthorized.crt/key` 路径。验证：`tests/unit/test_cert_acl.c` + `tests/integration/test_mtls_sign.c`。
- **CK_RV**：不新增 PKCS#11 调用；每个 PKCS#11 调用仍逐条检查 `CK_RV`；错误路径清理不变。验证：`make test KMS_TEST_STUB=1` + clang-tidy error 0 + 源码审查。
- **内存锁定与零化**：不改 `mem_guard`；不新增密钥副本；shell 生成测试密钥不影响 C 内存零化；既有 volatile 零化 / `kms_mem_unlock_zero` / `kms_mem_zeroize` 必须通过。验证：`make test KMS_TEST_STUB=1` + ASan/UBSan 0。
- **PIN 不硬编码**：不写 PIN/password/私钥字面量；PIN 仍 `pin_provider` + `pin.source=env|file` + `pin.env`/`pin.file`；`config/*.example` 不含 PIN 字面量；测试密钥非 PIN。验证：`kms_server_config_no_pin_literal` 既有测试 + 源码扫描 + `make test`。
- **审计脱敏**：不改 `src/audit_log.c`；审计不记录私钥/PIN/待签原文/签名位串；路径变更不进入审计敏感字段；`target/tls` 测试密钥不进生产审计输出。验证：`tests/unit/test_audit_log.c` + `tests/integration/test_ops_audit.c` + `make test`。
- **测试证书仅测试用非生产**：`target/tls/` 一次性测试 CA/服务端/客户端证书与私钥仅测试用、非生产、不进生产构建、`target/` 不提交；`tests/fixtures/tls/` 不被写脏；不接触真实 HSM 私钥。
- **C 代码**：本 sprint 主要改 shell/路径/测试引用/契约，无新 C 逻辑，不新增 C 文件；**新增覆盖率阈值不适用 + 理由**；但既有 C 代码仍要求 `clang-tidy` error 0 + `ASan/UBSan` 0 + `make test KMS_TEST_STUB=1` / `make build KMS_TEST_STUB=1` 通过 + 既有覆盖率不回归。验证：`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples`；`-fsanitize=address,undefined -fno-omit-frame-pointer -g`；`make clean && make test KMS_TEST_STUB=1`。

## 性能基线（必填）

- 本 sprint 不引入运行性能影响；不改 C 运行逻辑、不改 TLS/签名/HSM 路径，只改夹具输出位置。
- **基线采集与记录规范（冻结态可执行）**：
  - 命令（同一机器、同一 shell、先 `make clean`）：(1) `/usr/bin/time -p make test KMS_TEST_STUB=1` 记录总 real 秒；(2) `/usr/bin/time -p sh tests/fixtures/tls/gen_tls_fixtures.sh` 记录夹具生成 real 秒。变更前/后各跑 1 次。
  - 记录字段（写入 `handoff-*.md` 或 `evaluation-*.md`）：`host`、`os/kernel`、`date`、`baseline_commit_or_dirty_state`、`before_make_test_real_s`、`after_make_test_real_s`、`before_gen_real_s`、`after_gen_real_s`、`ratio=after/before`、`command_exit_code`。
  - 冻结态约定：本轮不跑测试，数值字段填 `UNMEASURED_AT_FREEZE`；实现轮实测后补齐数值，缺失数值不得判 PASS。
- 阈值：`after_make_test_real_s / before_make_test_real_s <= 1.05`（最多 +5%）；夹具生成成功率 100%；`target/tls/` 8 文件；`tests/fixtures/tls` 不被写脏 100%。仅路径 I/O，不设毫秒级 PASS 阈值。

## 量化验收阈值（必填）

- 夹具生成成功率 = 100%。
- `make clean && make test KMS_TEST_STUB=1` 退出码 = 0；`make check` = 0；`make build KMS_TEST_STUB=1` = 0。
- `target/tls/` 文件数 = 8；`tests/fixtures/tls` 不被写脏 = 100%；`git status` 对 `tests/fixtures/tls` 生成证书修改 = 0。
- `tests/fixtures/tls/(ca|server|client|unauthorized).(crt|key)` 残留引用 = 0；`tests/fixtures/tls/gen_tls_fixtures.sh` + `README.md` 保留 = 100%。
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0；C 测试通过率 = 100%。
- 覆盖率/回归：若无 C 源码改动则 `make test` 全绿 + ASan/UBSan 0 为准；若有 C 源码改动则改动模块行覆盖率 ≥80%（`gcov`）；handoff 必须记录适用分支与证据。
- PIN/口令/生产私钥硬编码 = 0；测试私钥非生产 = 100%；`target/` 不提交 = 100%。
- `make test` 时长增加 `<=5%`（按“性能基线”规范记录的 `after/before <= 1.05`，同机同 `make clean` 基线）。
- 契约措辞已改 = 100%；安全语义变更 = 0。

## 依赖

- 已完成 `build/`→`target/` 迁移：C 构建产物/测试二进制已在 `target/`；`.gitignore` 已 `target/`；不改 `Makefile` `SRC`/`make clean` 口径。
- 已冻结 S4.1 `docs/harness/artifacts/sprint-4.1.md`（R4-01~03）与 S4.2 `docs/harness/artifacts/sprint-4.2.md`（R4-04~06）；本轮 renegotiate 仅措辞，不改功能、不改接口、不改状态。
- `docs/design/mtls-service.md`、`docs/design/ops-and-audit.md`、`docs/design/remote-interface.md`、`docs/design/threat-model.md` 不改安全语义。
- `tests/fixtures/tls/gen_tls_fixtures.sh` + `tests/fixtures/tls/README.md` 源夹具；OpenSSL CLI；`tests/run.sh`；`KMS_TEST_STUB=1`；现有 C 测试。
- 本轮不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / `evaluation*.md` / `spec*.md` / `handoff*.md`（除本契约本身）。

## 约定

- **generator**：本轮只产契约草稿；实现轮先写失败测试（红）→改 shell/路径/测试引用/契约措辞（绿）→重构；不改功能；不改状态；不写 `evaluation*.md`；不自批 done；不 git 提交本轮；不把测试证书提交；无 PIN/私钥硬编码；不改 `tests/fixtures/tls/gen_tls_fixtures.sh` 输出语义除路径外。
- **evaluator**：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`）；新会话；只接收本契约 + 产物 + 测试输出；不接收 generator 自评；逐条核对验收项 + 安全硬指标 + 性能 + 量化阈值 + 契约改句 + 无待定项 + `tests/fixtures/tls` 不写脏；FAIL 带证据回 generator；最多 3 轮；轮次从 1 连续编号且 ≤3；超出升级人工。
- **经 evaluator 重新签字的小改动**：本 sprint 改 `sprint-4.1.md` / `sprint-4.2.md` / `docs/design/mtls-service.md` / `docs/design/ops-and-audit.md` / `tests/fixtures/tls/README.md` 措辞与 `config/*.example` 口径；仅测试产物路径，不改变任何安全语义；冻结契约原冻结信息保留并追加本 sprint 重新签字信息。
- **状态流转**：本 sprint 不新增/移动功能点，不改 `registry.md` / `tasks.md` / `progress.md`；不把任何 R4-xx 或 T5-xx 转 done。若后续实现轮要转 done，遵守 AGENTS.md：evaluator PASS 后同轮 `git add` 功能产物 + `registry.md` + `tasks.md` + `progress.md` 并 `git commit`，提交信息含功能点 ID 与 `SPRINT-TLS-FIXTURES-TARGET` + PASS。本轮不 git 提交。
- **命令入口**：仅根目录 `Makefile`：`make check` / `make test` / `make unit` / `make integration` / `make regression` / `make build KMS_TEST_STUB=1`；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh` 作为最终验收。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
