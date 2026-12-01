# 交接记录 2026-11-30（S4.2）

角色：generator ／ 会话ID：ses_generator_4_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：4；sprint：S4.2（安全与运维，R4-04 多实例/故障转移 + R4-05 运维接口/审计脱敏 + R4-06 配置集中管理）
- 状态：R4-04/R4-05/R4-06 已按 AGENTS.md 第 6 节从 todo 移入 **doing**（`registry.md` 证据列 `—`，`tasks.md` doing 行注明当前动作，`progress.md` 同步 todo 8 / doing 3 / done 30），留待主 Agent 启动独立 evaluator 验收。
- 未写/改任何 `evaluation*.md`、未自批 done、未移 done、未改 `sessions.log`、**未执行任何 git commit**；契约 `sprint-4.2.md` / `spec-4.md` 未改；**未破坏 S4.1 既有产物与测试、未改任何既有模块接口、未改名、未新增第二命名、未新增私钥导出**；**PIN 不硬编码；不读取私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象；不调用 `kms_key_export_private_attempt`；运维/审计/故障转移/配置路径无私钥/PIN；每个 PKCS#11 调用逐条检查 `CK_RV`；错误路径完整释放/零化**；不自行实现 TLS；不引入第三方依赖；不改 S4.1。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先落测试 `tests/unit/test_cluster.c`、`test_ops_endpoints.c`、`test_audit_log.c`、`test_server_config.c`、`tests/integration/test_failover.c`、`test_ops_audit.c`、`test_config.c`（真实 C 断言，失败 `exit(1)`/`return 1`），此时 `src/cluster.*` / `src/ops_endpoints.*` / `src/audit_log.*` / `src/server_config.*` 与 `examples/mtls_client.h` S4.2 声明尚不存在；`tests/run.sh` 已加入 4 新模块路径。
   - `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/unit/test_audit_log.c:5:10: 致命错误：audit_log.h：没有那个文件或目录` / `cc1: 致命错误：...src/cluster.c：没有那个文件或目录` / `cc1: 致命错误：...src/ops_endpoints.c：没有那个文件或目录` / `cc1: 致命错误：...src/server_config.c：没有那个文件或目录` / `编译中断。` / `make: *** [Makefile:36：unit] 错误 1`。
   - 中间红样本（实现中 TDD 迭代）：`FAIL test_audit_log.c close 后 count 保留`（kms_audit_log_close 重置 count → 改为保留 count 仅清 path）；`test_ops_endpoints` setenv 需 `_POSIX_C_SOURCE`；`KmsMtlsClientSettings/kms_mtls_client_config_load` 待客户端扩展；`pkcs11.lib 读回`（样例未扩展 → 补 config）；`strtok_r` 需 `_POSIX_C_SOURCE`；`test_failover` sign-compare（csign_before 改 int）。
   （红落盘：测试文件先于实现 `src/` 落盘。）
2. **绿（最小实现）**：
   - 新增 `src/cluster.{h,c}`（R4-04 纯内存状态机）。
   - 扩展 `examples/mtls_client.{h,c}`（同文件不改名；S4.1 `kms_mtls_client_call` 不变；`kms_mtls_client_call_failover` + `kms_mtls_client_inject_failures` + `kms_mtls_client_config_load`；connect+SSL+读写超时；每目标重试 + failover；SSL/X509/SSL_CTX/fd 完整释放）。
   - 新增 `src/ops_endpoints.{h,c}`（R4-05 kms_ops_health / kms_ops_hsm_session_status / kms_ops_key_list / kms_ops_audit_log；复用 session_pool 探测 + kms_key_find_by_label/kms_key_meta_free；仅读非私密 + 公钥 CKA_VALUE；逐条 CK_RV；不读私钥/不调 kms_key_export_private_attempt；不调 C_Sign）。
   - 新增 `src/audit_log.{h,c}`（R4-05 字段白名单 + 固定单行 + key_id/event 清洗 + kms_audit_line_is_clean + kms_audit_event_is_whitelisted + kms_mem_zeroize；复用 sign_request KMS_SIGN_REQ_MAX_KEY_ID + mem_guard；不记私钥/PIN/待签原文/签名位串）。
   - 新增 `src/server_config.{h,c}`（R4-06 kms_server_config_load/validate/to_rest/pin/no_pin_literal；固定 16 键；未知键拒；非法值拒；无 PIN 字面量；`pin.source=env|file`+`pin.env`/`pin.file`；tls.min_version=1.2→TLS1_2_VERSION 不可降级；复用 rest_server KmsServerConfig + pin_provider KmsPinConfig 不改接口）。
   - `Makefile`：`SRC=wildcard src/*.c` 自动纳入 4 新模块（`-Wall -Wextra -Werror -pthread`、`KMS_TEST_STUB=1`→`-DKMS_TEST_STUB -I tests/stub`、`PKCS11_INC/PKCS11_LIB`、`-lssl -lcrypto`、不新造第二套变量；**不改 S4.1**）。
   - `tests/run.sh`：`run_c_suite` 加入 `src/cluster.c`/`src/ops_endpoints.c`/`src/audit_log.c`/`src/server_config.c`（已含 `examples/mtls_client.c`）；保持 `-DKMS_TEST_STUB`/`PKCS11_INC`/`PKCS11_LIB`/`-pthread -lssl -lcrypto`/`PKCS11_LIB`；新测试 `test_*.c` glob 自动纳入。
   - 配置样例：扩展 `config/kms-server.conf.example`（新增 `pkcs11.lib/pkcs11.token_label/key.label/cert.policy.file/pin.source/pin.file`，保留 `pin.env/tls.*/listen_addr=127.0.0.1/port/network_zone/acl.file/ip_acl.file/tls.min_version=1.2`；无口令/私钥字面量）+ 新建 `config/mtls-client.conf.example` + `config/cert-policy.example`；`config/acl.example`/`config/ip_acl.example` 不改。
   - 文档 `docs/design/ops-and-audit.md`。
3. **重构**：kms_audit_log_close 保留 count；clang-format 风格对齐；错误路径补全 C_FindObjectsFinal/kms_key_meta_free/SSL/fd 释放；信号量类型一致；clang-tidy error 0；ASan/UBSan 0。

## 产物清单
**新增 src（4 新模块）**：
- `src/cluster.h`/`.c`（R4-04；`KMS_CLUSTER_*`/`KMS_CLUSTER_MAX_INSTANCES=16`/`KMS_CLUSTER_ADDR_MAX=128`；`KmsClusterInstance`=host/port/healthy；`KmsCluster`=instances/count/next；init/add/mark_down/mark_up/select/failover/healthy_count；round-robin；无可用 `KMS_CLUSTER_ERR_UNAVAILABLE` 不崩溃；纯内存不碰私钥/PIN/HSM；不调用 PKCS#11）
- `src/ops_endpoints.h`/`.c`（R4-05；`KMS_OPS_*`/`KMS_OPS_STATUS_MAX=16`；`KmsOpsHealth`/`KmsOpsHsmSession`；`kms_ops_health`/`kms_ops_hsm_session_status`/`kms_ops_key_list`/`kms_ops_audit_log`；include `pkcs11_adapter.h`/`key_manager.h`/`session_pool.h`/`audit_log.h`；`KmsAuditLog`←audit_log、`KmsKeyMeta`←key_manager 不重定义；只读脱敏无私钥/PIN；不调 C_Sign；`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；仅读非私密 + 公钥 `CKA_VALUE`；逐条 `CK_RV`；`KMS_ERR_POOL_EXHAUSTED`→exhausted；复用 `kms_key_find_by_label`/`kms_key_meta_free`；**不读私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象；不调用 `kms_key_export_private_attempt`**；远程须 mTLS+cert_acl+ip_acl）
- `src/audit_log.h`/`.c`（R4-05；`KMS_AUDIT_*`/`KMS_AUDIT_LINE_MAX=512`/`PATH_MAX=512`/`EVENT_MAX=32`；`KmsAuditEvent` 白名单 8 字段；`KmsAuditLog`=path/count；open/write/read/close/count/line_is_clean/event_is_whitelisted；固定单行 `ts= event= op= result= session= object= key_id=`；key_id/event 清洗去 `=`/换行/非可打印/限长/敏感串；`kms_audit_line_is_clean` 检测 `PIN=`/`pin`/`private`/`PRIVATE KEY`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password`/签名位串；`kms_mem_zeroize`；include `sign_request.h` 复用 `KMS_SIGN_REQ_MAX_KEY_ID` + `mem_guard.h`；不记私钥/PIN/待签原文/签名位串/CSR；审计脱敏通过率 100%）
- `src/server_config.h`/`.c`（R4-06；`KMS_CFG_*`/`KMS_CFG_STR_MAX=512`；`KmsServerSettings` 16 字段无口令；`kms_server_config_load`/`validate`/`to_rest`→`KmsServerConfig`/`pin`→`KmsPinConfig`/`no_pin_literal`；固定 16 键 `pkcs11.lib/pkcs11.token_label/key.label/cert.policy.file/tls.ca/tls.crt/tls.key/tls.min_version=1.2/listen_addr/port/network_zone/acl.file/ip_acl.file/pin.source=env|file/pin.env/pin.file`；`#`/trim；未知键拒；非法值拒；无 `pin=`/`pin.value=`/`password=`/`secret=`；PIN 只经 pin_provider；`tls.min_version=1.2`→`TLS1_2_VERSION` 不可降级；不改 rest_server/pin_provider；不新造第二套构建变量；源码不硬编码任何值/PIN）
**扩展客户端（同文件不改名）**：`examples/mtls_client.c` + `.h`（`KMS_CLIENT_MAX_TARGETS=8`/`KMS_MTLS_HOST_MAX=128`/`KMS_CLIENT_ERR_UNAVAILABLE=-2`；`KmsMtlsTarget`/`KmsMtlsRetryPolicy`；S4.1 `kms_mtls_client_call` 不变；`kms_mtls_client_call_failover`；`kms_mtls_client_inject_failures`；`kms_mtls_client_config_load`→`KmsMtlsClientSettings`；`main` `#ifdef KMS_CLIENT_MAIN`；不自行实现 TLS；不引入第三方；无私钥导出；客户端私钥路径由调用方提供不输出不进审计）
**测试**：`tests/unit/test_cluster.c`、`test_ops_endpoints.c`、`test_audit_log.c`、`test_server_config.c`；`tests/integration/test_failover.c`（两 loopback mTLS + 注入 + 跨模块全流程 + N=100）、`test_ops_audit.c`（健康→签名→运维→审计实体+脱敏+N=100）、`test_config.c`（样例可用+PIN+映射驱动 mTLS+坏配置+回基线）；真实 C 断言 + 负例；`KMS_TEST_STUB=1` + `-lssl -lcrypto -lpthread`
**配置**：扩展 `config/kms-server.conf.example` + 新建 `config/mtls-client.conf.example` + `config/cert-policy.example`；无任何口令/私钥字面量；PIN 只写来源/环境变量名/受控文件路径
**文档**：`docs/design/ops-and-audit.md`（多实例/故障转移、运维接口、审计脱敏白名单 + 实体输出 + 脱敏校验、配置项 + PIN 非硬编码 + PIN 获取方式 + 真机 PIN 来源接线、6 类安全审计 + 9 附加条目及验证方式、错误路径无泄漏 + CK_RV 全检查 + 内存零化、CKA 不适用 + 理由、stub/生产差异 + 真机环境验证项、构建口径）
**harness**：`registry.md` + `tasks.md` + `progress.md`（R4-04~06 todo→doing，证据 `—`，计数 todo 8/doing 3/done 30，S4.2，当前动作）；`handoff-4.2.md`
**构建**：`Makefile`（自动纳入 4 新模块；不改 S4.1）+ `tests/run.sh`（加入 4 模块；不改 S4.1；保持变量）
**未改**：阶段 0/1/2/3 + S4.1 产物与接口、`tests/stub/*`、`tests/fixtures/tls/*`、`sessions.log`、`evaluation*.md`、冻结契约 `sprint-4.2.md`/`spec-4.md`、`docs/design/remote-interface.md`/`mtls-service.md`；**无 git commit；不改任何既有模块接口；不自行实现 TLS；不引入私钥导出；不读私钥；PIN 不硬编码**；无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 私钥读取；不调用 `kms_key_export_private_attempt`。

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**（新增 `build/cluster.o`/`ops_endpoints.o`/`audit_log.o`/`server_config.o`；`SRC=wildcard src/*.c`） |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**（`ALL PASS test_cluster`/`test_ops_endpoints`/`test_audit_log`/`test_server_config` + 既有全过） |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**（`ALL PASS test_failover`/`test_ops_audit`/`test_config` + 既有全过；不回归 `test_mtls_sign`） |
| `make test KMS_TEST_STUB=1` | 退出码 **0**（unit + integration + regression + harness） |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（及 `-Isrc -Iexamples`） | 退出码 0，`error:` **0**；`warning:` 沿用 C11 Annex K `snprintf` 提示，非 error |
| ASan/UBSan（**clang 21.1.8**，gcc 缺运行库；`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -DKMS_NO_PERF_ASSERT -Itests/stub -Isrc -Iexamples` + `-lssl -lcrypto -lpthread`；`ASAN_OPTIONS=detect_leaks=1`；逐条编译运行 7 新测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer`/`runtime error`/`LeakSanitizer`/`SUMMARY` **0** 行；total sanitizer errors=0 |
| 覆盖率（**gcc 14.3.1** `--coverage -O0 -g -DKMS_TEST_STUB -DKMS_NO_PERF_ASSERT` + `-lssl -lcrypto -lpthread`；共享对象一次性编译；运行 4 单测 + 3 集成；`gcov -o build/cov/obj src_cluster_c src_ops_endpoints_c src_audit_log_c src_server_config_c`） | `src/cluster.c` **100.00%**、`src/ops_endpoints.c` **82.61%**、`src/audit_log.c` **85.82%**、`src/server_config.c` **89.64%**（共 542 行，约 **88.4%**），**4 新模块各 ≥ 80%** |
| 性能（`clock_gettime(CLOCK_MONOTONIC)` **N=100**，本机 4 核 OpenSSL 3.5.8 + stub + loopback，`#ifndef KMS_NO_PERF_ASSERT` 硬断言） | **(a) 纯状态机** mark_down+failover+select 平均 **0.0005 ms/次 < 1 ms**；**(b) 客户端故障转移** kms_mtls_client_call_failover（死首目标 + live B + mTLS + 签名 + 验签）平均 **6.2 ms/次 < 20 ms**；**运维** kms_ops_health **0.0001** / kms_ops_hsm_session_status **0.0000** / kms_ops_key_list **0.0123** / kms_ops_audit_log **0.0150** ms/次 **< 5 ms**；`kms_stub_live_object_count` 回基线；故障转移成功率 100% |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（沿用 S4.1 记录），ASan/UBSan 用 clang 21.1.8 相同标志重跑；覆盖率用 gcc `--coverage`。`tests/fixtures/tls/` 一次性测试证书由 `tests/fixtures/tls/gen_tls_fixtures.sh` 生成，**仅测试用**。本机无厂商 PKCS#11 库/SoftHSM，`KMS_TEST_STUB=1`；生产 `PKCS11_INC/PKCS11_LIB`。`test_mtls_sign` 既有 N=100 <10ms 硬断言在本机慢速口径下有 ~9.7→10.2ms 边界波动（S4.1 已诚实记录，真机基线列环境验证项）；S4.2 重跑 `make test KMS_TEST_STUB=1` 退出码 0。

## 自检对照契约 15 条验收项
1. **服务多实例设计（R4-04）**：多个独立无状态 `kms_rest_server_handle_conn`；实例间不传密钥材料；不共享私钥副本；PIN 只经 pin_provider；每实例独立 mTLS + 独立网络区 + 同一 HSM 池口径；`test_cluster` 断言 `KmsCluster`/`KmsClusterInstance` 仅 host/port/healthy 无私钥/PIN；`test_failover` 两 loopback 实例均独立 mTLS；源码 `src/cluster.c` 不触碰私钥/PIN/HSM；loopback 多端口 + 可控注入；真机多实例列环境验证项。**PASS（待 evaluator）**。
2. **多实例失效→切换（R4-04）**：注入失败 `kms_cluster_mark_down` / 阻断 listener / `kms_mtls_client_inject_failures`；`kms_cluster_failover(0)`→B；`kms_mtls_client_call_failover`(failover=1 首目标失效)→切 B→C_Sign 仅增加一次→验签通过→0；排除 failed_index；round-robin；逐步 C 断言。**故障转移成功率=100%**。**PASS（待 evaluator）**。
3. **无可用实例可控错误（R4-04）**：全部 mark_down→`KMS_CLUSTER_ERR_UNAVAILABLE`；全部目标失败→`KMS_CLIENT_ERR_UNAVAILABLE`；不崩溃；C_Sign 未增加；SSL/会话/对象完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan 0。**=100%**。**PASS（待 evaluator）**。
4. **客户端超时/重试/故障转移（R4-04）**：`timeout_ms`(>0)+`max_retries`(>=0)+`failover`；connect+SSL+读写超时；注入失败→重试→切下一目标→成功；小 timeout_ms 可控；`out_attempts` 总尝试；注入失败仍释放；全部失败负码不崩溃；**S4.1 `kms_mtls_client_call` 不回归**；同文件不改名；`main` `#ifdef KMS_CLIENT_MAIN`；`kms_mtls_client_inject_failures`。**=100%**。**PASS（待 evaluator）**。
5. **运维健康检查（R4-05）**：`kms_ops_health` ready/hsm_session_ok/hsm_pool_initialized/hsm_pool_exhausted/status；无私钥/PIN；健康 stub ready=1；降级/宕机负例不崩溃；状态字符串；无 C_Sign 副作用；集成全流程。**PASS（待 evaluator）**。
6. **运维 HSM 会话状态（R4-05）**：`kms_ops_hsm_session_status` pool_initialized/session_ok/exhausted/last_pool_rc；复用 kms_pool_acquire+kms_pool_release；健康 session_ok=1；未初始化 pool_initialized=0；KMS_ERR_POOL_EXHAUSTED→exhausted=1；KMS_ERR_POOL_* 数字；无 PIN/CKA 私钥属性；回基线。**PASS（待 evaluator）**。
7. **运维密钥列表仅元数据+公钥（R4-05）**：`kms_ops_key_list` 仅 `KmsKeyMeta`(句柄/标签/算法/key_type/disabled/公钥字节)；输出公钥字节；公钥字节仅来自公钥对象；`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；复用 kms_key_find_by_label/kms_key_meta_free；仅读非私密 + 公钥 CKA_VALUE；逐条 CK_RV；**不读私钥 CKA_VALUE/CKA_PRIVATE_EXPONENT；不从私钥对象读取任何材料；不调用 kms_key_export_private_attempt**；cap 截断/空表/CK_RV 负例；释放公钥缓冲；kms_stub_call_count("C_GetAttributeValue") 仅证路径且不含私钥属性；回基线；集成无私钥/PIN。**=100%**。**PASS（待 evaluator）**。
8. **运维审计日志（R4-05）**：`kms_ops_audit_log` 已脱敏；kms_audit_log_open/write/read/close 实体输出；C 扫描敏感串；仅白名单字段；无私钥/PIN；拒绝路径不泄露。**PASS（待 evaluator）**。
9. **审计脱敏（R4-05）**：不记私钥/PIN/待签原文/签名位串；字段白名单；key_id/event 清洗；kms_audit_line_is_clean `PIN=`/`pin`/`private`/`PRIVATE KEY`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password`/签名位串→0、干净→1；注入脏字段清洗后 clean；kms_stub_sign_input_log 只记长度；kms_mem_zeroize。**=100%**。**PASS（待 evaluator）**。
10. **配置项集中管理（R4-06）**：16 固定键读回；未知键拒；非法值（port 非数字/越界、tls.min_version 非1.2、pin.source 非 env|file）拒；`tls.min_version=1.2`→TLS1_2_VERSION 不可降级；无 PIN 字面量；to_rest→KmsServerConfig 不改接口；pin→KmsPinConfig 不取 PIN；kms_policy_load 可加载 cert.policy.file；映射驱动 kms_rest_server_handle_conn + kms_mtls_client_call_failover。**=100%**。**PASS（待 evaluator）**。
11. **配置样例可用（R4-06）**：kms-server.conf.example(扩展)+mtls-client.conf.example(新建)+cert-policy.example(新建)+acl.example+ip_acl.example；listen_addr=127.0.0.1；TLS1.2+；独立网络区；PIN 只写来源/环境变量名/受控文件路径；无口令/私钥字面量；多实例；kms_policy_load+kms_acl_load+kms_ip_acl_load。**PASS（待 evaluator）**。
12. **PIN 不硬编码 + PIN 获取方式（R4-06）**：PIN 只经 pin_provider 运行时；pin.source=env|file+pin.env/pin.file；不返回 PIN 值；未知 pin 值键被拒；kms_server_config_no_pin_literal；kms_pin_acquire/release 零化 mem_guard；kms_pool_init(pin_env_name...) 仅环境变量名；源码/样例/审计无口令字面量；AGENT 经 API 注入不经配置。**=100%**。**PASS（待 evaluator）**。
13. **故障转移不泄露 + 错误路径无泄漏 + CK_RV 全检查 + 内存零化（R4-04~06）**：失效/重试/故障转移/运维/配置路径不传递私钥/PIN不泄露；每个 PKCS#11 调用逐条 CK_RV；CKR_* 注入→负码；SSL/X509/SSL_CTX/fd/KmsKeyMeta/会话/审计缓冲成功与错误路径完整释放；kms_stub_live_object_count 回基线；kms_mem_zeroize/kms_mem_unlock_zero volatile 回读；ASan/UBSan 0；无私钥读取/无导出。**=100%**。**PASS（待 evaluator）**。
14. **安全审计项（R4-04~06）**：`docs/design/ops-and-audit.md`「安全审计清单」**6 类 + 9 附加条目**逐条验证方式；mTLS/访问控制/IP 白名单/审计脱敏/多实例/无泄漏/内存零化/PIN/运维/配置；写入契约 sprint-4.2.md 安全审计清单；结论见 evaluation-4.2.md（本轮不写 PASS）。**PASS（待 evaluator）**。
15. **C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥80%（含 -lssl -lcrypto -lpthread）**：make unit/integration 0；真实断言失败非零；clang-tidy error 0；ASan/UBSan 0（clang）；gcc --coverage + gcov 4 新模块 100/82.61/85.82/89.64% 各 ≥80%；夹具仅测试用。**PASS（待 evaluator）**。

## 安全硬指标对照
- 私钥不出 HSM：无新增密钥生成；S4.2 路径不触碰/不传递/不记录私钥；运维仅元数据+公钥；签名唯一经 kms_crypto_sign→C_Sign + kms_cert_issue_terminal（复用，不改）；故障转移不泄露；**不读取私钥/不导出私钥/不调用 kms_key_export_private_attempt；不读取私钥 CKA_VALUE/CKA_PRIVATE_EXPONENT；不从私钥对象读取任何材料；公钥字节仅来自公钥对象**；`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；各结构体无私钥/PIN 字段；固定测试密钥仅 stub/夹具标注仅测试用。
- CKA 属性：不适用 + 理由（见 ops-and-audit §6）；复用阶段 2 CKA 断言。
- CK_RV 全检查：新增 PKCS#11 调用点逐条；`KMS_ERR_POOL_EXHAUSTED`→exhausted；错误路径完整释放；不改阶段2/3+S4.1 已检查路径；kms_cluster 不调用 PKCS#11。**100%**。
- 内存锁定与零化：不复制私钥/PIN；PIN kms_pin_acquire/release mem_guard+零化；审计 kms_mem_zeroize；公钥 kms_key_meta_free；SSL/X509/SSL_CTX/fd/会话/审计缓冲完整释放；长度先校验再拷贝；ASan/UBSan 0；回基线。**100%**。
- PIN 不硬编码：kms_pool_init 仅环境变量名；pin.source+pin.env/pin.file；无 `pin=`/`pin.value=`/`password=`/`secret=`；kms_server_config_no_pin_literal；源码/样例/审计/运维/故障转移输出无口令字面量。**100%**。
- 审计脱敏：字段白名单；无私钥/PIN/待签原文/签名位串/CSR；key_id/event 清洗；kms_audit_line_is_clean；kms_stub_sign_input_log 只记长度；kms_stub_call_log 不记敏感串；kms_mem_zeroize。**100%**。
- 运维/故障转移无私钥泄露 + 错误路径无泄漏：只读脱敏不调 C_Sign；密钥列表仅元数据+公钥；故障转移/无可用/超时/重试不传递密钥不泄露 PIN；完整释放不崩溃。**100%**。
- C 代码：clang-tidy error 0；ASan/UBSan 0；覆盖率 ≥80%；`-Wall -Wextra -Werror`（Makefile）；`-fstack-protector-strong`/`_FORTIFY_SOURCE` 由项目既有口径（不新造）；无 `strcpy/strcat/sprintf/gets`；长度校验；`snprintf`。
- 性能：N=100 (a)<1ms/(b)<20ms；运维 <5ms；无泄漏累积。

## 安全审计项落地
`docs/design/ops-and-audit.md`：6 类 + 9 附加（共 15 条）+ stub/生产差异 + 真机环境验证项 + **真机 PIN 来源接线说明** + PIN 口径 + CKA 不适用 + 审计白名单 + 实体输出 + 脱敏校验；契约 sprint-4.2.md 安全审计清单对应；结论见 evaluation-4.2.md（本轮不写）。

## 待办 / 遗留问题
- 交主 Agent 启动独立 evaluator 验收 R4-04~06；**PASS 后由 evaluator 在同一轮 `git add` + `git commit`**（提交信息含功能点 ID + PASS，如 `feat(R4-04): ... PASS`/`feat(R4-05): ... PASS`/`feat(R4-06): ... PASS`），**generator 本轮未提交、未移 done**。
- 本机 stub 口径；**真机**厂商库 `PKCS11_INC/PKCS11_LIB` 真实 C_Sign/C_FindObjects*/CKA、真机 CKA 读回、真机 mTLS/证书链/吊销复核、真机多实例/多进程部署、真机运维联调、真机审计持久化复核、**真机 PIN 来源接线复核**、真机性能基线替换均列 `docs/design/ops-and-audit.md` 环境验证项，本机不作为 PASS/FAIL。
- `test_mtls_sign` 既有 N=100 <10ms 硬断言本机边界波动（S4.1 记录）；S4.2 全量 `make test KMS_TEST_STUB=1` 退出码 0；真机基线列环境验证项。未做 clang-format 全仓库格式化（不影响编译/clang-tidy）。未跑真机/厂商库。
