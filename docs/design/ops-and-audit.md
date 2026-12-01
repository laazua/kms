# S4.2 设计：多实例/故障转移 + 运维接口 + 审计脱敏 + 配置集中管理（R4-04~06）

角色：generator ／ 会话ID：ses_generator_4_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

> 在 S4.1（R4-01~03）+ 阶段 2/3 之上扩展，**不改任何既有接口**；不自行实现 TLS；不引入私钥导出；PIN 不硬编码。
> 安全审计与真机验证项唯一落本文。阶段 1 冻结产物 `docs/design/remote-interface.md` 与 S4.1 `docs/design/mtls-service.md` 不修改。
> 本机 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`、`-lssl -lcrypto -lpthread`、stub 固定测试密钥（仅测试用）；
> 生产 `PKCS11_INC` / `PKCS11_LIB` 指向厂商库；本机无厂商 PKCS#11 库/SoftHSM，真机项列「环境验证项」，不构成本机 PASS/FAIL。

## 1. 多实例与故障转移设计（R4-04，`src/cluster.{h,c}`）

### 1.1 服务多实例模型
- 服务以**多个独立无状态 `kms_rest_server_handle_conn` 实例**形式部署。
- 每实例**独立 mTLS 证书**（`SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`，最低 `TLS1_2_VERSION`，TLS 1.3）+ **独立网络区绑定**（`listen_addr`）。
- **同一 HSM 会话池口径复用**（`kms_pool_init/acquire/release`，每线程一会话，耗尽/超时可控）；**PIN 只经 `pin_provider` 注入**，不随请求/实例传递。
- **无共享私钥副本、无实例间私钥传递、实例间不传密钥材料**；私钥只以句柄引用，签名经 `kms_crypto_sign`→`C_Sign` 在 HSM 内完成。
- 本机用 **loopback 多端口 + 可控注入**模拟多实例（`kms_cluster_mark_down` / `kms_mtls_client_inject_failures` / 阻断 listener / 死端口）；**无需真实多进程/集群**；真机多实例部署列环境验证项。

### 1.2 `kms_cluster` 状态机（纯内存，不碰私钥/PIN/网络；不调用 PKCS#11）
```c
kms_cluster_init / kms_cluster_add / kms_cluster_mark_down / kms_cluster_mark_up
kms_cluster_select        /* round-robin 选下一个健康实例；无可用 KMS_CLUSTER_ERR_UNAVAILABLE */
kms_cluster_failover      /* 标记 failed_index 失效 + 排除它，切另一健康实例；无可用 KMS_CLUSTER_ERR_UNAVAILABLE */
kms_cluster_healthy_count
```
- `KmsClusterInstance` 仅 `host[KMS_CLUSTER_ADDR_MAX] / port / healthy`（非密钥材料）；`KmsCluster` 仅 `instances[] / count / next`。
- `KMS_CLUSTER_MAX_INSTANCES=16`、`KMS_CLUSTER_ADDR_MAX=128`；add 边界校验（非空 host、port>0、超 MAX 拒）；非法 `KMS_CLUSTER_ERR_INVALID`；`KMS_CLUSTER_ERR_UNAVAILABLE` 可控**不崩溃**；`KMS_CLUSTER_ERR_NOMEM`。
- round-robin `next` 游标；`kms_cluster_failover` 标记 failed_index=0 并排除，选另一健康实例；单实例失效/全部失效→`KMS_CLUSTER_ERR_UNAVAILABLE`。

### 1.3 客户端超时/重试/故障转移（`examples/mtls_client.c` 同文件不改名，不改名不新增二选一）
- **S4.1 `kms_mtls_client_call` 签名与行为不变**；`main` 仍 `#ifdef KMS_CLIENT_MAIN`。
- **S4.2 `kms_mtls_client_call_failover`**：`targets` 顺序即优先级（`KmsMtlsTarget` 值类型，owned `host[KMS_MTLS_HOST_MAX=128]` + `port`，非密钥），`KMS_CLIENT_MAX_TARGETS=8`；
  `KmsMtlsRetryPolicy{timeout_ms>0, max_retries>=0, failover∈{0,1}}`；
  每目标重试 `max_retries` 后（`failover=1`）切下一目标；`failover=0` 仅当前目标重试；
  `out_attempts` 可空，输出总尝试次数；注入失败仍计入重试/故障转移。
- **超时覆盖 connect + SSL_connect + 读写**：非阻塞 connect + `poll` + `SO_ERROR`（连接超时）+ `SO_RCVTIMEO`/`SO_SNDTIMEO`（读写 + SSL 握手超时），`timeout_ms` 单次。
- **故障转移目标仍完整 mTLS + 证书访问控制 + IP 白名单**（`kms_tls_*` 不改、`kms_acl_authorize` 不变、`kms_ip_acl_check` 不变）；请求/响应边界不变（不改 S4.1 wire）；不传递密钥材料。
- **全部失败返回负错误码** `KMS_CLIENT_ERR_UNAVAILABLE(-2)` 或 `-1`，**不崩溃、不调用 C_Sign、SSL/SSL_CTX/X509/fd 完整释放、不泄漏**；客户端私钥仅由调用方提供路径供 OpenSSL 加载、**不输出、不进审计**。
- **仅测试注入 `kms_mtls_client_inject_failures(int n)`**：接下来 n 次目标尝试确定性失败；不影响生产路径；0 恢复。
- **`kms_mtls_client_config_load`**：`config/mtls-client.conf.example` 同口径；固定键 `targets=host1:port,host2:port` / `tls.ca` / `tls.crt` / `tls.key` / `timeout_ms` / `max_retries` / `failover`；# 注释/空行/trim；未知键拒；**无 PIN 字面量**；填充 owned `KmsMtlsClientSettings`。

### 1.4 故障转移不泄露密钥材料 + 错误路径无泄漏
失效/重试/故障转移/无可用实例/超时路径不传递私钥/PIN、不泄漏；每个 PKCS#11 调用逐条检查 `CK_RV`；SSL/X509/SSL_CTX/fd/会话/`KmsKeyMeta`/审计缓冲成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；`kms_mem_zeroize`；ASan/UBSan 0。

## 2. 运维接口（R4-05，`src/ops_endpoints.{h,c}`）只读 + 脱敏 + 无私钥/PIN

C API；**只读、脱敏、不调用 `C_Sign`、不产生签名**；不改任何既有接口。远程暴露时**必须经 S4.1 mTLS + `kms_acl_authorize` + `kms_ip_acl_check`**（独立网络区），运维不放松访问控制；本 sprint 只交付 C API。

| 接口 | 输出 | 说明 |
|---|---|---|
| `kms_ops_health(KmsOpsHealth*)` | `ready / hsm_session_ok / hsm_pool_initialized / hsm_pool_exhausted / status[16]`（"ok"/"degraded"/"down"） | 健康检查；无私钥/PIN；无 C_Sign 副作用；降级/宕机负例不崩溃 |
| `kms_ops_hsm_session_status(KmsOpsHsmSession*)` | `pool_initialized / session_ok / exhausted / last_pool_rc` | 复用 `kms_pool_acquire`+`kms_pool_release` 试探；`KMS_ERR_POOL_EXHAUSTED`→`exhausted=1`；未初始化→`pool_initialized=0`；`KMS_ERR_POOL_*` 数字；不输出 PIN/句柄密钥材料；不暴露 CKA 私钥属性；`kms_stub_live_object_count` 回基线 |
| `kms_ops_key_list(session, out, cap, out_count)` | `KmsKeyMeta[]`（句柄/标签/算法/key_type/disabled/公钥字节） | **仅元数据+公钥**；输出公钥字节；公钥字节**仅来自公钥对象**；复用 `kms_key_find_by_label`/`kms_key_meta_free`；`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；cap 截断/空表/CK_RV 负例可控；调用方对每元素 `kms_key_meta_free`；释放公钥缓冲 |
| `kms_ops_audit_log(log, out, cap, out_len)` | 已脱敏审计内容 | `kms_audit_log_read` 透传；调用方先满足 mTLS/ACL；拒绝路径不泄露 |

`KMS_OPS_OK=0 / KMS_OPS_ERR_INVALID(-1) / KMS_OPS_ERR_UNAVAILABLE(-2) / KMS_OPS_ERR_NOMEM(-3)`；`KMS_OPS_STATUS_MAX=16`。

### 2.1 `kms_ops_key_list` 私钥口径（CKA 不适用 + 理由见 §6）
- 仅经 `C_FindObjectsInit` / `C_FindObjects` / `C_FindObjectsFinal` + `C_GetAttributeValue` 读取**公钥对象非私密属性**（label/key_type/class/CKA_DISABLED/公钥字节）+ **公钥对象 `CKA_VALUE` 或其他非私密公钥属性**；**逐条检查 `CK_RV`**；`CKR_BUFFER_TOO_SMALL` 与一般失败区分；错误路径完整释放 + `kms_key_meta_free`。
- **不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象；不调用 `kms_key_export_private_attempt`；不产生私钥导出路径；无私钥/PIN**。
- 枚举公钥对象（`CKA_CLASS=CKO_PUBLIC_KEY`，非私密过滤）取 `CKA_LABEL`，复用 `kms_key_find_by_label`（其内部对私钥仅读非私密元数据 CKA_KEY_TYPE/CKA_LABEL/CKA_DISABLED，不读私钥材料）填充 `KmsKeyMeta`。

## 3. 审计脱敏字段白名单（R4-05，`src/audit_log.{h,c}`）

### 3.1 `KmsAuditEvent` 字段白名单（唯一可记录字段；无私钥/PIN/待签原文/签名位串/CSR/口令）
`timestamp_ms / event_code / op / result_code / session / object_handle / key_id / event`
- `op` = `KMS_SIGN_OP_SIGN/ISSUE` 或运维类型；非密钥。`event` ∈ `sign/issue/ops/failover/config` 等。句柄为数字。
- 输出格式**固定单行**：`ts=<n> event=<s> op=<n> result=<n> session=<n> object=<n> key_id=<s>`。
- **禁止记录**：私钥、PIN、待签原文、签名位串、CSR 私钥、任何私钥类字段、口令。

### 3.2 `key_id` / `event` 写入前清洗 + 输出行检查
- 清洗：仅可打印 ASCII、**去 `=`、换行/回车、非可打印**、**限长**（key_id `KMS_SIGN_REQ_MAX_KEY_ID`、event `KMS_AUDIT_EVENT_MAX`）、**敏感子串移除**；
- **注入脏字段被清洗后输出仍 clean**；
- `kms_audit_line_is_clean(line)`：1 干净；对 **`PIN=` / `pin` / `private` / `PRIVATE KEY` / `BEGIN PRIVATE KEY` / `privateKey` / `seed` / `secret` / `password` / 签名位串**（长 base64/hex 串）等敏感串返回 **0**（大小写不敏感），供 C 断言；生成行写入前再检查，不 clean 则拒；
- `kms_audit_event_is_whitelisted(ev)`：字段白名单校验（NUL 终止、无敏感串、无 `=`/换行注入）；
- `kms_audit_log_open` 截断创建、path 必填非空；`kms_audit_log_write` append 单行；`kms_audit_log_read` 读回脱敏内容；`kms_audit_log_close`；`kms_audit_log_count`；IO 错误 `KMS_AUDIT_ERR_IO` 可控；`KMS_AUDIT_LINE_MAX=512/PATH_MAX=512/EVENT_MAX=32`；
- **敏感缓冲用后 `kms_mem_zeroize`**（复用 `src/mem_guard`，不重复造实现）；`kms_stub_sign_input_log` 只记长度；`kms_stub_call_log` 不记敏感串；运维审计输出脱敏。
- **审计脱敏通过率 = 100%**。

## 4. 配置集中管理（R4-06，`src/server_config.{h,c}`）

### 4.1 `KmsServerSettings` + `kms_server_config_load`
键值式（`#` 注释、`key=value` 逐行、trim、空行）；**未知键拒绝、非法值拒绝、含 PIN 字面量拒绝**；`KMS_CFG_STR_MAX=512`；
`KMS_CFG_OK=0 / KMS_CFG_ERR_INVALID(-1) / KMS_CFG_ERR_IO(-2) / KMS_CFG_ERR_FORMAT(-3) / KMS_CFG_ERR_NOMEM(-4)`。
**固定键口径（唯一，不留二选一，沿用 S4.1 键名）**：

| 键 | 字段 | 说明 |
|---|---|---|
| `pkcs11.lib` | `pkcs11_lib` | HSM 库路径（生产指厂商动态库；样例非空占位；生产 `PKCS11_LIB` 对应） |
| `pkcs11.token_label` | `pkcs11_token_label` | 令牌标签 |
| `key.label` | `key_label` | 密钥标签（`kms_key_find_by_label`） |
| `cert.policy.file` | `cert_policy_file` | 证书策略文件（`kms_policy_load`） |
| `tls.ca` | `tls_ca_file` | mTLS CA |
| `tls.crt` | `tls_cert_file` | mTLS 服务端证书 |
| `tls.key` | `tls_key_file` | mTLS 服务端私钥路径（路径非私钥内容；不输出/不进审计） |
| `tls.min_version=1.2` | `tls_min_version` | **最低 TLS 1.2 → `TLS1_2_VERSION` 恒为下限，不可降级**；非 1.2 拒 |
| `listen_addr` | `listen_addr` | 独立网络区绑定（样例 `127.0.0.1`） |
| `port` | `port` | 1..65535 严格十进制；非数字/越界拒 |
| `network_zone` | `network_zone` | 独立网络区标识 |
| `acl.file` | `acl_file` | 证书访问控制（`kms_acl_load`，不改 `acl_file`） |
| `ip_acl.file` | `ip_acl_file` | 源 IP 白名单（`kms_ip_acl_load`，不改 `ip_acl_file`） |
| `pin.source=env\|file` | `pin_source` | PIN 获取方式 `KMS_PIN_SOURCE_ENV/FILE`；**AGENT 经 API 注入，不经配置文件**；非 env/file 拒 |
| `pin.env` | `pin_env_name` | `pin.source=env`：环境变量名（值由部署环境注入，本文件不含口令） |
| `pin.file` | `pin_file_path` | `pin.source=file`：受控文件路径（非口令内容） |

- `kms_server_config_validate`：必填键非空 + port>0 + `tls.min_version=1.2` + `pin.source` + `pin.env\|pin.file`；**不打开被引用文件**；
- `kms_server_config_to_rest` → `KmsServerConfig`（`ca_file/server_cert/server_key/acl_file/ip_acl_file/listen_addr/port`，**不改 rest_server 接口**；`acl.file`/`ip_acl.file` 不变；`tls.min_version` 恒不降级由 `kms_tls_*` 强制）；
- `kms_server_config_pin` → `KmsPinConfig`（`source/env_name/file_path`，`agent_cb=NULL`，**不改 pin_provider 接口、不取 PIN**）；
- `kms_server_config_no_pin_literal`（仅测试用）：文件无 pin 值字面量；未知 pin 值键被拒。

### 4.2 PIN 不硬编码 + PIN 获取方式（PIN 口径）
- **PIN 本身只经 `pin_provider`（环境变量 / 受控文件 / 外部代理 AGENT）运行时取得**；配置只写 `pin.source` + `pin.env`/`pin.file`，**不写 PIN 字面量**；
- **无 `pin=` / `pin.value=` / `password=` / `secret=` 等含口令键**；未知 pin 值键被拒；`kms_server_config_no_pin_literal`；源码/样例/审计/运维/故障转移输出无任何口令字面量；
- `kms_pin_acquire`/`kms_pin_release` 用后零化、`mem_guard` 锁定；`KmsPinBuffer` 不长期持有；`kms_pool_init(pin_env_name...)` **仅环境变量名**；`KmsServerSettings`/`KmsMtlsClientSettings` 无口令；
- `KmsPinConfig.source` 映射 `KMS_PIN_SOURCE_ENV(1)/FILE(2)/AGENT(3)`；AGENT 经 API 注入 `KmsPinAgentCb`，**不经配置文件**。
- **真机 PIN 来源接线说明**（见 §7）：生产把 `pin.source=env`+`pin.env=KMS_PIN` 的 `KMS_PIN` 由部署系统注入，或 `pin.source=file`+`pin.file=/etc/kms/pin`（0600 root），或外部代理 `KmsPinAgentCb`；本 sprint 不改 `pin_provider`，PIN 取得仍经 `kms_pin_acquire`；**真机厂商库登录用该 PIN，本机 stub 不判真机 PIN 来源**。

### 4.3 配置样例（无任何口令/私钥字面量）
- `config/kms-server.conf.example`（扩展，不改名）：新增 `pkcs11.lib/pkcs11.token_label/key.label/cert.policy.file/pin.source/pin.file`；保留 `pin.env/tls.*/listen_addr=127.0.0.1/port/network_zone/acl.file/ip_acl.file/tls.min_version=1.2`；独立网络区；**不含口令/私钥字面量**；多实例经 `kms_cluster_add` 或客户端 `targets`，不在 server_config 样例加未知键；
- `config/mtls-client.conf.example`（新建）：`targets=127.0.0.1:8443,127.0.0.1:8444` 多实例 + `tls.ca/tls.crt/tls.key/timeout_ms/max_retries/failover`；TLS 1.2+；无 PIN 字面量；
- `config/cert-policy.example`（新建）：证书策略键值式（`subject.allowed_cn/san.*/ku.*/bc.*`），`kms_policy_load` 可加载；无私钥；
- `config/acl.example` / `config/ip_acl.example` 不改动（S4.1 已交付）；样例可用（`kms_acl_load`/`kms_ip_acl_load`）。
- **源码不硬编码任何 PIN/password 字面量；不新造第二套构建变量**（`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`；生产 `PKCS11_INC/PKCS11_LIB`；`-lssl -lcrypto -lpthread`）。

## 5. 错误路径无泄漏 + CK_RV 全检查 + 内存零化
- **每个 PKCS#11 调用逐条检查 `CK_RV`**（含 `kms_ops_key_list` 的 `C_FindObjectsInit/C_FindObjects/C_FindObjectsFinal/C_GetAttributeValue`；`kms_ops_hsm_session_status` 的 `kms_pool_acquire` `KMS_ERR_POOL_*`；复用 `kms_key_find_by_label`/`kms_key_meta_free`；`kms_stub_set_rv` 注入 `CKR_GENERAL_ERROR/CKR_BUFFER_TOO_SMALL`→可控负码；不改阶段 2/3 + S4.1 已检查路径）；`kms_cluster` 不调用 PKCS#11；
- `CKR_BUFFER_TOO_SMALL` 与一般失败区分；`KMS_ERR_POOL_EXHAUSTED`→exhausted；
- SSL/X509/SSL_CTX/fd/`KmsKeyMeta`/会话/审计缓冲/请求/响应/`KmsPinBuffer` 成功与错误路径完整释放；`kms_key_meta_free`；`kms_sign_response_free`；`kms_pin_release`；
- **内存零化**：`kms_mem_zeroize`/`kms_mem_unlock_zero` volatile 回读；`kms_mem_lock`/`mlock`；`kms_pkcs11_zeroize`；PIN/审计敏感缓冲用后零化；长度先校验再拷贝；防越界/UAF/长度错误；`kms_stub_live_object_count` 回基线；ASan/UBSan 0。

## 6. CKA 属性：不适用 + 理由
本 sprint **不生成任何密钥**；密钥由阶段 2 `key_manager` 在 HSM 内生成并已校验 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`（K2-03）；
`kms_ops_key_list` **只读非私密属性**（label/key_type/class/CKA_DISABLED/公钥字节），**不读私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象 `CKA_VALUE` 或其他非私密公钥属性；不调用 `kms_key_export_private_attempt`**；不读取私钥/不导出私钥；复用阶段 2 CKA 断言（`kms_stub_get_attribute` 读回 + 源码审查）。签名/签发仍唯一经 `kms_crypto_sign`→`C_Sign` + `kms_cert_issue_terminal`（复用 S4.1，不改）。

## 7. 安全审计清单（6 类 + 附加；逐条验证方式；结论见 evaluation-4.2.md，本轮不写 PASS）

### 6 类
1. **私钥不出 HSM**：S4.2 路径不生成/不触碰/不传递/不记录私钥；**故障转移不泄露密钥材料**；运维密钥列表仅元数据+公钥；签名/签发仍经 `kms_crypto_sign`→`C_Sign` + `kms_cert_issue_terminal`；不读取/不导出私钥；不调用 `kms_key_export_private_attempt`；公钥字节仅来自公钥对象；不读取私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；`KmsClusterInstance/KmsOpsHealth/KmsOpsHsmSession/KmsKeyMeta/KmsAuditEvent/KmsServerSettings/KmsMtlsClientSettings` 无私钥材料字段；`KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；测试密钥仅 stub/夹具、标注仅测试用。验证：验收 1/2/3/4/7/9/13 C 断言 + 源码审查。结论：待验收。
2. **CKA 属性**：不适用 + 理由（见 §6；不生成密钥；阶段 2 已校验 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`；运维列表只读非私密属性）。验证：验收 7/13 + `kms_stub_get_attribute`。结论：待验收（不适用）。
3. **CK_RV 全检查**：新增 PKCS#11 调用点逐条检查 `CK_RV`；`KMS_ERR_POOL_EXHAUSTED`→exhausted 映射；错误路径完整释放；注入负例可控；覆盖率 100%。验证：验收 6/7/13 + 源码审查。结论：待验收。
4. **内存锁定与零化**：PIN 复用 `mem_guard`/`pin_provider` 锁定 + 用后零化；审计敏感缓冲零化；`KmsKeyMeta`/SSL/X509/fd/会话/审计缓冲完整释放；长度先校验再拷贝；ASan/UBSan 0。验证：验收 3/8/9/12/13 + volatile 回读 + `kms_stub_live_object_count` 回基线。结论：待验收。
5. **PIN 不硬编码**：配置中 PIN 非硬编码；只写 `pin.source`+`pin.env`/`pin.file`；PIN 经环境变量/受控文件/外部代理注入；源码/样例/审计无口令字面量；PIN 不进运维/审计/故障转移/配置输出。验证：验收 11/12 + `kms_server_config_no_pin_literal` + 源码审查。结论：待验收。
6. **审计脱敏**：审计日志不记录私钥/PIN 且脱敏；字段白名单；不记录待签原文/签名位串；`kms_audit_line_is_clean`；`kms_stub_sign_input_log` 只记长度；运维审计输出脱敏。验证：验收 8/9 + C 扫描 + §3 白名单。结论：待验收。

### 附加（本 sprint 涉及网络/运维/故障转移必填）
7. **mTLS 双向校验（不降级）**：多实例每实例 mTLS；不改 `src/tls_transport`；最低 TLS 1.2；故障转移目标仍完整 mTLS + ACL + IP 白名单。验证：验收 1/2/4 + 不回归 S4.1。结论：待验收。
8. **TLS 1.2+ 最低版本**：两端 `TLS1_2_VERSION`；`tls.min_version=1.2` 不可降级；TLS 1.3；禁用低版本/弱套件。验证：验收 10/11 + `kms_tls_min_proto_version()==TLS1_2_VERSION` 不回归。结论：待验收。
9. **证书访问控制拒绝路径**：故障转移目标同样授权；未授权→`KMS_ACL_ERR_DENIED` 且 C_Sign 未增加；运维不放松。验证：验收 2/4/11 + 不回归 S4.1。结论：待验收。
10. **IP 白名单拒绝**：多实例/独立网络区 `src_ip` 白名单；故障转移目标同样校验；非白名单拒且 C_Sign 未增加。验证：验收 1/11 + 不回归 S4.1。结论：待验收。
11. **请求/响应无私钥**：不改 S4.1 wire；故障转移不改变请求/响应边界。验证：不回归 `kms_sign_wire_no_private_field`。结论：待验收。
12. **无 SSL/会话对象泄漏**：SSL/X509/SSL_CTX/fd/`KmsKeyMeta`/会话/审计缓冲成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan 0。验证：验收 3/13 + `tests/unit/*` + `tests/integration/*`。结论：待验收。
13. **多实例/故障转移**：服务多实例设计；注入失效切换；无可用实例可控错误；客户端超时/重试/故障转移；故障转移不泄露密钥材料；错误路径无泄漏。验证：验收 1/2/3/4 + `tests/integration/test_failover.c`。结论：待验收。
14. **运维接口访问控制 + 只读脱敏**：健康/会话/密钥元数据/审计只读、不调用 C_Sign、无私钥/PIN；远程暴露经 mTLS + `cert_acl` + `ip_acl`；密钥列表仅元数据+公钥。验证：验收 5/6/7/8/9 + 源码审查。结论：待验收。
15. **配置集中管理 + PIN 获取方式**：集中配置项；样例可用；不硬编码；`tls.min_version` 不可降级；未知键拒。验证：验收 10/11/12 + `tests/integration/test_config.c`。结论：待验收。

## 8. stub/生产差异 + 真机环境验证项 + 真机 PIN 来源接线（本机不作为 PASS/FAIL 条件）

**stub/生产差异**：本机 `KMS_TEST_STUB=1` stub 固定测试密钥（仅测试用），stub `C_Sign` 用一次性测试密钥真实签名使验签可测；不模拟真实 HSM 隔离/访问控制/性能；mTLS 测试证书为一次性测试密钥，源夹具 `tests/fixtures/tls/gen_tls_fixtures.sh` + `README.md`，运行时生成输出 `target/tls/`（仅测试用、不进生产、不写 `tests/fixtures/tls/`、`target/` 不提交）；生产 `C_Sign`/`C_FindObjects*`/CKA 在厂商 HSM 内完成，应用只持句柄。

**真机环境验证项**（具备厂商库/SoftHSM 与真实证书的环境复验，本机 stub 不判 PASS/FAIL）：
- 生产 `PKCS11_INC`/`PKCS11_LIB` 厂商库真实 `C_Sign` 在 HSM 内签名验签、`C_FindObjects*` 检索真实标签、CK_RV 口径；`pkcs11.lib` 指厂商动态库；
- 真实 CKA 读回 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`、禁用句柄拒签、私钥不可导出尝试被拒；真机运维密钥列表仅元数据+公钥；
- 真机 mTLS 部署：真实 CA/证书链/吊销状态复核、主机名/SAN、TLS 1.2/1.3 协商、禁用弱套件、独立网络区绑定与防火墙、真实对端地址；运维接口远程暴露复核 mTLS+ACL+IP 白名单；
- **真机多实例/多进程部署**：多实例独立 mTLS + 独立网络区 + 同一 HSM 池；故障转移真实网络失效/阻断；无可用实例；真机故障转移不泄露；
- **真机运维联调**：健康/会话/密钥元数据/审计真实 HSM；**真机审计持久化复核**（实体落盘 + 脱敏 + 保留策略）；
- **真机性能基线替换**：本机 stub loopback 数值（N=100：故障转移 (a)<1ms/(b)<20ms；运维 <5ms）不代表真实 HSM/网络延迟；真机基线重测；耗时随调用线性、无泄漏累积；
- **真机 PIN 来源接线说明**（见 §4.2）：PIN 仅经 `pin_provider`；生产 `pin.source=env` + 部署环境注入 `pin.env` 指向的环境变量，或 `pin.source=file` + `pin.file` 受控文件（0600 root，仅 PIN 内容，路径不入审计），或外部代理 `KmsPinAgentCb`；PIN 不硬编码、不入配置文件字面量、不进日志/运维/审计；`kms_pin_acquire`/`kms_pin_release` 零化；`kms_pool_init(pin_env_name...)` 仅环境变量名；本机 stub 不判真机 PIN 来源，真机需复验登录与零化。

## 9. 构建与测试口径
- `make build/unit/integration/test KMS_TEST_STUB=1`；`make check`；不直接调 `tests/run.sh`/`docs/harness/checks/*.sh`；命令入口仅根目录 Makefile；
- `Makefile SRC=wildcard src/*.c` 自动纳入 `src/cluster.c`/`src/ops_endpoints.c`/`src/audit_log.c`/`src/server_config.c`；`tests/run.sh` run_c_suite 加入 4 模块（已含 `examples/mtls_client.c`）；`-DKMS_TEST_STUB -I tests/stub`；`PKCS11_INC/PKCS11_LIB`；`-lssl -lcrypto -lpthread`；不新造第二套变量；不改 S4.1；
- `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples` error 0；ASan/UBSan `-fsanitize=address,undefined`（clang，gcc 缺运行库）0；覆盖率 gcc `--coverage -O0 -g` + `gcov` 4 新模块行覆盖率 ≥80%；
- 测试：`tests/unit/test_cluster.c` / `test_ops_endpoints.c` / `test_audit_log.c` / `test_server_config.c`；`tests/integration/test_failover.c` / `test_ops_audit.c` / `test_config.c`（真实 C 断言 + 负例 + 跨模块全流程 + N=100 `clock_gettime(CLOCK_MONOTONIC)` 性能）。

## 修订注记

- 2026-11-30 SPRINT-TLS-FIXTURES-TARGET：evaluator ses_independent_0_2 复核，仅将运行时 TLS 测试夹具产物路径由 `tests/fixtures/tls/` 生成证书改为 `target/tls/`，源夹具保留；不改变任何安全语义。
