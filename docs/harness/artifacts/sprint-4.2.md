# Sprint 4.2：安全与运维（多实例/故障转移 + 运维接口/审计 + 配置集中管理）

角色：generator
会话ID：ses_generator_4_2
父会话：ses_main_kms
时间：2026-11-30

> 功能点：R4-04（多实例与故障转移 + 客户端超时/重试/故障转移）、R4-05（运维接口：健康检查、HSM 会话状态、密钥列表仅元数据+公钥、审计日志无私钥/PIN 且脱敏）、R4-06（配置项集中管理：HSM 库路径、令牌标签、密钥标签、证书策略文件、mTLS 证书路径、PIN 获取方式）。本 sprint **在 S4.1 已交付之上扩展**，复用阶段 2/3 + S4.1 模块，**不改其接口**；不实现阶段 5 的全量测试/审计清单/部署文档。
> 路径口径唯一来源为 `docs/harness/artifacts/spec-4.md` 第 S4.2 节的「预期路径」，全文只采用该组文件名，无第二命名、无二选一待定项；不新增改名：S4.1 已交付 `src/rest_server` / `src/sign_request` / `src/tls_transport` / `src/cert_acl` / `src/ip_acl`、`examples/mtls_client.c`（+`examples/mtls_client.h`）、`config/kms-server.conf.example` 路径不改。**本轮只写契约草稿，不写 C 代码、不改 Makefile / `tests/run.sh`、不跑测试、不生成证书、不改 registry.md / tasks.md / progress.md / sessions.log / 任何 evaluation*.md、不把 R4-04~06 从 todo 移动。**
> 安全审计与真机验证项唯一落 `docs/design/ops-and-audit.md`（新建，不修改阶段 1 冻结产物 `docs/design/remote-interface.md` 与 S4.1 `docs/design/mtls-service.md`）；并写入本契约「安全审计清单」与「安全硬指标」，实体结论见 `evaluation-4.2.md`。

## 交付物

- `src/cluster.h` / `src/cluster.c`（R4-04，新增；多实例与故障转移状态机，纯内存、不碰私钥/PIN/网络；不改任何既有接口）：
  - 服务多实例设计：服务以多个**独立无状态 `kms_rest_server_handle_conn` 实例**形式部署（每实例独立 mTLS 证书 + 独立网络区绑定 + 同一 HSM 会话池口径复用，PIN 只经 `pin_provider` 注入，无共享私钥副本、无实例间私钥传递）；实例间不传密钥材料；本机用 loopback 多端口 + 可控注入模拟多实例（无需真实多进程/集群，真机多实例部署列环境验证项）。接口定稿：

  ```c
  #define KMS_CLUSTER_OK 0
  #define KMS_CLUSTER_ERR_INVALID     (-1)
  #define KMS_CLUSTER_ERR_UNAVAILABLE (-2)  /* 无可用实例：可控错误，不崩溃 */
  #define KMS_CLUSTER_ERR_NOMEM       (-3)
  #define KMS_CLUSTER_MAX_INSTANCES 16u
  #define KMS_CLUSTER_ADDR_MAX 128u

  typedef struct KmsClusterInstance {
      char host[KMS_CLUSTER_ADDR_MAX]; /* 主机名/地址，非密钥材料 */
      int  port;
      int  healthy;                    /* 1 可用，0 失效（注入/探测标记） */
  } KmsClusterInstance;

  typedef struct KmsCluster {
      KmsClusterInstance instances[KMS_CLUSTER_MAX_INSTANCES];
      size_t count;
      size_t next;                     /* round-robin 游标 */
  } KmsCluster;

  int kms_cluster_init(KmsCluster* cluster);
  int kms_cluster_add(KmsCluster* cluster, const char* host, int port);
  int kms_cluster_mark_down(KmsCluster* cluster, size_t index); /* 注入失败 */
  int kms_cluster_mark_up(KmsCluster* cluster, size_t index);
  /* 选下一个健康实例；无可用实例返回 KMS_CLUSTER_ERR_UNAVAILABLE */
  int kms_cluster_select(KmsCluster* cluster, KmsClusterInstance* out);
  /* 标记 failed_index 失效并切换到另一健康实例；无可用返回 KMS_CLUSTER_ERR_UNAVAILABLE */
  int kms_cluster_failover(KmsCluster* cluster, size_t failed_index, KmsClusterInstance* out);
  size_t kms_cluster_healthy_count(const KmsCluster* cluster);
  ```

- `src/ops_endpoints.h` / `src/ops_endpoints.c`（R4-05，新增；运维接口，只读、脱敏、无私钥/PIN；不改任何既有接口；远程暴露时须经 S4.1 mTLS + `cert_acl` + `ip_acl`，本 sprint 只交付 C API；头文件 include `pkcs11_adapter.h` / `key_manager.h` / `session_pool.h` / `audit_log.h`，`KmsAuditLog` 来自 `src/audit_log`、`KmsKeyMeta` 来自 `src/key_manager`，不重定义）：

  ```c
  #define KMS_OPS_OK 0
  #define KMS_OPS_ERR_INVALID     (-1)
  #define KMS_OPS_ERR_UNAVAILABLE (-2)
  #define KMS_OPS_ERR_NOMEM       (-3)
  #define KMS_OPS_STATUS_MAX 16u

  /* 健康检查（无私钥/PIN 字段） */
  typedef struct KmsOpsHealth {
      int ready;            /* 1 ready，0 degraded/down */
      int hsm_session_ok;   /* HSM 会话探测成功 */
      int hsm_pool_initialized;
      int hsm_pool_exhausted;
      char status[KMS_OPS_STATUS_MAX]; /* "ok"/"degraded"/"down" */
  } KmsOpsHealth;
  int kms_ops_health(KmsOpsHealth* out);

  /* HSM 会话状态（复用 session_pool 探测；不输出 PIN/句柄密钥材料；不暴露 CKA 私钥属性） */
  typedef struct KmsOpsHsmSession {
      int pool_initialized;
      int session_ok;
      int exhausted;        /* probe rc == KMS_ERR_POOL_EXHAUSTED */
      int last_pool_rc;     /* KMS_ERR_POOL_* 数字 */
  } KmsOpsHsmSession;
  int kms_ops_hsm_session_status(KmsOpsHsmSession* out);

  /* 密钥列表（元数据+公钥，输出公钥字节；复用 kms_key_find_by_label / kms_key_meta_free / KmsKeyMeta；KMS_KEY_META_PRIVATE_FIELD_COUNT == 0；无私钥/PIN；不读取私钥 CKA_VALUE / CKA_PRIVATE_EXPONENT；不从私钥对象读取任何材料；不调用 kms_key_export_private_attempt） */
  int kms_ops_key_list(CK_SESSION_HANDLE session, KmsKeyMeta* out, size_t cap, size_t* out_count);
  /* 调用方对每个元素 kms_key_meta_free；返回字段仅 句柄/标签/算法/key_type/disabled/公钥字节；公钥字节仅来自公钥对象，不是私钥 */

  /* 审计日志查询（返回已脱敏内容；调用方先满足 mTLS/ACL） */
  int kms_ops_audit_log(KmsAuditLog* log, char* out, size_t cap, size_t* out_len);
  ```

  `kms_ops_key_list` **输出公钥字节**，复用 `kms_key_find_by_label` / `kms_key_meta_free`；公钥字节**仅来自公钥对象**，**不是私钥**；仅经 `C_FindObjectsInit`/`C_FindObjects`/`C_FindObjectsFinal` + `C_GetAttributeValue` 读取公钥对象**非私密属性**（label/key_type/class/CKA_DISABLED/公钥字节），**逐条检查 CK_RV**；**不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象 `CKA_VALUE` 或其他非私密公钥属性；不调用 `kms_key_export_private_attempt`**；不产生私钥导出路径。健康检查/会话状态探测口径固定为 `kms_pool_acquire` + `kms_pool_release` 试探，`KMS_ERR_POOL_EXHAUSTED` → `exhausted=1`、未初始化 → `pool_initialized=0`，不崩溃。

- `src/audit_log.h` / `src/audit_log.c`（R4-05，新增；脱敏审计日志；不改任何既有接口；头文件 include `src/sign_request.h` 复用 `KMS_SIGN_REQ_MAX_KEY_ID`、include `src/mem_guard.h`）：

  ```c
  #define KMS_AUDIT_OK 0
  #define KMS_AUDIT_ERR_INVALID (-1)
  #define KMS_AUDIT_ERR_IO      (-2)
  #define KMS_AUDIT_ERR_NOMEM   (-3)
  #define KMS_AUDIT_LINE_MAX 512u
  #define KMS_AUDIT_PATH_MAX 512u
  #define KMS_AUDIT_EVENT_MAX 32u

  /* 审计事件字段白名单（唯一可记录字段；无私钥/PIN/待签原文/签名位串/CSR/口令） */
  typedef struct KmsAuditEvent {
      unsigned long timestamp_ms;                  /* 时间戳 */
      int  event_code;                             /* 事件类型枚举 */
      int  op;                                     /* KMS_SIGN_OP_SIGN/ISSUE 或运维类型；非密钥 */
      int  result_code;                            /* 结果码 */
      unsigned long session;                       /* 句柄数字 */
      unsigned long object_handle;                 /* 句柄数字 */
      char key_id[KMS_SIGN_REQ_MAX_KEY_ID];        /* 密钥标识（非密钥材料） */
      char event[KMS_AUDIT_EVENT_MAX];             /* 事件名，如 sign/issue/ops/failover/config */
  } KmsAuditEvent;

  typedef struct KmsAuditLog {
      char path[KMS_AUDIT_PATH_MAX];
      size_t count;
  } KmsAuditLog;

  int kms_audit_log_open(KmsAuditLog* log, const char* path);   /* 截断创建；path 必填非空 */
  int kms_audit_log_write(KmsAuditLog* log, const KmsAuditEvent* ev);
  int kms_audit_log_read(const KmsAuditLog* log, char* out, size_t cap, size_t* out_len); /* 读回脱敏内容 */
  int kms_audit_log_close(KmsAuditLog* log);
  size_t kms_audit_log_count(const KmsAuditLog* log);
  int kms_audit_line_is_clean(const char* line); /* 1 干净；扫描敏感串，供 C 断言 */
  int kms_audit_event_is_whitelisted(const KmsAuditEvent* ev); /* 字段白名单校验 */
  ```

  输出格式固定单行 `ts=<n> event=<s> op=<n> result=<n> session=<n> object=<n> key_id=<s>`；`key_id` 与 `event` 写入前清洗（去 `=`、换行、非可打印，限长）；`kms_audit_line_is_clean` 对 `PIN=` / `pin` / `private` / `PRIVATE KEY` / `BEGIN PRIVATE KEY` / `privateKey` / `seed` / `secret` / `password` / 签名位串等敏感串返回 0。**禁止记录**私钥、PIN、待签原文、签名位串、CSR 私钥、任何私钥类字段；敏感缓冲用后 `kms_mem_zeroize`（复用 `src/mem_guard`，不重复造实现）。

- `src/server_config.h` / `src/server_config.c`（R4-06，新增；配置集中管理；不改任何既有接口；不新造第二套构建变量）：

  ```c
  #define KMS_CFG_OK 0
  #define KMS_CFG_ERR_INVALID (-1)
  #define KMS_CFG_ERR_IO      (-2)
  #define KMS_CFG_ERR_FORMAT  (-3)
  #define KMS_CFG_ERR_NOMEM   (-4)
  #define KMS_CFG_STR_MAX 512u

  /* 键值式配置（# 注释、key=value 逐行；未知键拒绝；源码不硬编码任何值；不含任何 PIN 字面量键） */
  typedef struct KmsServerSettings {
      /* R4-06 HSM（生产 PKCS11_INC/PKCS11_LIB 对应；本机无厂商库列环境验证项） */
      char pkcs11_lib[KMS_CFG_STR_MAX];        /* HSM 库路径 pkcs11.lib；样例给非空占位；生产指厂商动态库（本机无厂商库列环境验证项，不影响 stub 可测） */
      char pkcs11_token_label[KMS_CFG_STR_MAX];/* 令牌标签 pkcs11.token_label */
      char key_label[KMS_CFG_STR_MAX];         /* 密钥标签 key.label（kms_key_find_by_label） */
      char cert_policy_file[KMS_CFG_STR_MAX];  /* 证书策略文件 cert.policy.file（kms_policy_load） */
      /* R4-06 mTLS 证书路径（沿用 S4.1 键名） */
      char tls_ca_file[KMS_CFG_STR_MAX];       /* tls.ca */
      char tls_cert_file[KMS_CFG_STR_MAX];     /* tls.crt */
      char tls_key_file[KMS_CFG_STR_MAX];      /* tls.key */
      int  tls_min_version;                    /* tls.min_version=1.2 → TLS1_2_VERSION 恒为下限，不可降级 */
      /* R4-03 沿用 */
      char listen_addr[KMS_CFG_STR_MAX];
      int  port;
      char network_zone[KMS_CFG_STR_MAX];
      char acl_file[KMS_CFG_STR_MAX];
      char ip_acl_file[KMS_CFG_STR_MAX];
      /* R4-06 PIN 获取方式（PIN 本身绝不入配置） */
      int  pin_source;                          /* pin.source=env|file → KMS_PIN_SOURCE_ENV/FILE（AGENT 经 API 注入，不经配置文件） */
      char pin_env_name[KMS_CFG_STR_MAX];       /* pin.env：环境变量名（值由部署环境注入，本文件不含口令） */
      char pin_file_path[KMS_CFG_STR_MAX];      /* pin.file：受控文件路径（非口令内容） */
  } KmsServerSettings;

  int kms_server_config_load(const char* path, KmsServerSettings* out, char* err, size_t err_cap);
  int kms_server_config_validate(const KmsServerSettings* cfg, char* err, size_t err_cap); /* 必填键非空（pkcs11.lib/pkcs11.token_label/key.label/cert.policy.file/tls.ca/tls.crt/tls.key/listen_addr/port>0/network_zone/acl.file/ip_acl.file/pin.source + pin.env|pin.file）；tls.min_version=1.2 不可降级；无 PIN 字面量；不打开被引用文件 */
  int kms_server_config_to_rest(const KmsServerSettings* in, KmsServerConfig* out); /* 复用 rest_server，不改其接口 */
  int kms_server_config_pin(const KmsServerSettings* in, KmsPinConfig* out);        /* 复用 pin_provider，不取 PIN */
  int kms_server_config_no_pin_literal(const char* path); /* 仅测试用：文件无 pin 值字面量；未知 pin 值键被拒 */
  ```

  固定键口径（唯一，不留二选一）：`pkcs11.lib`、`pkcs11.token_label`、`key.label`、`cert.policy.file`、`tls.ca`、`tls.crt`、`tls.key`、`tls.min_version=1.2`、`listen_addr`、`port`、`network_zone`、`acl.file`、`ip_acl.file`、`pin.source=env|file`、`pin.env`、`pin.file`；沿用 S4.1 既有键名不改；**无 `pin=` / `pin.value=` / `password=` / `secret=` 等含口令键**。`kms_server_config_load` 拒绝未知键、非法值、含 PIN 字面量；**PIN 本身只经 `pin_provider`（环境变量/受控文件/外部代理）在运行时取得**，配置只写来源与环境变量名/受控文件路径。

- `examples/mtls_client.c` + `examples/mtls_client.h`（R4-04，**同文件扩展不改名**；S4.1 `kms_mtls_client_call` 签名与行为不变；不自行实现 TLS；不引入第三方依赖；客户端私钥仅由调用方提供路径供 OpenSSL 加载、不输出、不进审计）：

  ```c
  #define KMS_CLIENT_MAX_TARGETS 8u
  #define KMS_MTLS_HOST_MAX 128u
  #define KMS_CLIENT_ERR_UNAVAILABLE (-2)  /* 全部目标失败/无可用实例：可控错误，不崩溃 */

  typedef struct KmsMtlsTarget { char host[KMS_MTLS_HOST_MAX]; int port; } KmsMtlsTarget; /* 目标实例值类型；owned host；非密钥 */

  typedef struct KmsMtlsRetryPolicy {
      int timeout_ms;   /* 单次连接 + 读写超时（SO_RCVTIMEO/SO_SNDTIMEO + 连接超时），必填 >0 */
      int max_retries;  /* 每目标重试次数，必填 >=0 */
      int failover;     /* 1 故障转移到下一健康目标，0 仅当前目标重试；必填 */
  } KmsMtlsRetryPolicy;

  /* S4.1 不变 */
  int kms_mtls_client_call(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file,
                           const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, char* err, size_t err_cap);

  /* S4.2 扩展：超时/重试/故障转移。targets 顺序即优先级；每目标重试 max_retries 后（failover=1）切下一目标；
     全部失败返回负错误码（KMS_CLIENT_ERR_UNAVAILABLE 或对应 -1），SSL/SSL_CTX/X509/fd 完整释放，不崩溃，不泄露密钥材料；
     out_attempts 可空；非空时输出总尝试次数供 C 断言 */
  int kms_mtls_client_call_failover(const KmsMtlsTarget* targets, size_t target_count,
                                    const char* ca_file, const char* cert_file, const char* key_file,
                                    const KmsMtlsRetryPolicy* policy,
                                    const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len,
                                    size_t* out_attempts, char* err, size_t err_cap);

  /* 仅测试注入：让接下来 n 次连接/握手确定性失败（可控注入；不影响生产路径；0 恢复） */
  void kms_mtls_client_inject_failures(int n);

  /* 客户端配置样例加载（config/mtls-client.conf.example 同口径；无 PIN；不改 kms_mtls_client_call） */
  typedef struct KmsMtlsClientSettings {
      KmsMtlsTarget targets[KMS_CLIENT_MAX_TARGETS]; /* 值类型数组，owned host 副本 */
      size_t target_count;
      char tls_ca_file[512]; char tls_cert_file[512]; char tls_key_file[512];
      KmsMtlsRetryPolicy policy;
  } KmsMtlsClientSettings;
  int kms_mtls_client_config_load(const char* path, KmsMtlsClientSettings* out, char* err, size_t err_cap);
  ```

  `KmsMtlsTarget` 为值类型（owned `char host[KMS_MTLS_HOST_MAX]` + `port`），`kms_mtls_client_config_load` 填充 owned 副本；调用 `kms_mtls_client_call_failover` 传 `targets` 数组地址与 `target_count`。固定客户端键口径（唯一）：`targets=host1:port,host2:port`（逗号分隔，1..KMS_CLIENT_MAX_TARGETS）、`tls.ca`、`tls.crt`、`tls.key`、`timeout_ms`、`max_retries`、`failover`；无 PIN 字面量。超时覆盖 connect + `SSL_accept/SSL_connect` + 读写；每步失败计一次 attempt；`kms_mtls_client_inject_failures(n)` 让接下来 n 次目标尝试确定性失败用于 C 测试；注入失败仍计入重试/故障转移；**任何路径不输出/不记录私钥/PIN**。

- `config/kms-server.conf.example`（R4-06，S4.1 已交付**扩展**，不改名）：在既有键上新增 `pkcs11.lib`、`pkcs11.token_label`、`key.label`、`cert.policy.file`、`pin.source`、`pin.file`（`pin.env`/`tls.*`/`listen_addr`/`port`/`network_zone`/`acl.file`/`ip_acl.file` 沿用）；**不含任何口令/私钥字面量**；PIN 只写来源/环境变量名；多实例列表经 `kms_cluster_add`（`src/cluster`）或客户端 `targets`（见 `config/mtls-client.conf.example`），不在 server_config 样例加未知键。
- `config/mtls-client.conf.example`（R4-04/R4-06，**新建**，spec-4.md 预期路径）：上述客户端键样例；多实例 `targets`；TLS 1.2+；**不含 PIN/口令字面量**。
- `config/cert-policy.example`（R4-06，**新建**）：证书策略文件样例，键值式（复用 `kms_policy_load` 口径，如 `subject.allowed_cn` / `san.*` / `keyusage.*` / `basic.*`），无私钥。
- `config/acl.example` / `config/ip_acl.example`：**不改动**（S4.1 已交付），样例可用。

- `tests/unit/test_cluster.c`（R4-04，C 单元测试，真实断言，失败非零退出）：init/add 边界、add 超 `KMS_CLUSTER_MAX_INSTANCES` 拒、非法 host/port 拒、`kms_cluster_mark_down` 注入失败后 `kms_cluster_select` 返回另一健康实例、round-robin 游标、单实例失效→`KMS_CLUSTER_ERR_UNAVAILABLE`、全部失效→`KMS_CLUSTER_ERR_UNAVAILABLE` 不崩溃、`kms_cluster_failover` 排除 failed_index、`kms_cluster_healthy_count`；断言 `KmsClusterInstance` 无任何私钥/PIN 字段、无密钥材料；CLUSTER_* 负例路径无泄漏（ASan/UBSan 0）。
- `tests/unit/test_ops_endpoints.c`（R4-05，C 单元测试，真实断言，链接 `-lssl -lcrypto -lpthread`，KMS_TEST_STUB=1）：`kms_ops_health` ready=1（健康 stub）+ down/degraded 负例不崩溃、状态字符串；`kms_ops_hsm_session_status` 健康 session_ok=1、未初始化 pool_initialized=0、KMS_ERR_POOL_EXHAUSTED→exhausted=1、last_pool_rc 数字、无 PIN/私钥；`kms_ops_key_list` 返回 `KmsKeyMeta`（元数据+公钥字节）、**输出公钥字节**、公钥字节仅来自公钥对象、复用 `kms_key_find_by_label` / `kms_key_meta_free`、断言 `KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`、**断言不读取私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；C_GetAttributeValue 仅在公钥对象上读取非私密公钥属性；不调用 `kms_key_export_private_attempt`；`kms_stub_call_count("C_GetAttributeValue")` 只用于证明属性读取路径且不含私钥属性；源码审查无私钥读取**、`kms_key_meta_free` 释放公钥缓冲、cap 截断、空表、`kms_ops_audit_log` 透传脱敏；`kms_stub_live_object_count` 回基线。
- `tests/unit/test_audit_log.c`（R4-05，C 单元测试，真实断言）：`kms_audit_log_open/write/read/close` 往返、`count`、字段白名单 `kms_audit_event_is_whitelisted`、`key_id`/`event` 清洗（去 `=`/换行/非可打印/限长）、输出行仅含白名单字段、`kms_audit_line_is_clean` 对 `PIN=`/`pin`/`private`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password`/待签原文/签名位串返回 0、干净行返回 1、注入脏字段被清洗后输出仍 clean、IO 错误可控、缓冲零化；**审计脱敏通过率 100%**。
- `tests/unit/test_server_config.c`（R4-06，C 单元测试，真实断言）：加载 `config/kms-server.conf.example` + `config/mtls-client.conf.example` + `config/cert-policy.example`；固定键全部读回；`#` 注释/空行/trim；未知键拒；非法值（port 非数字/越界、`tls.min_version` 非 1.2、`pin.source` 非 env|file）拒；**无 PIN 字面量键**（`kms_server_config_no_pin_literal`）；`kms_server_config_to_rest` 输出 `KmsServerConfig` 字段映射不改其接口；`kms_server_config_pin` 输出 `KmsPinConfig`（source/env_name/file_path，**不含 PIN 值**）；`kms_policy_load` 可加载 `cert.policy.file` 产物；源码审查无 PIN/password 字面量；`kms_mtls_client_config_load` 读回 `KmsMtlsClientSettings`（targets/policy/certs）。
- `tests/integration/test_failover.c`（R4-04 集成 + R4-04~06 跨模块全流程，C 集成测试，真实断言，KMS_TEST_STUB=1，`-lssl -lcrypto -lpthread`）：
  - 本机 **两个 loopback mTLS 实例**（`kms_rest_server_handle_conn`，端口 A/B，可控注入；无真实多进程/集群），各自独立 mTLS + 独立网络区绑定口径；
  - `kms_cluster_init/add` 两实例；**注入失败**（`kms_cluster_mark_down(0)` + 停/阻断实例 A listener 或 `kms_mtls_client_inject_failures`）→ `kms_cluster_failover(0)` 返回 B → 客户端 `kms_mtls_client_call_failover`（failover=1，首目标失效）**切换到 B** → 签名→验签成功；断言 `kms_stub_call_count("C_Sign")` 仅在 B 上增加、**无密钥材料传递**、`kms_stub_live_object_count` 回基线、SSL/会话完整释放；
  - **无可用实例**（全部 mark_down / 全部目标失败）→ `KMS_CLUSTER_ERR_UNAVAILABLE` / `KMS_CLIENT_ERR_UNAVAILABLE` 可控、**不崩溃、不调用 C_Sign**、不泄漏；
  - 客户端**超时/重试**：`policy.timeout_ms` 小值 + 注入失败 N 次 → `max_retries` 重试 + 故障转移成功；`out_attempts` 断言总尝试；注入失败仍释放资源；
  - **跨模块全流程**（任务口径唯一）：**多实例失效 → 客户端故障转移 → 运维接口查询（健康/会话/密钥元数据/审计）→ 审计脱敏 → 配置加载**，逐步真实 C 断言；配置经 `kms_server_config_load` + `kms_mtls_client_config_load`；审计经 `kms_audit_log_write` 后 `kms_ops_audit_log`/`kms_audit_line_is_clean`；
  - 性能：`clock_gettime(CLOCK_MONOTONIC)` N=100 计时故障转移两路径，输出单次平均（见「性能基线」）。
- `tests/integration/test_ops_audit.c`（R4-05 集成，C 集成测试，真实断言）：健康→签名→运维查询全流程；审计日志实体输出 + 脱敏检查（C 扫描 `PIN=`/`private`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password` + 待签原文/签名位串串不出现）；审计日志只含白名单字段；运维密钥列表仅元数据+公钥且无私钥/PIN；HSM 会话状态正常/耗尽/未初始化；运维接口拒绝路径不泄露；N=100 计时运维接口平均耗时输出（见「性能基线」）；`kms_stub_live_object_count` 回基线。
- `tests/integration/test_config.c`（R4-06 集成，C 集成测试，真实断言）：**配置样例可用**——`kms_server_config_load(config/kms-server.conf.example)` + `kms_mtls_client_config_load(config/mtls-client.conf.example)` + `kms_policy_load(cert.policy.file)` + `kms_acl_load` + `kms_ip_acl_load` 全成功；映射 `kms_server_config_to_rest` + `kms_server_config_pin` 后驱动 `kms_rest_server_handle_conn` / `kms_mtls_client_call_failover` 成功；样例无 PIN 字面量；PIN 经 `kms_pin_acquire`（环境变量注入，测试临时设置环境变量，不写口令进文件）取得；坏配置可控错误；配置加载后 `kms_stub_live_object_count` 回基线。

- `docs/design/ops-and-audit.md`（R4-04~06 安全审计项 + 真机验证项，新建）：多实例/故障转移设计、故障转移不泄露密钥材料、运维接口只读脱敏 + 访问控制、密钥列表仅元数据+公钥、审计脱敏字段白名单 + 实体输出 + 脱敏校验、配置集中管理 + PIN 非硬编码 + PIN 获取方式、错误路径无泄漏、内存零化、6 类安全审计条目及验证方式、stub/生产差异与真机环境验证项。
- `Makefile` 与 `tests/run.sh`（**实现阶段扩展，本轮不改**）：`Makefile` 的 `SRC := $(wildcard src/*.c)` 自动纳入 `src/cluster.c` / `src/ops_endpoints.c` / `src/audit_log.c` / `src/server_config.c`；`tests/run.sh` 的 `run_c_suite` 在实现阶段加入这 4 个 `.c`（已含 `examples/mtls_client.c`），沿用 `-DKMS_TEST_STUB -I tests/stub`、`PKCS11_INC`/`PKCS11_LIB`、`-lssl -lcrypto -lpthread`（run.sh 当前 `-pthread -lssl -lcrypto` + `PKCS11_LIB`；已含 `-lssl`，实现阶段不引入第二套变量）；新测试 `tests/unit/test_*.c` / `tests/integration/test_*.c` 自动纳入 `test_*.c` glob。**本轮不改**。
- 不改动 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`，不把 R4-04~06 从 todo 移到 doing，本轮不写 C 代码、不改 Makefile、不跑测试、不生成真实证书。

## 验收项（逐条可测）

> 本机环境口径（沿用 S4.1/S2.x/S3.x）：OpenSSL 3.5.8、`gcc` / `clang` / `clang-tidy` / `gcov` / `make`、`pthread`；无厂商 PKCS#11 头文件/库、无 SoftHSM；本机 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub`、`-lssl -lcrypto -lpthread`、stub 固定测试密钥；`tests/fixtures/tls/` 仅存源夹具 `gen_tls_fixtures.sh` + `README.md`，运行时生成一次性测试证书输出 `target/tls/`、仅测试用、不写 `tests/fixtures/tls/`、`target/` 不提交。
> **构建与测试命令口径（唯一，本契约全文适用）**：`make build KMS_TEST_STUB=1`；`make unit KMS_TEST_STUB=1`；`make integration KMS_TEST_STUB=1`；`make test KMS_TEST_STUB=1`；命令入口仅根目录 Makefile；凡出现裸 `-DKMS_TEST_STUB` 指 `KMS_TEST_STUB=1` 展开；分析命令只在同一 CFLAGS 上追加对应 flag 与 `-lssl -lcrypto -lpthread`，不引入第二套变量。
> **生产构建路径**：`PKCS11_INC` / `PKCS11_LIB` 指向厂商头文件与动态库；签名/运维密钥操作经厂商库 `C_Sign` / `C_FindObjects*` / `C_GetAttributeValue` 在 HSM 内完成；本机无厂商库不判 PASS/FAIL，列环境验证项。
> **模拟多实例口径（唯一）**：本机 loopback（127.0.0.1 多端口 / socketpair）+ 可控注入（`kms_cluster_mark_down` / `kms_mtls_client_inject_failures` / 阻断 listener / 死端口）；**无需真实多进程/集群**；源 IP 以 `src_ip` 字符串注入 `kms_rest_server_handle_conn` 沿用 S4.1；真机多实例部署列环境验证项。

1. 服务多实例设计（R4-04）：服务以多个独立无状态 `kms_rest_server_handle_conn` 实例部署，实例间不传密钥材料、不共享私钥副本、PIN 只经 `pin_provider` 注入、每实例独立 mTLS + 独立网络区 + 同一 HSM 会话池口径 — 验证方式：`tests/unit/test_cluster.c` 断言 `KmsCluster`/`KmsClusterInstance` 仅含 host/port/healthy、无私钥/PIN 字段；`tests/integration/test_failover.c` 两 loopback 实例均独立 mTLS 成功；源码审查 `src/cluster.c` 不触碰私钥/PIN/HSM。对应 R4-04。多实例口径无二选一。
2. 多实例失效→切换（R4-04）：某实例失效（注入失败 `kms_cluster_mark_down` / 阻断 listener / 死端口），客户端切换到另一健康实例并签名成功 — 验证方式：`tests/unit/test_cluster.c` `kms_cluster_failover` 返回另一健康实例、排除 failed_index、`kms_cluster_select` round-robin；`tests/integration/test_failover.c` 两 loopback 实例、注入实例 A 失效→`kms_mtls_client_call_failover` 切 B→`C_Sign` 仅在 B 增加→验签通过→返回 0；逐步 C 断言。对应 R4-04。
3. 无可用实例可控错误（R4-04）：无可用实例返回可控错误不崩溃 — 验证方式：`tests/unit/test_cluster.c` 全部 mark_down→`KMS_CLUSTER_ERR_UNAVAILABLE`；`tests/integration/test_failover.c` 全部目标失败→`KMS_CLIENT_ERR_UNAVAILABLE`、不崩溃、`kms_stub_call_count("C_Sign")` 未增加、SSL/会话/对象完整释放、`kms_stub_live_object_count` 回基线；ASan/UBSan 0。对应 R4-04。
4. 客户端超时/重试/故障转移（R4-04）：`kms_mtls_client_call_failover` 支持 `timeout_ms` + `max_retries` + `failover`；模拟失败重试/切换，C 断言 — 验证方式：`tests/integration/test_failover.c` 注入失败（`kms_mtls_client_inject_failures` / 死首目标）→重试 `max_retries`→切下一目标→成功；`policy.timeout_ms` 小值超时可控；`out_attempts` 断言总尝试次数；全部失败返回负码不崩溃；S4.1 `kms_mtls_client_call` 签名/行为不变不回归（`make unit/integration KMS_TEST_STUB=1` 退出码 0）；`examples/mtls_client.c` 同文件不改名；`main` 仍 `#ifdef KMS_CLIENT_MAIN`。对应 R4-04。**故障转移成功率 = 100%**。
5. 运维接口：健康检查（R4-05）：`kms_ops_health` 返回 ready / hsm_session_ok / hsm_pool_initialized / hsm_pool_exhausted / status；不含私钥/PIN — 验证方式：`tests/unit/test_ops_endpoints.c` 健康 stub ready=1、降级/宕机负例不崩溃、状态字符串；断言 `KmsOpsHealth` 无私钥/PIN 字段、无 C_Sign 副作用；`tests/integration/test_ops_audit.c` 运维查询全流程。对应 R4-05。
6. 运维接口：HSM 会话状态（R4-05）：`kms_ops_hsm_session_status` 返回 pool_initialized / session_ok / exhausted / last_pool_rc；不输出 PIN/密钥材料 — 验证方式：`tests/unit/test_ops_endpoints.c` 健康 session_ok=1；未初始化 pool_initialized=0；`KMS_ERR_POOL_EXHAUSTED`→exhausted=1、不崩溃；复用 `kms_pool_acquire`+`kms_pool_release` 探测、`KMS_ERR_POOL_*` 数字；无 PIN/CKA 私钥属性；`kms_stub_live_object_count` 回基线。对应 R4-05。
7. 运维接口：密钥列表仅元数据+公钥（R4-05）：`kms_ops_key_list` 仅返回元数据+公钥字节，无私钥/PIN — 验证方式：`tests/unit/test_ops_endpoints.c` 断言输出仅 `KmsKeyMeta`（句柄/标签/算法/key_type/disabled/公钥字节）、`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`、**输出公钥字节且公钥字节仅来自公钥对象**、复用 `kms_key_find_by_label` / `kms_key_meta_free`、`kms_key_meta_free` 释放；`kms_ops_key_list` 仅读非私密属性、逐条检查 `CK_RV`、**断言不读取私钥 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`；C_GetAttributeValue 仅在公钥对象上读取非私密公钥属性；不调用 `kms_key_export_private_attempt`；`kms_stub_call_count("C_GetAttributeValue")` 只用于证明属性读取路径且不含私钥属性；源码审查无私钥读取**；cap 截断/空表/CK_RV 注入负例可控；`tests/integration/test_ops_audit.c` 无私钥/PIN 串出现。对应 R4-05。**密钥列表仅元数据+公钥率 = 100%**。
8. 运维接口：审计日志（R4-05）：`kms_ops_audit_log` 返回已脱敏审计内容，无私钥/PIN — 验证方式：`tests/unit/test_ops_endpoints.c` + `tests/unit/test_audit_log.c` + `tests/integration/test_ops_audit.c`；审计经 `kms_audit_log_open/write/read/close` 实体输出；C 扫描敏感串；只含白名单字段。对应 R4-05。
9. 审计脱敏（R4-05）：审计日志不记录私钥/PIN/待签原文/签名位串，字段白名单 — 验证方式：`tests/unit/test_audit_log.c` `kms_audit_event_is_whitelisted` + `kms_audit_line_is_clean`；注入脏字段被清洗后输出仍 clean；`tests/integration/test_ops_audit.c` C 扫描 `PIN=`/`pin`/`private`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password` + 原文/签名串不出现；`docs/design/ops-and-audit.md` 字段白名单；`kms_stub_sign_input_log` 只记长度；`kms_mem_zeroize` 用后零化。对应 R4-05 + 任务审计口径。**审计脱敏通过率 = 100%**。
10. 配置项集中管理（R4-06）：HSM 库路径 / 令牌标签 / 密钥标签 / 证书策略文件 / mTLS 证书路径 / PIN 获取方式 集中配置 — 验证方式：`tests/unit/test_server_config.c` `kms_server_config_load` 固定键（`pkcs11.lib` / `pkcs11.token_label` / `key.label` / `cert.policy.file` / `tls.ca` / `tls.crt` / `tls.key` / `tls.min_version=1.2` / `listen_addr` / `port` / `network_zone` / `acl.file` / `ip_acl.file` / `pin.source` / `pin.env` / `pin.file`）读回、未知键拒、非法值拒；`kms_server_config_to_rest`→`KmsServerConfig`、`kms_server_config_pin`→`KmsPinConfig` 不改其接口；`kms_policy_load` 可加载证书策略文件；`tests/integration/test_config.c` 映射后驱动 `kms_rest_server_handle_conn` + `kms_mtls_client_call_failover` 成功。对应 R4-06。
11. 配置样例可用（R4-06）：`config/kms-server.conf.example`（扩展）+ `config/mtls-client.conf.example`（新建）+ `config/cert-policy.example`（新建）+ `config/acl.example` + `config/ip_acl.example` 样例可用 — 验证方式：`tests/integration/test_config.c` + `tests/unit/test_server_config.c` + `tests/unit/test_ops_endpoints.c` 加载成功；evaluator 源码核对样例键唯一口径、`listen_addr=127.0.0.1`、TLS 1.2+、独立网络区、PIN 只写来源/环境变量名、无口令/私钥字面量；多实例样例；任务口径「配置样例可用」。对应 R4-06。
12. PIN 不硬编码 + PIN 获取方式（R4-06）：PIN 只经 `pin_provider`（环境变量/受控文件/外部代理）运行时取得，配置只写 `pin.source` + `pin.env`/`pin.file`，不出现 PIN 字面量 — 验证方式：`kms_server_config_load` 拒未知 pin 值键；`kms_server_config_no_pin_literal`；`kms_server_config_pin` 不返回 PIN 值；`kms_pin_acquire`/`kms_pin_release` 用后零化、`mem_guard` 锁定；`kms_pool_init(pin_env_name...)` 仅环境变量名；源码/样例/审计无 PIN/password 字面量；C 断言 + 源码审查。对应 R4-06。**PIN 不硬编码率 = 100%**。
13. 故障转移不泄露密钥材料 + 错误路径无泄漏 + CK_RV 全检查 + 内存零化（R4-04~06）：失效/重试/故障转移/运维/配置路径不传递私钥/PIN、不泄露；每个 PKCS#11 调用逐条检查 `CK_RV`；SSL/X509/SSL_CTX/fd/`KmsKeyMeta`/会话/审计缓冲成功与错误路径完整释放/零化 — 验证方式：`tests/unit/test_cluster.c` + `test_ops_endpoints.c` + `test_audit_log.c` + `test_server_config.c` + `tests/integration/test_failover.c` + `test_ops_audit.c` + `test_config.c` 负例；`kms_stub_set_rv` 注入 `CKR_GENERAL_ERROR`/`CKR_BUFFER_TOO_SMALL`→可控负码；`kms_stub_live_object_count` 回基线；`kms_mem_zeroize`/`kms_mem_unlock_zero` volatile 回读；ASan/UBSan 0；源码审查无 `C_GetAttributeValue(CKA_VALUE/CKA_PRIVATE_EXPONENT)` 私钥读取、无导出接口。**故障转移不泄露密钥材料率 = 100%；CK_RV 检查覆盖率 = 100%；错误路径无泄漏 = 0；零化通过率 = 100%**。
14. 安全审计项（R4-04~06 涉及网络/密钥/运维/审计必填）：6 类 + mTLS/访问控制/IP 白名单/审计脱敏/多实例/运维等条目及验证方式 — 验证方式：`docs/design/ops-and-audit.md`「安全审计清单」逐条列条目、验证方式、结论；写入本契约「安全审计清单」；与验收项 1~13 + 本条 + 验收项 15 对应；evaluator 核对文档存在、条目齐全、结论见 `evaluation-4.2.md`（本轮不写 PASS）。对应任务安全硬指标。
15. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 `-lssl -lcrypto -lpthread`）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples` error 数 0；`-fsanitize=address,undefined` 报错数 0；`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread` 编译 + 运行 C 单测 + `gcov` 汇总 `src/cluster.c` / `src/ops_endpoints.c` / `src/audit_log.c` / `src/server_config.c`（及复用 S4.1 模块不回归）行覆盖率 ≥ 80%；夹具仅测试用；源夹具 `tests/fixtures/tls/`（`gen_tls_fixtures.sh` + `README.md`），运行时生成证书 `target/tls/`，不写 `tests/fixtures/tls/`，`target/` 不提交。

## 安全硬指标（必填）

- **私钥不出 HSM**：S4.2 不生成/不触碰私钥；多实例/故障转移/运维/审计/配置路径不传递、不记录、不导出私钥；`KmsClusterInstance`/`KmsOpsHealth`/`KmsOpsHsmSession`/`KmsKeyMeta`/`KmsAuditEvent`/`KmsServerSettings`/`KmsMtlsClientSettings` 无私钥材料字段；运维密钥列表仅元数据+公钥 `KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`；签名/签发仍唯一经 `kms_crypto_sign`→`C_Sign`（复用 S4.1，不改）；**故障转移不泄露密钥材料**；**不读取私钥/不导出私钥/不调用 `kms_key_export_private_attempt`；公钥字节仅来自公钥对象；密钥列表仅元数据+公钥**；不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；源码无私钥读取、无导出接口进入本 sprint 路径；**固定测试密钥只在 stub/测试夹具内、标注仅测试用**。验证方式：验收项 1/2/3/4/7/9/13 的 C 断言 + 源码审查。
- **CKA 属性**：不适用 + 理由 — 本 sprint 不生成任何密钥；密钥由阶段 2 `key_manager` 在 HSM 内生成并已校验 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`；`kms_ops_key_list` 只读非私密公钥属性、不读私钥（label/key_type/class/CKA_DISABLED/公钥字节），**不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；不从私钥对象读取任何材料；公钥字节仅来自公钥对象 `CKA_VALUE` 或其他非私密公钥属性；不调用 `kms_key_export_private_attempt`**；**不读取私钥/不导出私钥；公钥字节仅来自公钥对象；密钥列表仅元数据+公钥**；复用阶段 2 CKA 断言。验证方式：验收项 7/13 + `kms_stub_get_attribute` 读回 + 源码审查；理由写入 `docs/design/ops-and-audit.md`。
- **mTLS（强制，沿用 S4.1 不降级）**：多实例每实例独立 mTLS（服务端 `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、客户端 `SSL_VERIFY_PEER`+`SSL_set1_host`、最低 `TLS1_2_VERSION`、TLS 1.3、禁用低版本/弱套件）；客户端故障转移到另一实例仍走完整 mTLS + 证书访问控制 + IP 白名单；无证书请求在握手层拒绝；运维接口远程暴露须经 mTLS + `cert_acl` + `ip_acl`；配置 `tls.min_version=1.2` 不可降级。验证方式：验收项 1/2/4 + `tests/integration/test_failover.c` + `tests/unit/test_server_config.c`（`tls.min_version`）+ 源码审查；不改 `src/tls_transport` / `src/rest_server` / `src/cert_acl` / `src/ip_acl` 接口；`docs/design/ops-and-audit.md` 列 mTLS/TLS 1.2+ 与真机项。
- **证书访问控制（强制，沿用 S4.1）**：`kms_acl_authorize` 不变；故障转移目标实例同样执行证书授权 + IP 白名单；未授权证书/越权/越权密钥 → `KMS_ACL_ERR_DENIED` 且不调用 `C_Sign`；运维接口不放松；`kms_server_config_to_rest` 不改 `acl_file`/`ip_acl_file`。验证方式：验收项 2/4/11 + 源码审查（`kms_stub_call_count("C_Sign")` 未增加）。
- **CK_RV 全检查**：本 sprint 新增 PKCS#11 路径（`kms_ops_key_list` 的 `C_FindObjectsInit`/`C_FindObjects`/`C_FindObjectsFinal`/`C_GetAttributeValue`；`kms_ops_hsm_session_status` 的 `kms_pool_acquire` 试探 `KMS_ERR_POOL_*`；`kms_ops_key_list` 复用 `kms_key_find_by_label` / `kms_key_meta_free`；`kms_ops_key_list` 的 `C_GetAttributeValue` 仅在公钥对象上读取非私密公钥属性 + `KMS_KEY_META_PRIVATE_FIELD_COUNT==0`；**不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`**；不从私钥对象读取任何材料；公钥字节仅来自公钥对象 `CKA_VALUE` 或其他非私密公钥属性；不调用 `kms_key_export_private_attempt`；不与公钥对象 `CKA_VALUE` 读取冲突）逐条检查 `CK_RV` / 返回码；`CKR_BUFFER_TOO_SMALL` 与一般失败区分；`KMS_ERR_POOL_EXHAUSTED`→exhausted；错误路径完整释放；不改阶段 2/3 + S4.1 已检查路径。验证方式：验收项 6/7/13 注入负例 + 源码审查（检查覆盖率 100%）。`kms_cluster` 不调用 PKCS#11。
- **内存锁定与零化**：本 sprint 不复制私钥/PIN；PIN 取得复用 `kms_pin_acquire`/`kms_pin_release`（`mem_guard` 锁定 + 用后零化，`KmsPinBuffer` 不长期持有）；`KmsServerSettings`/`KmsMtlsClientSettings` 无口令；审计敏感缓冲 `kms_mem_zeroize`；`KmsKeyMeta` 公钥缓冲 `kms_key_meta_free`；SSL/X509/SSL_CTX/fd/会话/`KmsKeyMeta`/审计缓冲成功与错误路径完整释放；长度先校验再拷贝；防越界/UAF/长度错误。验证方式：验收项 3/8/9/12/13 + `kms_stub_live_object_count` 回基线 + volatile 回读 + ASan/UBSan 0。
- **PIN 不硬编码**：复用阶段 2 `pin_provider` + `session_pool`（`kms_pool_init(pin_env_name...)` 仅环境变量名）；PIN 只经环境变量/受控文件/外部代理注入；本 sprint 配置只写 `pin.source=env|file` + `pin.env` + `pin.file`，**不写 PIN 字面量**，无 `pin=`/`password=` 键；源码/样例/审计无任何口令字面量；PIN 不进请求/响应/配置输出/审计/运维输出。验证方式：验收项 11/12 + `kms_server_config_no_pin_literal` + 源码审查。
- **审计脱敏**：审计日志实体输出（本 sprint 落地）不得记录私钥、PIN、待签原文、签名位串、CSR 私钥、任何私钥类字段；**字段白名单**仅 `timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event`；`key_id`/`event` 清洗；`kms_audit_line_is_clean` C 断言不含 `PIN=`/`pin`/`private`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password` 等；`kms_stub_sign_input_log` 只记长度；`kms_stub_call_log` 不记敏感串；运维审计输出脱敏；运维密钥列表**不读取私钥/不导出私钥/不调用 `kms_key_export_private_attempt`；公钥字节仅来自公钥对象；密钥列表仅元数据+公钥**。验证方式：验收项 8/9/13 + `tests/unit/test_audit_log.c` + `tests/integration/test_ops_audit.c` C 扫描 + `docs/design/ops-and-audit.md` 白名单。**审计脱敏通过率 = 100%**。
- **运维/故障转移无私钥泄露 + 错误路径无泄漏**：运维接口只读、脱敏、不调用 `C_Sign`、不产生签名；密钥列表仅元数据+公钥；故障转移/无可用实例/超时/重试不传递密钥材料、不泄露 PIN、错误路径完整释放、不崩溃。验证方式：验收项 2/3/4/5/6/7/8/9/13 + ASan/UBSan 0 + `kms_stub_live_object_count` 回基线。
- **C 代码**：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples`（**error 数 0**）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread -o <test_bin> && ./<test_bin>`（**报错数 0**）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lssl -lcrypto -lpthread && ./<test_bin> && gcov src/cluster.c src/ops_endpoints.c src/audit_log.c src/server_config.c`（**行覆盖率 ≥ 80%**，阈值见下；新模块 + 不回归 S4.1 5 模块）。验证方式：验收项 15。

## 性能基线（必填）

> 本机口径：OpenSSL 3.5.8 + gcc + stub 固定测试密钥 + loopback（本机 mock，非真实 HSM/网络/多进程集群）；S4.1 本机实测参照纯握手 ~5–6 ms/次、全流程 ~8–10 ms/次、N=100（见 `docs/design/mtls-service.md` §12 + `evaluation-4.1.md`）。S4.2 数值由实现阶段用 `clock_gettime(CLOCK_MONOTONIC)` 实测输出，**不在本轮运行测试**；诚实输出、不编造实测值。

- **故障转移耗时**：
  - 基准命令：`tests/integration/test_failover.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 **N=100** 循环计时两路径并输出单次平均：(a) 纯状态机 `kms_cluster_mark_down` + `kms_cluster_failover` + `kms_cluster_select`；(b) 客户端故障转移 `kms_mtls_client_call_failover`（首目标失效/注入失败 + live loopback 第二目标 + mTLS + 签名 + 验签成功）。
  - 基线：(a) 单次平均 **< 1 ms**（纯内存，无 I/O）；(b) 单次平均 **< 20 ms**（本机 loopback + stub；= S4.1 全流程 ~8–10 ms + 一次失败尝试 + 重连）。
  - 阈值：(a) **< 1 ms/次**、(b) **< 20 ms/次**（N=100 平均）；超出判性能回退，不予 PASS。**本机 stub mock 口径，真机网络延迟、HSM 签名性能、真实多进程/集群不同，真机基线重测列 `docs/design/ops-and-audit.md` 环境验证项**。
- **运维接口耗时**：
  - 基准命令：`tests/unit/test_ops_endpoints.c` / `tests/integration/test_ops_audit.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 **N=100** 循环计时 `kms_ops_health` / `kms_ops_hsm_session_status` / `kms_ops_key_list` / `kms_ops_audit_log` 单次平均并输出。
  - 基线：单次平均 **< 5 ms**（本机 stub；密钥列表为 loopback stub `C_FindObjects*`；健康/会话为池试探）。
  - 阈值：**< 5 ms/次**（N=100 平均）；超出判性能回退。**本机 stub mock 口径，真机 HSM 不同，真机基线重测列环境验证项**。
- 耗时随调用次数线性，无 SSL/会话/对象泄漏累积（`kms_stub_live_object_count` 回基线）。

## 量化验收阈值（必填）

- **行覆盖率 ≥ 80%**：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` + `-lssl -lcrypto -lpthread` + 运行 C 单测 + `gcov` 汇总 `src/cluster.c` / `src/ops_endpoints.c` / `src/audit_log.c` / `src/server_config.c`（验收项 15；不回归 S4.1 5 模块）。
- **故障转移成功率 = 100%**：注入实例失效/超时/重试/故障转移后成功切换并签名验签（C 断言，验收项 2/4）。
- **无可用实例可控错误率 = 100%**：无可用实例→`KMS_CLUSTER_ERR_UNAVAILABLE` / `KMS_CLIENT_ERR_UNAVAILABLE`、不崩溃、不调用 `C_Sign`、不泄漏（验收项 3）。
- **客户端超时/重试正确率 = 100%**：`timeout_ms` 超时可控、`max_retries` 重试次数、`failover` 切换、`out_attempts` 计数逐项 C 断言（验收项 4）。
- **运维接口字段正确率 = 100%**：健康/会话状态字段、密钥元数据字段、审计脱敏内容逐项 C 断言、无私钥/PIN（验收项 5/6/7/8）。
- **密钥列表仅元数据+公钥率 = 100%**：不读取私钥/不导出私钥/不调用 `kms_key_export_private_attempt`；公钥字节仅来自公钥对象；密钥列表仅元数据+公钥；不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；无私钥/PIN；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`（验收项 7）。
- **审计脱敏通过率 = 100%**：C 扫描无 `PIN=`/`pin`/`private`/`BEGIN PRIVATE KEY`/`privateKey`/`seed`/`secret`/`password` + 原文/签名串；字段白名单（验收项 9/15）。
- **故障转移不泄露密钥材料率 = 100%**；**错误路径无泄漏 = 0**；**内存零化通过率 = 100%**；**`kms_stub_live_object_count` 回基线 = 100%**（验收项 13）。
- **配置加载正确率 = 100%**：固定键读回、未知键/非法值拒、样例可用、映射不改接口、`kms_policy_load`（验收项 10/11）。
- **PIN 不硬编码率 = 100%**：无 PIN 字面量、`pin.source`+`pin.env`/`pin.file`、`kms_server_config_no_pin_literal`、`kms_pin_acquire`（验收项 12）。
- **CK_RV 检查覆盖率 = 100%**（新增 PKCS#11 调用点逐条，注入负例可控，验收项 6/7/13）。
- **mTLS TLS 最低版本 ≥ 1.2**：多实例不降级、`tls.min_version=1.2`（验收项 1/4 + 不回归 S4.1）。
- **clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0**（验收项 15）。
- **性能**：N=100 故障转移 (a)<1 ms / (b)<20 ms；运维接口 <5 ms/次（见「性能基线」）。
- **stub 编译退出码 = 0**（`make build KMS_TEST_STUB=1`）；**stub C 单元测试退出码 = 0**（`make unit KMS_TEST_STUB=1`）；**stub C 集成测试退出码 = 0**（`make integration KMS_TEST_STUB=1`）；**全部退出码 = 0**（`make test KMS_TEST_STUB=1`）。

## 依赖

- **S4.1（R4-01~03 done）**：`src/rest_server.{h,c}`（`kms_rest_server_handle_conn` / `KmsServerConfig`，不改接口）、`src/sign_request.{h,c}`、`src/tls_transport.{h,c}`、`src/cert_acl.{h,c}`（`kms_acl_authorize` / `KmsAclEntry`）、`src/ip_acl.{h,c}`、`examples/mtls_client.c` + `examples/mtls_client.h`（`kms_mtls_client_call`，不改名不改签名）、`config/kms-server.conf.example`、`tests/fixtures/tls/`（源夹具 `gen_tls_fixtures.sh` + `README.md`，运行时生成 `target/tls/`）、`docs/design/mtls-service.md`（审计白名单 + 环境验证项输入）；本 sprint 在其上扩展，不改其接口。
- **阶段 2（K2-01~10 done）**：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`（`kms_pool_acquire`/`kms_pool_release`/`KMS_ERR_POOL_*`/`kms_pool_init`）、`src/key_manager.{h,c}`（`kms_key_find_by_label`/`KmsKeyMeta`/`kms_key_meta_free`/`KMS_KEY_META_PRIVATE_FIELD_COUNT`/`KMS_KEY_ALG_*`/不导出口径）、`src/crypto_ops.{h,c}`（`kms_crypto_sign`）、`src/mem_guard.{h,c}`（`kms_mem_lock`/`kms_mem_unlock_zero`/`kms_mem_zeroize`）、`src/pin_provider.{h,c}`（`KmsPinConfig`/`KmsPinBuffer`/`kms_pin_acquire`/`kms_pin_release`/`KMS_PIN_SOURCE_*`）、`tests/stub/pkcs11.{h,c}`（`kms_stub_set_rv`/`kms_stub_call_count`/`kms_stub_sign_input_count`/`kms_stub_sign_input_log`/`kms_stub_call_log`/`kms_stub_get_test_pubkey`/`kms_stub_live_object_count`/`kms_stub_get_attribute`）；不重复造实现。
- **阶段 3（C3-01~08 done）**：`src/cert_policy.{h,c}`（`kms_policy_load` / `KmsCertPolicy`）、`src/cert_issuer.{h,c}`、`src/cert_chain.{h,c}`、`src/openssl_p11_signer.{h,c}`、`src/cert_acl`（S4.1）等；配置 `cert.policy.file` 复用 `kms_policy_load`；不改接口。
- **阶段 1 冻结产物**：`docs/design/remote-interface.md`、`docs/design/threat-model.md`、`docs/design/ca-flow.md`；不修改。
- **planner 规格 `docs/harness/artifacts/spec-4.md`** 第 S4.2 节（R4-04~06，预期路径为本契约路径唯一来源）+ `docs/harness/artifacts/tasks.md` 中 R4-04~06（保持 todo）；S4.1 已冻结契约 `docs/harness/artifacts/sprint-4.1.md` 口径沿用。
- **本机环境**：OpenSSL 3.5.8、`curl`、`gcc`/`clang`/`clang-tidy`/`gcov`/`make`、`pthread`；C 测试链接 `-lssl -lcrypto -lpthread`；`KMS_TEST_STUB=1`→`-DKMS_TEST_STUB -I tests/stub`；生产 `PKCS11_INC`/`PKCS11_LIB`；不自行实现 TLS、不引入第三方 JSON/curl/数据库依赖；不引入真实多进程/集群。

## 约定

- **generator**：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；**TDD**；写 C 代码前加载 `cc-coding-standards` 技能；命令仅 `make build/unit/integration/test KMS_TEST_STUB=1`（根目录 Makefile 唯一入口；不直接调 `tests/run.sh` / `docs/harness/checks/*.sh`）；不写 `evaluation*.md`、不自批 done；不改 R4-04~06 状态（保持 todo）；不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；不自行实现 TLS、不引入私钥导出、不改任何既有模块接口、不改名不新增路径二选一；**本轮（草稿轮）不写 C 代码、不改 Makefile / `tests/run.sh`、不跑测试**。
- **evaluator**：由主 Agent 启动的**独立 subagent**（会话 `ses_independent_0_2`），新会话；**只接收本契约 + 产物 + 测试输出，不接收 generator 自评**；逐条核对验收项 + 安全硬指标 + 性能 + 安全审计清单 + 无待定项；FAIL 带证据回 generator；**最多 3 轮**（轮次从 1 连续编号且 ≤ 3）后升级人工；评估者会话写入 `sessions.log` 并与本字段一致、不等于 generator 会话（`role-isolation-check.sh`）。本轮验收未开始、不写 PASS。
- **功能点转 done 后的 git 提交**（AGENTS.md 第 6 节第 11 条 + 第 3 条同步 registry + tasks + progress）：仅在 **evaluator PASS** 后，由 **evaluator 在同一轮内** `git add` 该功能产物与 `registry.md` / `tasks.md`（并同步 `progress.md`）并 `git commit`；提交信息**含功能点 ID 与 PASS 结论**，如 `feat(R4-04): <结论> PASS`、`feat(R4-05): <结论> PASS`、`feat(R4-06): <结论> PASS`；**未完成提交不得视为该功能点闭环**。本轮草稿不转 done、不提交、不改任何 registry/tasks/progress。
- **本机无真实厂商库**：验收仅在本机 OpenSSL / stub 可测范围内判定；生产 `C_Sign` 真机签名验签、真机 CKA 读回、真机 mTLS 部署与证书链/吊销复核、真机性能基线替换、**真机多实例/多进程部署**、真机运维接口联调、真机审计持久化复核，均列环境验证项写入 `docs/design/ops-and-audit.md`，**不构成本机 PASS/FAIL**。
- **环境**：`OpenSSL 3.5.8` + `gcc`/`clang`/`clang-tidy`/`gcov`/`make` + `pthread`；`KMS_TEST_STUB=1`；`-lssl -lcrypto -lpthread`；生产 `PKCS11_INC`/`PKCS11_LIB`（真机厂商库列环境验证项）；无厂商 PKCS#11 库/SoftHSM。

## 安全审计清单（R4-04~06 涉及网络 / 密钥 / 运维 / 审计必填；逐条验证方式；结论见 evaluation-4.2.md，本轮不写 PASS）

**6 类**（AGENTS.md 第 10 条 + S4.1 `docs/design/mtls-service.md` §11 + `docs/design/ops-and-audit.md`）：

1. **私钥不出 HSM**：S4.2 路径不生成/不触碰/不传递/不记录私钥；**故障转移不泄露密钥材料**；运维密钥列表仅元数据+公钥；签名/签发仍经 `kms_crypto_sign`→`C_Sign` + `kms_cert_issue_terminal`；不读取私钥/不导出私钥/不调用 `kms_key_export_private_attempt`；公钥字节仅来自公钥对象；不读取私钥 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；测试密钥仅 stub/夹具、标注仅测试用。验证：验收 1/2/3/4/7/9/13 C 断言 + 源码审查。结论：待验收。
2. **CKA 属性**：不适用 + 理由（不生成密钥；阶段 2 已校验 `CKA_SENSITIVE=true`/`CKA_EXTRACTABLE=false`；运维列表只读非私密属性）。验证：验收 7/13 + `kms_stub_get_attribute`。结论：待验收（不适用）。
3. **CK_RV 全检查**：新增 PKCS#11 调用点逐条检查 `CK_RV`；`KMS_ERR_POOL_EXHAUSTED` 映射；错误路径完整释放；注入负例可控。验证：验收 6/7/13 + 源码审查（覆盖率 100%）。结论：待验收。
4. **内存锁定与零化**：PIN 复用 `mem_guard`/`pin_provider` 锁定 + 用后零化；审计敏感缓冲零化；`KmsKeyMeta`/SSL/X509/fd/会话/审计缓冲完整释放；长度先校验再拷贝；ASan/UBSan 0。验证：验收 3/8/9/12/13 + volatile 回读 + `kms_stub_live_object_count` 回基线。结论：待验收。
5. **PIN 不硬编码**：**配置中 PIN 非硬编码**；只写 `pin.source`+`pin.env`/`pin.file`；PIN 经环境变量/受控文件/外部代理注入；源码/样例/审计无口令字面量；PIN 不进运维/审计/故障转移输出。验证：验收 11/12 + `kms_server_config_no_pin_literal` + 源码审查。结论：待验收。
6. **审计脱敏**：**审计日志不记录私钥/PIN 且脱敏**；字段白名单；不记录待签原文/签名位串；`kms_audit_line_is_clean`；`kms_stub_sign_input_log` 只记长度；运维审计输出脱敏。验证：验收 8/9 + C 扫描 + `docs/design/ops-and-audit.md`。结论：待验收。

**附加（本 sprint 涉及网络/运维/故障转移必填）**：

7. **mTLS 双向校验（不降级）**：多实例每实例 mTLS；不改 `src/tls_transport`；最低 TLS 1.2；故障转移目标仍完整 mTLS + ACL + IP 白名单。验证：验收 1/2/4 + 不回归 S4.1 + 源码审查。结论：待验收。
8. **TLS 1.2+ 最低版本**：两端 `TLS1_2_VERSION`；`tls.min_version=1.2` 不可降级；TLS 1.3；禁用低版本/弱套件。验证：验收 10/11 + `kms_tls_min_proto_version()==TLS1_2_VERSION` 不回归。结论：待验收。
9. **证书访问控制拒绝路径**：故障转移目标同样授权；未授权→`KMS_ACL_ERR_DENIED` 且 `C_Sign` 未增加；运维不放松。验证：验收 2/4/11 + 不回归 S4.1。结论：待验收。
10. **IP 白名单拒绝**：多实例/独立网络区 `src_ip` 白名单；故障转移目标同样校验；非白名单拒且 `C_Sign` 未增加。验证：验收 1/11 + 不回归 S4.1。结论：待验收。
11. **请求/响应无私钥**：不改 S4.1 wire；故障转移不改变请求/响应边界。验证：不回归 S4.1 `kms_sign_wire_no_private_field`。结论：待验收。
12. **无 SSL/会话对象泄漏**：SSL/X509/SSL_CTX/fd/`KmsKeyMeta`/会话/审计缓冲成功与错误路径完整释放；`kms_stub_live_object_count` 回基线；ASan/UBSan 0。验证：验收 3/13 + `tests/unit/*` + `tests/integration/*`。结论：待验收。
13. **多实例/故障转移**：服务多实例设计；注入失效切换；无可用实例可控错误；客户端超时/重试/故障转移；**故障转移不泄露密钥材料**；**错误路径无泄漏**。验证：验收 1/2/3/4 + `tests/integration/test_failover.c`。结论：待验收。
14. **运维接口访问控制 + 只读脱敏**：健康/会话/密钥元数据/审计只读、不调用 `C_Sign`、无私钥/PIN；远程暴露经 mTLS + `cert_acl` + `ip_acl`；密钥列表仅元数据+公钥。验证：验收 5/6/7/8/9 + 源码审查。结论：待验收。
15. **配置集中管理 + PIN 获取方式**：集中配置项；样例可用；不硬编码；`tls.min_version` 不可降级；未知键拒。验证：验收 10/11/12 + `tests/integration/test_config.c`。结论：待验收。

**stub/生产差异与真机环境验证项**：见 `docs/design/ops-and-audit.md`；本机仅 stub 口径判定；生产 `PKCS11_INC`/`PKCS11_LIB` 厂商库真实 `C_Sign`/`C_FindObjects*`/CKA、真机 CKA 读回、真机 mTLS/证书链/吊销复核、真机多实例/多进程部署、真机运维联调、真机审计持久化、真机性能基线替换均列环境验证项，不构成本机 PASS/FAIL。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
- 追加重签字（SPRINT-TLS-FIXTURES-TARGET，2026-11-30，evaluator ses_independent_0_2）：仅测试夹具运行时产物路径改为 `target/tls/`，源夹具保留；不改变任何安全语义。

## 安全审计项落地说明（见 docs/design/ops-and-audit.md）

- `docs/design/ops-and-audit.md`：R4-04~06 多实例/故障转移、运维接口、审计脱敏、配置集中管理设计 + **6 类安全审计条目** + mTLS/访问控制/IP 白名单/审计脱敏/多实例/无泄漏/内存零化条目及验证方式 + stub/生产差异 + **真机环境验证项**。
- 安全审计项同时写入本契约（sprint-4.2.md）与 `evaluation-4.2.md`（本轮不写 evaluation、不写 PASS）；spec-4.md 要求「安全审计项写入 sprint-4.2.md / evaluation-4.2.md」，本草稿落 sprint-4.2.md + ops-and-audit.md。
