# Sprint 6.1：证书注册表与签发/查询闭环（F6-01~F6-04,F6-07 部分）

角色：planner
会话ID：ses_planner_6_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：F6-01（前置接口服务统一调度）、F6-02（文件型证书注册表）、F6-03（签发登记闭环）、F6-04（证书查询/列表/状态接口）、F6-07（配置/ACL/审计/运维扩展，部分）。目标：在阶段 1-5 已落地 mTLS/ACL/IP/审计/配置/会话池/签发能力之上，新增文件型 JSONL 证书注册表；签发成功后登记；提供证书查询/列表接口；扩展前置服务调度、ACL、配置、审计、运维观测。薄扩展现有模块，不重写 HSM/CA 核心；真实 HSM 仅作文档化环境验证项，不声称本机真机验收。
> 需求口径唯一来源为 `docs/harness/artifacts/spec-6.md`（已冻结，evaluator ses_independent_0_2，2026-11-30）。本文所有路径、命令、阈值、接口、错误语义均定死，无“二选一”待定项。
> **本轮为契约草稿，待独立 evaluator 冻结。冻结前不写实现代码、不改 `registry.md` / `tasks.md` / `progress.md` 状态、不 git commit、不自批 PASS。**

## 范围

- 包含：S6.1 覆盖 F6-01、F6-02、F6-03、F6-04、F6-07（部分）——证书注册表模块、签发登记闭环、CERT_QUERY/CERT_LIST 调度与 handler、ACL op 扩展（兼容预留 5-7）、配置键扩展、审计事件扩展、ops 只读观测扩展、单元/集成/回归测试、设计文档、handoff/evaluation 产物。
- 不含（留 S6.2）：F6-05 CERT_REVOKE 业务实现、F6-06 CRL 生成/发布/CRL_GET 业务实现、F6-08 验收脚本全量收口与审计清单/部署文档增补。S6.1 仅做接口/配置/ACL/审计兼容预留，不阻塞 S6.2。
- 不改动：阶段 0-5 已冻结安全语义；不修改 `registry.md` / `tasks.md` / `progress.md`；不重写 PKCS#11/密钥管理/CA 签名核心；不实现 OCSP。

## 模块边界（定死）

| 决策 | 选择（定死） | 理由 |
|---|---|---|
| 证书注册表 | **新增 `src/cert_registry.h`、`src/cert_registry.c`** | 注册表有独立持久化/锁/fsync/恢复/查询语义，独立模块便于测试与审计；不塞入 sign_request/rest_server。 |
| 前置调度 | **不新增 `front_service.*`；薄扩展现有 `src/sign_request.c/.h`、`src/rest_server.c/.h`** | spec-6 允许“front_service.* 或在 rest_server/sign_request 上薄扩展”；现有单连接同步链路已满足 F6-01，新增模块无收益。rest_server 保持握手→IP ACL→解析→cert ACL→业务→审计→响应顺序；sign_request 扩展 op 解析/分发。 |
| ACL 扩展 | **扩展 `src/cert_acl.c/.h`** | 复用现有 subject CN + op_mask + key_id 模型，仅扩展 op 位识别与兼容语义。 |
| 配置扩展 | **扩展 `src/server_config.c/.h` + `config/kms-server.conf.example`** | 复用集中配置校验；未知键仍拒绝。 |
| 审计扩展 | **扩展 `src/audit_log.c/.h`** | 复用白名单/脱敏/零化基础设施；新增事件类型与字段校验；按方案 A 扩展审计字段以满足 spec-6:108。 |
| 运维扩展 | **扩展 `src/ops_endpoints.c/.h`** | 只读观测，复用现有 ops 模式。 |
| 构建 | **`Makefile` 不改构建逻辑（`SRC:=wildcard src/*.c` 已覆盖）；`tests/run.sh` 的 C 测试编译命令显式加入 `"$ROOT/src/cert_registry.c"`** | Makefile 已兼容新增 src/*.c；run.sh 使用显式源码列表，必须同步，否则 C 测试无法链接。 |

## 接口契约（定死，无 A/B）

### 1. `src/cert_registry.h`（新增，对外 API 定死）

```c
#define KMS_CERT_REG_OK                    0
#define KMS_CERT_REG_ERR_INVALID          (-1)
#define KMS_CERT_REG_ERR_IO               (-2)
#define KMS_CERT_REG_ERR_NOT_FOUND        (-3)
#define KMS_CERT_REG_ERR_DUPLICATE_SERIAL (-4)
#define KMS_CERT_REG_ERR_FULL             (-5)
#define KMS_CERT_REG_ERR_CORRUPT          (-6)

#define KMS_CERT_REG_SERIAL_HEX_MAX       64u
#define KMS_CERT_REG_FPR_HEX_LEN          64u
#define KMS_CERT_REG_SUBJECT_MAX          256u
#define KMS_CERT_REG_ISSUER_MAX           256u
#define KMS_CERT_REG_TIME_MAX             32u   /* "YYYY-MM-DDTHH:MM:SSZ" + NUL */
#define KMS_CERT_REG_KEY_ID_MAX           64u
#define KMS_CERT_REG_STATUS_MAX           16u
#define KMS_CERT_REG_RECORD_MAX           8192u
#define KMS_CERT_REG_EFFECTIVE_MAX        10000u
#define KMS_CERT_REG_FILE_MAX             (64u * 1024u * 1024u)
#define KMS_CERT_REG_WARN_EFFECTIVE       8000u
#define KMS_CERT_REG_WARN_FILE            (48u * 1024u * 1024u)

typedef struct KmsCertRecord {
    char serial[KMS_CERT_REG_SERIAL_HEX_MAX + 1];      /* hex, 1-64 */
    char subject_cn[KMS_CERT_REG_SUBJECT_MAX];
    char issuer_cn[KMS_CERT_REG_ISSUER_MAX];
    char not_before[KMS_CERT_REG_TIME_MAX];            /* UTC ISO8601 */
    char not_after[KMS_CERT_REG_TIME_MAX];             /* UTC ISO8601 */
    char fingerprint_sha256[KMS_CERT_REG_FPR_HEX_LEN + 1]; /* hex, 64 */
    char* cert_der_b64;                                /* malloc 所有权，调用方 kms_cert_record_free */
    size_t cert_der_b64_len;
    char status[KMS_CERT_REG_STATUS_MAX];              /* "active"|"revoked"|"expired" */
    char revoked_at[KMS_CERT_REG_TIME_MAX];            /* active 时为空字符串 "" */
    int revoke_reason;                                 /* active 时为 -1 */
    char key_id[KMS_CERT_REG_KEY_ID_MAX];
    char issued_at[KMS_CERT_REG_TIME_MAX];             /* UTC ISO8601 */
} KmsCertRecord;

typedef struct KmsCertRegistry KmsCertRegistry; /* opaque */

int kms_cert_registry_open(const char* path, KmsCertRegistry** out, char* err, size_t err_cap);
void kms_cert_registry_close(KmsCertRegistry* reg);
/* append active ISSUE 记录；同 serial 已存在有效记录返回 DUPLICATE_SERIAL；登记失败不覆盖。
 * effective_count 按 serial 去重计数；同 serial 吊销追加（S6.2）不增加有效记录数但计入文件大小。
 * effective_count>=10000 时新 serial 拒绝 FULL；file>=64MiB 任何 append 拒绝 FULL。 */
int kms_cert_registry_append_issue(KmsCertRegistry* reg, const KmsCertRecord* rec, char* err, size_t err_cap);
/* query: serial 与 fingerprint_sha256 恰好一个非空；不存在返回 NOT_FOUND。 */
int kms_cert_registry_query(KmsCertRegistry* reg, const char* serial, const char* fingerprint_sha256,
                            KmsCertRecord* out, char* err, size_t err_cap);
/* list: offset>=0, 1<=limit<=max_limit；items 不含 cert_der_b64（置 NULL/0）。out_items 由调用方分配 cap>=limit。 */
int kms_cert_registry_list(KmsCertRegistry* reg, int offset, int limit,
                           KmsCertRecord* out_items, size_t cap, size_t* out_count, size_t* out_total,
                           char* err, size_t err_cap);
/* 有效记录数：按 serial 去重后最新完整记录条目数。 */
int kms_cert_registry_count_effective(KmsCertRegistry* reg, size_t* out_count, char* err, size_t err_cap);
/* warning: effective>=8000 或 file>=48MiB 时置 *out_warn=1，否则 0。 */
int kms_cert_registry_warning(KmsCertRegistry* reg, int* out_warn, char* err, size_t err_cap);
void kms_cert_record_free(KmsCertRecord* rec);
void kms_cert_record_free_array(KmsCertRecord* items, size_t count);
```

约束：`kms_cert_registry_*` 不调用 C_Sign，不读写私钥/PIN；所有文件错误检查并映射错误码；末尾不完整行恢复时写 `REGISTRY_CORRUPT_TAIL` 审计（由调用方传入 audit sink 或 registry 内部接受可选 audit 回调，见下）。

**审计回调（定死）**：`kms_cert_registry_open` 签名为 `int kms_cert_registry_open(const char* path, KmsCertRegistry** out, KmsAuditLog* audit, char* err, size_t err_cap);`，其中 `audit` 可为 NULL（单元测试可传 NULL；生产/rest_server 传入真实 audit）。registry 在末尾不完整行恢复时若 audit 非 NULL 写 `REGISTRY_CORRUPT_TAIL`；非末尾损坏返回 `KMS_CERT_REG_ERR_CORRUPT` 且若 audit 非 NULL 写 `REGISTRY_WARNING`（event=`REGISTRY_WARNING`，result=CORRUPT）。

### 2. `src/sign_request.h` 扩展（定死）

保留现有 `KMS_SIGN_REQ_*` 错误码与 op 1-2；新增：

```c
#define KMS_SIGN_OP_CERT_QUERY   3
#define KMS_SIGN_OP_CERT_LIST    4
#define KMS_SIGN_OP_CERT_REVOKE  5  /* S6.1 预留，dispatch 返回 UNSUPPORTED */
#define KMS_SIGN_OP_CRL_PUBLISH  6  /* S6.1 预留 */
#define KMS_SIGN_OP_CRL_GET      7  /* S6.1 预留 */

#define KMS_SIGN_REQ_ERR_UNSUPPORTED (-7) /* op 5-7 S6.1 预留拒绝 */
#define KMS_SIGN_REQ_ERR_NOT_FOUND   (-8) /* CERT_QUERY 不存在 */

#define KMS_SIGN_REQ_SERIAL_MAX 64u
#define KMS_SIGN_REQ_FPR_HEX_LEN 64u
```

`KmsSignRequest` 扩展字段（追加到现有字段之后，保持既有字段偏移兼容的源级重编译兼容；不承诺 ABI）：

```c
typedef struct KmsSignRequest {
    /* 既有字段保持不变 */
    int op;
    int digest_nid;
    const unsigned char* data;
    size_t data_len;
    char key_id[KMS_SIGN_REQ_MAX_KEY_ID];
    int key_algorithm;
    const char* template_json;
    /* S6.1 新增 */
    char serial[KMS_SIGN_REQ_SERIAL_MAX + 1];          /* CERT_QUERY: hex 1-64 */
    int has_serial;                                     /* 0/1 */
    char fingerprint_sha256[KMS_SIGN_REQ_FPR_HEX_LEN + 1]; /* CERT_QUERY: hex 64 */
    int has_fingerprint;                                /* 0/1 */
    int limit;                                          /* CERT_LIST: 默认50 */
    int offset;                                         /* CERT_LIST: 默认0 */
} KmsSignRequest;
```

`KmsSignResponse` 扩展字段（追加）：

```c
typedef struct KmsSignResponse {
    unsigned char* sig;
    size_t sig_len;
    unsigned char* cert_der;
    size_t cert_der_len;
    /* S6.1 新增：query/list JSON 响应体（UTF-8, NUL 结尾），调用方 kms_sign_response_free 释放 */
    char* json_body;
    size_t json_body_len;
} KmsSignResponse;
```

**dispatch 签名（定死，替换旧签名）**：

```c
int kms_sign_request_handle(CK_SESSION_HANDLE session, KmsCertRegistry* registry,
                            const KmsSignRequest* req, KmsSignResponse* out,
                            char* err, size_t err_cap);
```

- `registry`：S6.1 中 op=2/3/4 必须非 NULL，否则返回 `KMS_SIGN_REQ_ERR_INVALID`；op=1 可为 NULL（保持 SIGN 语义）；op=5-7 返回 `KMS_SIGN_REQ_ERR_UNSUPPORTED`，不访问 registry。
- 旧测试调用点必须在 S6.1 实现中同步更新为新签名（传 NULL 或有效 registry）。

### 3. `src/rest_server.h` / `KmsServerConfig` 扩展（定死）

`KmsServerConfig` 追加字段（保持既有字段不变）：

```c
typedef struct KmsServerConfig {
    const char* ca_file;
    const char* server_cert;
    const char* server_key;
    const char* acl_file;
    const char* ip_acl_file;
    const char* listen_addr;
    int port;
    /* S6.1 新增 */
    const char* cert_registry_path;     /* 必填，非空 */
    const char* audit_log_path;         /* 可选；非 NULL 时写审计 */
    int cert_list_default_limit;        /* 默认 50 */
    int cert_list_max_limit;            /* 必须为 100 */
} KmsServerConfig;
```

`kms_rest_server_handle_conn` 签名不变。内部行为定死：握手完成 → IP ACL → 解析请求 → cert ACL/op 授权 → 打开/使用 cert_registry（`kms_cert_registry_open(cfg->cert_registry_path, &reg, audit, ...)`）→ 业务 dispatch（传入 session+reg+req）→ 审计记录 → 响应 → 关闭 registry/释放资源。任一步拒绝/失败不调用 C_Sign（除 ISSUE 业务本身已授权的 C_Sign 路径）。

### 4. `src/server_config.h` / `KmsServerSettings` 扩展（定死）

追加字段：

```c
char cert_registry_path[KMS_CFG_STR_MAX]; /* 默认 data/cert-registry.jsonl */
char crl_output_path[KMS_CFG_STR_MAX];    /* 默认 data/kms.crl.der，S6.1 仅校验/存储 */
int  crl_validity_seconds;                /* 默认 86400，范围 3600-2592000 */
int  cert_list_default_limit;             /* 默认 50，范围 1-100 */
int  cert_list_max_limit;                 /* 配置若存在必须等于 100，否则拒绝加载 */
```

`kms_server_config_to_rest` 映射新增字段到 `KmsServerConfig`。

## 错误码命名空间与映射（定死）

| 场景 | sign_request 返回码（宏，`sign_request.h`） | 数值 | cert_registry 内部返回（宏，`cert_registry.h`） | 数值 | wire 响应 |
|---|---|---:|---|---:|---|
| 请求非法/字段/长度/同时空同时提供/未知字段 | `KMS_SIGN_REQ_ERR_INVALID` | -1 | `KMS_CERT_REG_ERR_INVALID`（参数校验） | -1 | `{"ok":0,"err":"invalid"}` |
| 解析失败 | `KMS_SIGN_REQ_ERR_PARSE` | -2 | - | - | `{"ok":0,"err":"parse"}` |
| 超范围 | `KMS_SIGN_REQ_ERR_RANGE` | -3 | - | - | `{"ok":0,"err":"range"}` |
| ACL/授权拒绝 | `KMS_SIGN_REQ_ERR_DENIED` | -4 | - | - | `{"ok":0,"err":"denied"}` |
| 签名失败 | `KMS_SIGN_REQ_ERR_SIGN` | -5 | - | - | `{"ok":0,"err":"sign"}` |
| PKCS11/HSM | `KMS_SIGN_REQ_ERR_PKCS11` | -6 | - | - | `{"ok":0,"err":"pkcs11"}` |
| op 5-7 S6.1 预留未实现 | `KMS_SIGN_REQ_ERR_UNSUPPORTED` | -7 | - | - | `{"ok":0,"err":"unsupported"}` |
| CERT_QUERY 不存在 | `KMS_SIGN_REQ_ERR_NOT_FOUND` | -8 | `KMS_CERT_REG_ERR_NOT_FOUND` | -3 | `{"ok":0,"err":"not_found"}` |
| ISSUE 重复 serial | `KMS_SIGN_REQ_ERR_INVALID`（携带 err 文本 `cert_serial_duplicate`）**不新增 sign_request 数值**；registry 返回 `KMS_CERT_REG_ERR_DUPLICATE_SERIAL` | -4(reg) | `KMS_CERT_REG_ERR_DUPLICATE_SERIAL` | -4 | `{"ok":0,"err":"cert_serial_duplicate"}` |
| 登记写入失败 | `KMS_SIGN_REQ_ERR_PKCS11` 不复用；**新增 `KMS_SIGN_REQ_ERR_REGISTRY_WRITE` = -9** | -9 | `KMS_CERT_REG_ERR_IO` | -2 | `{"ok":0,"err":"registry_write"}` |
| 注册表满（有效记录/文件上限） | `KMS_SIGN_REQ_ERR_REGISTRY_FULL` = -10 | -10 | `KMS_CERT_REG_ERR_FULL` | -5 | `{"ok":0,"err":"registry_full"}` |
| 注册表损坏（非末尾） | `KMS_SIGN_REQ_ERR_REGISTRY_CORRUPT` = -11 | -11 | `KMS_CERT_REG_ERR_CORRUPT` | -6 | `{"ok":0,"err":"registry_corrupt"}` |

补充定死：
- `KMS_ERR_*` 为 spec-6 语义名；C 代码中 registry 层使用 `KMS_CERT_REG_ERR_*`，dispatch/wire 层使用 `KMS_SIGN_REQ_ERR_*`。验收与审计文档可引用 spec 语义名，但实现与测试断言以本表宏名/数值为准。
- `CERT_ISSUE_REGISTRY_FAIL` 审计事件的 `result_code` 字段写 `KMS_SIGN_REQ_ERR_REGISTRY_WRITE`（-9）；必填字段按 spec-6:108 与下文“审计字段扩展（方案 A，已选定）”落实。
- 重复 serial 的 wire err 为 `cert_serial_duplicate`（与 spec `KMS_ERR_CERT_SERIAL_DUPLICATE` 对应），不返回成功，不覆盖。
- 所有错误响应不含私钥/PIN/签名原文/内部绝对路径。

## Wire / Op / ACL / 配置 / 审计（定死）

### Wire op（sign_request JSON）

| op 数值 | 名称 | S6.1 状态 | 说明 |
|---:|---|---|---|
| 1 | `KMS_SIGN_OP_SIGN` | 已有，兼容 | 现有签名 |
| 2 | `KMS_SIGN_OP_ISSUE` | 已有，扩展 | 签发成功后登记注册表 |
| 3 | `KMS_SIGN_OP_CERT_QUERY` | **S6.1 实现** | 按 serial 或 fingerprint_sha256 查询单条 |
| 4 | `KMS_SIGN_OP_CERT_LIST` | **S6.1 实现** | 分页列表 |
| 5 | `KMS_SIGN_OP_CERT_REVOKE` | **S6.1 预留拒绝** | 解析/ACL 掩码识别；dispatch 返回 `KMS_SIGN_REQ_ERR_UNSUPPORTED`（-7），不改注册表，不调用 C_Sign |
| 6 | `KMS_SIGN_OP_CRL_PUBLISH` | **S6.1 预留拒绝** | 同上 |
| 7 | `KMS_SIGN_OP_CRL_GET` | **S6.1 预留拒绝** | 同上，只读预留，返回未实现 |

请求 JSON 字段白名单（S6.1 新增）：

- `CERT_QUERY` (`op=3`): 必填 `op`；`serial` 与 `fingerprint_sha256` **恰好提供一个**；同时为空或同时提供 → `KMS_SIGN_REQ_ERR_INVALID`。`serial` hex 长度 1-64，字符 `[0-9a-fA-F]`；`fingerprint_sha256` hex 长度 64，字符 `[0-9a-fA-F]`；非法字符/长度 → `KMS_SIGN_REQ_ERR_INVALID`。
- `CERT_LIST` (`op=4`): 必填 `op`；可选 `limit`、`offset`。`limit` 默认 `cert_list_default_limit`（50），最大 `cert_list_max_limit`（100）；`limit<=0 || limit>100` → `KMS_SIGN_REQ_ERR_INVALID`。`offset` 默认 0；`offset<0` → `KMS_SIGN_REQ_ERR_INVALID`。
- op 5-7：S6.1 仅识别 op 与 ACL；请求体其余字段按“未知 op 预留拒绝”处理——解析后不执行业务，返回 `KMS_SIGN_REQ_ERR_UNSUPPORTED`。不因 op 5-7 引入新的敏感字段白名单例外。
- 未知字段、私钥类字段仍一律拒绝（保持现有 sign_request 纪律）。

### 响应 JSON（定死）

`CERT_QUERY` 成功（`op=3`）返回 `json_body`：

```json
{"ok":1,"op":3,"item":{"serial":"...","subject_cn":"...","issuer_cn":"...","not_before":"...","not_after":"...","fingerprint_sha256":"...","cert_der_b64":"...","status":"active","revoked_at":"","revoke_reason":-1,"key_id":"...","issued_at":"..."}}
```

- `item` 固定包含 spec-6 定义的 12 个公开字段：`serial, subject_cn, issuer_cn, not_before, not_after, fingerprint_sha256, cert_der_b64, status, revoked_at, revoke_reason, key_id, issued_at`。
- `status=active`（或 `expired`）时：`revoked_at` 为 `""`，`revoke_reason` 为 `-1`（与 spec-6 §88 一致）。
- 不存在 → `KMS_SIGN_REQ_ERR_NOT_FOUND`（-8），响应 `{"ok":0,"err":"not_found"}`，不泄露内部路径。

`CERT_LIST` 成功（`op=4`）返回 `json_body`：

```json
{"ok":1,"op":4,"total_count":N,"offset":O,"limit":L,"items":[{...11 fields...}]}
```

- `items[]` 每项固定包含 11 个字段：`serial, subject_cn, issuer_cn, not_before, not_after, fingerprint_sha256, status, revoked_at, revoke_reason, key_id, issued_at`。**不含 `cert_der_b64`**（避免列表 IO 放大）。
- `total_count` 为按 serial 去重后的有效记录总数；`offset/limit` 回显实际使用值。

错误响应：保持现有错误响应风格，不含私钥/PIN/签名原文/内部路径。

### ACL 位掩码（定死，兼容 spec-6）

- `KMS_SIGN_OP_SIGN=1` bit0
- `KMS_SIGN_OP_ISSUE=2` bit1
- `KMS_SIGN_OP_CERT_QUERY=3` bit2
- `KMS_SIGN_OP_CERT_LIST=4` bit3
- `KMS_SIGN_OP_CERT_REVOKE=5` bit4（S6.1 预留）
- `KMS_SIGN_OP_CRL_PUBLISH=6` bit5（S6.1 预留）
- `KMS_SIGN_OP_CRL_GET=7` bit6（S6.1 预留）
- 匹配规则不变：`1u << (op-1)`。旧 ACL 行 `mask=3`（SIGN+ISSUE）行为不变，回归测试覆盖。
- op 5-7 在 ACL 层必须可识别；若授权通过，dispatch 仍返回 `KMS_SIGN_REQ_ERR_UNSUPPORTED`（不执行敏感操作）。

### 配置键（定死）

| 键 | 默认值 | 约束 | S6.1 |
|---|---|---|---|
| `cert_registry_path` | `data/cert-registry.jsonl` | 非空路径；父目录由部署创建；注册表文件 0600 目录 0700（运行时/部署检查） | 实现 |
| `crl_output_path` | `data/kms.crl.der` | 非空路径 | 校验/存储，S6.2 使用 |
| `crl_validity_seconds` | `86400` | 整数 3600-2592000，越界拒绝加载 | 校验/存储，S6.2 使用 |
| `cert_list_default_limit` | `50` | 整数 1-100 | 实现 |
| `cert_list_max_limit` | `100` | 若配置存在必须等于 100，否则拒绝加载 | 实现 |

未知键仍拒绝；非法值拒绝加载；不含 PIN 字面量。

### 审计事件（定死）

事件命名以 spec-6 §171 白名单字符串为准；spec-6 §91 的 `AUDIT_REGISTRY_CORRUPT_TAIL` 记为同一事件的描述性写法，实现与测试统一使用 `REGISTRY_CORRUPT_TAIL`。

| event 字符串 | event_code 宏（`audit_log.h`） | 值 | S6.1 状态 | 说明 |
|---|---|---:|---|---|
| `CERT_ISSUE` | `KMS_AUDIT_EVT_CERT_ISSUE` | 6101 | 主动发出 | ISSUE 签发+登记成功 |
| `CERT_ISSUE_REGISTRY_FAIL` | `KMS_AUDIT_EVT_CERT_ISSUE_REGISTRY_FAIL` | 6102 | 主动发出 | ISSUE 已签发但登记失败 |
| `CERT_QUERY` | `KMS_AUDIT_EVT_CERT_QUERY` | 6103 | 主动发出 | 查询请求（成功/拒绝/未找到均记） |
| `CERT_LIST` | `KMS_AUDIT_EVT_CERT_LIST` | 6104 | 主动发出 | 列表请求 |
| `REGISTRY_CORRUPT_TAIL` | `KMS_AUDIT_EVT_REGISTRY_CORRUPT_TAIL` | 6105 | 主动发出 | 末尾不完整行被丢弃恢复 |
| `REGISTRY_WARNING` | `KMS_AUDIT_EVT_REGISTRY_WARNING` | 6106 | 主动发出 | 非末尾损坏/容量告警 |
| `CERT_REVOKE` | `KMS_AUDIT_EVT_CERT_REVOKE` | 6107 | 白名单预留，不主动发出 | S6.2 |
| `CRL_PUBLISH` | `KMS_AUDIT_EVT_CRL_PUBLISH` | 6108 | 白名单预留，不主动发出 | S6.2 |
| `CRL_PUBLISH_RECOVERED` | `KMS_AUDIT_EVT_CRL_PUBLISH_RECOVERED` | 6109 | 白名单预留，不主动发出 | S6.2 |

规则（定死）：
- `kms_audit_event_is_whitelisted` 在现有字段清洁性校验基础上，必须接受上表 9 个 event 字符串（字段清洁前提下返回 1）；既有事件名行为不回归。
- 所有事件遵循 audit_log 白名单字段与脱敏；不记录私钥/PIN/签名原文/CSR 私钥/证书私钥材料/内部绝对敏感路径泄露到响应。
- `REGISTRY_CORRUPT_TAIL`/`REGISTRY_WARNING` 的 `result_code` 写对应 registry 错误码或 0（告警），`event` 字符串必须与表一致。

#### 审计字段扩展（方案 A，已选定）

> **已选定方案 A**：扩展 `KmsAuditEvent` / 审计行白名单，新增公开非敏感证书元数据字段，直接满足 spec-6:108 对 `CERT_ISSUE_REGISTRY_FAIL` 的必填字段要求。**不采用方案 B**（不做 key_id/event 结构化编码替代，不要求 spec-6 修订）。

- **结构体扩展（`src/audit_log.h`）**：在 `KmsAuditEvent` 追加字段（既有字段保持不变）：
  - `char serial[65];` — hex `[0-9a-fA-F]`，长度 0-64，NUL 结尾；空字符串表示不适用。
  - `char fingerprint_sha256[65];` — hex `[0-9a-fA-F]`，长度 0 或 64，NUL 结尾；空字符串表示不适用。
  - `char subject_cn[257];` — 清洗后的证书 Subject CN，长度 0-256，NUL 结尾；空字符串表示不适用。
- **常量扩展**：`KMS_AUDIT_LINE_MAX` 从 `512u` 调整为 `1024u`，以容纳新增字段；`KMS_AUDIT_EVENT_MAX` 保持 `32u` 不变。
- **输出格式（定死）**：在现有固定格式 `ts=<n> event=<s> op=<n> result=<n> session=<n> object=<n> key_id=<s>` 之后追加 ` serial=<s> fp=<s> subject_cn=<s>`，三字段**始终输出**（不适用时值为空，如 `serial=`），固定顺序，便于机器解析。既有审计格式断言测试需在 S6.1 同步更新。
- **白名单/清洗（定死）**：
  - `serial`/`fingerprint_sha256`：仅允许空或 hex `[0-9a-fA-F]`；写入前校验长度上限（64）；含非法字符、超长、控制字符、`=`、换行时清空为安全值并使事件白名单校验失败（不写脏行）。
  - `subject_cn`：复用与 `key_id`/`event` 同等级清洗——去除 `=`、换行/回车、控制字符、非可打印字符，截断到 256；写入前/后敏感模式扫描（不含私钥/PIN/签名原文/CSR 私钥标记）。
  - 三字段均为公开证书元数据，不得承载私钥、PIN、签名原文、CSR 私钥或内部敏感绝对路径；`kms_audit_line_is_clean` 敏感串扫描覆盖新增字段输出。
- **兼容性**：既有事件类型不要求填充新字段，保持空字符串即可；旧行为不回归。`kms_audit_event_is_whitelisted` 对新增字段执行清洁性校验；字段清洁且事件名在白名单内时返回 1。
- **`CERT_ISSUE_REGISTRY_FAIL` 必填字段（满足 spec-6:108）**：`op=2`（ISSUE）、`event=CERT_ISSUE_REGISTRY_FAIL`、`event_code=6102`、`result_code=-9`（`KMS_SIGN_REQ_ERR_REGISTRY_WRITE`）、`key_id`（登记目标 key_id）、`serial`（证书 serial hex）、`fingerprint_sha256`（证书 SHA-256 hex）、`subject_cn`（清洗后 subject CN）。以上字段均为独立审计字段，可机器校验；响应仍不包含证书/私钥/PIN/签名原文。
- **测试要求**：S6.1 审计单元测试覆盖新增字段清洗/非法字符拒绝/超长截断或拒绝策略/格式稳定；集成测试验证 `CERT_ISSUE_REGISTRY_FAIL` 事件包含 spec-6:108 全部必填字段。

## 验收项（逐条可测）

> 本机口径：OpenSSL 3.5.8、gcc/clang/clang-tidy/gcov/make、pthread；无厂商 PKCS#11 头文件/库、无 SoftHSM。自动化验收以 `KMS_TEST_STUB=1` 为本机口径。生产口径需 `PKCS11_INC`/`PKCS11_LIB`，本机不判 PASS/FAIL，列环境验证项。命令入口唯一：根目录 `Makefile`。不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。真实 HSM/真机行为差异不声称本机真机验收。

1. **F6-02 注册表存储语义定死并实现**：`src/cert_registry.h/.c` 存在；JSONL append-only；写入流程 `flock(LOCK_EX)` → 校验记录大小 → append JSON+\n → `fflush` → `fsync(fd)` → `flock(LOCK_UN)`；文件权限 0600（测试在可控 tmpdir 验证）；字段固定为 spec-6 定义的 12 个字段（`serial,subject_cn,issuer_cn,not_before,not_after,fingerprint_sha256,cert_der_b64,status,revoked_at,revoke_reason,key_id,issued_at`）；单记录 > 8192 字节拒绝 `KMS_CERT_REG_ERR_INVALID`；有效记录数按 serial 去重计数；有效记录数 >= 10000 时新 serial ISSUE 登记返回 `KMS_CERT_REG_ERR_FULL`；文件 >= 64MiB 任何 append 返回 `KMS_CERT_REG_ERR_FULL`；>=8000 条或 >=48MiB 时 `kms_cert_registry_warning` 返回 warn=1。**吊销追加例外（S6.1 API 兼容要求）**：同 serial 的后续记录追加（S6.2 吊销场景）不增加有效记录数，但计入文件大小；对已有 serial 的追加不受 10000 有效记录数限制，但仍受 64MiB 文件大小硬上限约束。S6.1 须在 `test_cert_registry.c` 用单测构造“同 serial 多记录”验证计数/文件大小规则（可通过直接 append revoked 状态记录或等价测试夹具，不要求实现 S6.2 业务 op）。— 验证方式：`文件 src/cert_registry.h`；`文件 src/cert_registry.c`；`文件 tests/unit/test_cert_registry.c`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`。
2. **F6-02 崩溃恢复/损坏处理**：末尾不完整行忽略并记录 `REGISTRY_CORRUPT_TAIL` 告警（event 字符串与审计表一致），不 panic，不当有效证书；非末尾损坏行返回 `KMS_CERT_REG_ERR_CORRUPT` 并记录 `REGISTRY_WARNING`（或契约定死的损坏告警事件），需运维修复。— 验证方式：`文件 tests/unit/test_cert_registry_recovery.c`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`；evaluator 审查恢复分支断言。
3. **F6-03 签发登记闭环**：ISSUE 业务成功后将 active 记录 append 到注册表；登记字段与证书 DER 一致（serial/subject_cn/issuer_cn/not_before/not_after/fingerprint_sha256/key_id）；重复 serial 拒绝 `KMS_CERT_REG_ERR_DUPLICATE_SERIAL` 映射为 wire `cert_serial_duplicate`，不覆盖；登记失败返回 `KMS_SIGN_REQ_ERR_REGISTRY_WRITE`（-9，不返回成功），写 `CERT_ISSUE_REGISTRY_FAIL` 审计，必填字段至少含 `op=2`、`event=CERT_ISSUE_REGISTRY_FAIL`、`event_code=6102`、`result_code=-9`、`key_id`、`serial`、`fingerprint_sha256`、`subject_cn`（满足 spec-6:108，方案 A 独立字段），响应不含证书；签发失败不写 active 记录；不改变 C3-03/C3-05 HSM C_Sign 语义。— 验证方式：`文件 tests/integration/test_cert_issue_registry.c`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`；evaluator 审查登记失败故障注入与审计必填字段。
4. **F6-04 查询/列表接口**：`CERT_QUERY`（op=3）支持 serial 或 fingerprint_sha256 恰好一个；同时为空/同时提供/非法字符/非法长度返回 `KMS_SIGN_REQ_ERR_INVALID`；不存在返回 `KMS_SIGN_REQ_ERR_NOT_FOUND`（-8），不泄露内部路径。`CERT_LIST`（op=4）支持 limit/offset；默认 50，最大 100，`limit<=0||limit>100` 或 `offset<0` 返回 `KMS_SIGN_REQ_ERR_INVALID`；响应含 `total_count,offset,limit,items`。query item 固定 12 字段（含 `cert_der_b64`）；list item 固定 11 字段（不含 `cert_der_b64`）；active/expired 记录 `revoked_at=""`、`revoke_reason=-1`。未授权 CN/op/key scope 拒绝；只读不调用 C_Sign。— 验证方式：`文件 tests/integration/test_cert_query_list.c`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`。
5. **F6-01 前置调度与拒绝路径**：处理顺序固定为 TLS 握手完成 → IP ACL 校验 → 请求解析 → cert ACL/op 授权 → 业务处理 → 审计记录 → 响应；未知 op、非法字段、越权、未授权拒绝；拒绝路径不调用 C_Sign/不写敏感数据；op 5-7 在 S6.1 返回 `KMS_SIGN_REQ_ERR_UNSUPPORTED`（-7），不改注册表，不调用 C_Sign；请求/响应无私钥/PIN/签名原文泄露；错误路径释放 SSL/X509/会话/缓冲。— 验证方式：`文件 tests/integration/test_cert_query_list.c` 或独立拒绝用例；`文件 tests/regression/test_registry_regression.c`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`；`命令 make regression KMS_TEST_STUB=1 — 退出码 0`。
6. **F6-07 配置/ACL/审计/ops 扩展（S6.1 部分）**：新增配置键按“配置键（定死）”表校验；未知键仍拒绝；非法值拒绝；无 PIN 字面量。ACL 兼容 op 1-7 掩码，旧 mask=3 行为不变。审计新增 S6.1 事件并预留 S6.2 事件名白名单；敏感字段扫描不回归。ops 只读暴露 `registry_effective_count`、`registry_warning`；CRL 相关字段 S6.1 固定占位：`crl_number=0`、`pending_crl_number=0`、`crl_publish_pending=false`、`crl_stale=false`、`crl_warning=false`、`last_crl_this_update=""`、`last_crl_next_update=""`、`crl_output_exists=false`、`crl_output_readable=false`；不暴露私钥/PIN/证书 DER。— 验证方式：`文件 src/server_config.c`；`文件 src/cert_acl.c`；`文件 src/audit_log.c`；`文件 src/ops_endpoints.c`；`文件 config/kms-server.conf.example`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`。
7. **既有门禁与回归不破坏**：`make check`、`make test KMS_TEST_STUB=1` 通过；现有 SIGN/ISSUE/ACL/IP/TLS/审计/ops 行为不回归。— 验证方式：`命令 make check — 退出码 0`；`命令 make test KMS_TEST_STUB=1 — 退出码 0`。
8. **TDD 证据**：evaluation-6.1.md 记录先红后绿顺序（至少 F6-02 注册表、F6-03 登记失败、F6-04 参数校验三个红绿证据）。— 验证方式：`产物 docs/harness/artifacts/evaluation-6.1.md`。

## 安全硬指标（必填）

- **私钥不出 HSM**：注册表只存公开证书元数据；SIGN/ISSUE 签名仍经 HSM C_Sign；新增 query/list/recovery/ops 不调用 C_Sign；不得新增 C_WrapKey/C_ExportKey/私钥 CKA_VALUE 读取。验证：源码审查 + 验收项 3/4/5。
- **CKA 属性**：不适用为新增生成逻辑 + 理由 — S6.1 不生成密钥、不改密钥属性；沿用阶段 2 既有约束。验证：既有 key_manager/nonexportable 测试不回归。
- **mTLS / TLS 1.2+**：不改 TLS 实现；前置入口仍强制 mTLS + IP ACL + cert ACL。验证：验收项 5/7，既有 tls/mtls 测试通过。
- **证书访问控制**：op 1-7 掩码兼容；旧 ACL 不回归；未授权拒绝不触发敏感操作。验证：验收项 4/5/6。
- **CK_RV 全检查**：新增/修改 C 代码中所有 PKCS#11 调用检查 CK_RV；错误路径完整清理 SSL/X509/FILE/锁/缓冲。验证：clang-tidy + 源码审查 + ASan/UBSan。
- **内存锁定与零化**：请求/响应/注册表临时缓冲中不复制 PIN/私钥；敏感临时缓冲用后 `kms_mem_zeroize` 或等价 volatile zero；不在日志/响应落盘私钥材料。验证：源码审查 + ASan/UBSan。
- **PIN 不硬编码**：新增代码/配置/测试不得含 PIN/口令/私钥字面量。验证：源码/配置审查。
- **审计脱敏**：新增事件白名单校验；不记录私钥/PIN/签名原文/CSR 私钥/证书私钥材料。验证：验收项 6 + 审计行 clean 检查。
- **C 代码静态分析 + ASan/UBSan + 覆盖率**：见量化阈值。

## 安全审计清单（S6.1 涉及密钥/网络/证书，必填）

| 检查项 | 适用 | 验证方式 | 证据 |
|---|---|---|---|
| 私钥不出 HSM | 是 | 验收项 3/4/5；源码审查无导出接口 | evaluation-6.1.md |
| CKA_SENSITIVE/EXTRACTABLE | 回归 | 既有 key_manager/nonexportable 测试 | evaluation-6.1.md |
| mTLS 无证书拒绝 | 回归 | 既有 mtls/tls 测试 + 验收项 5 | evaluation-6.1.md |
| TLS 1.2+ 不降级 | 回归 | 既有 tls_transport 测试 | evaluation-6.1.md |
| 证书访问控制/IP ACL 拒绝路径 | 是 | 验收项 4/5/6 | evaluation-6.1.md |
| CK_RV 全检查 | 是（新增/修改 C 代码） | clang-tidy error=0 + 源码审查 | evaluation-6.1.md |
| 内存锁定与零化 | 是 | ASan/UBSan 0 + 源码审查 | evaluation-6.1.md |
| PIN 不硬编码 | 是 | 源码/配置审查 | evaluation-6.1.md |
| 审计脱敏 | 是 | 验收项 6；audit clean 检查 | evaluation-6.1.md |
| 错误路径无会话/对象/文件句柄泄漏 | 是 | ASan/UBSan + 故障注入测试 | evaluation-6.1.md |
| 注册表无私钥/PIN 落盘 | 是 | 验收项 1/3；schema/写入白名单审查 | evaluation-6.1.md |
| 登记失败事务语义明确 | 是 | 验收项 3；故障注入返回 KMS_SIGN_REQ_ERR_REGISTRY_WRITE + CERT_ISSUE_REGISTRY_FAIL；审计含 spec-6:108 必填字段（op/serial/fingerprint_sha256/subject_cn/key_id/result） | evaluation-6.1.md |

## 性能基线与量化阈值（必填）

> 本机 stub 口径，非真实 HSM/网络；真机基线需重测，列环境验证项。

| 指标 | 阈值 | 测量方式 |
|---|---:|---|
| stub loopback 单请求（不含 CRL/大文件读取）P95 | < 20ms | `make test KMS_TEST_STUB=1` 中 F6-01/F6-04 相关性能断言或计时日志（测试输出记录样本数与 P95） |
| 8 客户端串行连接共 160 请求 | 0 崩溃、0 ASan/UBSan | 集成测试固定参数；`make integration KMS_TEST_STUB=1` |
| 10,000 条有效记录按 serial 查询 P95 | < 50ms | `tests/unit/test_cert_registry.c` 或专用性能用例，stub 本地文件系统 |
| 单次 registry append+fsync P95 | < 20ms | `tests/unit/test_cert_registry.c` 性能用例 |
| 10,000 条有效记录列表 limit=100 P95 | < 100ms | F6-04 性能用例 |
| ISSUE+登记单请求 P95 | < 100ms | `tests/integration/test_cert_issue_registry.c` 性能用例；输出记录相对 S4.1 ISSUE stub 基线回归不超过 30% |
| `make test KMS_TEST_STUB=1` | 退出码 0，总耗时 < 600s | `命令 make test KMS_TEST_STUB=1 — 退出码 0` |
| `make check` | 退出码 0 | `命令 make check — 退出码 0` |
| clang-tidy error | 0 | 见下方审计命令 |
| ASan/UBSan 报错 | 0 | 见下方审计命令 |
| S6.1 新增 C 模块行覆盖率 | 每文件 >= 80% | `src/cert_registry.c`（及 S6.1 新增 C 源文件若有）；gcov 证据 |
| 安全关键分支覆盖率 | >= 90% | ACL/鉴权/状态流转/错误路径/登记失败/恢复路径；gcov + evaluator 审查 |

### 审计命令（evaluator 可重放，非日常入口）

- **clang-tidy**：
  `clang-tidy src/cert_registry.c src/sign_request.c src/rest_server.c src/cert_acl.c src/server_config.c src/audit_log.c src/ops_endpoints.c tests/unit/test_cert_registry.c tests/unit/test_cert_registry_recovery.c tests/integration/test_cert_issue_registry.c tests/integration/test_cert_query_list.c tests/regression/test_registry_regression.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples $(pkg-config --cflags libcrypto 2>/dev/null)`
- **ASan/UBSan**：对 S6.1 新增 5 个 C 测试逐个编译运行，源码列表 = `tests/run.sh` run_c_suite 固定列表 + `"$ROOT/src/cert_registry.c"`：
  `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples <TEST.c> src/pkcs11_adapter.c src/session_pool.c src/key_manager.c src/crypto_ops.c src/mem_guard.c src/key_rotation.c src/pin_provider.c src/csr_parser.c src/cert_policy.c src/openssl_p11_signer.c src/cert_issuer.c src/crl_issuer.c src/cert_chain.c src/sign_request.c src/tls_transport.c src/cert_acl.c src/ip_acl.c src/rest_server.c examples/mtls_client.c src/cluster.c src/ops_endpoints.c src/audit_log.c src/server_config.c src/cert_registry.c tests/stub/pkcs11.c -lssl -lcrypto -lpthread -o target/asan_<name> && ./target/asan_<name>`
- **覆盖率**：`rm -f $(find . -name '*.gcda')` 后以 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples` + 同源码列表编译运行 S6.1 相关 C 测试，再 `gcov -o <objdir> src/cert_registry.c`（及本 sprint 修改的安全关键 src 文件）汇总。`src/cert_registry.c` 行覆盖率 >= 80%，安全关键分支 >= 90%。

## 依赖

- `docs/harness/artifacts/spec-6.md`（已冻结，ses_independent_0_2，2026-11-30）——唯一需求口径。
- 阶段 0-5 已完成基线：R4-01~R4-06 mTLS/ACL/IP/审计/配置/会话池；C3-03/C3-04/C3-05/C3-06/C3-08 签发/CRL/证书链；S5.1/S5.2 验收与文档基线。
- 现有构建入口：`Makefile`、`tests/run.sh`、`tests/stub/pkcs11.*`、`tests/fixtures/tls/gen_tls_fixtures.sh`。
- AGENTS.md、docs/harness/process.md、角色定义。

## 风险与假设

| 风险/假设 | 影响 | 缓解 |
|---|---|---|
| JSONL 全量扫描随规模增长变慢 | 查询/列表延迟 | S6 硬上限 10,000 有效记录/64MiB；超限显式拒绝；SQLite 为后续阶段 |
| ISSUE 签发成功但登记失败 | 已签发未登记 | 冻结语义：返回 `KMS_SIGN_REQ_ERR_REGISTRY_WRITE`(-9) + `CERT_ISSUE_REGISTRY_FAIL` 审计，不静默成功；运维对账 |
| 末尾不完整行/非末尾损坏 | 数据可靠性 | 末尾不完整行丢弃+`REGISTRY_CORRUPT_TAIL` 告警；非末尾损坏返回 `KMS_CERT_REG_ERR_CORRUPT`；flock+fsync |
| op 扩展导致 parser/ACL 兼容问题 | 旧客户端/配置失效 | op 1-2 行为不变；mask=3 回归；未知字段仍拒绝；op 5-7 仅预留拒绝 |
| `kms_sign_request_handle` 签名变更破坏既有调用点 | 编译失败 | 交付物明确要求同步更新 tests/run.sh 编译列表与既有测试调用点；验收项 7 覆盖 |
| 并发写入损坏 | 注册表一致性 | flock 保护 + 单行 append + fsync；并发测试 |

## 证据产物

- `docs/harness/artifacts/evaluation-6.1.md`（evaluator 填写，含 TDD 红绿记录、逐条验收、命令退出码、失败证据）
- `docs/harness/artifacts/handoff-6.1.md`（generator 填写，当前进度/已完成/待办/已知风险/环境验证项）

## 门禁命令

- `make check`
- `make test KMS_TEST_STUB=1`
- 审计命令（evaluator 重放）：clang-tidy / ASan/UBSan / gcov，见“审计命令（evaluator 可重放，非日常入口）”。

## 约定

- **generator**：先写失败测试（红）→ 最小实现（绿）→ 重构；TDD。写 C 代码前加载 `cc-coding-standards`。命令仅通过根目录 `Makefile`；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。不写 `evaluation*.md`、不自批 done、不改 `registry.md`/`tasks.md`/`progress.md`/`sessions.log`。不新增私钥导出路径；不把 PIN/私钥/签名原文/CSR 私钥写入注册表、日志、响应。真实 HSM/SoftHSM 真机差异列环境验证项，不声称本机真机验收。
- **evaluator**：独立 subagent / 新会话；不接收 generator 自评；只基于契约 + 产物 + 测试输出验收；逐条检查验收项 1-8、安全硬指标、审计清单、量化阈值；核对 TDD 红绿证据；FAIL 带证据回到 generator，≤3 轮后升级人工。
- **Makefile 入口不变原则**：现有目标行为兼容；不引入第二套构建/测试入口；`SRC:=wildcard src/*.c` 保持兼容。

## 状态

- 契约：已冻结
- 冻结人：planner（ses_planner_6_1）
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
