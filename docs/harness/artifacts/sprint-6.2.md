# Sprint 6.2：吊销、CRL 发布与运维收口（F6-05~F6-08）

角色：planner
会话ID：ses_planner_6_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：F6-05（吊销登记与状态流转）、F6-06（CRL 生成与发布）、F6-07（配置/ACL/审计/运维扩展，收口）、F6-08（测试、验收与文档收口）。目标：在 S6.1 已落地的 cert_registry/sign_request/rest_server/ACL/config/audit/ops 基线上，实现证书吊销登记与状态流转、从注册表生成 CRL 并发布/导出、运维观测与审计/配置/ACL 收口，以及测试与文档收口。薄扩展现有模块，不重写 HSM/CA 核心；真实 HSM 仅作文档化环境验证项，不声称本机真机验收。
> 需求口径唯一来源为 `docs/harness/artifacts/spec-6.md`（已冻结，evaluator ses_independent_0_2，2026-11-30）。本文所有路径、命令、阈值、接口、错误语义均定死，无“二选一”待定项。
> **本轮契约已冻结（evaluator ses_independent_0_2，2026-11-30）。实现前不改 `registry.md` / `tasks.md` / `progress.md` 状态、不 git commit、不自批 PASS。**

## 范围

- 包含：S6.2 覆盖 F6-05、F6-06、F6-07（收口）、F6-08——cert_registry 吊销与 CRL state 扩展、CRL 发布编排、sign_request op5/6/7 业务实现、server_config/ops/audit/rest_server 扩展、单元/集成/回归测试、验收脚本 S6 用例扩展、审计清单/部署运维文档增补、handoff/evaluation 产物。
- 不含：重写 PKCS#11/密钥管理/CA 签名核心；OCSP 响应器；真实厂商 HSM 联调结论；复杂 PKI 数据库平台化；多租户计费/审批工作流；浏览器 UI；离线注册表紧凑化；SQLite/外部 DB；delta CRL。
- 不改动：阶段 0-5 已冻结安全语义；不修改 `registry.md` / `tasks.md` / `progress.md`；不声称本机真机验收；S6.2 evaluator PASS 不等于阶段 6 完成，阶段 6 仍需人工确认。

## 模块边界（定死）

| 决策 | 选择（定死） | 理由 |
|---|---|---|
| 吊销与注册表状态 | **扩展 `src/cert_registry.h`、`src/cert_registry.c`** | 注册表是证书状态事实源；吊销追加、状态检查、并发 flock、按 serial 去重最新记录、revoked 列表均属于同一持久化边界。 |
| CRL state sidecar 与发布编排 | **新增 `src/crl_publish.h`、`src/crl_publish.c`** | CRL number/pending state、恢复规则、5 步发布事务、CRL 文件原子发布、stale 状态属于独立编排边界；避免把复杂事务塞入 sign_request 或 crl_issuer。`crl_issuer.c` 仍负责 CRL 构造/签名/导出；S6.2 按第 2a 节做兼容扩展（V2 API），旧 API/职责不变。 |
| wire op 5/6/7 分发 | **扩展 `src/sign_request.h`、`src/sign_request.c`** | 复用现有 wire 解析/dispatch 模式；op 5-7 从 UNSUPPORTED 变为业务实现；保持单连接同步模型。 |
| 前置服务装配 | **扩展 `src/rest_server.c`、`src/rest_server.h`** | 复用握手→IP ACL→解析→cert ACL→业务→审计→响应顺序；增加 CRL state 加载/恢复钩子、op5/6/7 审计发出、CRL_PUBLISH 需要的 HSM 会话/路径传递。 |
| ACL | **扩展 `src/cert_acl.c/.h`（最小兼容）** | op 1-7 掩码与 `1u << (op-1)` 已在 S6.1 定死；S6.2 不改匹配规则，只补回归/授权行为测试。 |
| 配置 | **扩展 `src/server_config.c/.h` + `config/kms-server.conf.example`** | S6.1 已预留 crl_output_path/crl_validity_seconds；S6.2 收口校验与实际使用；未知键仍拒绝。 |
| 审计 | **扩展 `src/audit_log.c/.h`** | 复用白名单/脱敏/零化基础设施；CERT_REVOKE/CRL_PUBLISH/CRL_PUBLISH_RECOVERED 已在 S6.1 白名单预留，S6.2 定死字段/发出时机；追加 `crl_number`/`crl_stage`/`who` 字段（定死格式，见第 7 节）。 |
| 运维 | **扩展 `src/ops_endpoints.c/.h`** | 只读观测注册表/CRL state/stale/warning/pending；不暴露私钥/PIN/证书 DER。 |
| 构建 | **`Makefile` 不改目标语义（`SRC:=wildcard src/*.c` 已覆盖）；`tests/run.sh` 的 C 测试编译命令显式加入 `"$ROOT/src/crl_publish.c"`**；`make acceptance` 保持调用 `sh tests/acceptance/acceptance.sh`。 | Makefile 已兼容新增 src/*.c；run.sh 使用显式源码列表，必须同步。 |

## 接口契约（定死，无 A/B）

### 1. `src/cert_registry.h` 扩展（定死）

保留 S6.1 全部宏、结构体、API 不变；新增：

```c
#define KMS_CERT_REG_ERR_ALREADY_REVOKED (-7)
#define KMS_CERT_REG_ERR_NOT_ACTIVE      (-8)

#define KMS_CERT_REG_REASON_UNSPECIFIED            0
#define KMS_CERT_REG_REASON_KEY_COMPROMISE         1
#define KMS_CERT_REG_REASON_CA_COMPROMISE          2
#define KMS_CERT_REG_REASON_AFFILIATION_CHANGED    3
#define KMS_CERT_REG_REASON_SUPERSEDED             4
#define KMS_CERT_REG_REASON_CESSATION_OF_OPERATION 5
#define KMS_CERT_REG_REASON_CERTIFICATE_HOLD       6

/* 吊销：仅 status=active 的最新记录可吊销（含 not_after 已过期但 status 仍 active）。
 * unknown serial -> KMS_CERT_REG_ERR_NOT_FOUND
 * latest status=revoked -> KMS_CERT_REG_ERR_ALREADY_REVOKED
 * latest status 非 active/revoked -> KMS_CERT_REG_ERR_NOT_ACTIVE
 * reason 不在 0-6 -> KMS_CERT_REG_ERR_INVALID
 * 成功时追加一条 revoked 记录，revoked_at 使用 UTC ISO8601 "YYYY-MM-DDTHH:MM:SSZ"，
 * 其余证书元数据字段与原 active 记录一致。
 * 并发：函数内部 flock(LOCK_EX) 保护，读最新状态后 append；仅一个并发请求成功。 */
int kms_cert_registry_revoke(KmsCertRegistry* reg, const char* serial, int reason,
                             const char* revoked_at_utc, char* err, size_t err_cap);

/* 列出当前 revoked 最新记录（按 serial 去重取最新，status==revoked）。
 * out_items 由调用方分配 cap 条；返回实际条数 out_count、总 revoked 数 out_total。
 * items[i].cert_der_b64 可为 NULL/0（CRL 生成不需要 DER）。 */
int kms_cert_registry_list_revoked(KmsCertRegistry* reg, KmsCertRecord* out_items, size_t cap,
                                   size_t* out_count, size_t* out_total, char* err, size_t err_cap);

/* 获取当前 status==active 或 revoked 的最新记录是否存在（用于并发后状态判断可选）；不新增则不要求。 */
```

约束（定死）：
- `kms_cert_registry_revoke` 内部使用 `flock(LOCK_EX)`；先加载/解析最新状态，校验通过后 append 一条 revoked JSONL 记录，再 `fflush+fsync`。拒绝路径不写状态变更记录。
- `revoked_at_utc` 为 NULL 或空时，registry 内部生成当前 UTC ISO8601；调用方传入非空时必须为合法 `YYYY-MM-DDTHH:MM:SSZ`，非法返回 `KMS_CERT_REG_ERR_INVALID`。
- 追加 revoked 记录不增加有效记录数（按 serial 去重计数不变），但计入文件大小；仍受 64MiB 文件硬上限约束。达到 64MiB 返回 `KMS_CERT_REG_ERR_FULL`。
- `kms_cert_registry_list_revoked` 仅返回公开元数据；`cert_der_b64` 置 NULL/0，调用方仍可安全调用 `kms_cert_record_free_array`。

### 2. `src/crl_publish.h`（新增，定死）

```c
#ifndef KMS_CRL_PUBLISH_H_
#define KMS_CRL_PUBLISH_H_

#include "cert_registry.h"
#include "pkcs11_adapter.h"

#include <stddef.h>
#include <stdint.h>

#define KMS_CRL_PUB_OK                   0
#define KMS_CRL_PUB_ERR_INVALID          (-1)
#define KMS_CRL_PUB_ERR_IO               (-2)
#define KMS_CRL_PUB_ERR_STATE            (-3)
#define KMS_CRL_PUB_ERR_SIGN             (-4)
#define KMS_CRL_PUB_ERR_TOO_LARGE        (-5)
#define KMS_CRL_PUB_ERR_NOT_FOUND        (-6)
#define KMS_CRL_PUB_ERR_CORRUPT          (-7)

#define KMS_CRL_PUB_MAX_DER (16u * 1024u * 1024u)
#define KMS_CRL_PUB_WARN_DER (12u * 1024u * 1024u)

typedef struct KmsCrlState {
    uint64_t crl_number;
    int has_pending;
    uint64_t pending_crl_number;
    char pending_crl_sha256[65]; /* hex64 or empty */
    int stale;                   /* 1=CRL 需重新发布 */
    char last_this_update[32];   /* UTC ISO8601 "YYYY-MM-DDTHH:MM:SSZ" or "" */
    char last_next_update[32];   /* UTC ISO8601 "YYYY-MM-DDTHH:MM:SSZ" or "" */
} KmsCrlState;

/* sidecar 路径：<cert_registry_path>.state.json */
int kms_crl_state_path(const char* cert_registry_path, char* out, size_t cap);

/* 加载 state；文件不存在则初始化 {crl_number:0,pending_crl_number:null,pending_crl_sha256:null,stale:false,last_this_update:"",last_next_update:""}。
 * 若 pending_crl_number 非空，执行 spec-6 恢复规则：
 *  - 读取已发布 CRL DER，解析 CRL Number；若 pending_crl_sha256 非空且 number/sha256 匹配
 *    -> finalized（crl_number=pending, pending 清空），*out_recovered=1, *out_recovery="recovered_published"
 *  - 否则 -> consumed_not_published（crl_number=max(crl_number,pending), pending 清空, stale=1）
 *    *out_recovered=1, *out_recovery="consumed_not_published"
 * 恢复过程不得复用已占用 number。 */
int kms_crl_state_load_recover(const char* cert_registry_path, const char* crl_output_path,
                               KmsCrlState* out, int* out_recovered, char* out_recovery, size_t recovery_cap,
                               char* err, size_t err_cap);

/* 将 registry 标记 stale=1 并持久化 state（tmp+fsync+rename 0600）。 */
int kms_crl_state_mark_stale(const char* cert_registry_path, char* err, size_t err_cap);

/* 读取 state（不执行恢复），供 ops/status 使用。 */
int kms_crl_state_read(const char* cert_registry_path, KmsCrlState* out, char* err, size_t err_cap);

/* 执行 CRL_PUBLISH 5 步事务（spec-6 F6-06 冻结）：
 * 1) target=max(crl_number,pending||0)+1，持久化 pending_crl_number=target,pending_crl_sha256=null
 * 2) 生成含 CRL Number=target 的 CRL DER，经 HSM C_Sign 签名，计算 SHA-256
 * 3) 持久化 pending_crl_sha256=<sha256>
 * 4) tmp+fsync+rename 发布到 crl_output_path（0644），不覆盖前：rename 成功前旧 CRL 有效
 * 5) finalized: crl_number=target,pending 清空, stale=0, last_this/next 更新并持久化
 * 失败语义：1-4 任一步失败返回 KMS_CRL_PUB_ERR_SIGN/IO/TOO_LARGE，不覆盖已有有效 CRL；
 * 步骤5失败返回 KMS_CRL_PUB_ERR_STATE，CRL 已发布但 state 未 finalized，不回滚。
 * CRL 输入：registry 当前状态为 revoked 的所有证书条目（按 serial 去重取最新记录）。
 * key_algorithm 必须为 KMS_KEY_ALG_RSA 或 KMS_KEY_ALG_ECDSA，且由调用方按第 10 节从 CA 密钥元数据解析后传入；非法值返回 KMS_CRL_PUB_ERR_INVALID，不调用 HSM。
 */
int kms_crl_publish(KmsCertRegistry* registry, const char* cert_registry_path, const char* crl_output_path,
                    int crl_validity_seconds, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                    int key_algorithm, const char* issuer_cn, uint64_t* out_crl_number, char* err, size_t err_cap);

/* 读取最新已发布 CRL DER；不存在返回 NOT_FOUND。 */
int kms_crl_read_published(const char* crl_output_path, unsigned char* out, size_t cap, size_t* out_len,
                           char* err, size_t err_cap);

#endif /* KMS_CRL_PUBLISH_H_ */
```

约束（定死）：
- state 文件写入采用 `tmp+fsync+rename`，权限 0600。state 文件名固定为 `<cert_registry_path>.state.json`（同目录追加 `.state.json` 后缀）。
- **state JSON 完整持久化 schema（定死）**：`{"crl_number":<uint64>,"pending_crl_number":<uint64|null>,"pending_crl_sha256":<hex64|null>,"stale":<bool>,"last_this_update":<string>,"last_next_update":<string>}`。字段语义/缺省：`crl_number` uint64，默认 0；`pending_crl_number` uint64 或 null，默认 null；`pending_crl_sha256` 64 位小写 hex 字符串或 null，默认 null；`stale` bool，默认 false；`last_this_update`/`last_next_update` UTC ISO8601 `"YYYY-MM-DDTHH:MM:SSZ"` 或空字符串 `""`，默认 `""`。该 schema 为 spec-6 §154 三字段的兼容超集（新增 `stale/last_this_update/last_next_update`），不新增 warning 字段。**兼容读策略**：缺失 `stale/last_this_update/last_next_update` 时按默认值读取（兼容旧 3 字段文件）；未知字段忽略；字段类型错误/JSON 非法返回 `KMS_CRL_PUB_ERR_CORRUPT`。
- CRL 发布文件写入采用 `<crl_output_path>.tmp` → `fsync` → `rename` 覆盖 `<crl_output_path>`，目标权限 0644。
- `crl_validity_seconds` 必须在 3600-2592000；越界返回 `KMS_CRL_PUB_ERR_INVALID`。
- `crl_warning` 单一机制（定死）：state 文件**不**新增 warning 字段；`kms_ops_registry_status` 在 `crl_output_exists==1` 且已发布 CRL 文件大小 >= `KMS_CRL_PUB_WARN_DER`（12MiB）时置 `crl_warning=1`，否则 `crl_warning=0`；无法 stat 时 `crl_warning=0` 并保留 `crl_output_readable/exists` 真实状态。CRL DER 生成后 > `KMS_CRL_PUB_MAX_DER`（16MiB）返回 `KMS_CRL_PUB_ERR_TOO_LARGE` 且不发布、不覆盖已有有效 CRL。
- `kms_crl_publish` 调用 `kms_crl_issue_v2`（第 2a 节兼容扩展）完成 HSM 签名；不直接调用 C_Sign。调用方必须传入有效 session、ca_private_key 与从 CA 密钥元数据解析的 `key_algorithm`。
- `kms_crl_state_load_recover` 在服务启动/registry open 路径调用（由 rest_server 或专用初始化钩子调用一次）；恢复时记录 `CRL_PUBLISH_RECOVERED` 审计（由调用方传入 audit 或返回 recovery 信息供调用方记录，定死：函数返回 recovery 信息，调用方负责审计发出）。

#### 2a. `src/crl_issuer.h/.c` 兼容扩展（定死，阻塞项 3 闭合）

现状 `KmsCrlParams.crl_number` 为 `long`、`KmsRevokedEntry.serial` 为 `long`，无法承载注册表 hex serial（1-64 hex）与 state `uint64_t` crl_number。S6.2 冻结兼容扩展：**保留旧 API 签名与行为不变**，新增 V2 API 供 `crl_publish` 使用。generator 不得自行选择替代方案。

```c
#include <stdint.h>

typedef struct KmsCrlParamsV2
{
    const char* issuer_cn;   /* 同 v1 */
    uint64_t crl_number;     /* CRL Number，0..UINT64_MAX */
    int validity_days;       /* 同 v1，须 > 0 */
    int key_algorithm;       /* KMS_KEY_ALG_RSA / KMS_KEY_ALG_ECDSA */
} KmsCrlParamsV2;

typedef struct KmsRevokedEntryV2
{
    const char* serial_hex;      /* 证书 serial，hex [0-9a-fA-F]，长度 1-64，不带 0x 前缀 */
    const char* revocation_time; /* 同 v1，OpenSSL 可解析的 ASN.1 时间字符串 */
    int reason_code;             /* 同 v1：-1 表示不写 CRLReason 扩展 */
} KmsRevokedEntryV2;

/* 与 kms_crl_issue 行为/错误码语义一致；支持 hex serial 与 uint64_t crl_number。 */
int kms_crl_issue_v2(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE ca_private_key,
                     const KmsCrlParamsV2* params, const KmsRevokedEntryV2* revoked,
                     size_t revoked_count, X509_CRL** out_crl);
```

约束（定死）：
- 旧 `kms_crl_issue` / `KmsCrlParams` / `KmsRevokedEntry` **保持签名、行为、错误码不变**；既有测试全部不改。实现可内部委托到 V2，但不得改变旧行为。
- V2 错误码复用 `KMS_CRL_OK/ERR_INVALID/ERR_ALLOC/ERR_EXT/ERR_PKCS11/ERR_BUF/ERR_SIGN`。
- V2 校验：`serial_hex` 为 NULL/空、长度不在 1-64、含非 hex 字符或 `0x` 前缀 → `KMS_CRL_ERR_INVALID`；`crl_number` 为任意 `uint64_t`（含 0）合法；`revocation_time` 非法 → `KMS_CRL_ERR_EXT`/`KMS_CRL_ERR_INVALID`（与 v1 对齐）；`reason_code==-1` 不写扩展，其他值行为与 v1 一致。
- V2 serial 转换：使用 OpenSSL `BN_hex2bn` + `BN_to_ASN1_INTEGER`（或等价 ASN1_INTEGER 构造）写入 `X509_REVOKED` serial；不得用 `long` 截断。CRL Number 使用 `ASN1_INTEGER_set_uint64`（OpenSSL 1.1.1+/3.x）或等价 BN 路径。
- `kms_crl_publish` 必须调用 `kms_crl_issue_v2`；不得调用旧 `kms_crl_issue` 处理注册表 hex serial。
- 测试：新增 `tests/unit/test_crl_issuer_v2.c`（或在现有 `test_crl_issuer.c` 追加用例，定死为**追加到现有 `tests/unit/test_crl_issuer.c`**），覆盖：64-hex serial round-trip、uint64_t crl_number（含 >LONG_MAX）、非法 hex/前缀/空 serial 拒绝、旧 API 回归不变。交付物中 `crl_issuer.h/.c` 允许最小兼容性修改。

### 3. `src/sign_request.h` 扩展（定死）

保留 S6.1 全部现有定义；追加：

```c
#define KMS_SIGN_REQ_ERR_ALREADY_REVOKED (-12) /* F6-05 已吊销 */
#define KMS_SIGN_REQ_ERR_NOT_ACTIVE      (-13) /* F6-05 非 active/revoked */
#define KMS_SIGN_REQ_ERR_CRL_PUBLISH     (-14) /* CRL 发布失败 */
#define KMS_SIGN_REQ_ERR_CRL_STATE       (-15) /* CRL state finalized 失败 */
#define KMS_SIGN_REQ_ERR_CRL_TOO_LARGE   (-16) /* CRL 超 16MiB */
```

`KmsSignRequest` 追加字段（尾部追加，保持既有字段源级兼容）：

```c
    /* S6.2 新增 */
    int revoke_reason;              /* CERT_REVOKE: 0-6 */
    int has_revoke_reason;          /* 0/1 */
```

`KmsSignResponse` 不新增字段。**定死**：CRL_GET 成功响应使用 `cert_der`/`cert_der_len` 承载 CRL DER 原始字节（调用方 `kms_sign_response_free` 释放），wire 响应为 `{"ok":1,"crl_der_b64":"..."}`，与现有 SIGN/ISSUE 二进制承载模式一致。CRL_GET 响应字段名固定为 `crl_der_b64`。

`kms_sign_request_handle` 签名**不变**（S6.1 已冻结为 6 参数含 registry）。CRL_PUBLISH 需要 session + ca_private_key + issuer_cn + crl_output_path + crl_validity_seconds + cert_registry_path + audit。为避免再次破坏签名，**定死扩展方式**：新增 `KmsSignDispatchCtx` 结构体，不改变旧签名；提供新函数并保留旧函数为薄包装。

```c
typedef struct KmsSignDispatchCtx {
    CK_SESSION_HANDLE session;
    KmsCertRegistry* registry;
    const char* cert_registry_path;  /* CRL state sidecar 定位 */
    const char* crl_output_path;     /* CRL 发布路径 */
    int crl_validity_seconds;
    const char* ca_key_id;           /* 用于查找 CA 私钥句柄，来自 KmsServerConfig.ca_key_id */
    int ca_key_algorithm;            /* KMS_KEY_ALG_RSA/KMS_KEY_ALG_ECDSA；op6 时由 ca_key_id 查 KmsKeyMeta.algorithm 得到 */
    const char* issuer_cn;           /* CRL issuer CN；NULL/空时 dispatch 视为 "KMS Sub CA" */
    KmsAuditLog* audit;              /* 可选，CRL_PUBLISH_RECOVERED/发布审计 */
} KmsSignDispatchCtx;

int kms_sign_request_handle_ctx(const KmsSignDispatchCtx* ctx, const KmsSignRequest* req,
                                KmsSignResponse* out, char* err, size_t err_cap);
/* 旧 kms_sign_request_handle 保留，内部构造最小 ctx（crl 字段 NULL/0，ca_key_algorithm=0），行为兼容。 */
```

约束：旧 6 参数 `kms_sign_request_handle` 必须保留且行为不回归；S6.2 新业务（op5/6/7）在 ctx 缺少必要字段时返回 `KMS_SIGN_REQ_ERR_INVALID`，不崩溃。op6 必填 ctx 字段：`registry!=NULL`、`cert_registry_path` 非空、`crl_output_path` 非空、`crl_validity_seconds` 在 3600-2592000、`ca_key_id` 非空、`ca_key_algorithm` 为 `KMS_KEY_ALG_RSA` 或 `KMS_KEY_ALG_ECDSA`、`session!=CK_INVALID_HANDLE`；任一缺失/非法返回 `KMS_SIGN_REQ_ERR_INVALID`（wire `{"ok":0,"err":"invalid"}`），不调用 `C_Sign`，不写 CRL/state，审计按失败路径记录 `CRL_PUBLISH`（`result_code=KMS_SIGN_REQ_ERR_INVALID`，`crl_number=0`，`crl_stage=fail_step1`）。

### 4. Wire / 请求响应（定死）

| op | 名称 | S6.2 状态 | 请求必填/可选 | 成功响应 |
|---:|---|---|---|---|
| 5 | `KMS_SIGN_OP_CERT_REVOKE` | **S6.2 实现** | 必填 `op`,`serial`,`reason`；`serial` hex 1-64；`reason` int 0-6 | `{"ok":1,"op":5,"serial":"...","status":"revoked","revoked_at":"...","revoke_reason":N}` (json_body) |
| 6 | `KMS_SIGN_OP_CRL_PUBLISH` | **S6.2 实现** | 必填 `op`；无其他业务字段 | `{"ok":1,"op":6,"crl_number":N,"this_update":"...","next_update":"...","stale":false}` (json_body) |
| 7 | `KMS_SIGN_OP_CRL_GET` | **S6.2 实现** | 必填 `op` | `{"ok":1,"crl_der_b64":"..."}`，原始 DER 同时放入 `resp.cert_der/cert_der_len` |

CERT_REVOKE 请求白名单：`op, serial, reason`。未知字段拒绝。`reason` 缺失或不在 0-6 → `KMS_SIGN_REQ_ERR_INVALID`（wire `{"ok":0,"err":"invalid"}`）。`serial` 缺失/格式非法 → INVALID。

错误码映射（S6.2 新增，定死）：

| 场景 | sign_request 宏 | 数值 | wire err |
|---|---|---:|---|
| 已吊销 | `KMS_SIGN_REQ_ERR_ALREADY_REVOKED` | -12 | `cert_already_revoked` |
| 非 active/revoked（含 expired status） | `KMS_SIGN_REQ_ERR_NOT_ACTIVE` | -13 | `cert_not_active` |
| CRL 发布失败（步骤1-4） | `KMS_SIGN_REQ_ERR_CRL_PUBLISH` | -14 | `crl_publish_failed` |
| CRL state finalized 失败（步骤5） | `KMS_SIGN_REQ_ERR_CRL_STATE` | -15 | `crl_state_write` |
| CRL 超 16MiB | `KMS_SIGN_REQ_ERR_CRL_TOO_LARGE` | -16 | `crl_too_large` |

沿用 S6.1：NOT_FOUND(-8)->`not_found`，INVALID(-1)->`invalid`，DENIED(-4)->`denied`，REGISTRY_CORRUPT(-11)->`registry_corrupt`，REGISTRY_FULL(-10)->`registry_full`。

F6-05 语义映射（定死）：registry `NOT_FOUND`->wire `not_found`；`ALREADY_REVOKED`->`cert_already_revoked`；`NOT_ACTIVE`->`cert_not_active`；reason 非法/serial 非法->`invalid`；ACL 拒绝->`denied`。所有拒绝路径不写注册表状态变更记录，不调用 C_Sign。

### 5. 配置扩展（`server_config.h/.c`，定死）

S6.1 已有文件键与校验保持不变。S6.2 不新增配置文件键（spec-6 §169 冻结的 5 个键不变：`cert_registry_path,crl_output_path,crl_validity_seconds,cert_list_default_limit,cert_list_max_limit`）；`KmsServerSettings` 不新增结构体字段。`crl_output_path`/`crl_validity_seconds` 在 S6.2 实际使用，校验语义不变（`crl_output_path` 非空；`crl_validity_seconds` 3600-2592000，越界 `kms_server_config_validate` 返回 `KMS_CFG_ERR_FORMAT`，`err="crl_validity_seconds"`）。

**`KmsServerConfig` 尾部追加字段（定死，顺序/类型/默认值/NULL 语义）**：

| 顺序 | 字段 | 类型 | 默认值 | NULL/空语义 |
|---:|---|---|---|---|
| 1 | `crl_output_path` | `const char*` | `data/kms.crl.der`（来自 settings） | NULL 或空字符串：配置非法；`kms_server_config_validate` 已拒绝，`kms_server_config_to_rest` 不产生非法 config |
| 2 | `crl_validity_seconds` | `int` | `86400`（来自 settings） | 不适用；必须在 3600-2592000，否则 `KMS_CFG_ERR_FORMAT` |
| 3 | `ca_key_id` | `const char*` | `settings.key_label` | NULL 或空字符串：配置层 `key_label` 已被 `kms_server_config_validate` 拒绝（`KMS_CFG_ERR_FORMAT`，`err="key.label"`）；运行期若 dispatch ctx `ca_key_id` 仍为空，op6 返回 `KMS_SIGN_REQ_ERR_INVALID`（wire `{"ok":0,"err":"invalid"}`），不调用 C_Sign，不写 CRL/state |
| 4 | `crl_issuer_cn` | `const char*` | `NULL`（表示使用默认 `"KMS Sub CA"`） | NULL 或空字符串：dispatch 时按 `"KMS Sub CA"` 处理；不新增配置文件键 |

**`kms_server_config_to_rest` 映射（定死）**：在 S6.1 映射基础上追加 `out->crl_output_path = in->crl_output_path; out->crl_validity_seconds = in->crl_validity_seconds; out->ca_key_id = in->key_label; out->crl_issuer_cn = NULL;`。既有字段映射不变。

**`ca_key_id` 缺失/空运行期行为（定死）**：op6 CRL_PUBLISH 在 dispatch 前校验 `ctx.ca_key_id` 非 NULL 且非空；缺失/空时返回 `KMS_SIGN_REQ_ERR_INVALID`，wire `{"ok":0,"err":"invalid"}`，不查找密钥、不调用 C_Sign、不写 pending/state/CRL 文件；若 audit 非 NULL 写 `CRL_PUBLISH` 审计（`op=6,result_code=-1,crl_number=0,crl_stage=fail_step1`）。

### 6. ACL（定死）

- op 1-7 掩码不变，`1u << (op-1)` 不变。旧 mask=3 行为不变（回归）。
- op5 CERT_REVOKE、op6 CRL_PUBLISH、op7 CRL_GET 为非密钥作用域 op：`kms_acl_authorize` 已支持 key_id 为空时仅校验 CN+op（S6.1 实现），S6.2 保持。
- 新增 op 默认不授权。

### 7. 审计事件（定死）

事件名/事件码沿用 S6.1 白名单预留：

| event | event_code | S6.2 状态 | 发出时机 | 必填字段 |
|---|---:|---|---|---|
| `CERT_REVOKE` | 6107 | 主动发出 | op5 处理完成后（成功/拒绝/失败均记；拒绝包括 NOT_FOUND/ALREADY_REVOKED/INVALID/NOT_ACTIVE/DENIED） | `op=5,event=CERT_REVOKE,who=<requester_CN>,serial=<serial>,reason=<0-6>(crl_stage),result_code=<rc或0>`；`who` 为请求方 mTLS peer subject CN；`subject_cn` 为被吊销证书元数据（成功时填，拒绝/未找到时可空）；`fp` 成功时填；`key_id` 可空 |
| `CRL_PUBLISH` | 6108 | 主动发出 | 每次 CRL_PUBLISH 尝试结束后（成功、1-4失败、5失败均记） | `op=6,event=CRL_PUBLISH,result_code=<0或错误码>,crl_number=<target或已知>,crl_stage=<started|signed|staged|renamed|finalized|fail_step1|fail_step2|fail_step3|fail_step4|fail_step5>` |
| `CRL_PUBLISH_RECOVERED` | 6109 | 主动发出 | `kms_crl_state_load_recover` 检测到 pending 并完成恢复时 | `op=6,event=CRL_PUBLISH_RECOVERED,result_code=0,crl_number=<pending_crl_number>,crl_stage=recovered_published|consumed_not_published` |

#### 审计字段扩展（方案 A 延续，定死，阻塞项 5 闭合）

在 `KmsAuditEvent` 追加字段（S6.1 字段保持不变）：

```c
    /* S6.2 追加：CRL/吊销公开元数据 */
    unsigned long crl_number;    /* 0 表示不适用 */
    char crl_stage[32];          /* 空字符串表示不适用；仅允许 [A-Za-z0-9_=.-] 与空 */
    char who[257];               /* 请求方身份 CN（mTLS peer subject CN），清洗后；空字符串表示不适用 */
```

输出格式（定死）：在 S6.1 固定格式 `ts=<n> event=<s> op=<n> result=<n> session=<n> object=<n> key_id=<s> serial=<s> fp=<s> subject_cn=<s>` 之后追加 ` crl_number=<lu> crl_stage=<s> who=<s>`，三字段**始终输出**（不适用时 `crl_number=0 crl_stage= who=`），固定顺序。

`KMS_AUDIT_LINE_MAX` 从 1024 调整为 1536（容纳 S6.2 新增字段）。`kms_audit_event_is_whitelisted` 对 `crl_stage` 做清洁性校验（去控制字符/`=`/换行，超长拒绝）；`who` 复用与 `subject_cn`/`key_id` 同等级清洗（去 `=`、换行/回车、控制字符、非可打印字符，截断到 256，敏感模式扫描）；`crl_number` 为数值字段。既有事件不要求填充新字段，保持 `crl_number=0, crl_stage="", who=""`。

**CERT_REVOKE `who(CN)` 承载（定死）**：`who` 字段承载 spec-6 F6-05 要求的 `who(CN)`，值为请求方 mTLS peer subject CN（rest_server 已从 peer cert 提取的 CN）。`subject_cn` 字段保持 S6.1 语义：被吊销证书的 subject CN（成功时从 registry 记录填充；拒绝时若 registry 可查则填充，否则为空）。`serial` 为请求 serial（合法时）；`fp` 为被吊销证书指纹（成功时填）。`crl_stage` 写 `reason=<N>`（N=0-6）。该映射满足脱敏要求：`who`/`subject_cn`/`serial`/`fp` 均为公开证书元数据，不含私钥/PIN/签名原文/CSR 私钥。

**受影响测试断言清单（S6.2 必须同步）**：
- `tests/unit/test_audit_log.c`：更新 `KMS_AUDIT_LINE_MAX` 断言（1024→1536）、`line_has_only_whitelist_fields`/格式字段顺序断言（追加 `crl_number`/`crl_stage`/`who`）、白名单/清洗覆盖 `who`。
- `tests/unit/test_config_crl_ops.c`（如断言审计行格式）：同步字段顺序与 LINE_MAX。
- `tests/integration/test_cert_revoke.c`：断言 CERT_REVOKE 审计行含 `event=CERT_REVOKE`、`who=<peer CN>`、`serial=`、`crl_stage=reason=<N>`、`result=`；成功时含 `subject_cn`/`fp`。
- `tests/integration/test_crl_publish_ops.c`：断言 CRL_PUBLISH/CRL_PUBLISH_RECOVERED 审计行含 `crl_number`/`crl_stage`/`who=`（可空）。
- 其他断言审计行固定字段数、固定尾字段或 `KMS_AUDIT_LINE_MAX` 的测试：逐一同步为 S6.2 格式。

敏感字段扫描不回归：不记录私钥/PIN/签名原文/CSR 私钥/证书私钥材料。

### 8. 运维观测（`ops_endpoints.h/.c`，定死）

`KmsOpsRegistryStatus` 已在 S6.1 定义占位字段；S6.2 填充真实值：

- `registry_effective_count`：`kms_cert_registry_count_effective`。
- `registry_warning`：`kms_cert_registry_warning`。
- `crl_number`、`pending_crl_number`、`crl_publish_pending`：从 state sidecar 读取（`kms_crl_state_read`）。
- `crl_stale`：state.stale。
- `crl_warning`：`crl_output_exists==1` 且已发布 CRL 文件 `st_size >= KMS_CRL_PUB_WARN_DER`（12MiB）时为 1，否则 0；state 文件不含 warning 字段。
- `last_crl_this_update`、`last_crl_next_update`：state 中记录的 UTC ISO8601。
- `crl_output_exists`、`crl_output_readable`：stat/access 检查。

`kms_ops_registry_status` 签名不变。实现不得返回证书 DER/PIN/私钥/内部敏感路径内容（路径存在性/可读性布尔可返回，路径字符串不新增暴露）。

### 9. rest_server 扩展（定死）

- `KmsServerConfig` 尾部追加字段完整定稿见第 5 节（顺序：`crl_output_path, crl_validity_seconds, ca_key_id, crl_issuer_cn`）。
- `kms_rest_server_handle_conn` 保持签名不变。内部行为：
  - 每连接按现有流程。打开 registry 后、dispatch 前：若 op 为 6（CRL_PUBLISH），调用 `kms_crl_state_load_recover`；恢复产生的 `CRL_PUBLISH_RECOVERED` 审计由 rest_server 发出（使用 audit）。op5 CERT_REVOKE 业务成功后调用 `kms_crl_state_mark_stale`。op7 CRL_GET 不触发恢复写入，仅读取已发布文件。恢复幂等（无 pending 则无操作、无审计）。
  - dispatch 使用 `kms_sign_request_handle_ctx`。ctx 填充：`session, registry, cert_registry_path=cfg->cert_registry_path, crl_output_path=cfg->crl_output_path, crl_validity_seconds=cfg->crl_validity_seconds, ca_key_id=cfg->ca_key_id, ca_key_algorithm`（见第 10 节）, `issuer_cn=cfg->crl_issuer_cn`（NULL/空按 `"KMS Sub CA"`）, `audit`。
- 审计发出：op5 成功/失败写 `CERT_REVOKE`；op6 成功/失败写 `CRL_PUBLISH`（包含 crl_number/crl_stage）；恢复写 `CRL_PUBLISH_RECOVERED`。审计事件不含私钥/PIN/签名原文。

### 10. CRL_PUBLISH key/issuer 来源（定死）

- **`issuer_cn`**：取 `KmsSignDispatchCtx.issuer_cn`；当其为 NULL 或空字符串时使用默认 `"KMS Sub CA"`。不新增 server_config 文件键；`KmsServerConfig.crl_issuer_cn` 由 `kms_server_config_to_rest` 固定置为 `NULL`（默认），运行期可由程序化装配覆盖，但文件配置无对应键、未知键仍拒绝。
- **`ca_key_id`**：取 `KmsServerConfig.ca_key_id`，由 `kms_server_config_to_rest` 从 `settings.key_label` 映射。`key_label` 已被 `kms_server_config_validate` 作为必填键校验（空则 `KMS_CFG_ERR_FORMAT`）。运行期 op6 dispatch 若 `ctx.ca_key_id` 为 NULL 或空字符串，返回 `KMS_SIGN_REQ_ERR_INVALID`（wire `{"ok":0,"err":"invalid"}`），不查找密钥、不调用 C_Sign、不写 pending/state/CRL 文件；若 audit 非 NULL 写 `CRL_PUBLISH`（`op=6,result_code=-1,crl_number=0,crl_stage=fail_step1`）。
- **`ca_key_algorithm`（阻塞项 2 闭合）**：op6 不从请求体、server_config 文件键或硬编码常量单独推断。rest_server 在 op6 处理时，已获取 session 后调用 `kms_key_find_by_label(session, ctx.ca_key_id, &meta)`；若查找失败返回 `KMS_SIGN_REQ_ERR_PKCS11`（wire `{"ok":0,"err":"pkcs11"}`，不调用 C_Sign，不写 state）；若 `meta.algorithm` 不是 `KMS_KEY_ALG_RSA` 或 `KMS_KEY_ALG_ECDSA`，`kms_key_meta_free(&meta)` 后返回 `KMS_SIGN_REQ_ERR_INVALID`（wire `{"ok":0,"err":"invalid"}`，不调用 C_Sign，不写 state）；成功则取 `ctx.ca_key_algorithm=meta.algorithm`，使用 `meta.private_key` 作为 CRL 签名句柄传入发布流程，完成后 `kms_key_meta_free(&meta)`。该算法同时用于 `kms_crl_publish` → `kms_crl_issue_v2` 的签名算法选择，确保与 CA 密钥实际类型一致。op6 请求体无 `alg/key_algorithm` 业务字段（保持第 4 节白名单）。上述查找失败/算法非法失败路径均按 op6 失败写 `CRL_PUBLISH` 审计（`crl_number=0,crl_stage=fail_step1,result_code` 对应错误码），不调用 C_Sign，不写 state。

## 验收点（逐 F6 可测）

> 本机口径：OpenSSL 3.5.8、gcc/clang/clang-tidy/gcov/make、pthread；无厂商 PKCS#11 头文件/库、无 SoftHSM。自动化验收以 `KMS_TEST_STUB=1` 为本机口径。生产口径需 `PKCS11_INC`/`PKCS11_LIB`，本机不判 PASS/FAIL，列环境验证项。命令入口唯一：根目录 `Makefile`。不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。真实 HSM/真机行为差异不声称本机真机验收。

1. **F6-05 吊销登记与状态流转**：`CERT_REVOKE`（op=5）仅授权主体可吊销；仅 `status=active` 最新记录可吊销（含 `not_after` 已过期但 status 仍 active）；成功时 append revoked 记录，含 `revoked_at` UTC ISO8601、`revoke_reason`、`status=revoked`，其余证书元数据与原 active 记录一致。错误码固定：未知 serial → `KMS_SIGN_REQ_ERR_NOT_FOUND`（wire `not_found`）；已吊销 → `KMS_SIGN_REQ_ERR_ALREADY_REVOKED`（wire `cert_already_revoked`）；非法原因码/非法 serial → `KMS_SIGN_REQ_ERR_INVALID`（wire `invalid`）；非 active/revoked 状态 → `KMS_SIGN_REQ_ERR_NOT_ACTIVE`（wire `cert_not_active`）；越权 → `KMS_SIGN_REQ_ERR_DENIED`（wire `denied`）。拒绝路径不写注册表状态变更记录。原因码固定 RFC 5280 子集 0-6，超出返回 INVALID。并发同 serial 吊销：8 并发请求仅 1 成功，其余返回 `cert_already_revoked`（或对应错误码），无崩溃/无数据竞争。吊销不触碰私钥材料、不调用 C_Sign。审计记录 `CERT_REVOKE` 含 `who`（请求方 mTLS peer subject CN）、`serial`、`reason`（`crl_stage=reason=<N>`）、`result_code`；`subject_cn` 为被吊销证书元数据（成功时填，拒绝/未找到时可空），`fp` 成功时填；不记录敏感材料。— 验证方式：`文件 tests/unit/test_cert_registry_revoke.c`；`文件 tests/integration/test_cert_revoke.c`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`。

2. **F6-06 CRL 生成与发布**：CRL 由 `CRL_PUBLISH`（op=6）显式触发；`CERT_REVOKE` 只更新注册表并将 CRL state 标记 `stale=1`，不自动发布。CRL 输入为注册表当前状态为 `revoked` 的所有证书条目（按 serial 去重取最新记录）。CRL 签名经 HSM `C_Sign`；`kms_crl_publish` 调用 `kms_crl_issue_v2`（第 2a 节，支持 hex serial 与 uint64_t crl_number，旧 `kms_crl_issue` 行为不变），`key_algorithm` 由 rest_server 按第 10 节从 `kms_key_find_by_label(ctx.ca_key_id)` 解析的 `KmsKeyMeta.algorithm` 传入（仅 RSA/ECDSA）。sidecar state 文件 `<cert_registry_path>.state.json` 持久化 schema 固定为 `{"crl_number":<uint64>,"pending_crl_number":<uint64|null>,"pending_crl_sha256":<hex64|null>,"stale":<bool>,"last_this_update":<string>,"last_next_update":<string>}`；初始 `crl_number=0,pending null,null,stale=false,last_this_update="",last_next_update=""`；缺失 `stale/last_this_update/last_next_update` 时按默认值兼容读取，未知字段忽略，非法 JSON/类型返回 `KMS_CRL_PUB_ERR_CORRUPT`；state 写入 `tmp+fsync+rename`，权限 0600。5 步事务定死：1) `target=max(crl_number,pending_crl_number||0)+1` 持久化 pending（target 已占用不得复用）；2) 生成 CRL Number=target 的 CRL DER 并 HSM 签名，计算 SHA-256；3) 持久化 `pending_crl_sha256`；4) `<crl_output_path>.tmp` → fsync → rename 覆盖 `<crl_output_path>`，权限 0644；5) finalized `crl_number=target,pending 清空,stale=0,last_this/next 更新`。步骤1-4失败返回 `KMS_SIGN_REQ_ERR_CRL_PUBLISH`（wire `crl_publish_failed`）或 `KMS_SIGN_REQ_ERR_CRL_TOO_LARGE`，不覆盖已有有效 CRL，记录 `CRL_PUBLISH` 审计（含 `crl_number=target`、`result`、错误阶段）；步骤5失败返回 `KMS_SIGN_REQ_ERR_CRL_STATE`（wire `crl_state_write`），CRL 已发布不回滚，审计 result=KMS_SIGN_REQ_ERR_CRL_STATE。恢复规则定死：启动加载时若 pending 非空，按 spec-6 比对已发布 CRL number+sha256；匹配则 finalized + `CRL_PUBLISH_RECOVERED` result=`recovered_published`；否则 consumed_not_published + `crl_number` 推进 + stale=1 + `CRL_PUBLISH_RECOVERED` result=`consumed_not_published`；不得复用已占用 number。重试始终分配新 number。`thisUpdate`=生成时刻 UTC；`nextUpdate=thisUpdate+crl_validity_seconds`；`crl_validity_seconds` 默认 86400 范围 3600-2592000。CRL >16MiB 返回 `crl_too_large` 且不发布；`crl_warning` 单一机制：ops 以已发布 CRL 文件大小 >=12MiB 计算，state 不含 warning 字段。`CRL_GET`（op=7）返回最新已发布 CRL DER（公开材料），不存在返回 `not_found`。— 验证方式：`文件 tests/unit/test_crl_publish.c`；`文件 tests/unit/test_crl_issuer.c`（V2 兼容用例）；`文件 tests/integration/test_crl_publish_ops.c`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`；`命令 make integration KMS_TEST_STUB=1 — 退出码 0`。

3. **F6-07 配置/ACL/审计/运维收口**：配置键 `cert_registry_path,crl_output_path,crl_validity_seconds,cert_list_default_limit,cert_list_max_limit` 行为符合 spec-6；未知键仍拒绝；非法值拒绝加载；无 PIN 字面量。ACL op 1-7 掩码兼容，`1u << (op-1)`，旧 mask=3 行为不变。审计白名单含 `CERT_REVOKE,CRL_PUBLISH,CRL_PUBLISH_RECOVERED` 且 S6.2 主动发出；CRL 发布/恢复事件含 `op,crl_number,result,crl_stage`；CERT_REVOKE 事件含 `who(CN),serial,reason(crl_stage=reason=<N>),result_code`；敏感字段扫描不回归。ops 只读暴露 `registry_effective_count,registry_warning,crl_number,pending_crl_number,crl_publish_pending,crl_stale,crl_warning,last_crl_this_update,last_crl_next_update,crl_output_exists,crl_output_readable`；不暴露私钥/PIN/证书 DER。— 验证方式：`文件 src/server_config.c`；`文件 src/cert_acl.c`；`文件 src/audit_log.c`；`文件 src/ops_endpoints.c`；`文件 config/kms-server.conf.example`；`文件 tests/unit/test_config_crl_ops.c`；`命令 make unit KMS_TEST_STUB=1 — 退出码 0`。

4. **F6-08 测试、验收与文档收口**：覆盖签发登记、重复 serial 拒绝、登记失败错误语义、查询/列表分页、CERT_QUERY 同时为空/同时提供拒绝、越权拒绝、吊销、重复吊销、并发同 serial 吊销、CRL 生成/验签/发布、CRL stale 状态、crl_number 不复用恢复语义、无证书请求拒绝、错误路径无泄漏、零化检查。`make test KMS_TEST_STUB=1` 退出码 0；`make acceptance KMS_TEST_STUB=1` 退出码 0 且包含 S6 验收项。C 代码静态分析（clang-tidy，命令定死见下）0 error；ASan/UBSan 构建运行 S6 相关测试 0 报告。文档明确 stub/SoftHSM/真实 HSM 边界，不声称真机已验收。— 验证方式：`命令 make test KMS_TEST_STUB=1 — 退出码 0`；`命令 make acceptance KMS_TEST_STUB=1 — 退出码 0`；`产物 target/acceptance/acceptance-report.md`；`产物 docs/harness/artifacts/evaluation-6.2.md`。

5. **既有门禁与回归不破坏**：`make check`、`make test KMS_TEST_STUB=1` 通过；现有 SIGN/ISSUE/QUERY/LIST/ACL/IP/TLS/审计/ops 行为不回归。— 验证方式：`命令 make check — 退出码 0`；`命令 make test KMS_TEST_STUB=1 — 退出码 0`。

6. **TDD 证据**：evaluation-6.2.md 记录先红后绿顺序（至少 F6-05 吊销状态机、F6-06 CRL 5步事务/恢复、F6-08 验收脚本 S6 条目三个红绿证据）。— 验证方式：`产物 docs/harness/artifacts/evaluation-6.2.md`。

## 交付物（定死路径）

- `src/cert_registry.h`、`src/cert_registry.c`（扩展：revoke、list_revoked、错误码、原因码常量）
- `src/crl_publish.h`、`src/crl_publish.c`（新增：CRL state sidecar、恢复、发布5步事务、CRL_GET 读取）
- `src/sign_request.h`、`src/sign_request.c`（扩展：op5/6/7 业务、请求字段/错误码、dispatch ctx、json 响应）
- `src/rest_server.h`、`src/rest_server.c`（扩展：KmsServerConfig CRL/CA 字段、dispatch ctx（含 ca_key_algorithm 解析）、审计发出、恢复钩子）
- `src/server_config.h`、`src/server_config.c`（收口：CRL 键实际使用映射；`kms_server_config_to_rest` 追加 crl/ca_key_id/crl_issuer_cn 映射；校验不变）
- `src/cert_acl.h`、`src/cert_acl.c`（兼容确认/必要最小调整；旧行为不变）
- `src/audit_log.h`、`src/audit_log.c`（扩展：crl_number/crl_stage/who 字段、格式、白名单校验；见第 7 节）
- `src/ops_endpoints.h`、`src/ops_endpoints.c`（扩展：CRL state/stale/warning/thisUpdate/nextUpdate 实际读取）
- `src/crl_issuer.h`、`src/crl_issuer.c`（S6.2 兼容扩展：新增 `KmsCrlParamsV2`/`KmsRevokedEntryV2`/`kms_crl_issue_v2` 支持 hex serial+uint64_t crl_number；旧 `kms_crl_issue` 签名/行为/错误码不变；见第 2a 节）
- `config/kms-server.conf.example`（收口说明，保持无 PIN）
- `tests/run.sh`（显式加入 `src/crl_publish.c` 到 C 测试编译列表）
- `tests/unit/test_cert_registry_revoke.c`（F6-05）
- `tests/unit/test_crl_publish.c`（F6-06 state/事务/恢复/阈值）
- `tests/unit/test_crl_issuer.c`（追加 V2 兼容用例：hex serial/uint64_t crl_number/旧 API 回归；见第 2a 节）
- `tests/unit/test_config_crl_ops.c`（F6-07 配置/ops/audit 扩展）
- `tests/integration/test_cert_revoke.c`（F6-05 端到端/并发/ACL/审计）
- `tests/integration/test_crl_publish_ops.c`（F6-06 发布/CRL_GET/stale/恢复/审计）
- `tests/regression/test_registry_crl_regression.c`（F6-07/F6-08 回归：旧 op/旧 ACL/旧配置不回归）
- `tests/acceptance/acceptance.sh`（扩展 S6 验收项，保持既有 7 项不回归）
- `docs/design/front-service.md`（更新 S6.2 吊销/CRL/运维边界）
- `docs/security/audit-checklist.md`（增补 S6.2 条目）
- `docs/ops/deployment.md`、`docs/ops/operations.md`（增补 CRL 发布/恢复/注册表运维）
- `docs/harness/artifacts/evaluation-6.2.md`（evaluator 填写）
- `docs/harness/artifacts/handoff-6.2.md`（generator 填写）

## 安全硬指标（必填）

- **私钥不出 HSM**：吊销/查询/列表/CRL_GET/ops/state 读写不调用 C_Sign，不读写私钥材料；CRL 签名仅经 `kms_crl_issue` → `openssl_p11_signer` → `C_Sign` 在 HSM 内完成；不得新增 C_WrapKey/C_ExportKey/私钥 CKA_VALUE 读取。验证：源码审查 + 验收项 1/2/4。
- **CKA 属性**：不适用为新增生成逻辑 + 理由 — S6.2 不生成密钥、不改密钥属性；沿用阶段 2 既有约束。验证：既有 key_manager/nonexportable 测试不回归。
- **mTLS / TLS 1.2+**：不改 TLS 实现；前置入口仍强制 mTLS + IP ACL + cert ACL。验证：验收项 5，既有 tls/mtls 测试通过。
- **证书访问控制**：op 1-7 掩码兼容；旧 ACL 不回归；未授权拒绝不触发 C_Sign/不写状态变更。验证：验收项 1/3/5。
- **CK_RV 全检查**：新增/修改 C 代码中所有 PKCS#11 调用检查 CK_RV；错误路径完整清理 SSL/X509/FILE/锁/缓冲/CRL/state 临时对象。验证：clang-tidy + 源码审查 + ASan/UBSan。
- **内存锁定与零化**：请求/响应/CRL DER 临时缓冲/审计临时缓冲不复制 PIN/私钥；敏感临时缓冲用后 `kms_mem_zeroize` 或等价 volatile zero；不在日志/响应落盘私钥材料。验证：源码审查 + ASan/UBSan。
- **PIN 不硬编码**：新增代码/配置/测试/文档不得含 PIN/口令/私钥字面量。验证：源码/配置/文档审查。
- **审计脱敏**：新增/扩展事件白名单校验；不记录私钥/PIN/签名原文/CSR 私钥/证书私钥材料；CRL 事件仅记录 op/crl_number/result/crl_stage。验证：验收项 3 + 审计行 clean 检查。
- **C 代码静态分析 + ASan/UBSan + 覆盖率**：见量化阈值。

## 安全审计清单（S6.2 涉及密钥/网络/证书，必填）

| 检查项 | 适用 | 验证方式 | 证据 |
|---|---|---|---|
| 私钥不出 HSM | 是 | 验收项 1/2/4；源码审查无导出接口 | evaluation-6.2.md |
| CKA_SENSITIVE/EXTRACTABLE | 回归 | 既有 key_manager/nonexportable 测试 | evaluation-6.2.md |
| mTLS 无证书拒绝 | 回归 | 既有 mtls/tls 测试 + 验收项 5 | evaluation-6.2.md |
| TLS 1.2+ 不降级 | 回归 | 既有 tls_transport 测试 | evaluation-6.2.md |
| 证书访问控制/IP ACL 拒绝路径 | 是 | 验收项 1/3/5 | evaluation-6.2.md |
| CK_RV 全检查 | 是（新增/修改 C 代码） | clang-tidy error=0 + 源码审查 | evaluation-6.2.md |
| 内存锁定与零化 | 是 | ASan/UBSan 0 + 源码审查 | evaluation-6.2.md |
| PIN 不硬编码 | 是 | 源码/配置/文档审查 | evaluation-6.2.md |
| 审计脱敏 | 是 | 验收项 3；audit clean 检查 | evaluation-6.2.md |
| 错误路径无会话/对象/文件句柄泄漏 | 是 | ASan/UBSan + 故障注入测试 | evaluation-6.2.md |
| 注册表无私钥/PIN 落盘 | 是 | schema/写入白名单审查 + 验收项 1 | evaluation-6.2.md |
| 吊销拒绝路径不写状态变更 | 是 | 验收项 1；故障注入/并发断言 | evaluation-6.2.md |
| CRL number 不复用/恢复语义 | 是 | 验收项 2；state sidecar 故障注入 | evaluation-6.2.md |
| CRL 发布原子性（tmp+fsync+rename） | 是 | 验收项 2；文件权限/原子替换检查 | evaluation-6.2.md |

## 性能基线与量化阈值（必填）

> 本机 stub 口径，非真实 HSM/网络；真机基线需重测，列环境验证项。

| 指标 | 阈值 | 测量方式 |
|---|---:|---|
| stub 单次吊销 P95 | < 100ms | `tests/integration/test_cert_revoke.c` 性能用例，`make test KMS_TEST_STUB=1` 输出记录样本数与 P95 |
| 并发同 serial 吊销 8 请求 | 仅 1 成功，其余 `cert_already_revoked`；0 崩溃/0 ASan/UBSan | `tests/integration/test_cert_revoke.c` 固定参数断言 |
| 1,000 条 revoked 记录生成 CRL P95 | < 2s | `tests/unit/test_crl_publish.c` 或集成性能用例，stub 环境 |
| CRL 发布文件大小硬上限 | >16MiB 返回 `crl_too_large` 且不发布；>=12MiB 时 `crl_warning=true` | `tests/unit/test_crl_publish.c` 阈值用例 |
| stub loopback 单请求（不含 CRL 生成/大文件读取）P95 | < 20ms | F6-05/F6-07 相关性能断言或计时日志 |
| 8 客户端串行连接共 160 请求 | 0 崩溃、0 ASan/UBSan | 集成测试固定参数；`make integration KMS_TEST_STUB=1` |
| `make test KMS_TEST_STUB=1` | 退出码 0，总耗时 < 900s | `命令 make test KMS_TEST_STUB=1 — 退出码 0` |
| `make check` | 退出码 0 | `命令 make check — 退出码 0` |
| `make acceptance KMS_TEST_STUB=1` | 退出码 0，总耗时 < 300s | `命令 make acceptance KMS_TEST_STUB=1 — 退出码 0` |
| clang-tidy error | 0 | 见下方审计命令 |
| ASan/UBSan 报错 | 0 | 见下方审计命令 |
| S6.2 新增 C 模块行覆盖率 | 每文件 >= 80% | `src/crl_publish.c` 及 S6.2 新增 C 源文件；gcov 证据 |
| 安全关键分支覆盖率 | >= 90% | ACL/鉴权/状态流转/错误路径/CRL 签名校验/恢复/原子发布路径；gcov + evaluator 审查 |

### 审计命令（evaluator 可重放，非日常入口）

- **clang-tidy**：
  `clang-tidy src/cert_registry.c src/crl_publish.c src/crl_issuer.c src/sign_request.c src/rest_server.c src/cert_acl.c src/server_config.c src/audit_log.c src/ops_endpoints.c tests/unit/test_cert_registry_revoke.c tests/unit/test_crl_publish.c tests/unit/test_crl_issuer.c tests/unit/test_config_crl_ops.c tests/integration/test_cert_revoke.c tests/integration/test_crl_publish_ops.c tests/regression/test_registry_crl_regression.c -- -I tests/stub -DKMS_TEST_STUB -Isrc -Iexamples $(pkg-config --cflags libcrypto 2>/dev/null)`
- **ASan/UBSan**：对 S6.2 新增 6 个 C 测试及被修改的 `tests/unit/test_crl_issuer.c`（V2 兼容回归）逐个编译运行，源码列表 = `tests/run.sh` run_c_suite 固定列表（含 `src/crl_publish.c`）：
  `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples <TEST.c> src/pkcs11_adapter.c src/session_pool.c src/key_manager.c src/crypto_ops.c src/mem_guard.c src/key_rotation.c src/pin_provider.c src/csr_parser.c src/cert_policy.c src/openssl_p11_signer.c src/cert_issuer.c src/crl_issuer.c src/cert_chain.c src/sign_request.c src/tls_transport.c src/cert_acl.c src/ip_acl.c src/rest_server.c examples/mtls_client.c src/cluster.c src/ops_endpoints.c src/audit_log.c src/server_config.c src/cert_registry.c src/crl_publish.c tests/stub/pkcs11.c -lssl -lcrypto -lpthread -o target/asan_<name> && ./target/asan_<name>`
- **覆盖率**：`rm -f $(find . -name '*.gcda')` 后以 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub -Isrc -Iexamples` + 同源码列表编译运行 S6.2 相关 C 测试，再 `gcov -o <objdir> src/crl_publish.c src/crl_issuer.c src/cert_registry.c src/sign_request.c src/rest_server.c src/audit_log.c src/ops_endpoints.c` 汇总。`src/crl_publish.c` 行覆盖率 >= 80%，安全关键分支 >= 90%；`src/crl_issuer.c` 修改后整体行覆盖率不低于 S6.1 基线且新增 V2 分支覆盖 >= 90%。

## 依赖

- `docs/harness/artifacts/spec-6.md`（已冻结，ses_independent_0_2，2026-11-30）——唯一需求口径。
- S6.1 PASS（evaluator ses_independent_0_2，2026-11-30）及其产物：`src/cert_registry.*`、`src/sign_request.*`、`src/rest_server.*`、`src/cert_acl.*`、`src/server_config.*`、`src/audit_log.*`、`src/ops_endpoints.*`、`config/kms-server.conf.example`。
- 阶段 0-5 已完成基线：R4-01~R4-06、C3-03/C3-04/C3-05/C3-06/C3-08、S5.1/S5.2。
- 现有构建入口：`Makefile`、`tests/run.sh`、`tests/acceptance/acceptance.sh`、`tests/stub/pkcs11.*`、`tests/fixtures/tls/gen_tls_fixtures.sh`。
- AGENTS.md、docs/harness/process.md、角色定义、cc-coding-standards 技能。

## 风险与假设

| 风险/假设 | 影响 | 缓解 |
|---|---|---|
| CRL 5 步事务跨文件系统状态复杂 | number 复用/发布不一致 | 严格按 spec-6 步骤1-5；pending 占用即不复用；恢复规则写死；故障注入测试覆盖步骤1-5失败与恢复分支。 |
| 吊销并发竞争导致双写 | 状态不一致 | `cert_registry_revoke` 全程 flock(LOCK_EX)，读最新状态后 append；并发 8 请求断言仅1成功。 |
| CRL 增长超阈值 | 发布失败/IO 放大 | 16MiB 硬上限拒绝发布；12MiB warning；revoked 规模受 registry 有效记录 10,000 上限约束。 |
| audit_log 格式再次扩展破坏既有断言 | 回归失败 | 追加字段固定尾部、始终输出；S6.1 既有事件填默认值；同步更新受影响测试断言。 |
| sign_request handle 签名兼容 | 旧调用点编译失败 | 保留旧 6 参数函数薄包装；新增 ctx 函数供 S6.2；回归测试覆盖旧调用。 |
| rest_server 每连接恢复开销 | 延迟增加 | 恢复幂等且仅在 pending 非空时做文件读比对；P95 仍受 <20ms/请求预算约束（不含 CRL 生成）。 |
| 真实 HSM CRL 签名/并发/厂商方言差异 | 生产行为偏差 | 本机 stub PASS 不代表真机；真机列环境验证项。 |

## 环境验证项（不在本机判 PASS/FAIL）

- 厂商 PKCS#11 库下 CRL 签名真实 `C_Sign`、CK_RV、会话池行为。
- 真实 CA/证书链/吊销状态复核，CRL 分发点与外部发布系统集成。
- 注册表/state/CRL 文件在生产文件系统权限、备份、损坏恢复、并发进程写入表现。
- 性能基线重测：吊销+CRL、查询 P95/P99。
- 审计日志持久化、脱敏、保留策略与 SIEM 对接。

## 门禁命令

- `make check`
- `make test KMS_TEST_STUB=1`
- `make acceptance KMS_TEST_STUB=1`
- 审计命令（evaluator 重放，非日常入口）：clang-tidy / ASan/UBSan / gcov，见“审计命令（evaluator 可重放，非日常入口）”。

## 证据产物

- `docs/harness/artifacts/evaluation-6.2.md`（evaluator 填写，含 TDD 红绿记录、逐条验收、命令退出码、失败证据）
- `docs/harness/artifacts/handoff-6.2.md`（generator 填写，当前进度/已完成/待办/已知风险/环境验证项）
- `target/acceptance/acceptance-report.md`（验收脚本输出，含 S6 条目）

## 约定

- **generator**：先写失败测试（红）→ 最小实现（绿）→ 重构；TDD。写 C 代码前加载 `cc-coding-standards`。命令仅通过根目录 `Makefile`；不直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。不写 `evaluation*.md`、不自批 done、不改 `registry.md`/`tasks.md`/`progress.md`/`sessions.log`。不新增私钥导出路径；不把 PIN/私钥/签名原文/CSR 私钥写入注册表、日志、响应。真实 HSM/SoftHSM 真机差异列环境验证项，不声称本机真机验收。
- **evaluator**：独立 subagent / 新会话；不接收 generator 自评；只基于契约 + 产物 + 测试输出验收；逐条检查验收项 1-6、安全硬指标、审计清单、量化阈值；核对 TDD 红绿证据；FAIL 带证据回到 generator，≤3 轮后升级人工。
- **Makefile 入口不变原则**：现有目标行为兼容；不引入第二套构建/测试入口；`SRC:=wildcard src/*.c` 保持兼容。
- **阶段门禁**：S6.2 evaluator PASS 后，阶段 6 仍需人工确认；人工确认前不得将阶段 6 标记完成。S6.2 PASS 不等于阶段完成。

## 状态

- 契约：已冻结
- 冻结人：planner（ses_planner_6_1）
- 冻结时间：2026-11-30
- evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
- 阶段门禁：S6.2 PASS 后阶段 6 仍需人工确认
