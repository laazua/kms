# KMS 使用指南（中文）

> 适用代码：仓库当前 HEAD（阶段 6 已完成）。本机已验证口径：`KMS_TEST_STUB=1` 全量测试，以及 SoftHSM 上的端到端 `SIGN`（含 `openssl dgst -verify` 验签）。真实厂商 HSM、生产网络、systemd/容器守护仍属于**环境验证项**，本机未验收。

本文按五部分组织：编译依赖、部署运行时配置、使用示例、不使用前置接口服务、网络与安全边界。所有示例中的 `<...>` 都是占位符，禁止把真实 PIN、口令、私钥写进代码、配置或命令历史。

---

## 0. 先读这一节

### 0.1 这个项目由什么组成

| 组件 | 路径 | 作用 |
|---|---|---|
| 核心库 | `src/*.c`、`src/*.h` | PKCS#11 适配、会话池、密钥生命周期、签名/签发/CRL、证书注册表、ACL、审计、运维接口 |
| 服务端示例 | `examples/kms_server_main.c` → `target/kms_server` | 最小前置接口服务：mTLS + IP ACL + 证书 ACL + JSON 帧协议 + 会话池 |
| 客户端示例 | `examples/mtls_client.c` → `target/mtls_client_demo` | 单次 mTLS 请求；同文件还提供故障转移/重试/配置加载的 C API |
| 测试与夹具 | `tests/`、`tests/fixtures/tls/` | stub 测试、mTLS 测试证书、集成/回归/验收 |
| 构建入口 | 根目录 `Makefile` | 唯一构建/测试入口 |

### 0.2 两种使用方式

1. **前置接口服务统一调度（默认）**：客户端通过 mTLS 连接 `kms_server`，发送长度前缀 JSON 请求；服务端完成认证、授权、密钥检索、HSM 签名/签发、注册表与 CRL 操作。
2. **嵌入式库（不使用前置服务）**：你自己的 C 程序直接链接 `src/*.c`，调用会话池、密钥管理、签名、签发、CRL 等 API。没有网络、mTLS、ACL；这些边界要由你的程序自己承担。详见第 4 节。

### 0.3 一个必须知道的协议事实

`kms_server` 的 wire 协议**不是 HTTP/1.1**，而是：

```
[4 字节大端长度 N][N 字节 UTF-8 JSON]
```

外层是 TLS 1.2+ 双向认证。因此：

- 不能直接用 `curl` 调 `https://host:8443/...`；
- 必须使用 `target/mtls_client_demo`，或按上面的帧格式自己实现客户端；
- 服务端响应同样是 4 字节大端长度 + JSON。

### 0.4 能力与限制（按当前代码）

| 能力 | 状态 | 说明 |
|---|---|---|
| `SIGN`（op=1） | 已实现 | RSA/ECDSA，摘要 SHA-1/256/384/512，默认 SHA-256 |
| `ISSUE`（op=2） | 已实现 | 输入 CSR（DER/PEM 的 base64），输出证书 DER 的 base64，并写证书注册表 |
| `CERT_QUERY`（op=3） | 已实现 | 按 `serial` 或 `fingerprint_sha256` 查询 |
| `CERT_LIST`（op=4） | 已实现 | `limit`/`offset` 分页 |
| `CERT_REVOKE`（op=5） | 已实现 | 仅 active 证书可吊销，原因码 0-6 |
| `CRL_PUBLISH`（op=6） | 已实现 | 5 步事务，CRL 由 HSM 签名，原子发布 |
| `CRL_GET`（op=7） | 已实现 | 返回已发布 CRL DER 的 base64 |
| mTLS / TLS 1.2+ | 已实现 | 服务端强制客户端证书；客户端校验服务端证书与主机名 |
| 证书 ACL / IP ACL | 已实现 | CN + op 位掩码 + key_id；IPv4/CIDR |
| 审计日志 | 库已实现，示例服务端**未接线** | `rest_server` 支持 `audit_log_path`，但 `kms_server_main`/配置未设置该字段 |
| `cert.policy.file` 策略校验 | 库已实现，示例 `ISSUE` **未使用** | 配置要求该键非空，但服务端 `ISSUE` 只构造了含 `crl.uri` 的策略 |
| CSR 自签名校验 | 解析时计算 `signature_valid`，`ISSUE` **未拒绝无效签名** | 生产签发前应在嵌入式流程中显式校验 |
| HTTP/REST | 不支持 | 见 0.3，是自定义帧协议 |
| OCSP / KMIP / PKCS#11 网络代理 | 不支持 | 设计上明确不实现 |
| 多线程/多进程服务 | 示例不支持 | `kms_server_main` 单线程顺序处理连接；会话池本身支持多线程 |
| 客户端 demo 读取配置文件 | 不支持 | `mtls_client_demo` 只接受命令行参数；`kms_mtls_client_config_load` 是库 API |
| `pkcs11.lib` 配置键 | 仅校验，不用于加载 | 实际 PKCS#11 库在**构建期**由 `PKCS11_LIB` 链接 |
| `network_zone` 配置键 | 仅校验/记录 | 不参与运行时网络策略 |

---

## 1. 编译依赖

### 1.1 依赖清单

| 依赖 | 用途 | stub 口径 | 生产/SoftHSM 口径 |
|---|---|---|---|
| C11 编译器（`gcc` 或 `clang`） | 编译 | 必需 | 必需 |
| `make` | 构建入口 | 必需 | 必需 |
| `pthread` | 并发/线程局部存储 | 必需（系统库） | 必需 |
| OpenSSL 开发包（`libssl`、`libcrypto` 及头文件） | TLS、X.509、摘要、base64、验签 | 必需 | 必需 |
| PKCS#11 头文件（`pkcs11.h`） | 编译期 PKCS#11 API | 不需要（`tests/stub/` 提供） | 必需，`PKCS11_INC` 指向头文件目录 |
| PKCS#11 动态库 | 链接/运行 | 不需要 | 必需，`PKCS11_LIB` 指向厂商库或 SoftHSM 库 |
| `pkg-config` | 检查 OpenSSL | 建议 | 建议 |
| SoftHSM2（开发测试） | 本机真实 PKCS#11 链路 | 不需要 | 可选 |
| `opensc`（提供 `pkcs11-tool`） | 开发期生成/查看 token 对象 | 不需要 | 可选 |
| `openssl` CLI | 生成测试证书、验签、查看 CRL | 测试需要 | 运维需要 |

### 1.2 两种构建口径

| 口径 | 命令特征 | 用途 | 边界 |
|---|---|---|---|
| stub | `KMS_TEST_STUB=1` | 本机单元/集成/回归/验收；不连接真实 HSM | 只证明接口契约与错误路径，**不代表真机验收** |
| 生产/SoftHSM | `PKCS11_INC=... PKCS11_LIB=...` | 链接真实 PKCS#11 库 | SoftHSM 也不等于硬件 HSM 的隔离与性能 |

### 1.3 安装示例

Rocky/Fedora：

```sh
sudo dnf install -y gcc make pkg-config openssl-devel softhsm p11-kit-devel opensc
```

Debian/Ubuntu：

```sh
sudo apt-get update
sudo apt-get install -y gcc make pkg-config libssl-dev softhsm2 libsofthsm2-dev opensc
```

> `softhsm` 包有时只带库、不带 `pkcs11.h`。用 `dnf provides '*/pkcs11.h'` 或 `apt-file search pkcs11.h` 定位头文件包；常见提供者：`p11-kit-devel`、`nss-util-devel`、`opencryptoki-devel`。

### 1.4 构建命令

```sh
# stub：测试/验收
make clean
make build KMS_TEST_STUB=1
make test KMS_TEST_STUB=1
make acceptance KMS_TEST_STUB=1

# 生产/SoftHSM：服务端 + 客户端示例
make clean
make server client \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

产物：

- `target/kms_server`
- `target/mtls_client_demo`
- `target/*.o`
- 测试二进制在 `target/bin/`
- 验收报告在 `target/acceptance/acceptance-report.md`

> `make clean` 会删除整个 `target/`，包括 `target/tls/` 测试证书。重新跑测试或手工启动前需要重新生成夹具。

### 1.5 头文件/库定位

```sh
# 找 pkcs11.h
rpm -ql p11-kit-devel | grep pkcs11.h        # Rocky/Fedora
dpkg -L libsofthsm2-dev | grep pkcs11.h      # Debian/Ubuntu

# 找 PKCS#11 库
ls -l /usr/lib64/pkcs11/libsofthsm2.so
ls -l /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
```

`PKCS11_LIB` 可以是一个库路径，也可以是链接参数（如 `'-L/opt/vendor/lib -lvendorpkcs11'`）。

### 1.6 常见构建问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `pkcs11.h: No such file or directory` | 生产口径未设置 `PKCS11_INC` | 安装头文件包并设置 `PKCS11_INC`，或改用 `KMS_TEST_STUB=1` |
| `CKA_DISABLED` 未声明 | 旧版 PKCS#11 v2.x 头文件 | 仓库 `src/pkcs11_adapter.h` 已有兜底；确认包含的是仓库头 |
| 链接找不到 PKCS#11 符号 | `PKCS11_LIB` 未设置或路径不对 | 指向厂商库/SoftHSM 库；运行时可能需要 `LD_LIBRARY_PATH` |
| `make test` 跳过 C 测试 | 未设置 `KMS_TEST_STUB=1` | 本机无厂商库时用 `make test KMS_TEST_STUB=1` |

---

## 2. 部署运行时配置

### 2.1 目录与文件权限建议

```text
/etc/kms/
  kms-server.conf          0600 root:kms
  cert-policy.conf         0644 root:kms
  acl.conf                 0640 root:kms
  ip_acl.conf              0640 root:kms
  tls/
    ca.crt                 0644
    server.crt             0644
    server.key             0600 kms:kms
  pin                      0600 root:kms   # 仅 pin.source=file 时使用

/var/lib/kms/
  cert-registry.jsonl      0600 kms:kms
  cert-registry.jsonl.state.json  0600 kms:kms
  kms.crl.der              0644
  audit.log                0600 kms:kms
```

- 服务运行用户只应能读配置、TLS 私钥、PIN 文件、注册表；不应有 HSM 管理权限。
- 私钥文件、PIN 文件、注册表、state sidecar 不得放进版本库。
- `data/`、`config/kms-server.conf` 已在 `.gitignore` 中按本地运行产物处理。

### 2.2 服务端配置键（全量）

配置文件格式：`key=value`，`#` 开头为注释，支持行尾注释；未知键会被拒绝；含 PIN/口令字面量的键名（如 `pin=`、`password=`、`secret=`）会被拒绝。

| 键 | 必填 | 默认 | 含义与运行时行为 |
|---|---|---|---|
| `pkcs11.lib` | 是 | 无 | 记录 HSM 库路径；**仅校验非空，不用于 dlopen**。实际库由构建期 `PKCS11_LIB` 决定 |
| `pkcs11.token_label` | 是 | 无 | 按 token label 解析 slot；服务端启动时调用 `kms_pkcs11_resolve_slot_by_token_label` |
| `key.label` | 是 | 无 | HSM 内私钥标签；`SIGN`、`ISSUE`、`CRL_PUBLISH` 都用它（也作为 `ca_key_id`） |
| `cert.policy.file` | 是 | 无 | 证书策略文件路径；**当前示例 `ISSUE` 不加载/不执行该文件**，仅在嵌入式流程中可显式调用 `kms_policy_load`/`kms_policy_validate` |
| `tls.ca` | 是 | 无 | 校验客户端证书的 CA 证书（可含链） |
| `tls.crt` | 是 | 无 | 服务端证书；客户端会校验主机名/SAN |
| `tls.key` | 是 | 无 | 服务端私钥；权限 0600 |
| `tls.min_version` | 是 | 无 | 只接受 `1.2`；代码最低版本恒为 TLS 1.2，不可降级 |
| `listen_addr` | 是 | 无 | 监听 IPv4 地址；示例只支持 IPv4 |
| `port` | 是 | 无 | 1-65535 |
| `network_zone` | 是 | 无 | 网络区标识；**仅校验/记录，不参与运行时策略** |
| `acl.file` | 是 | 无 | 客户端证书 CN → op/key_id 授权表 |
| `ip_acl.file` | 是 | 无 | 源 IPv4/CIDR 白名单 |
| `pin.source` | 是 | 无 | `env` 或 `file`；`kms_server` 示例**只支持 `env`** |
| `pin.env` | `env` 时是 | 无 | PIN 环境变量名（不是 PIN 值） |
| `pin.file` | `file` 时是 | 无 | 受控 PIN 文件路径（不是 PIN 值） |
| `cert_registry_path` | 否 | `data/cert-registry.jsonl` | 证书注册表 JSONL；父目录必须存在 |
| `crl_output_path` | 否 | `data/kms.crl.der` | CRL DER 发布路径 |
| `crl_validity_seconds` | 否 | `86400` | 3600-2592000 |
| `cert_list_default_limit` | 否 | `50` | 1-100 |
| `cert_list_max_limit` | 否 | `100` | 配置存在时必须等于 100 |

示例（不要写入真实 PIN）：

```ini
pkcs11.lib=/usr/lib64/pkcs11/libsofthsm2.so
pkcs11.token_label=kms-token
key.label=signing-key
cert.policy.file=/etc/kms/cert-policy.conf

listen_addr=127.0.0.1
port=8443
network_zone=dmz-kms

tls.ca=/etc/kms/tls/ca.crt
tls.crt=/etc/kms/tls/server.crt
tls.key=/etc/kms/tls/server.key
tls.min_version=1.2

acl.file=/etc/kms/acl.conf
ip_acl.file=/etc/kms/ip_acl.conf

pin.source=env
pin.env=KMS_PIN

cert_registry_path=/var/lib/kms/cert-registry.jsonl
crl_output_path=/var/lib/kms/kms.crl.der
crl_validity_seconds=86400
cert_list_default_limit=50
cert_list_max_limit=100
```

### 2.3 PIN 注入

服务端示例启动时显式检查：

```c
if (pin_cfg.source != KMS_PIN_SOURCE_ENV || pin_cfg.env_name == NULL || pin_cfg.env_name[0] == '\0')
{
    fprintf(stderr, "本示例仅支持 pin.source=env；请设置 pin.source=env 和 pin.env\n");
    return 1;
}
```

所以当前 `target/kms_server` 的可用方式：

```sh
export KMS_PIN='<UserPIN>'   # 由受控通道/密钥管理系统注入，不写进脚本与仓库
./target/kms_server /etc/kms/kms-server.conf
```

库层面还支持 `pin.source=file` 和外部代理回调（`src/pin_provider.h`），但示例服务端没有接线。若你要用文件/代理，需要在嵌入式程序中调用 `kms_pin_acquire`，或修改示例入口。

### 2.4 mTLS 证书准备

服务端要求：

- `tls.ca`：用于验证客户端证书的 CA；客户端证书必须能链到它。
- `tls.crt` / `tls.key`：服务端证书与私钥；客户端会用 `SSL_set1_host` 校验主机名。
- 服务端 `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`：没有客户端证书，握手直接失败。
- 客户端 `SSL_VERIFY_PEER` + 主机名校验：服务端证书 SAN 必须包含客户端连接使用的主机名/IP。

本地测试夹具（仅测试）：

```sh
# 生成 target/tls/{ca,server,client,unauthorized}.{crt,key}
sh tests/fixtures/tls/gen_tls_fixtures.sh
```

夹具中：

- CA：`CN=KMS Test CA`
- 服务端：`CN=localhost`，SAN `DNS:localhost, IP:127.0.0.1`
- 授权客户端：`CN=client-ok`
- 未授权客户端：`CN=client-bad`

生产应使用受控 CA 签发，客户端证书 CN 与 `acl.file` 一致；不要把测试私钥用于任何真实环境。

### 2.5 访问控制文件

**证书 ACL**（`acl.file`）：

```text
# allow <subject_cn> <ops> <key_id,...>
# ops 是十进制位掩码：bit 1<<(op-1)
#   op1 SIGN=1, op2 ISSUE=2, op3 QUERY=4, op4 LIST=8,
#   op5 REVOKE=16, op6 CRL_PUBLISH=32, op7 CRL_GET=64
allow client-ok 3 signing-key
allow admin-ok 124 signing-key
```

规则：

- CN 必须与客户端证书 Subject CN 完全一致，且为可打印 ASCII。
- `SIGN`/`ISSUE` 必须同时匹配 `key_id`；`key_id` 必须是表里列出的标签。
- `QUERY`/`LIST`/`REVOKE`/`CRL_*` 省略 `key_id` 时只校验 CN + op；若请求带了 `key_id`，它必须命中该条目的 key 列表，建议直接省略。
- 未命中、字段异常、空表一律拒绝；最多 64 条。
- 拒绝路径不会调用 `C_Sign`。

**IP ACL**（`ip_acl.file`）：

```text
allow 127.0.0.1
allow 10.0.0.0/8
allow 192.168.0.0/16
```

只支持 IPv4 点分十进制或 CIDR；空表/非法源一律拒绝。服务端从 `accept()` 的对端地址取源 IP。

### 2.6 证书策略文件

格式（`config/cert-policy.example`）：

```ini
subject.allowed_cn=localhost
san.allowed_types=DNS,IP
san.allowed_dns_suffix=localhost
san.allowed_ip=127.0.0.1
ku.required=digitalSignature
ku.forbidden=keyEncipherment
bc.ca_allowed=false
bc.pathlen_max=0
```

库 API：

```c
KmsCertPolicy policy;
kms_policy_load("/etc/kms/cert-policy.conf", &policy, err, sizeof(err));
kms_policy_validate(&policy, &csr_view, err, sizeof(err));
```

**注意**：`kms_server` 的 `ISSUE` 路径当前没有加载 `cert.policy.file`，而是从请求 `template` 构造一个只含 `crl.uri` 的策略对象。因此：

- 走前置服务签发时，策略文件不会自动生效；
- 需要策略校验时，使用第 4 节的嵌入式流程，在签发前显式调用 `kms_policy_validate`；
- 或者自行在 `sign_request.c` 的 `ISSUE` 分支接线（属于代码改动，不在本文范围）。

### 2.7 证书注册表与 CRL

- `cert_registry_path`：JSONL，append-only；每条记录包含 serial、subject/issuer CN、有效期、SHA-256 指纹、证书 DER base64、状态、吊销时间/原因、key_id、签发时间。
- `cert_registry_path.state.json`：CRL 状态 sidecar，记录 `crl_number`、`pending_crl_number`、`pending_crl_sha256`、`stale`、上次 thisUpdate/nextUpdate；不要手工编辑。
- `crl_output_path`：CRL DER；发布采用 tmp + fsync + rename，权限 0644。
- 吊销只写注册表并标记 CRL stale；真正生成/发布 CRL 需要显式 `op=6`。
- CRL 超过 16 MiB 拒绝发布；12 MiB 起告警。

### 2.8 客户端配置

`config/mtls-client.conf.example` 是客户端库配置样例：

```ini
targets=127.0.0.1:8443,127.0.0.1:8444
tls.ca=/etc/kms/tls/ca.crt
tls.crt=/etc/kms/tls/client.crt
tls.key=/etc/kms/tls/client.key
timeout_ms=1000
max_retries=2
failover=1
```

字段含义：

| 键 | 含义 |
|---|---|
| `targets` | `host:port` 逗号列表，1-8 个，顺序即优先级 |
| `tls.ca` | 校验服务端证书的 CA |
| `tls.crt` / `tls.key` | 客户端 mTLS 证书与私钥 |
| `timeout_ms` | 单次连接 + 握手 + 读写超时，>0 |
| `max_retries` | 每个目标的重试次数，>=0 |
| `failover` | 1=失败后切换下一个目标；0=只重试当前目标 |

**注意**：`target/mtls_client_demo` 的 `main` 只解析命令行参数，不读取该配置文件；配置加载与故障转移需要通过 C API（见 3.10）。

### 2.9 启动顺序与校验

`kms_server` 启动顺序：

1. 加载配置，拒绝未知键/PIN 字面量键。
2. 校验必填键、端口、`tls.min_version=1.2`、注册表/CRL 路径、limit、PIN 来源。
3. 只支持 `pin.source=env`，读取 `pin.env` 名称。
4. `kms_pool_init(pin_env, 8, 5000)`：初始化 PKCS#11 库、读取 PIN。
5. 按 `pkcs11.token_label` 解析 slot。
6. 映射为 `KmsServerConfig`，注册 SIGINT/SIGTERM。
7. 创建 socket、bind、listen；进入 accept 循环。
8. 每个连接同步处理：TLS 握手 → IP ACL → 读帧 → JSON 解析 → 证书 ACL → 打开注册表 →（op6）CRL state 恢复 → dispatch → 审计 → 响应。

重要行为：

- 配置校验**不打开**被引用的文件；TLS/ACL/注册表路径错误可能到第一个连接才暴露。
- 示例服务端是单线程顺序处理，一个连接处理完才 accept 下一个；不要把它当作高并发生产网关。
- 启动时只检查 HSM 初始化和 token label；不预检密钥是否存在，`SIGN` 时才查 `key.label`。

### 2.10 运行时限制（务必知悉）

- `kms_server_main` 没有 systemd/容器/多进程/线程池；生产守护需自行补齐。
- 审计日志：`rest_server` 支持 `cfg->audit_log_path`，但 `kms_server_config_to_rest` 把它设为 `NULL`，配置里也没有对应键；示例不会写审计日志。
- `cert.policy.file` 不参与示例 `ISSUE`。
- `ISSUE` 不拒绝 CSR 自签名无效的请求；只解析字段。
- `pkcs11.lib` 不用于运行时加载库；换库必须重新构建/链接。
- 客户端 demo 不支持配置文件/故障转移 CLI；用库 API。
- 没有内置限流、WAF、OCSP、证书吊销在线查询；这些由网络层/周边系统承担。

---

## 3. 使用示例

### 3.1 构建服务端与客户端

```sh
make clean
make server client \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

### 3.2 准备 SoftHSM（开发环境）

```sh
mkdir -p ~/softhsm/tokens
cat > ~/softhsm2.conf <<'EOF'
directories.tokendir = /home/<user>/softhsm/tokens
objectstore.backend = file
log.level = ERROR
EOF
export SOFTHSM2_CONF=~/softhsm2.conf

softhsm2-util --init-token --free --label kms-token \
  --pin '<UserPIN>' --so-pin '<SOPIN>'
softhsm2-util --show-slots
```

生成签名密钥（开发测试用；生产应在 HSM 内按密钥管理流程生成）：

```sh
export KMS_PIN='<UserPIN>'
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" \
  --keypairgen --key-type rsa:2048 \
  --label signing-key --id 01
```

验证：

```sh
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --list-objects --type privkey
```

### 3.3 生成测试 mTLS 证书

```sh
sh tests/fixtures/tls/gen_tls_fixtures.sh
ls -l target/tls/
```

仅用于本地测试；生产用受控 CA 签发。

### 3.4 启动服务端

```sh
export SOFTHSM2_CONF=~/softhsm2.conf
export KMS_PIN='<UserPIN>'
./target/kms_server /etc/kms/kms-server.conf
```

看到：

```text
kms_server 监听 127.0.0.1:8443（Ctrl+C 停止）
```

停止：`Ctrl+C` 或 `SIGTERM`；示例会关闭监听、清理会话池。

### 3.5 客户端命令行

```sh
./target/mtls_client_demo <host> <port> <ca> <cert> <key> '<request-json>' [req_len]
```

示例：

```sh
./target/mtls_client_demo 127.0.0.1 8443 \
  target/tls/ca.crt target/tls/client.crt target/tls/client.key \
  '{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}'
```

成功响应：

```json
{"ok":1,"sig_b64":"..."}
```

`req_len` 可省略；如果请求 JSON 内含 NUL 或需要精确长度，显式传入第 8 个参数。

### 3.6 请求 JSON 字段

通用规则：

- 请求必须是 JSON 对象；未知字段拒绝；私钥类字段（`private_key`、`key`、`pin`、`password`、`p`、`q` 等）拒绝。
- 字符串字段按 UTF-8；`data_b64` 是标准 base64。
- `op` 必填。
- 请求最大 1 MiB（`data_b64` 解码后）；响应签名/证书 DER 最大 8 KiB。

| 字段 | 类型 | 适用 op | 含义 |
|---|---|---|---|
| `op` | int | 全部 | 1=SIGN, 2=ISSUE, 3=CERT_QUERY, 4=CERT_LIST, 5=CERT_REVOKE, 6=CRL_PUBLISH, 7=CRL_GET |
| `digest` | string | 1 | 摘要名：`SHA1`/`SHA256`/`SHA384`/`SHA512`（也接受 `SHA-256` 等写法）；默认 `SHA256` |
| `data_b64` | string | 1,2 | op1：待签数据（服务端做摘要）；op2：CSR（DER 或 PEM）的 base64 |
| `key_id` | string | 1,2 | HSM 私钥标签；op1 是签名密钥，op2 是 CA 密钥（默认都来自 `key.label`） |
| `alg` | string/int | 1,2 | `RSA`/`1` 或 `ECDSA`/`EC`/`2`；必须与实际密钥类型一致 |
| `template` | object/string/null | 2 | 签发参数；支持 `issuer_cn`、`crl_uri`、`serial`、`validity_days`、`pathlen` |
| `serial` | string | 3,5 | 证书序列号，hex，1-64 字符，不带 `0x` |
| `fingerprint_sha256` | string | 3 | 证书 SHA-256 指纹，hex，恰好 64 字符 |
| `limit` | int | 4 | 每页条数，默认 50，1-100 |
| `offset` | int | 4 | 偏移，默认 0，>=0 |
| `reason` | int | 5 | 吊销原因码 0-6 |

`template` 字段：

| 键 | 默认 | 含义 |
|---|---|---|
| `issuer_cn` | `KMS Sub CA` | 证书 Issuer CN |
| `crl_uri` | `http://127.0.0.1/crl.pem` | CRL Distribution Point URI |
| `serial` | `1` | 正整数序列号；建议显式给唯一值 |
| `validity_days` | `365` | 有效期天数，>0 |
| `pathlen` | `-1` | 子 CA pathLenConstraint；-1 表示不设置；终端证书通常不设置 |

> `ISSUE` 的 `key_id` 是 CA 私钥标签；`alg` 是 CA 密钥算法。`SIGN` 的 `key_id` 是签名密钥标签；`alg` 是签名密钥算法。

### 3.7 各 op 的请求/响应示例

#### op=1 SIGN

请求：

```json
{
  "op": 1,
  "digest": "SHA256",
  "data_b64": "aGVsbG8=",
  "key_id": "signing-key",
  "alg": "RSA"
}
```

响应：

```json
{"ok":1,"sig_b64":"VQEl74A+..."}
```

含义：服务端对 `hello` 做 SHA-256，按 PKCS#1 v1.5 DigestInfo 封装后用 HSM 私钥签名（RSA）；ECDSA 则对摘要做 `CKM_ECDSA`。

#### op=2 ISSUE

准备 CSR：

```sh
openssl req -new -newkey rsa:2048 -nodes \
  -keyout /tmp/leaf.key -out /tmp/leaf.csr \
  -subj "/CN=leaf.example.com"
B64=$(base64 -w0 /tmp/leaf.csr)
```

请求：

```json
{
  "op": 2,
  "data_b64": "<CSR 的 base64>",
  "key_id": "signing-key",
  "alg": "RSA",
  "template": {
    "issuer_cn": "KMS Sub CA",
    "serial": 1001,
    "validity_days": 365,
    "crl_uri": "http://crl.example.com/kms.crl"
  }
}
```

响应：

```json
{"ok":1,"cert_der_b64":"MIIC..."}
```

含义：用 HSM 中的 CA 私钥签发终端证书（CA:FALSE），并写入证书注册表；注册表写失败则不返回成功。

#### op=3 CERT_QUERY

按 serial：

```json
{"op":3,"serial":"03e9"}
```

或按指纹：

```json
{"op":3,"fingerprint_sha256":"<64 位 hex>"}
```

响应：

```json
{"ok":1,"op":3,"item":{"serial":"03e9","subject_cn":"leaf.example.com","issuer_cn":"KMS Sub CA","not_before":"...","not_after":"...","fingerprint_sha256":"...","cert_der_b64":"...","status":"active","revoked_at":"","revoke_reason":-1,"key_id":"signing-key","issued_at":"..."}}
```

`serial` 与 `fingerprint_sha256` 必须恰好提供一个。

#### op=4 CERT_LIST

```json
{"op":4,"limit":20,"offset":0}
```

响应：

```json
{"ok":1,"op":4,"total_count":1,"offset":0,"limit":20,"items":[{"serial":"03e9","subject_cn":"...","status":"active",...}]}
```

#### op=5 CERT_REVOKE

```json
{"op":5,"serial":"03e9","reason":1}
```

响应：

```json
{"ok":1,"op":5,"serial":"03e9","status":"revoked","revoked_at":"2026-12-02T08:00:00Z","revoke_reason":1}
```

原因码：0 unspecified、1 keyCompromise、2 cACompromise、3 affiliationChanged、4 superseded、5 cessationOfOperation、6 certificateHold。仅 active 可吊销；重复吊销返回 `cert_already_revoked`。成功后只标记 CRL stale，不自动发布。

#### op=6 CRL_PUBLISH

```json
{"op":6}
```

响应：

```json
{"ok":1,"op":6,"crl_number":7,"this_update":"...","next_update":"...","stale":false}
```

#### op=7 CRL_GET

```json
{"op":7}
```

响应：

```json
{"ok":1,"crl_der_b64":"MIIB..."}
```

### 3.8 响应与错误

成功统一含 `"ok":1`。失败：

```json
{"ok":0,"err":"denied"}
```

| `err` | 含义 |
|---|---|
| `invalid` | 参数/状态非法 |
| `parse` | JSON/帧/CSR 解析失败 |
| `range` | 超长/超范围 |
| `denied` | 证书 ACL/IP ACL/私钥类字段拒绝 |
| `sign` | 签名/签发/响应构造失败 |
| `pkcs11` | HSM 会话/密钥/签名失败；服务端 stderr 有 `pool_rc`/`krc`/`sign_rc` |
| `not_found` | 证书/CRL 不存在 |
| `registry_write` / `registry_full` / `registry_corrupt` | 注册表写入/容量/损坏 |
| `cert_already_revoked` / `cert_not_active` | 吊销状态不允许 |
| `crl_publish_failed` / `crl_state_write` / `crl_too_large` | CRL 发布失败/状态写入失败/超过 16 MiB |

排障要点：

- `err=pkcs11` 且 `krc=-4`：HSM 里没有 `key.label` 对应的私钥。
- `err=pkcs11` 且 `pool_rc=-1`：PIN 错误、token 不可登录、slot 不对。
- `err=denied`：先看证书 CN 是否在 `acl.file`，再看 ops 位掩码和 `key_id`，最后看源 IP 是否在 `ip_acl.file`。
- `err=registry_corrupt`：注册表打开或解析失败，包括路径不存在、父目录缺失、权限不足。
- `读取响应失败`：旧版本拒绝路径直接断连；当前版本已统一回错误帧。若仍出现，检查 TLS 证书/主机名/端口。

### 3.9 验签

```sh
# 取公钥（开发期）
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" \
  --read-object --type pubkey --label signing-key --id 01 \
  --output-file /tmp/signing-key.der

openssl pkey -pubin -inform DER -in /tmp/signing-key.der -out /tmp/signing-key.pem

# 保存响应中的 sig_b64 并解码
printf '%s' '<sig_b64>' | base64 -d > /tmp/sig.bin
printf 'hello' > /tmp/data.bin
openssl dgst -sha256 -verify /tmp/signing-key.pem -signature /tmp/sig.bin /tmp/data.bin
# 期望：Verified OK
```

### 3.10 客户端故障转移（C API）

`mtls_client_demo` 不读取配置；下面示例使用同文件的库 API：

```c
#include "mtls_client.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    KmsMtlsClientSettings cfg;
    char err[256];
    if (kms_mtls_client_config_load("/etc/kms/mtls-client.conf", &cfg, err, sizeof(err)) != 0)
    {
        fprintf(stderr, "config: %s\n", err);
        return 1;
    }

    const char* req = "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"signing-key\",\"alg\":\"RSA\"}";
    char resp[65536];
    size_t resp_len = 0u;
    size_t attempts = 0u;
    int rc = kms_mtls_client_call_failover(cfg.targets, cfg.target_count, cfg.tls_ca_file, cfg.tls_cert_file,
                                           cfg.tls_key_file, &cfg.policy, req, strlen(req), resp, sizeof(resp),
                                           &resp_len, &attempts, err, sizeof(err));
    if (rc != 0)
    {
        fprintf(stderr, "call failed after %zu attempts: %s\n", attempts, err);
        return 1;
    }
    fwrite(resp, 1u, resp_len, stdout);
    return 0;
}
```

编译时需要把 `examples/mtls_client.c` 一起链接（它不在 `target/*.o` 里；该文件用 `KMS_CLIENT_MAIN` 区分 demo 的 `main`）：

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc -Iexamples \
  client_failover.c examples/mtls_client.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o client_failover
```

> `KmsMtlsClientSettings` 的字段名以 `examples/mtls_client.h` 为准；不同版本可能有差异，编译前先看头文件。

### 3.11 运维接口

`src/ops_endpoints.h` 提供 C API：

- `kms_ops_health`：`ready`、`hsm_session_ok`、`hsm_pool_initialized`、`hsm_pool_exhausted`、`status`。
- `kms_ops_hsm_session_status`：会话池状态与 `last_pool_rc`。
- `kms_ops_key_list`：密钥元数据 + 公钥，不含私钥。
- `kms_ops_audit_log`：读取已脱敏审计内容。
- `kms_ops_registry_status`：注册表计数/告警、CRL number/pending/stale/时间/可读性。

这些接口**没有**通过 `kms_server` 的 wire 协议暴露；如需远程暴露，必须自己加 mTLS + ACL + IP 白名单，并遵守同样的脱敏要求。

---

## 4. 不使用前置接口服务（嵌入式用法）

### 4.1 适用场景

- 你的应用已经在受控进程内，不需要再经网络跳到 KMS 服务；
- 你需要自定义请求格式、批量签发、特殊策略、审计落点；
- 你要把签名/签发能力嵌进现有 CA/网关/CLI。

代价：mTLS、ACL、IP 白名单、限流、审计、进程守护都要你自己实现或省略。**不要在没有等价边界的情况下把嵌入式能力直接暴露到网络。**

### 4.2 链接方式

先构建对象文件：

```sh
make clean
make build PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

然后链接你的程序：

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc \
  my_tool.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o my_tool
```

stub 口径需要 `target/stub_pkcs11.o`，但 `make build` 不生成它。先执行 `make target/stub_pkcs11.o KMS_TEST_STUB=1`（或 `make client KMS_TEST_STUB=1` 顺带生成），再链接 `target/*.o`（通配符会包含该对象），并去掉 PKCS#11 库：

```sh
make target/stub_pkcs11.o KMS_TEST_STUB=1
cc -std=c11 -Wall -Wextra -pthread -DKMS_TEST_STUB \
  -I/usr/include/p11-kit-1/p11-kit -Isrc -Itests/stub \
  my_tool.c target/*.o \
  -lssl -lcrypto -o my_tool
```

### 4.3 直接签名（完整示例）

这个例子不经过 `kms_server`，直接使用会话池 + 密钥检索 + `kms_p11_signer_sign`：

```c
#include "key_manager.h"
#include "openssl_p11_signer.h"
#include "pkcs11_adapter.h"
#include "session_pool.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* 1. 初始化 PKCS#11 库并读取 PIN（PIN 只从环境变量来） */
    if (kms_pool_init("KMS_PIN", 1u, 5000L) != 0)
    {
        fprintf(stderr, "pool init failed\n");
        return 1;
    }

    /* 2. 按 token label 选 slot（必须在初始化之后） */
    if (kms_pkcs11_resolve_slot_by_token_label("kms-token") != 0)
    {
        fprintf(stderr, "token not found\n");
        kms_pool_finalize();
        return 1;
    }

    /* 3. 取当前线程会话（打开 + 登录） */
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    if (kms_pool_acquire(&session) != 0)
    {
        fprintf(stderr, "acquire failed\n");
        kms_pool_finalize();
        return 1;
    }

    /* 4. 按 label 取私钥句柄（只返回元数据，不导出私钥） */
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    if (kms_key_find_by_label(session, "signing-key", &meta) != KMS_KEY_OK)
    {
        fprintf(stderr, "key not found\n");
        kms_pool_release(session);
        kms_pool_cleanup_thread();
        kms_pool_finalize();
        return 1;
    }

    /* 5. 签名：RSA 走 SHA-256 + PKCS#1 v1.5 DigestInfo；ECDSA 走裸摘要 */
    const unsigned char msg[] = "hello";
    unsigned char sig[512];
    size_t sig_len = 0u;
    int rc = kms_p11_signer_sign(session, meta.private_handle, msg, sizeof(msg) - 1u,
                                 KMS_KEY_ALG_RSA, NID_sha256,
                                 sig, sizeof(sig), &sig_len);
    if (rc != KMS_SIGNER_OK)
    {
        fprintf(stderr, "sign failed rc=%d\n", rc);
    }
    else
    {
        unsigned char b64[1024];
        int n = EVP_EncodeBlock(b64, sig, (int)sig_len);
        printf("{\"sig_b64\":\"%.*s\"}\n", n, b64);
    }

    /* 6. 清理：元数据、会话、线程会话、库 */
    kms_key_meta_free(&meta);
    kms_pool_release(session);
    kms_pool_cleanup_thread();
    kms_pool_finalize();
    return rc == KMS_SIGNER_OK ? 0 : 1;
}
```

编译运行：

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc \
  direct_sign.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o direct_sign

export SOFTHSM2_CONF=~/softhsm2.conf
export KMS_PIN='<UserPIN>'
./direct_sign
```

要点：

- `kms_pool_init` 必须在 `kms_pkcs11_resolve_slot_by_token_label` 之前。
- 一个进程一个会话池；多线程时每个线程 `acquire`/`release`，线程退出前 `kms_pool_cleanup_thread`。
- `kms_crypto_sign` 是更底层的 `C_Sign` 封装：RSA 需要你传入符合 PKCS#1 v1.5 的 DigestInfo，ECDSA 需要传入摘要。一般优先用 `kms_p11_signer_sign`。
- 私钥只以 `CK_OBJECT_HANDLE` 出现；不要尝试读取 `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`。

### 4.4 证书签发

推荐复用高层 dispatch（不经过网络），它已经处理 CSR 解析、注册表写入、证书 DER 导出：

```c
#include "cert_registry.h"
#include "session_pool.h"
#include "sign_request.h"

/* 省略 pool/session 初始化，见 4.3 */

KmsCertRegistry* registry = NULL;
char err[512];
if (kms_cert_registry_open("/var/lib/kms/cert-registry.jsonl", &registry, NULL, err, sizeof(err)) != KMS_CERT_REG_OK)
{
    /* 处理错误 */
}

KmsSignRequest req;
memset(&req, 0, sizeof(req));
req.op = KMS_SIGN_OP_ISSUE;
req.data = csr_der_or_pem;          /* 公开材料：CSR */
req.data_len = csr_len;
snprintf(req.key_id, sizeof(req.key_id), "%s", "signing-key"); /* CA 私钥标签 */
req.key_algorithm = KMS_KEY_ALG_RSA;
req.template_json = "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":1001,\"validity_days\":365}";

KmsSignDispatchCtx ctx;
memset(&ctx, 0, sizeof(ctx));
ctx.session = session;
ctx.registry = registry;
ctx.cert_registry_path = "/var/lib/kms/cert-registry.jsonl";

KmsSignResponse resp;
memset(&resp, 0, sizeof(resp));
int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
if (rc == KMS_SIGN_REQ_OK)
{
    /* resp.cert_der / resp.cert_der_len 是证书 DER */
}

kms_sign_response_free(&resp);
kms_cert_registry_close(registry);
```

如果你需要**策略校验**，在 dispatch 之前显式做：

```c
KmsCsrView view;
KmsCertPolicy policy;
if (kms_csr_parse(csr_der_or_pem, csr_len, KMS_CSR_FORMAT_PEM, &view, err, sizeof(err)) != KMS_CSR_OK) { /* ... */ }
if (kms_policy_load("/etc/kms/cert-policy.conf", &policy, err, sizeof(err)) != KMS_POLICY_OK) { /* ... */ }
if (kms_policy_validate(&policy, &view, err, sizeof(err)) != KMS_POLICY_OK) { /* 拒绝签发 */ }
```

还要注意：当前 `kms_sign_request_handle_ctx` 的 `ISSUE` 路径不会拒绝 `view.signature_valid == 0` 的 CSR。生产签发前应自行校验 CSR 自签名（用 OpenSSL `X509_REQ_verify`），或使用 `kms_csr_parse` 的结果并显式拒绝。

如果你要完全自定义证书字段，使用底层 API：

```c
X509* cert = NULL;
KmsIssueParams params = {
    .csr = &view,
    .policy = &policy,
    .subject_pubkey = subject_pubkey, /* 从 CSR 取出的公钥，EVP_PKEY* */
    .issuer_cn = "KMS Sub CA",
    .serial = 1001,
    .validity_days = 365,
    .pathlen = -1,
    .key_algorithm = KMS_KEY_ALG_RSA,
};
kms_cert_issue_terminal(session, ca_private_handle, &params, &cert);
kms_cert_export_der(cert, der, sizeof(der), &der_len);
X509_free(cert);
```

### 4.5 CRL 发布

复用高层 dispatch：

```c
KmsSignRequest req;
memset(&req, 0, sizeof(req));
req.op = KMS_SIGN_OP_CRL_PUBLISH;

KmsSignDispatchCtx ctx;
memset(&ctx, 0, sizeof(ctx));
ctx.session = session;
ctx.registry = registry;
ctx.cert_registry_path = "/var/lib/kms/cert-registry.jsonl";
ctx.crl_output_path = "/var/lib/kms/kms.crl.der";
ctx.crl_validity_seconds = 86400;
ctx.ca_key_id = "signing-key";
ctx.issuer_cn = "KMS Sub CA";

KmsSignResponse resp;
memset(&resp, 0, sizeof(resp));
int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
/* resp.json_body 是 {"ok":1,"op":6,...} */
kms_sign_response_free(&resp);
```

或者直接调用 `kms_crl_publish`：

```c
uint64_t crl_number = 0u;
kms_crl_publish(registry, "/var/lib/kms/cert-registry.jsonl",
                "/var/lib/kms/kms.crl.der", 86400,
                session, ca_private_handle, KMS_KEY_ALG_RSA,
                "KMS Sub CA", &crl_number, err, sizeof(err));
```

发布语义：pending → 签名 → SHA-256 → tmp+fsync+rename → finalized；失败不覆盖已有有效 CRL；步骤 5 失败时 CRL 已发布但 state 未 finalized，需要按恢复规则处理。

### 4.6 直接用 dispatch（最小“无网络服务”）

如果你只想去掉 TLS/ACL/IP 白名单，但保留与 `kms_server` 相同的请求语义，可以：

1. 自己解析 JSON（或直接构造 `KmsSignRequest`）；
2. 调用 `kms_sign_request_handle_ctx`；
3. 自己序列化 `resp.sig` / `resp.cert_der` / `resp.json_body`。

这样你复用了 SIGN/ISSUE/QUERY/LIST/REVOKE/CRL 的全部业务逻辑，但**没有**认证、授权、审计、限流。调用方必须是你进程内可信代码。

### 4.7 你需要自己承担的安全职责

| 职责 | 前置服务 | 嵌入式 |
|---|---|---|
| 传输加密/对端认证 | mTLS | 你的进程边界；跨网络必须自己加 TLS/mTLS |
| 调用方身份 | 客户端证书 CN | 你的应用身份/权限模型 |
| 操作/密钥授权 | `acl.file` | 自己实现，至少做到 op + key_id 最小权限 |
| 源 IP 限制 | `ip_acl.file` | 自己实现或依赖网络策略 |
| 审计 | `rest_server`（示例未接线） | 自己调用 `kms_audit_log_open/write` |
| 限流/防重放 | 无内置 | 自己实现 |
| 进程守护/并发 | 示例单线程 | 自己实现线程池/进程模型 |
| PIN 注入 | 环境变量（示例） | 环境变量/受控文件/代理，绝不硬编码 |

### 4.8 开发期工具

```sh
# 列出 token 对象
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --list-objects

# 生成 RSA 密钥对（仅开发测试）
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --keypairgen --key-type rsa:2048 \
  --label signing-key --id 01

# 读取公钥并验签
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --read-object --type pubkey \
  --label signing-key --id 01 --output-file /tmp/pub.der
openssl pkey -pubin -inform DER -in /tmp/pub.der -out /tmp/pub.pem
```

生产密钥应在 HSM 内按密钥管理流程生成，设置 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`；不要用 `pkcs11-tool` 导入生产私钥。

---

## 5. 网络部署与安全边界

### 5.1 网络分区

```text
┌────────────────────┐        mTLS/TLS1.2+        ┌──────────────────────────┐
│ 客户端 / 业务系统   │ ─────────────────────────> │ KMS 前置服务区（DMZ）     │
│ 持客户端证书        │  4B length + JSON          │ kms_server:8443          │
└────────────────────┘                            │ ACL + IP ACL + 审计       │
                                                  └────────────┬─────────────┘
                                                               │ PKCS#11（本地/专用链路）
                                                               v
                                                  ┌──────────────────────────┐
                                                  │ HSM 边界                  │
                                                  │ 私钥/签名/解密/随机数     │
                                                  └──────────────────────────┘

┌────────────────────┐
│ 离线根 CA（物理隔离）│  受控窗口签发/轮转子 CA
└────────────────────┘
```

### 5.2 端口与防火墙

| 方向 | 源 | 目的 | 端口 | 说明 |
|---|---|---|---|---|
| 入站 | 业务客户端网段 | KMS 服务 | `port`（默认 8443/tcp） | 仅白名单网段；必须 mTLS |
| 入站 | 运维/管理网段 | KMS 服务 | 同上 | 建议独立 ACL 条目；不要在公网暴露 |
| 出站 | KMS 服务 | HSM | 厂商定义（本地 socket/专用网络） | 不要走公网 |
| 出站 | KMS 服务 | 审计/监控 | 按现场 | 只允许必要通道 |
| 出站 | KMS 服务 | CRL 分发/对象存储 | 按现场 | 或由外部系统拉取 `crl_output_path` |

默认 `listen_addr=127.0.0.1` 只适合本机；生产改为独立网络区内网地址，并在防火墙/安全组同步白名单。

### 5.3 mTLS 实际参数

代码实际设置（`src/tls_transport.c`）：

- 最低协议版本：`TLS1_2_VERSION`；`tls.min_version` 只接受 `1.2`。
- 服务端：`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`。
- 客户端：`SSL_VERIFY_PEER` + `SSL_set1_host(expect_host)`。
- 禁用压缩：`SSL_OP_NO_COMPRESSION`。
- 禁用重协商：`SSL_OP_NO_RENEGOTIATION`。
- **没有**在代码里设置显式 cipher suite 白名单；使用 OpenSSL 默认策略与安全级别。若合规要求固定套件，需要在代码或 OpenSSL 配置层补充，并做回归。

部署检查：

- 服务端证书 SAN 必须包含客户端实际连接使用的主机名/IP。
- 客户端 CA 必须能验证服务端证书；服务端 CA 必须能验证客户端证书。
- 证书有效期、链、吊销策略按组织要求检查；当前没有 OCSP。
- 不要关闭证书校验，不要降级 TLS。

### 5.4 授权顺序与拒绝语义

`kms_rest_server_handle_conn` 顺序：

1. TLS 握手（要求客户端证书）。
2. IP ACL（`ip_acl.file`）。
3. 读 4 字节长度 + JSON（最大 1 MiB）。
4. JSON 解析（未知字段/私钥类字段拒绝）。
5. 证书 ACL（CN + op + key_id）。
6. 打开证书注册表。
7. op=6 时执行 CRL state 恢复。
8. 业务 dispatch（此时才可能 `C_Sign`）。
9. 审计（如果 `audit_log_path` 已配置）。
10. 写响应。

拒绝语义：

- TLS 失败：握手失败，无应用层响应。
- IP/证书 ACL 拒绝：TLS 已建立时返回 `{"ok":0,"err":"denied"}`；拒绝路径不调用 `C_Sign`。
- 解析失败：`{"ok":0,"err":"parse"}`。
- 业务失败：对应 `err`。
- 旧版本在拒绝路径直接断连；当前版本已统一错误帧。

### 5.5 HSM 信任边界

- 私钥只在 HSM 内生成/使用；应用只持 `CK_OBJECT_HANDLE`、公钥、证书。
- `kms_key_generate` 设置并读回 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`。
- `kms_key_export_private_attempt` 恒返回拒绝；任何“导出成功”都视为严重事故。
- 每个 PKCS#11 调用检查 `CK_RV`；错误路径 `C_CloseSession`/`C_DestroyObject`/`C_Finalize` 清理。
- PIN 由环境变量/受控文件/代理注入，不硬编码、不进日志、用后零化。
- 真实 HSM 的 CKA 强制、会话并发、PIN 锁定、备份恢复、审计、性能都需要现场复验。

### 5.6 审计与日志

- 审计字段白名单：`timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event`，以及公开证书元数据（serial/fingerprint/subject_cn）、CRL number/stage、请求方 CN。
- 禁止记录：私钥、PIN、待签原文、签名位串、CSR 私钥、口令。
- 库提供 `kms_audit_log_open/write/read/close` 与 `kms_audit_line_is_clean`。
- **示例服务端当前不写审计**（`audit_log_path=NULL`，配置无该键）；生产集成需要自行设置 `cfg->audit_log_path` 或在嵌入式流程中写审计。
- 建议：审计日志单独分区/集中收集，设置保留与告警；定期扫描敏感串。

### 5.7 文件与进程权限

- 配置、TLS 私钥、PIN 文件、注册表、state sidecar、审计日志：最小权限，属主为服务用户。
- `tls.key`、`pin`、`cert-registry.jsonl`、`.state.json`：0600。
- `kms.crl.der`：0644（公开材料）。
- 不要把 `target/`、`data/`、本地 `config/kms-server.conf` 提交到仓库。
- 服务进程不要以 root 运行；如果必须绑定低端口，用 capability/端口转发，而不是长期 root。

### 5.8 威胁模型与非目标

已覆盖：

- 未授权客户端：mTLS + 证书 ACL + IP ACL。
- 越权操作：op 位掩码 + key_id 最小权限。
- 私钥泄露：私钥不出 HSM；请求/响应/审计不含私钥。
- 传输窃听/篡改：TLS 1.2+ 双向认证。
- 错误路径资源泄漏：CK_RV 检查、对象/会话清理、测试覆盖。
- 注册表/CRL 损坏：append-only、状态 sidecar、原子发布、恢复规则。

非目标/未覆盖：

- OCSP、KMIP、PKCS#11 网络代理。
- 内置限流、WAF、DDoS 防护、重放保护。
- 多租户隔离、HSM 分区管理。
- 真实 HSM 的 FIPS/认证、固件漏洞、供应链安全。
- 高可用/多活/自动故障转移的服务端实现（客户端库有 failover，服务端示例没有集群）。
- 证书策略在 `kms_server` 的自动执行（当前未接线）。

### 5.9 上线检查清单

- [ ] 已用生产 `PKCS11_INC`/`PKCS11_LIB` 重新构建，未使用 `KMS_TEST_STUB`。
- [ ] `kms_server` 绑定独立网络区内网地址，防火墙只放行白名单网段。
- [ ] 服务端/客户端证书由受控 CA 签发，SAN/CN 正确，私钥 0600。
- [ ] `tls.min_version=1.2`，未关闭证书校验。
- [ ] `acl.file` 按最小权限配置；`ip_acl.file` 只含必要网段。
- [ ] PIN 经受控通道注入；配置/代码/仓库无 PIN 字面量。
- [ ] HSM 内存在 `key.label` 对应私钥；CKA 属性已读回确认。
- [ ] `cert_registry_path` 父目录存在、权限受控；`crl_output_path` 可写。
- [ ] 审计落点已接线（示例服务端需自行补 `audit_log_path`）。
- [ ] 已完成 SIGN 验签、ISSUE、QUERY/LIST、REVOKE、CRL_PUBLISH/GET 的冒烟。
- [ ] 已做真实 HSM/生产网络的环境验证，并记录厂商/型号/固件/库版本。

---

## 附录 A：错误码速查

| `err` | 典型原因 |
|---|---|
| `invalid` | 参数缺失/非法、状态不允许、`limit` 越界 |
| `parse` | JSON 语法、帧长度、CSR 解析失败 |
| `range` | `data_b64` 超 1 MiB、字段超长 |
| `denied` | ACL/IP ACL、私钥类字段 |
| `sign` | 签名/签发/响应构造失败 |
| `pkcs11` | 会话/登录/密钥检索/`C_Sign` 失败 |
| `not_found` | 证书/CRL 不存在 |
| `registry_write` | 注册表写入失败 |
| `registry_full` | 注册表容量满 |
| `registry_corrupt` | 注册表损坏 |
| `cert_already_revoked` | 已吊销 |
| `cert_not_active` | 状态不是 active/revoked |
| `crl_publish_failed` | CRL 发布失败 |
| `crl_state_write` | CRL state finalized 失败 |
| `crl_too_large` | CRL > 16 MiB |

## 附录 B：最小请求速查

```json
{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}
{"op":2,"data_b64":"<CSR_B64>","key_id":"signing-key","alg":"RSA","template":{"serial":1001,"validity_days":365}}
{"op":3,"serial":"03e9"}
{"op":3,"fingerprint_sha256":"<64_HEX>"}
{"op":4,"limit":20,"offset":0}
{"op":5,"serial":"03e9","reason":1}
{"op":6}
{"op":7}
```

## 附录 C：相关文档

- 架构与信任边界：`docs/design/architecture.md`
- 远程接口选型：`docs/design/remote-interface.md`
- 前置服务设计：`docs/design/front-service.md`
- 构建细节：`docs/ops/build.md`
- 部署与运维：`docs/ops/deployment.md`、`docs/ops/operations.md`
- SoftHSM 快速启动：`docs/ops/quickstart-server.md`
- 安全审计清单：`docs/security/audit-checklist.md`
- SoftHSM 与真实 HSM 差异：`docs/design/softhsm-vs-hsm.md`
