# KMS 部署文档（T5-07）

角色：generator ／ 会话ID：ses_generator_5_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

> 关联：`docs/harness/artifacts/spec-5.md` T5-07、`docs/harness/artifacts/sprint-5.2.md`。本机 stub 口径可验证步骤与真实 HSM/生产现场确认步骤已明确区分。**本机 stub PASS 不等于真机验收**。

## 1. 部署前提与网络区

| 项目 | 本机 stub 可验证 | 真实 HSM/生产需现场确认（环境验证项） |
|---|---|---|
| OS/工具链 | Linux、gcc/clang、make、pkg-config、OpenSSL 3.x | 生产基线 OS、补丁级别、内核 mlock 限额 |
| 网络区 | loopback/本机测试 | KMS 部署在独立网络区（如 dmz-kms）；仅开放必要端口；防火墙限制源 IP |
| HSM | 无，使用 `KMS_TEST_STUB=1` | 厂商 PKCS#11 库、token/slot、固件版本、管理网络隔离 |

**可执行步骤**
1. 确认部署主机位于独立网络区，入站仅允许白名单网段访问服务端口。
2. 确认出站仅允许必要的 HSM/审计/监控通道（生产按网络策略）。

## 2. 依赖安装

**可执行步骤（本机 stub 可验证）**
1. 安装构建依赖：`gcc`（或 `clang`）、`make`、`pkg-config`、OpenSSL 开发包（提供 `libcrypto`/`libssl`）。
2. 验证：`pkg-config --modversion libcrypto` 有输出；`openssl version` 可执行。
3. 获取代码后在仓库根目录执行：`make help`（退出码 0）。
4. 构建报错排查（缺 `pkcs11.h`、`CKA_DISABLED` 未声明等）见 `docs/ops/build.md` 第 7 节。

**真实 HSM/生产需现场确认（环境验证项）**
- 安装厂商 PKCS#11 运行时库与头文件；记录版本；确认与 OS/固件兼容。

## 3. SoftHSM 开发测试配置

**可执行步骤（开发/测试环境）**
1. 安装 SoftHSM2（发行版包管理器）并初始化 token（命令按发行版/SoftHSM 版本执行，本文不写 PIN 字面量）。
2. 将 PIN 通过环境变量或受控文件注入；配置 `pin.source` 与 `pin.env`/`pin.file`，不在配置文件写入口令值。
3. 设置 `PKCS11_INC`、`PKCS11_LIB` 指向 SoftHSM 头文件与库，执行 `make clean && make build`。
4. 使用 `config/kms-server.conf.example` 作为模板复制为部署配置，填写 `pkcs11.lib`、`pkcs11.token_label`、`key.label`。

> SoftHSM 结果不代表真实 HSM 验收；真机行为为**环境验证项**。

## 4. 真实 HSM 适配说明

**可执行步骤（生产现场确认，环境验证项）**
1. 从厂商获取 PKCS#11 头文件与动态库，设置 `PKCS11_INC`/`PKCS11_LIB`，执行 `make clean && make build`。
2. 配置 `pkcs11.lib` 指向厂商库绝对路径；配置 `pkcs11.token_label` 与 `key.label`。
3. 验证登录、密钥生成、CKA_SENSITIVE/CKA_EXTRACTABLE、签名、CRL、mTLS、审计（见 `docs/design/softhsm-vs-hsm.md` 8 类检查项）。
4. 记录厂商、型号、固件、驱动版本；升级前回归。

## 5. 构建命令

**可执行步骤（本机 stub 可验证）**
1. 清理并构建：`make clean && make build KMS_TEST_STUB=1`（退出码 0）。
2. 全量测试：`make test KMS_TEST_STUB=1`（退出码 0）。
3. 验收脚本：`make acceptance KMS_TEST_STUB=1`（退出码 0，报告 `target/acceptance/acceptance-report.md`）。
4. 自检：`make check`（退出码 0）。

> Makefile 为唯一操作入口；不要直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`。

## 6. 配置文件说明

| 文件 | 用途 | 关键键 | 敏感性 |
|---|---|---|---|
| `config/kms-server.conf.example` | 服务端集中配置模板 | `pkcs11.lib`、`pkcs11.token_label`、`key.label`、`cert.policy.file`、`listen_addr`、`port`、`network_zone`、`tls.*`、`acl.file`、`ip_acl.file`、`pin.source`、`pin.env`/`pin.file`、`tls.min_version` | 不含 PIN/口令字面量；生产配置权限建议 0600 |
| `config/mtls-client.conf.example` | 客户端故障转移/重试模板 | `targets`、`tls.ca/tls.crt/tls.key`、`timeout_ms`、`max_retries`、`failover` | 不含 PIN/口令字面量 |
| `config/cert-policy.example` | 证书策略模板 | `subject.allowed_cn`、`san.*`、`ku.*`、`bc.*` | 无私钥 |
| `config/acl.example` | 证书 CN 访问控制 | `allow <cn> <ops> <key_id,...>` | 无私钥 |
| `config/ip_acl.example` | 源 IP 白名单 | `allow <IPv4/CIDR>` | 无私钥 |

**可执行步骤**
1. 复制样例到部署目录，按实际环境填写路径与网络区。
2. 确认 `pin.source` 为 `env` 或 `file`；`pin.env` 仅为环境变量名；`pin.file` 仅为受控文件路径。
3. 确认 `tls.min_version=1.2`；未知键会被加载器拒绝。

## 7. mTLS 证书准备

**可执行步骤（本机 stub 可验证）**
1. 测试夹具由 `tests/run.sh` 在 stub 模式自动生成到 `target/tls/`（仅测试用，不提交）。
2. 运行 `make acceptance KMS_TEST_STUB=1` 可验证 mTLS 拒绝无证书请求路径。

**可执行步骤（生产现场确认，环境验证项）**
1. 由受控 CA 签发服务端与客户端证书；私钥文件权限 0600，属主为服务运行用户。
2. 配置 `tls.ca/tls.crt/tls.key` 指向部署路径；客户端证书 CN 与 `acl.file` 授权一致。
3. 验证证书链、主机名/SAN、过期时间、吊销状态；TLS 1.2+ 协商；禁用弱套件。

## 8. 启动/停止/健康检查

### 8.1 服务端示例（`examples/kms_server_main.c`）

> SoftHSM 快速启动见 `docs/ops/quickstart-server.md`。

**构建**

```sh
# stub 口径（本机无厂商 HSM）
make clean && make server KMS_TEST_STUB=1

# 生产/SoftHSM 口径
make clean && make server \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

生成：`target/kms_server`。

**启动前准备**

1. 复制 `config/kms-server.conf.example` 为部署配置，填写 `pkcs11.lib`、`pkcs11.token_label`、`key.label`、`tls.*`、`acl.file`、`ip_acl.file`、`cert_registry_path`、`crl_output_path`、`listen_addr`、`port` 等；不写入 PIN/口令字面量。
2. 准备 mTLS 证书与 ACL/IP 白名单文件；`cert_registry_path` 父目录存在且权限受控。
3. 确认 HSM 内存在 `key.label` 对应的签名私钥（SIGN/ISSUE/CRL 均使用）；SoftHSM 测试可用 `pkcs11-tool --keypairgen` 生成，见 `quickstart-server.md` 2.1。
4. 注入 PIN（示例仅支持 `pin.source=env`）：`export KMS_PIN='<由受控通道注入>'`（不要写入配置/代码/命令历史）。

**启动**

```sh
./target/kms_server /path/to/kms-server.conf
```

监听 `listen_addr:port`，收到 SIGINT/SIGTERM 后停止 accept、清理会话池并退出。

**客户端使用**

```sh
make client KMS_TEST_STUB=1   # 或生产口径 make client PKCS11_INC=... PKCS11_LIB=...
./target/mtls_client_demo 127.0.0.1 8443 \
  target/tls/ca.crt target/tls/client.crt target/tls/client.key \
  '{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}'
```

请求协议见 `src/sign_request.h`；请求/响应不含私钥/PIN。

**健康检查/停止**

1. 健康检查：`kms_ops_health`/`kms_ops_hsm_session_status` C API（经 mTLS+ACL+IP 白名单暴露时）；确认 `ready/hsm_session_ok`。
2. 停止：发送 SIGTERM，等待会话池排空后退出；确认审计日志 flush。

> `kms_server_main.c` 为最小示例，不包含 systemd/容器守护、多进程模型；真实进程守护、systemd、容器编排为**环境验证项/未在本机验收**。

## 9. 网络区与 IP 白名单

**可执行步骤**
1. `listen_addr` 绑定独立网络区地址（样例为 `127.0.0.1`，生产改为内网地址）。
2. `ip_acl.file` 配置允许的 IPv4/CIDR；非白名单源拒绝且不触发 C_Sign。
3. `acl.file` 配置证书 CN → op/key_id 最小权限映射。
4. 生产防火墙与安全组同步白名单策略（环境验证项）。

## 10. 密钥轮转操作边界

**可执行步骤**
1. 轮转前：确认新密钥标签、策略、备份窗口、回滚方案；审计记录变更。
2. 轮转：在 HSM 内生成新密钥（CKA_SENSITIVE=true、CKA_EXTRACTABLE=false），更新 `key.label` 或轮转配置，灰度切换。
3. 轮转后：验证签名/验签、CRL、证书签发；旧密钥按策略禁用/归档，不导出私钥。
4. 备份恢复边界：不备份私钥材料；仅备份配置、证书、公钥元数据、审计与策略。

> 真实 HSM 轮转流程、M-of-N 授权、厂商备份机制为**环境验证项/未在本机验收**。

## 11. 审计日志

**可执行步骤**
1. 配置审计日志路径与保留策略；日志文件权限受控。
2. 审计字段遵循白名单：`timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event`；不得记录私钥/PIN/待签原文/签名位串。
3. 定期检查 `kms_audit_line_is_clean` 口径与集中收集链路；异常事件告警。

## 12. 备份恢复边界

**可执行步骤**
1. 可备份：配置文件（无口令字面量）、证书/公钥元数据、CRL、审计日志、策略文件、部署文档。
2. 不可备份/不可导出：HSM 内私钥材料、PIN 明文。
3. 恢复演练：在测试环境恢复配置与公开材料，验证服务可启动、mTLS 可握手、审计可写入。
4. 真实 HSM 恢复按厂商授权流程执行（**环境验证项/未在本机验收**）。

## S6.2 CRL 发布与注册表运维（增补）

- `crl_output_path`：CRL DER 发布路径，默认 `data/kms.crl.der`。发布使用 tmp+fsync+rename，权限 0644。
- `cert_registry_path.state.json`：CRL state sidecar，权限 0600。包含 crl_number/pending/stale；禁止手工编辑。
- 恢复：服务启动/op6 路径执行 `kms_crl_state_load_recover`；pending number 不复用。
- 真机 HSM CRL 签名、文件系统权限/备份为**环境验证项**。
