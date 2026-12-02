# kms

基于 PKCS#11 的 HSM/KMS 最小生产级实现（C）。私钥在 HSM 内生成/存储/使用，不导出；签名/解密通过 PKCS#11 委托 HSM。支持 CA 签发（CSR→策略校验→签发/CRL）、远程 mTLS 签名服务、证书注册/查询/吊销/CRL 发布、访问控制、审计与运维接口。

## 当前状态

- 阶段 0-6 已完成，阶段 6 人工确认 2026-12-02 用户确认通过。
- 功能点：`todo 0 / doing 0 / done 49`（`docs/harness/artifacts/registry.md`）。
- 主要能力：PKCS#11 适配与会话池、密钥生命周期与轮转、CSR/策略/签发/CRL/链验证、mTLS 签名服务与客户端、证书注册表（JSONL）、证书查询/吊销/CRL 发布、运维与审计、验收脚本。
- 验证口径：本机主要为 `KMS_TEST_STUB=1`；真实 HSM/SoftHSM 真机行为、厂商 PKCS#11 联调为环境验证项，未声称真机已验收。

## 文档

**使用指南（从这里开始，中英双语）**

- [中文指南](./docs/guide/zh.md)：编译依赖、部署配置、全部请求示例、无前置服务直连用法、网络与安全边界
- [English guide](./docs/guide/en.md)：same five topics in English
- [指南导航](./docs/guide/README.md)

**设计、运维与历史产物**

- [项目初始化](./docs/kms-init.md)
- [Harness 使用文档](./docs/harness-usage.md)
- [架构与设计](./docs/design/architecture.md)
- [前置接口服务设计](./docs/design/front-service.md)
- [构建说明](./docs/ops/build.md)
- [部署文档](./docs/ops/deployment.md)
- [服务端快速启动（SoftHSM）](./docs/ops/quickstart-server.md)
- [运维文档](./docs/ops/operations.md)
- [安全审计清单](./docs/security/audit-checklist.md)

## 构建依赖

| 依赖 | 用途 | stub 口径 | 生产/SoftHSM 口径 |
|---|---|---|---|
| `gcc`/`clang`、`make` | 构建 | 必需 | 必需 |
| `pkg-config` | 检测 OpenSSL | 建议 | 建议 |
| OpenSSL 开发包（`libcrypto`、`libssl`） | mTLS/证书/签名验签 | 必需 | 必需 |
| `pthread` | 并发 | 必需（系统库） | 必需 |
| PKCS#11 头文件（`pkcs11.h`） | PKCS#11 API | 不需要（`tests/stub/` 提供） | 必需，`PKCS11_INC` 指向头文件目录 |
| PKCS#11 动态库 | 运行/链接 | 不需要 | 必需，`PKCS11_LIB` 指向厂商库 |
| SoftHSM（可选） | 本机 HSM 开发测试 | 不需要 | 可选，需另装提供 `pkcs11.h` 的开发包（见下） |

> Rocky/Fedora 示例：`softhsm` 可能只含库不含 `pkcs11.h`，可用 `dnf provides '*/pkcs11.h'` 定位并安装 `p11-kit-devel`/`nss-util-devel`/`opencryptoki-devel` 等。

## 快速构建

```sh
# stub 口径（本机无厂商 HSM）
make clean && make build KMS_TEST_STUB=1
make test KMS_TEST_STUB=1
make acceptance KMS_TEST_STUB=1

# 生产/SoftHSM 口径（路径按实际环境）
make clean && make build \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so

# 构建 mTLS 客户端/服务端示例
make client PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
make server PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

## 运行服务端示例

```sh
# 准备配置（以 config/kms-server.conf.example 为模板），并注入 PIN 环境变量
export KMS_PIN='<由受控通道注入>'
./target/kms_server /path/to/kms-server.conf

# 另一个终端：客户端调用
./target/mtls_client_demo 127.0.0.1 8443 \
  target/tls/ca.crt target/tls/client.crt target/tls/client.key \
  '{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}'
```

常见构建问题见 [构建说明 - 常见构建问题](./docs/ops/build.md#7-常见构建问题)。