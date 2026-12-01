# kms

基于 PKCS#11 的 HSM/KMS 最小生产级实现（C）。私钥在 HSM 内生成/存储/使用，不导出；签名/解密通过 PKCS#11 委托 HSM；支持 CA 签发（CSR→策略校验→签发/CRL/链验证）、远程 mTLS 签名服务、访问控制、审计与运维接口。

## 文档

- [项目初始化](./docs/kms-init.md)
- [Harness 使用文档](./docs/harness-usage.md)
- [构建说明](./docs/ops/build.md)
- [部署文档](./docs/ops/deployment.md)
- [运维文档](./docs/ops/operations.md)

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

# 构建 mTLS 客户端示例
make client PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

常见构建问题见 [构建说明 - 常见构建问题](./docs/ops/build.md#7-常见构建问题)。