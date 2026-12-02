# KMS 服务端示例快速启动（SoftHSM）

> 适用于本机开发/测试。真实 HSM/生产部署见 `deployment.md`、`operations.md`。**SoftHSM 结果不代表真实 HSM 验收**。

## 1. 构建

```sh
# 安装依赖（Rocky/Fedora 示例；opensc 提供 pkcs11-tool）
sudo dnf install -y softhsm p11-kit-devel opensc gcc make pkg-config openssl-devel

# 生产/SoftHSM 口径构建服务端与客户端示例
make clean && make server \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
make client \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

若缺少 `pkcs11.h`，用 `dnf provides '*/pkcs11.h'` 定位并安装对应开发包，详见 `docs/ops/build.md` 第 7 节。

## 2. 初始化 SoftHSM（用户目录）

```sh
mkdir -p ~/softhsm/tokens
cat > ~/softhsm2.conf <<'EOF'
directories.tokendir = /home/<user>/softhsm/tokens
objectstore.backend = file
log.level = ERROR
EOF
export SOFTHSM2_CONF=~/softhsm2.conf

# 自行设定强口令；UserPIN 供 KMS 登录，SOPIN 供 token 管理
softhsm2-util --init-token --free --label kms-token --pin '<UserPIN>' --so-pin '<SOPIN>'
softhsm2-util --show-slots
```

> 同一 token 目录里不要保留多个同名 `kms-token`，否则服务端按 label 解析 slot 时可能选中非预期 token。

### 2.1 生成签名密钥

token 初始化后为空，需生成与 `key.label`/请求 `key_id` 一致的密钥（示例为 `signing-key`）：

```sh
export KMS_PIN='<UserPIN>'
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" \
  --keypairgen --key-type rsa:2048 \
  --label signing-key --id 01
```

生产应在 HSM 内按密钥管理流程生成（`CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`），不要用测试工具导入生产密钥。

## 3. 准备配置

以 `config/kms-server.conf.example` 为模板复制为 `config/kms-server.conf`，至少确认：

- `pkcs11.token_label=kms-token`（与初始化 label 一致）
- `tls.ca/crt/key`、`acl.file`、`ip_acl.file` 指向实际文件
- `cert_registry_path` 父目录存在且权限受控
- `pin.source=env`，`pin.env=KMS_PIN`
- `listen_addr`/`port` 符合本机网络环境

不要在配置文件中写入 PIN/口令字面量。

## 4. 启动服务端

```sh
export SOFTHSM2_CONF=~/softhsm2.conf
export KMS_PIN='<UserPIN>'   # 通过受控通道注入，不写入配置/代码
./target/kms_server config/kms-server.conf
```

## 5. 客户端调用

```sh
./target/mtls_client_demo 127.0.0.1 8443 \
  target/tls/ca.crt target/tls/client.crt target/tls/client.key \
  '{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}'
```

请求协议见 `src/sign_request.h`；请求/响应不含私钥/PIN。

成功：`{"ok":1,"sig_b64":"..."}`（op=2 为 `cert_der_b64`）。失败：`{"ok":0,"err":"<原因>"}`，常见 `err` 为 `invalid`/`parse`/`denied`/`pkcs11`/`not_found` 等。

## 6. 停止与排障

- 停止：`Ctrl+C` 或 `SIGTERM`。
- `会话池初始化失败: -1`：检查 `KMS_PIN` 是否设置、token label 是否匹配、`softhsm2-util --show-slots` 是否正常、`SOFTHSM2_CONF` 是否指向正确 token 目录。
- 响应 `"err":"denied"`：客户端证书 CN 未在 `acl.file` 授权该 op/key_id，或源 IP 不在 `ip_acl.file`。
- 响应 `"err":"pkcs11"`：服务端 stderr 会给出 `pool_rc`/`krc`/`sign_rc`。`krc=-4` 表示密钥不存在（检查 `key.label` 与 HSM 中对象 label）；`pool_rc=-1` 多为 PIN 错误或 token 不可登录。
- `connect 失败`：确认服务端已监听对应地址端口。
- mTLS 拒绝：检查 CA/客户端证书、ACL、IP 白名单。