# tests/fixtures/tls — mTLS 测试夹具

**仅测试用、非生产适配。** 本目录由 `gen_tls_fixtures.sh`（调用 `openssl req` / `openssl x509` CLI）生成一次性测试密钥：

- `ca.crt` / `ca.key`：自签测试 CA（CN=KMS Test CA）
- `server.crt` / `server.key`：服务端证书 CN=`localhost`，SAN `DNS:localhost,IP:127.0.0.1`
- `client.crt` / `client.key`：已授权客户端证书 CN=`client-ok`
- `unauthorized.crt` / `unauthorized.key`：未授权客户端证书 CN=`client-bad`（同一测试 CA 签发但不在 ACL 白名单）

所有私钥均为本地 mTLS 测试密钥，**不进入生产构建**，不接触真实 HSM 私钥，不含任何生产口令/PIN 字面量。

重新生成：`sh tests/fixtures/tls/gen_tls_fixtures.sh`。
