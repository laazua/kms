#!/bin/sh
# tests/fixtures/tls/gen_tls_fixtures.sh — 生成本地 mTLS 测试夹具
# 【仅测试用、非生产适配】生成的 CA/服务端/客户端证书与私钥为一次性测试密钥，
# 仅用于本地 mTLS 单元/集成测试，不进入生产构建，不接触真实 HSM 私钥。
# 固定产出：ca.crt/ca.key（自签 CA）、server.crt/server.key（CN=localhost，
# SAN DNS:localhost + IP:127.0.0.1）、client.crt/client.key（CN=client-ok，已授权客户端）、
# unauthorized.crt/unauthorized.key（CN=client-bad，同一测试 CA 签发但不在 ACL 白名单）。
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$DIR"

TMP=${TMPDIR:-/tmp/opencode}
mkdir -p "$TMP"

OPENSSL=${OPENSSL:-openssl}
DAYS=${DAYS:-3650}

SAN_EXT="$TMP/kms_tls_san.ext"
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$SAN_EXT"
CLIENT_EXT="$TMP/kms_tls_client.ext"
printf 'basicConstraints=CA:FALSE\n' > "$CLIENT_EXT"

# 自签测试 CA
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca.key -out ca.crt -days "$DAYS" -subj "/CN=KMS Test CA" >/dev/null 2>&1

# 服务端证书 CN=localhost + SAN localhost/127.0.0.1
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout server.key -out "$TMP/kms_server.csr" -subj "/CN=localhost" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$TMP/kms_server.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days "$DAYS" -extfile "$SAN_EXT" >/dev/null 2>&1

# 授权客户端证书 CN=client-ok
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout client.key -out "$TMP/kms_client.csr" -subj "/CN=client-ok" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$TMP/kms_client.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days "$DAYS" -extfile "$CLIENT_EXT" >/dev/null 2>&1

# 未授权客户端证书 CN=client-bad（同一测试 CA 签发，但不在 ACL 白名单）
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout unauthorized.key -out "$TMP/kms_unauth.csr" -subj "/CN=client-bad" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$TMP/kms_unauth.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out unauthorized.crt -days "$DAYS" -extfile "$CLIENT_EXT" >/dev/null 2>&1

# 清理临时 CSR 与序列文件
rm -f "$TMP/kms_server.csr" "$TMP/kms_client.csr" "$TMP/kms_unauth.csr" ca.srl

echo "mTLS 测试夹具已生成于 $DIR（仅测试用，非生产适配）"
