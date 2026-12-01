#!/bin/sh
# tests/fixtures/tls/gen_tls_fixtures.sh — 生成本地 mTLS 测试夹具（源夹具，保留在 tests/fixtures/tls/）
# 【仅测试用、非生产适配】生成的 CA/服务端/客户端证书与私钥为一次性测试密钥，
# 仅用于本地 mTLS 单元/集成测试，不进入生产构建，不接触真实 HSM 私钥。
# 固定产出到 target/tls/：ca.crt/ca.key（自签 CA）、server.crt/server.key（CN=localhost，
# SAN DNS:localhost + IP:127.0.0.1）、client.crt/client.key（CN=client-ok，已授权客户端）、
# unauthorized.crt/unauthorized.key（CN=client-bad，同一测试 CA 签发但不在 ACL 白名单）。
# 运行后不写 tests/fixtures/tls/；临时 CSR/序列/扩展写入 target/ 并清理。
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$DIR/../../.." && pwd)
OUT="$ROOT/target/tls"
WORK="$ROOT/target"
mkdir -p "$OUT" "$WORK"

OPENSSL=${OPENSSL:-openssl}
DAYS=${DAYS:-3650}

SAN_EXT="$WORK/kms_tls_san.ext"
CLIENT_EXT="$WORK/kms_tls_client.ext"
SERVER_CSR="$WORK/kms_server.csr"
CLIENT_CSR="$WORK/kms_client.csr"
UNAUTH_CSR="$WORK/kms_unauth.csr"
CA_SRL="$WORK/ca.srl"

cleanup() {
    rm -f "$SERVER_CSR" "$CLIENT_CSR" "$UNAUTH_CSR" "$CA_SRL" "$SAN_EXT" "$CLIENT_EXT"
}
trap cleanup EXIT INT TERM

printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$SAN_EXT"
printf 'basicConstraints=CA:FALSE\n' > "$CLIENT_EXT"

# 自签测试 CA
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/ca.key" -out "$OUT/ca.crt" -days "$DAYS" -subj "/CN=KMS Test CA" >/dev/null 2>&1

# 服务端证书 CN=localhost + SAN localhost/127.0.0.1
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/server.key" -out "$SERVER_CSR" -subj "/CN=localhost" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$SERVER_CSR" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial -CAserial "$CA_SRL" \
    -out "$OUT/server.crt" -days "$DAYS" -extfile "$SAN_EXT" >/dev/null 2>&1

# 授权客户端证书 CN=client-ok
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/client.key" -out "$CLIENT_CSR" -subj "/CN=client-ok" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$CLIENT_CSR" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial -CAserial "$CA_SRL" \
    -out "$OUT/client.crt" -days "$DAYS" -extfile "$CLIENT_EXT" >/dev/null 2>&1

# 未授权客户端证书 CN=client-bad（同一测试 CA 签发，但不在 ACL 白名单）
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/unauthorized.key" -out "$UNAUTH_CSR" -subj "/CN=client-bad" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$UNAUTH_CSR" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial -CAserial "$CA_SRL" \
    -out "$OUT/unauthorized.crt" -days "$DAYS" -extfile "$CLIENT_EXT" >/dev/null 2>&1

cleanup
echo "mTLS 测试夹具已生成于 $OUT（仅测试用，非生产适配）"
