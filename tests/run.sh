#!/bin/sh
# 统一测试入口：sh tests/run.sh <unit|integration|regression|all>
# harness 结构测试始终执行；C 业务测试在 KMS_TEST_STUB=1 时编译并运行。
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
suite=${1:-all}
# 防止证据重放校验在测试内部递归执行测试套件
export KMS_HARNESS_TEST=1

CC_BIN=${CC:-gcc}
CFLAGS="-std=c11 -Wall -Wextra -pthread"
LIBS="-pthread -lssl -lcrypto"
if [ "${KMS_TEST_STUB:-0}" = "1" ]; then
  CFLAGS="$CFLAGS -DKMS_TEST_STUB -I$ROOT/tests/stub"
fi
if [ -n "${PKCS11_INC:-}" ]; then CFLAGS="$CFLAGS -I$PKCS11_INC"; fi
if [ -n "${PKCS11_LIB:-}" ]; then LIBS="$LIBS $PKCS11_LIB"; fi

run() {
  echo "== $1 =="
  sh "$ROOT/tests/$1"
}

run_c_suite() {
  dir=$1
  if [ "${KMS_TEST_STUB:-0}" != "1" ]; then
    echo "== 跳过 C $dir 测试：本机无厂商库，需 KMS_TEST_STUB=1 =="
    return
  fi
  # 生成 mTLS 测试夹具（仅测试用，非生产适配）
  sh "$ROOT/tests/fixtures/tls/gen_tls_fixtures.sh" >/dev/null 2>&1 || sh "$ROOT/tests/fixtures/tls/gen_tls_fixtures.sh"
  mkdir -p "$ROOT/target/bin" "$ROOT/target/tls"
  for f in "$ROOT/tests/$dir"/test_*.c; do
    [ -e "$f" ] || continue
    bin="$ROOT/target/bin/${dir}_$(basename "${f%.c}")"
    echo "== 编译 C 测试 $f =="
    $CC_BIN $CFLAGS -I"$ROOT/src" -I"$ROOT/examples" "$f" "$ROOT/src/pkcs11_adapter.c" "$ROOT/src/session_pool.c" \
      "$ROOT/src/key_manager.c" "$ROOT/src/crypto_ops.c" "$ROOT/src/mem_guard.c" \
      "$ROOT/src/key_rotation.c" "$ROOT/src/pin_provider.c" \
      "$ROOT/src/csr_parser.c" "$ROOT/src/cert_policy.c" \
      "$ROOT/src/openssl_p11_signer.c" "$ROOT/src/cert_issuer.c" \
      "$ROOT/src/crl_issuer.c" "$ROOT/src/cert_chain.c" \
      "$ROOT/src/sign_request.c" "$ROOT/src/tls_transport.c" "$ROOT/src/cert_acl.c" "$ROOT/src/ip_acl.c" \
      "$ROOT/src/rest_server.c" "$ROOT/examples/mtls_client.c" \
      "$ROOT/src/cluster.c" "$ROOT/src/ops_endpoints.c" "$ROOT/src/audit_log.c" "$ROOT/src/server_config.c" \
      "$ROOT/src/cert_registry.c" \
      "$ROOT/src/crl_publish.c" \
      "$ROOT/tests/stub/pkcs11.c" $LIBS -o "$bin"
    echo "== 运行 C 测试 $bin =="
    "$bin"
  done
}

case "$suite" in
  unit)
    run unit/harness_structure.sh
    run_c_suite unit
    ;;
  integration)
    run integration/harness_workflow.sh
    run_c_suite integration
    ;;
  regression)
    run regression/harness_stable.sh
    run_c_suite regression
    ;;
  all)
    run unit/harness_structure.sh
    run integration/harness_workflow.sh
    run regression/harness_stable.sh
    run_c_suite unit
    run_c_suite integration
    run_c_suite regression
    ;;
  *) echo "用法: sh tests/run.sh <unit|integration|regression|all>" >&2; exit 2 ;;
esac
