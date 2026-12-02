#!/bin/sh
# S5.1 T5-05: kms-init 7项验收脚本（POSIX sh）
# 由 Makefile `make acceptance` 调用。输出 target/acceptance/acceptance-report.md + stdout 摘要。
# 不输出 PIN/私钥/签名原文敏感材料。
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"

export KMS_TEST_STUB="${KMS_TEST_STUB:-1}"
export KMS_HARNESS_TEST=1

OUTDIR="$ROOT/target/acceptance"
mkdir -p "$OUTDIR"
REPORT="$OUTDIR/acceptance-report.md"
TMP="$OUTDIR/.tmp"
mkdir -p "$TMP"

TS=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')
GIT_HEAD=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
GIT_STATUS=$(git status --short 2>/dev/null | wc -l | tr -d ' ')

pass_count=0
fail_count=0

# record_item name command evidence result(PASS|FAIL) detail
record_item() {
  _name="$1"; _cmd="$2"; _evi="$3"; _res="$4"; _detail="$5"
  if [ "$_res" = "PASS" ]; then
    pass_count=$((pass_count + 1))
  else
    fail_count=$((fail_count + 1))
  fi
  printf '| %s | %s | %s | %s | %s |\n' "$_name" "$_cmd" "$_res" "$_evi" "$_detail" >> "$TMP/items.md"
  printf '%s: %s (%s)\n' "$_res" "$_name" "$_evi"
}

run_capture() {
  _log="$1"; shift
  if "$@" >"$_log" 2>&1; then
    return 0
  fi
  return 1
}

# 预构建/运行测试套件（通过 Makefile 入口）
echo "== acceptance: 运行测试套件（KMS_TEST_STUB=$KMS_TEST_STUB） =="

UNIT_LOG="$TMP/unit.log"
INT_LOG="$TMP/integration.log"
REG_LOG="$TMP/regression.log"

UNIT_OK=0; INT_OK=0; REG_OK=0
if run_capture "$UNIT_LOG" make unit KMS_TEST_STUB="$KMS_TEST_STUB"; then UNIT_OK=1; fi
if run_capture "$INT_LOG" make integration KMS_TEST_STUB="$KMS_TEST_STUB"; then INT_OK=1; fi
if run_capture "$REG_LOG" make regression KMS_TEST_STUB="$KMS_TEST_STUB"; then REG_OK=1; fi

has_pass() {
  _log="$1"; _pat="$2"
  grep -q "$_pat" "$_log" 2>/dev/null
}

# 单项判定辅助：套件通过 且 关键测试出现
item_from_logs() {
  _name="$1"; _cmd="$2"; _evi="$3"; _ok="$4"; _log="$5"; _pat="$6"
  if [ "$_ok" = "1" ] && has_pass "$_log" "$_pat"; then
    record_item "$_name" "$_cmd" "$_evi" "PASS" "见日志摘要"
  else
    record_item "$_name" "$_cmd" "$_evi" "FAIL" "套件或关键测试未通过"
  fi
}

: > "$TMP/items.md"

# 1. 私钥不可导出验证
item_from_logs "① 私钥不可导出验证" \
  "make integration KMS_TEST_STUB=1 (test_nonexportable)" \
  "tests/integration/test_nonexportable.c" \
  "$INT_OK" "$INT_LOG" "test_nonexportable"

# 2. CSR 签发与证书链验证
if [ "$INT_OK" = "1" ] && has_pass "$INT_LOG" "test_cert_issue" && has_pass "$INT_LOG" "test_crl_chain"; then
  record_item "② CSR签发与证书链验证" \
    "make integration KMS_TEST_STUB=1 (test_cert_issue,test_crl_chain)" \
    "tests/integration/test_cert_issue.c; tests/integration/test_crl_chain.c" \
    "PASS" "签发/链验证通过"
else
  record_item "② CSR签发与证书链验证" \
    "make integration KMS_TEST_STUB=1 (test_cert_issue,test_crl_chain)" \
    "tests/integration/test_cert_issue.c; tests/integration/test_crl_chain.c" \
    "FAIL" "缺少关键通过证据"
fi

# 3. CRL 签名验证
item_from_logs "③ CRL签名验证" \
  "make integration KMS_TEST_STUB=1 (test_crl_chain)" \
  "tests/integration/test_crl_chain.c" \
  "$INT_OK" "$INT_LOG" "test_crl_chain"

# 4. 无客户端证书的远程请求被拒绝
item_from_logs "④ 无客户端证书远程请求被拒绝" \
  "make integration KMS_TEST_STUB=1 (test_mtls_sign)" \
  "tests/integration/test_mtls_sign.c" \
  "$INT_OK" "$INT_LOG" "test_mtls_sign"

# 5. 错误路径下无会话/对象泄漏
if [ "$INT_OK" = "1" ] && has_pass "$INT_LOG" "test_acceptance_kms_init"; then
  record_item "⑤ 错误路径下无会话/对象泄漏" \
    "make integration KMS_TEST_STUB=1 (test_acceptance_kms_init)" \
    "tests/integration/test_acceptance_kms_init.c" \
    "PASS" "kms_stub_live_object_count 回基线"
else
  record_item "⑤ 错误路径下无会话/对象泄漏" \
    "make integration KMS_TEST_STUB=1 (test_acceptance_kms_init)" \
    "tests/integration/test_acceptance_kms_init.c" \
    "FAIL" "缺少聚合泄漏检查证据"
fi

# 6. 并发签名压力下无崩溃
if [ "$INT_OK" = "1" ] && has_pass "$INT_LOG" "ALL PASS: test_acceptance_kms_init (7/7)"; then
  record_item "⑥ 并发签名压力下无崩溃" \
    "make integration KMS_TEST_STUB=1 (test_acceptance_kms_init)" \
    "tests/integration/test_acceptance_kms_init.c" \
    "PASS" "8线程x32=256, 0崩溃/0非预期失败/无死锁, C_Sign计数符合预期, 对象回基线"
else
  record_item "⑥ 并发签名压力下无崩溃" \
    "make integration KMS_TEST_STUB=1 (test_acceptance_kms_init)" \
    "tests/integration/test_acceptance_kms_init.c" \
    "FAIL" "未观察到7/7聚合PASS"
fi

# 7. 密钥内存零化检查
item_from_logs "⑦ 密钥内存零化检查" \
  "make unit KMS_TEST_STUB=1 (test_mem_guard)" \
  "tests/unit/test_mem_guard.c" \
  "$UNIT_OK" "$UNIT_LOG" "test_mem_guard"

# S6.2 扩展
if [ "$UNIT_OK" = "1" ] && has_pass "$UNIT_LOG" "test_cert_registry_revoke" && has_pass "$UNIT_LOG" "test_crl_publish" && has_pass "$UNIT_LOG" "test_config_crl_ops"; then
  record_item "S6-A 吊销/CRL/运维单元测试" "make unit KMS_TEST_STUB=1 (test_cert_registry_revoke,test_crl_publish,test_config_crl_ops)" "tests/unit/test_cert_registry_revoke.c; tests/unit/test_crl_publish.c; tests/unit/test_config_crl_ops.c" "PASS" "S6单元通过"
else
  record_item "S6-A 吊销/CRL/运维单元测试" "make unit KMS_TEST_STUB=1 (test_cert_registry_revoke,test_crl_publish,test_config_crl_ops)" "tests/unit/test_cert_registry_revoke.c; tests/unit/test_crl_publish.c; tests/unit/test_config_crl_ops.c" "FAIL" "缺少关键通过证据"
fi

if [ "$INT_OK" = "1" ] && has_pass "$INT_LOG" "test_cert_revoke" && has_pass "$INT_LOG" "test_crl_publish_ops"; then
  record_item "S6-B 吊销/CRL发布集成测试" "make integration KMS_TEST_STUB=1 (test_cert_revoke,test_crl_publish_ops)" "tests/integration/test_cert_revoke.c; tests/integration/test_crl_publish_ops.c" "PASS" "S6集成通过"
else
  record_item "S6-B 吊销/CRL发布集成测试" "make integration KMS_TEST_STUB=1 (test_cert_revoke,test_crl_publish_ops)" "tests/integration/test_cert_revoke.c; tests/integration/test_crl_publish_ops.c" "FAIL" "缺少关键通过证据"
fi

if [ "$REG_OK" = "1" ] && has_pass "$REG_LOG" "test_registry_crl_regression"; then
  record_item "S6-C 回归不破坏" "make regression KMS_TEST_STUB=1 (test_registry_crl_regression)" "tests/regression/test_registry_crl_regression.c" "PASS" "S6回归通过"
else
  record_item "S6-C 回归不破坏" "make regression KMS_TEST_STUB=1 (test_registry_crl_regression)" "tests/regression/test_registry_crl_regression.c" "FAIL" "缺少关键通过证据"
fi

# 报告
{
  echo "# kms-init 验收报告（含S6扩展）"
  echo ""
  echo "- 时间戳(UTC): $TS"
  echo "- 环境口径: stub (KMS_TEST_STUB=$KMS_TEST_STUB)"
  echo "- Git HEAD: $GIT_HEAD"
  echo "- 工作区变更文件数: $GIT_STATUS"
  echo "- 单元测试套件: $( [ "$UNIT_OK" = "1" ] && echo PASS || echo FAIL )"
  echo "- 集成测试套件: $( [ "$INT_OK" = "1" ] && echo PASS || echo FAIL )"
  echo "- 回归测试套件: $( [ "$REG_OK" = "1" ] && echo PASS || echo FAIL )"
  echo ""
  echo "## 验收项结果"
  echo ""
  echo "| 验收项 | 命令/测试 | 结果 | 证据路径 | 摘要 |"
  echo "|---|---|---|---|---|"
  cat "$TMP/items.md"
  echo ""
  echo "## 汇总"
  echo ""
  echo "- PASS: $pass_count"
  echo "- FAIL: $fail_count"
  echo "- 结论: $( [ "$fail_count" -eq 0 ] && echo 'ALL PASS' || echo '存在FAIL' )"
  echo ""
  echo "## 证据日志"
  echo ""
  echo "- $OUTDIR/.tmp/unit.log"
  echo "- $OUTDIR/.tmp/integration.log"
  echo "- $OUTDIR/.tmp/regression.log"
} > "$REPORT"

echo ""
echo "== 验收报告: $REPORT =="
echo "汇总: PASS=$pass_count FAIL=$fail_count"

if [ "$fail_count" -ne 0 ]; then
  echo "验收失败：存在 FAIL 项" >&2
  exit 1
fi

echo "验收通过：ALL PASS"
exit 0
