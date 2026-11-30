#!/bin/sh
# 轮次/独立性校验：会话 ID 必须来自 sessions.log 的 evaluator 且不等于 generator；
# 迭代记录从 1 连续且 ≤3；FAIL 轮原因/修复项必填；3 轮仍 FAIL 必须升级人工。
# 用法：EVAL_DIR=目录 SESSIONS_FILE=文件 sh evaluation-check.sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
DIR=${EVAL_DIR:-"$ROOT/docs/harness/artifacts"}
SESSIONS=${SESSIONS_FILE:-"$ROOT/docs/harness/artifacts/sessions.log"}
fail=0

[ -f "$SESSIONS" ] || { echo "FAIL 缺 $SESSIONS"; exit 1; }
ev_session=$(awk -F'|' '$1=="evaluator"{v=$2} END{print v}' "$SESSIONS")
gen_session=$(awk -F'|' '$1=="generator"{v=$2} END{print v}' "$SESSIONS")

files=$(find "$DIR" -type f \( -name 'evaluation.md' -o -name 'evaluation-*.md' \) | sort)
for f in $files; do
  for field in '评估者会话：' '评估时间：' '## 迭代记录' 'FAIL 原因' '修复项'; do
    grep -q -- "$field" "$f" || { echo "FAIL $f 缺 '$field'"; fail=1; }
  done
  sid=$(sed -n 's/^评估者会话：//p' "$f" | head -1 | tr -d ' \t')
  if [ -z "$sid" ] || [ "$sid" != "$ev_session" ]; then
    echo "FAIL $f 会话 ID 与 sessions.log 的 evaluator 不一致"; fail=1
  fi
  if [ "$sid" = "$gen_session" ]; then echo "FAIL $f evaluator 与 generator 同会话"; fail=1; fi
  stamp=$(sed -n 's/^评估时间：//p' "$f" | head -1 | tr -d ' \t')
  case "$stamp" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *) echo "FAIL $f 评估时间格式非法"; fail=1 ;;
  esac

  rounds=$(awk -F'|' '/^\| [0-9]+ \|/ {gsub(/[ \t]/, "", $2); print $2}' "$f")
  [ -n "$rounds" ] || { echo "FAIL $f 无轮次记录"; fail=1; continue; }
  expected=1; ok=1
  for r in $rounds; do
    [ "$r" -eq "$expected" ] || { ok=0; break; }
    expected=$((expected + 1))
  done
  [ "$ok" -eq 1 ] || { echo "FAIL $f 轮次不连续"; fail=1; }
  last=$(printf '%s\n' "$rounds" | sort -n | tail -1)
  [ "$last" -le 3 ] || { echo "FAIL $f 轮次超过 3"; fail=1; }

  awk -F'|' 'function trim(s){sub(/^[ \t]+/,"",s);sub(/[ \t]+$/,"",s);return s}
  /^\| [0-9]+ \|/ && trim($3)=="FAIL" {
    if (trim($4)=="" || trim($4)=="—" || trim($5)=="" || trim($5)=="—") bad=1
  } END{exit bad?1:0}' "$f" || { echo "FAIL $f FAIL 轮缺原因/修复项"; fail=1; }

  if grep -q '^| 3 | FAIL |' "$f" && ! grep -q '升级人工' "$f"; then
    echo "FAIL $f 3 轮仍 FAIL 未升级人工"; fail=1
  fi

  anyfail=$(grep -c '| FAIL |' "$f" || true)
  overall=$(sed -n 's/^- \(PASS\|FAIL\)$/\1/p' "$f" | head -1)
  if [ "$anyfail" -gt 0 ] && [ "$overall" != "FAIL" ]; then
    echo "FAIL $f 总体结论与逐项不一致"; fail=1
  fi
done

[ "$fail" -eq 0 ] || { echo "evaluation-check 失败"; exit 1; }
echo "evaluation-check 通过"
