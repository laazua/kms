#!/bin/sh
# 功能点看板校验：三态齐全、ID 唯一、doing 含动作、done 证据实体化且有关联 PASS，
# 人工确认项（H0-05）豁免 PASS 关联。
# 用法：EVAL_DIR=目录 sh task-status.sh [tasks.md]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
FILE=${1:-"$ROOT/docs/harness/artifacts/tasks.md"}
EVAL_DIR=${EVAL_DIR:-"$ROOT/docs/harness/artifacts"}
fail=0

for sec in todo doing done; do
  if ! grep -q "^## $sec" "$FILE"; then echo "FAIL 缺少 $sec 分区"; fail=1; fi
done

ids=$(grep -E '^- [A-Z][0-9]+-[0-9]+ ' "$FILE" | awk '{print $2}' | sort)
[ -n "$ids" ] || { echo "FAIL 没有功能点"; exit 1; }
dup=$(printf '%s\n' "$ids" | uniq -d)
if [ -n "$dup" ]; then echo "FAIL ID 重复：$dup"; fail=1; fi

# doing 行必须写当前动作
noaction=$(awk '/^## doing/{f=1;next} /^## /{f=0} f && /^- [A-Z][0-9]+-[0-9]+ / && $0 !~ / — .+/ {print $2}' "$FILE")
[ -z "$noaction" ] || { echo "FAIL doing 项缺当前动作：$noaction"; fail=1; }

# done 证据实体校验
awk '/^## done/{f=1;next} /^## /{f=0} f && /^- [A-Z][0-9]+-[0-9]+ / {
  ev=$0; sub(/.*证据：/, "", ev); print $2 "|" ev
}' "$FILE" | sh "$ROOT/docs/harness/checks/evidence-check.sh" || fail=1

# done 必须有关联功能点的 evaluation PASS（人工确认豁免）
evfiles=$(find "$EVAL_DIR" -type f \( -name 'evaluation.md' -o -name 'evaluation-*.md' \) | sort)
for id in $(awk '/^## done/{f=1;next} /^## /{f=0} f && /^- [A-Z][0-9]+-[0-9]+ /{print $2}' "$FILE"); do
  [ "$id" = "H0-05" ] && continue
  found=0
  for ef in $evfiles; do
    if grep -q "关联功能点：$id 结论：PASS" "$ef"; then found=1; break; fi
  done
  [ "$found" -eq 1 ] || { echo "FAIL $id 已 done 但无 evaluation PASS"; fail=1; }
done

[ "$fail" -eq 0 ] || { echo "task-status 失败"; exit 1; }
echo "task-status 通过（功能点 $(printf '%s\n' "$ids" | wc -l | tr -d ' ') 个）"
