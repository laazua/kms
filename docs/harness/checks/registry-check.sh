#!/bin/sh
# 注册表校验：与 tasks.md 的 ID/阶段/状态/证据跨文化一致，描述非空，证据实体化，
# done 必须有关联 evaluation PASS（人工确认豁免）。
# 用法：EVAL_DIR=目录 sh registry-check.sh [tasks.md] [registry.md]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
TASKS=${1:-"$ROOT/docs/harness/artifacts/tasks.md"}
REG=${2:-"$ROOT/docs/harness/artifacts/registry.md"}
EVAL_DIR=${EVAL_DIR:-"$ROOT/docs/harness/artifacts"}
fail=0

[ -f "$REG" ] || { echo "FAIL 缺少 $REG"; exit 1; }
grep -q '^| ID | 功能点 |' "$REG" || { echo "FAIL registry.md 缺少表头"; fail=1; }

T=$(mktemp); R=$(mktemp); TS=$(mktemp); RS=$(mktemp); TE=$(mktemp); RE=$(mktemp)
trap 'rm -f "$T" "$R" "$TS" "$RS" "$TE" "$RE"' EXIT INT TERM

awk '
/^## todo/{s="todo";next} /^## doing/{s="doing";next} /^## done/{s="done";next}
/^## /{s=""}
s && /^- [A-Z][0-9]+-[0-9]+ /{print $2, s}
' "$TASKS" | sort > "$T"

awk -F'|' 'function trim(s){sub(/^[ \t]+/,"",s);sub(/[ \t]+$/,"",s);return s}
/^\| [A-Z][0-9]+-[0-9]+ \|/{print trim($2), trim($5)}' "$REG" | sort > "$R"

diff -u "$T" "$R" || { echo "FAIL registry.md 与 tasks.md 的 ID/状态不一致"; fail=1; }
dup=$(awk '{print $1}' "$R" | uniq -d)
[ -z "$dup" ] || { echo "FAIL registry.md ID 重复：$dup"; fail=1; }
bad=$(awk '$2 !~ /^(todo|doing|done)$/ {print $1}' "$R")
[ -z "$bad" ] || { echo "FAIL 状态非法：$bad"; fail=1; }

# 阶段跨文件一致（H0 视为阶段 0）
awk '
/^### 阶段 [0-9]/{s=$0; sub(/^.*阶段 /, "", s); sub(/[^0-9].*$/, "", s)}
/^- [A-Z][0-9]+-[0-9]+ /{st=($2 ~ /^H/) ? "0" : s; print $2, st}
' "$TASKS" | sort > "$TS"
awk -F'|' 'function trim(s){sub(/^[ \t]+/,"",s);sub(/[ \t]+$/,"",s);return s}
/^\| [A-Z][0-9]+-[0-9]+ \|/{print trim($2), trim($4)}' "$REG" | sort > "$RS"
diff -u "$TS" "$RS" || { echo "FAIL registry.md 与 tasks.md 的阶段不一致"; fail=1; }

# 描述非空
awk -F'|' 'function trim(s){sub(/^[ \t]+/,"",s);sub(/[ \t]+$/,"",s);return s}
/^\| [A-Z][0-9]+-[0-9]+ \|/ && trim($3)==""{print trim($2)}' "$REG" | grep . \
  && { echo "FAIL registry.md 功能点描述为空"; fail=1; } || true

# done 证据两处一致，实体可验证
awk '/^## done/{f=1;next} /^## /{f=0} f && /^- [A-Z][0-9]+-[0-9]+ / {
  ev=$0; sub(/.*证据：/, "", ev); print $2 "|" ev
}' "$TASKS" | sort > "$TE"
awk -F'|' 'function trim(s){sub(/^[ \t]+/,"",s);sub(/[ \t]+$/,"",s);return s}
/^\| [A-Z][0-9]+-[0-9]+ \|/ && trim($5)=="done"{print trim($2) "|" trim($6)}' "$REG" | sort > "$RE"
diff -u "$TE" "$RE" || { echo "FAIL registry.md 与 tasks.md 的 done 证据不一致"; fail=1; }
sh "$ROOT/docs/harness/checks/evidence-check.sh" < "$RE" || fail=1

# done 必须有关联 evaluation PASS（人工确认豁免）
evfiles=$(find "$EVAL_DIR" -type f \( -name 'evaluation.md' -o -name 'evaluation-*.md' \) | sort)
for id in $(awk '/^## done/{f=1;next} /^## /{f=0} f && /^- [A-Z][0-9]+-[0-9]+ /{print $2}' "$TASKS"); do
  [ "$id" = "H0-05" ] && continue
  found=0
  for ef in $evfiles; do
    if grep -q "关联功能点：$id 结论：PASS" "$ef"; then found=1; break; fi
  done
  [ "$found" -eq 1 ] || { echo "FAIL $id 已 done 但无 evaluation PASS"; fail=1; }
done

[ "$fail" -eq 0 ] || { echo "registry-check 失败"; exit 1; }
echo "registry-check 通过（$(wc -l < "$R" | tr -d ' ') 个功能点）"
