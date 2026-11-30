#!/bin/sh
# 角色隔离校验：sessions.log 中三角色会话必须存在、ses_ 前缀、两两不同、不等于父会话；
# 闭环产物头部必须写角色与会话 ID。sessions.log 由主 Agent 写入，Agent 产物不可写。
# 用法：ROLE_DIR=目录 sh role-isolation-check.sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
DIR=${ROLE_DIR:-"$ROOT/docs/harness/artifacts"}
ART="$ROOT/docs/harness/artifacts"
FILE="$DIR/sessions.log"
fail=0

[ -f "$FILE" ] || { echo "FAIL 缺 $FILE"; exit 1; }
grep -q '^角色|会话ID|父会话|时间$' "$FILE" || { echo "FAIL sessions.log 表头错误"; fail=1; }

for r in planner generator evaluator; do
  grep -q "^$r|" "$FILE" || { echo "FAIL 缺角色 $r 的会话记录"; fail=1; }
done

p=$(awk -F'|' '$1=="planner"{v=$2} END{print v}' "$FILE")
g=$(awk -F'|' '$1=="generator"{v=$2} END{print v}' "$FILE")
e=$(awk -F'|' '$1=="evaluator"{v=$2} END{print v}' "$FILE")
parent=$(awk -F'|' 'NR==2{print $3}' "$FILE")

for pair in "planner:$p" "generator:$g" "evaluator:$e"; do
  id=${pair#*:}
  case "$id" in
    ses_*) ;;
    *) echo "FAIL ${pair%%:*} 会话 ID 非法: $id"; fail=1 ;;
  esac
  if [ "$id" = "$parent" ]; then echo "FAIL ${pair%%:*} 会话等于父会话"; fail=1; fi
done
[ "$p" != "$g" ] && [ "$p" != "$e" ] && [ "$g" != "$e" ] \
  || { echo "FAIL 角色会话未两两不同"; fail=1; }

for f in spec.md sprint-0.2.md evaluation-0.2.md handoff-0.2.md; do
  [ -f "$ART/$f" ] || { echo "FAIL 缺产物 $f"; fail=1; continue; }
  grep -q '^角色：' "$ART/$f" || { echo "FAIL $f 缺角色头"; fail=1; }
  grep -q '^会话ID：' "$ART/$f" || { echo "FAIL $f 缺会话 ID 头"; fail=1; }
done

[ "$fail" -eq 0 ] || { echo "role-isolation-check 失败"; exit 1; }
echo "role-isolation-check 通过"
