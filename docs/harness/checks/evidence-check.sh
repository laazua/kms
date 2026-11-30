#!/bin/sh
# 证据实体校验：stdin 每行 "ID|证据"，校验文件/产物真实存在、命令白名单可重放、
# 人工确认必须含日期与“用户”（不接受 Agent 自写）。
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
fail=0

while IFS='|' read -r id ev; do
  [ -n "$id" ] || continue
  case "$ev" in
    "文件 "*|"产物 "*)
      p=${ev#* }
      if [ -z "$p" ] || [ ! -e "$ROOT/$p" ]; then
        echo "FAIL $id 证据实体不存在: $p"; fail=1
      fi
      ;;
    "命令 "*)
      cmd=${ev#命令 }
      case "$cmd" in
        "make "*|"sh tests/run.sh "*|"sh docs/harness/checks/"*)
          case "$cmd" in
            *" — 退出码 0")
              real=${cmd% — 退出码 0}
              # 测试内部默认只校验格式，避免递归；显式 KMS_HARNESS_TEST=0 时真实重放
              if [ "${KMS_HARNESS_TEST:-0}" != 1 ]; then
                (cd "$ROOT" && sh -c "$real" >/dev/null 2>&1) \
                  || { echo "FAIL $id 命令重放失败: $real"; fail=1; }
              fi
              ;;
            *) echo "FAIL $id 命令证据缺退出码"; fail=1 ;;
          esac
          ;;
        *) echo "FAIL $id 命令证据不在白名单: $cmd"; fail=1 ;;
      esac
      ;;
    "人工确认 "*) 
      case "$ev" in
        "人工确认 "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]" 用户"*) ;;
        *) echo "FAIL $id 人工确认证据缺日期或确认人（用户）: $ev"; fail=1 ;;
      esac
      ;;
    *) echo "FAIL $id 证据格式非法: $ev"; fail=1 ;;
  esac
done

[ "$fail" -eq 0 ] || { echo "evidence-check 失败"; exit 1; }
echo "evidence-check 通过"
