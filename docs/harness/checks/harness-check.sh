#!/bin/sh
# Harness 结构自检：供 tests/ 调用，只读，不修改仓库。
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
fail=0

check() { # 描述 相对路径 必含字符串
  desc=$1; file=$2; pattern=$3
  if [ ! -f "$ROOT/$file" ]; then
    echo "FAIL $desc: 缺少 $file"; fail=1; return
  fi
  if ! grep -q -- "$pattern" "$ROOT/$file"; then
    echo "FAIL $desc: $file 缺少 '$pattern'"; fail=1; return
  fi
  echo "PASS $desc"
}

check "入口指向 harness" AGENTS.md "docs/harness/README.md"
check "入口指向测试" AGENTS.md "tests/"
check "总览含三角色" docs/harness/README.md "planner / generator / evaluator"
for r in planner generator evaluator; do
  check "角色 $r" "docs/harness/roles/$r.md" "# 角色"
done

check "流程含 planner" docs/harness/process.md "planner"
check "流程含 generator" docs/harness/process.md "generator"
check "流程含 evaluator" docs/harness/process.md "evaluator"
check "流程含 TDD" docs/harness/process.md "TDD"
check "流程含 Makefile 唯一入口" docs/harness/process.md "make test"
check "流程含人工确认门禁" docs/harness/process.md "人工确认"
check "evaluator 强制隔离" docs/harness/process.md "独立 subagent"
check "测试合格标准" docs/harness/process.md "shell grep 只用于 harness 结构自检"
check "内存安全检测" docs/harness/process.md "ASan/UBSan"
check "evaluator 触发机制" docs/harness/process.md "sessions.log"
check "所有角色隔离" docs/harness/process.md "所有角色"
check "3 轮 FAIL 升级人工" docs/harness/process.md "升级人工"

for t in spec sprint-contract handoff evaluation; do
  check "模板 $t" "docs/harness/artifacts/$t.md.tpl" "#"
done
check "进度看板" docs/harness/artifacts/progress.md "当前状态"
check "功能点看板" docs/harness/artifacts/tasks.md "## doing"
check "状态注册表" docs/harness/artifacts/registry.md "| ID | 功能点 |"
check "规格实例" docs/harness/artifacts/spec.md "验收标准"
check "契约实例" docs/harness/artifacts/sprint-0.2.md "冻结人"
check "验收实例" docs/harness/artifacts/evaluation-0.2.md "评估者会话"
check "交接实例" docs/harness/artifacts/handoff-0.2.md "当前进度"
check "契约实例安全栏" docs/harness/artifacts/sprint-0.2.md "安全硬指标"
check "契约模板安全栏" docs/harness/artifacts/sprint-contract.md.tpl "安全硬指标"
check "验收模板会话栏" docs/harness/artifacts/evaluation.md.tpl "评估者会话"
check "验收模板功能点关联" docs/harness/artifacts/evaluation.md.tpl "关联功能点"
check "会话记录" docs/harness/artifacts/sessions.log "evaluator|"
check "角色隔离校验脚本" docs/harness/checks/role-isolation-check.sh "set -eu"
check "任务状态校验脚本" docs/harness/checks/task-status.sh "set -eu"
check "注册表校验脚本" docs/harness/checks/registry-check.sh "set -eu"
check "证据实体校验脚本" docs/harness/checks/evidence-check.sh "set -eu"
check "轮次校验脚本" docs/harness/checks/evaluation-check.sh "set -eu"

for d in unit integration regression; do
  if [ -d "$ROOT/tests/$d" ]; then echo "PASS 测试目录 $d"; else echo "FAIL 测试目录 $d"; fail=1; fi
done
if [ -d "$ROOT/src" ]; then echo "PASS 源码目录 src/"; else echo "FAIL 源码目录 src/"; fail=1; fi
check "Makefile 唯一入口" Makefile "test:"
check "Makefile 自检目标" Makefile "check:"

[ "$fail" -eq 0 ] || { echo "harness-check 失败"; exit 1; }
echo "harness-check 全部通过"
