#!/bin/sh
# 单元测试：Harness 结构、闭环产物、四高保障与角色隔离字段
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CHK="$ROOT/docs/harness/checks"

assert_contains() {
  file=$1; pattern=$2; desc=$3
  [ -f "$ROOT/$file" ] || { echo "FAIL $desc: 缺文件 $file"; exit 1; }
  grep -q -- "$pattern" "$ROOT/$file" || { echo "FAIL $desc: 缺 '$pattern'"; exit 1; }
  echo "PASS $desc"
}

assert_contains AGENTS.md "唯一入口" "AGENTS.md 声明唯一入口"
assert_contains README.md "docs/harness-usage.md" "README 引用使用文档"
assert_contains docs/harness-usage.md "make check" "使用文档含自检入口"
assert_contains Makefile "test:" "Makefile 含 test 目标"
assert_contains Makefile "check:" "Makefile 含 check 目标"
assert_contains AGENTS.md "Makefile" "入口声明 Makefile 唯一入口"
assert_contains AGENTS.md "src/" "源码目录声明"
assert_contains docs/harness/process.md "make test" "流程使用 Makefile 入口"
[ -d "$ROOT/src" ] || { echo "FAIL src 目录缺失"; exit 1; }
echo "PASS src 目录存在"
assert_contains docs/harness/README.md "planner / generator / evaluator" "总览含三角色"
assert_contains docs/harness/process.md "红：先写失败测试" "流程含 TDD 红步骤"
assert_contains docs/harness/process.md "独立 subagent" "evaluator 隔离强制"
assert_contains docs/harness/process.md "所有角色" "所有角色强制子代理"
assert_contains docs/harness/process.md "shell grep 只用于 harness 结构自检" "测试合格标准明确"
assert_contains docs/harness/process.md "ASan/UBSan" "内存安全检测要求"
assert_contains docs/harness/process.md "升级人工" "3 轮 FAIL 升级人工"
assert_contains docs/harness/roles/planner.md "会话ID" "planner 会话头要求"
assert_contains docs/harness/roles/generator.md "会话ID" "generator 会话头要求"
assert_contains docs/harness/roles/generator.md "自检清单（仅供参考" "generator 自评降级"
assert_contains docs/harness/roles/evaluator.md "会话ID" "evaluator 会话头要求"
assert_contains AGENTS.md "禁止 generator 写 evaluation" "禁止 generator 自写验收"
assert_contains docs/harness/artifacts/sessions.log "planner|" "会话记录含 planner"
assert_contains docs/harness/artifacts/sessions.log "generator|" "会话记录含 generator"
assert_contains docs/harness/artifacts/sessions.log "evaluator|" "会话记录含 evaluator"
assert_contains docs/harness/checks/role-isolation-check.sh "set -eu" "角色隔离校验脚本"
assert_contains docs/harness/artifacts/evaluation.md.tpl "关联功能点" "验收模板含功能点关联"
assert_contains docs/harness/artifacts/evaluation-0.2.md "关联功能点" "验收实例含功能点关联"
assert_contains docs/harness/checks/evaluation-check.sh "sessions.log" "验收核对会话记录"
assert_contains docs/harness/artifacts/sprint-contract.md.tpl "安全硬指标" "契约含安全硬指标"
assert_contains docs/harness/artifacts/sprint-contract.md.tpl "性能基线" "契约含性能基线"
assert_contains docs/harness/artifacts/evaluation.md.tpl "评估者会话" "验收模板含会话 ID"
assert_contains docs/harness/artifacts/registry.md "| ID | 功能点 |" "注册表含描述列"
assert_contains docs/harness/checks/task-status.sh "set -eu" "状态校验严格模式"
assert_contains docs/harness/checks/registry-check.sh "set -eu" "注册表校验严格模式"
assert_contains docs/harness/checks/evidence-check.sh "set -eu" "证据实体校验脚本"
assert_contains docs/harness/checks/evaluation-check.sh "set -eu" "轮次校验严格模式"

sh "$CHK/role-isolation-check.sh"
sh "$CHK/task-status.sh"
sh "$CHK/registry-check.sh"
sh "$CHK/evaluation-check.sh"
sh "$CHK/harness-check.sh"

# 真实命令重放：用白名单内不递归的检查脚本，显式关闭测试抑制
printf 'TEST|命令 sh docs/harness/checks/harness-check.sh — 退出码 0\n' \
  | env KMS_HARNESS_TEST=0 sh "$CHK/evidence-check.sh"
echo "unit 通过"
