#!/bin/sh
# 回归测试：改动后确认 harness 既有行为、门禁、角色隔离与功能点驱动未被破坏
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CHK="$ROOT/docs/harness/checks"
ART="$ROOT/docs/harness/artifacts"

sh "$ROOT/tests/unit/harness_structure.sh"
sh "$ROOT/tests/integration/harness_workflow.sh"
grep -q "人工确认" "$ROOT/AGENTS.md"
grep -q "## todo" "$ART/tasks.md"
grep -q "| ID | 功能点 |" "$ART/registry.md"
sh "$CHK/role-isolation-check.sh"
sh "$CHK/registry-check.sh"
sh "$CHK/evaluation-check.sh"
echo "regression 通过"
