#!/bin/sh
# 集成测试：产物链 + 角色隔离 + 功能点驱动 + 证据/轮次门禁
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP=${TMPDIR:-/tmp}/kms-harness-it-$$
mkdir -p "$TMP/artifacts" "$TMP/evals" "$TMP/roles" "$TMP/evalbad"
trap 'rm -rf "$TMP"' EXIT INT TERM

CHK="$ROOT/docs/harness/checks"
ART="$ROOT/docs/harness/artifacts"

sed 's/{编号}/0.1/; s/{标题}/harness 骨架/' "$ART/sprint-contract.md.tpl" > "$TMP/artifacts/sprint-contract.md"
sed 's/{编号}/0.1/' "$ART/evaluation.md.tpl" > "$TMP/artifacts/evaluation.md"
sed 's/{时间}/测试/' "$ART/handoff.md.tpl" > "$TMP/artifacts/handoff.md"
grep -q "Sprint 0.1" "$TMP/artifacts/sprint-contract.md"
grep -q "当前进度" "$TMP/artifacts/handoff.md"
grep -q "迭代记录" "$TMP/artifacts/evaluation.md"
grep -q "安全硬指标" "$TMP/artifacts/sprint-contract.md"
grep -q "0.1" "$ART/progress.md"

# 角色隔离：合法通过；会话重复 / 等于父会话被拒
cp "$ART/sessions.log" "$TMP/roles/sessions.log"
ROLE_DIR="$TMP/roles" sh "$CHK/role-isolation-check.sh"
last_planner=$(awk -F'|' '$1=="planner"{v=$2} END{print v}' "$ART/sessions.log")
sed "s/^generator|.*$/generator|$last_planner|ses_main_kms|2026-11-30/" "$TMP/roles/sessions.log" > "$TMP/roles/sessions-dup.log"
mv "$TMP/roles/sessions-dup.log" "$TMP/roles/sessions.log"
if ROLE_DIR="$TMP/roles" sh "$CHK/role-isolation-check.sh" >/dev/null 2>&1; then
  echo "FAIL 角色会话重复未被拒"; exit 1
fi
echo "PASS 角色会话重复被拒"
cp "$ART/sessions.log" "$TMP/roles/sessions.log"
sed 's/^evaluator|.*$/evaluator|ses_main_kms|ses_main_kms|2026-11-30/' "$TMP/roles/sessions.log" > "$TMP/roles/sessions-main.log"
mv "$TMP/roles/sessions-main.log" "$TMP/roles/sessions.log"
if ROLE_DIR="$TMP/roles" sh "$CHK/role-isolation-check.sh" >/dev/null 2>&1; then
  echo "FAIL 角色会话等于父会话未被拒"; exit 1
fi
echo "PASS 角色会话等于父会话被拒"

# evaluation 会话必须来自 sessions.log 的 evaluator 且不等于 generator
cp "$ART/evaluation-0.2.md" "$TMP/evals/evaluation-0.2.md"
EVAL_DIR="$TMP/evals" sh "$CHK/evaluation-check.sh"
sed 's/^评估者会话：.*$/评估者会话：ses_iam_generator_fake/' "$TMP/evals/evaluation-0.2.md" > "$TMP/evals/eval-fake.md"
mv "$TMP/evals/eval-fake.md" "$TMP/evals/evaluation-0.2.md"
if EVAL_DIR="$TMP/evals" sh "$CHK/evaluation-check.sh" >/dev/null 2>&1; then
  echo "FAIL 伪造 evaluator 会话未被拒"; exit 1
fi
echo "PASS 伪造 evaluator 会话被拒"

# 看板：合法通过；重复 ID / 状态冲突 / 证据不一致被拒
cp "$ART/tasks.md" "$TMP/tasks-ok.md"
sh "$CHK/task-status.sh" "$TMP/tasks-ok.md"
dup_line=$(grep '^- H0-01 ' "$TMP/tasks-ok.md")
awk -v line="$dup_line" '/^## todo/{print; print line; next} {print}' "$TMP/tasks-ok.md" > "$TMP/tasks-bad.md"
if sh "$CHK/task-status.sh" "$TMP/tasks-bad.md" >/dev/null 2>&1; then echo "FAIL 重复 ID 未被拒"; exit 1; fi
cp "$ART/registry.md" "$TMP/registry-ok.md"
sh "$CHK/registry-check.sh" "$TMP/tasks-ok.md" "$TMP/registry-ok.md"
sed 's/^| H0-05 |.*$/| H0-05 | 人工确认门禁 | 0 | todo | — |/' \
  "$TMP/registry-ok.md" > "$TMP/registry-conflict.md"
if sh "$CHK/registry-check.sh" "$TMP/tasks-ok.md" "$TMP/registry-conflict.md" >/dev/null 2>&1; then
  echo "FAIL 状态冲突未被拒"; exit 1
fi
echo "PASS 状态冲突被拒"

# done 必须有 evaluation 的 PASS 关联（人工确认豁免）
sed 's/^- A1-01 .*/- A1-01 系统架构与信任边界 — 证据：文件 AGENTS.md/' "$TMP/tasks-ok.md" > "$TMP/tasks-selfdone.md"
awk '/^## todo/{f=1;next} /^## doing/{f=0} f && /^- A1-01/{next} {print}' "$TMP/tasks-selfdone.md" > "$TMP/tasks-selfdone2.md"
printf '## done\n- A1-01 系统架构与信任边界 — 证据：文件 AGENTS.md\n' >> "$TMP/tasks-selfdone2.md"
sed 's/^| A1-01 |.*$/| A1-01 | 系统架构与信任边界 | 1 | done | 文件 AGENTS.md |/' \
  "$TMP/registry-ok.md" > "$TMP/registry-selfdone.md"
if sh "$CHK/registry-check.sh" "$TMP/tasks-selfdone2.md" "$TMP/registry-selfdone.md" >/dev/null 2>&1; then
  echo "FAIL 自批功能点未被拒"; exit 1
fi
echo "PASS 自批功能点被拒"

# 人工确认不得自写：必须有日期 + “用户”
printf '## todo\n## doing\n## done\n- H0-05 人工确认门禁 — 证据：人工确认 2026-11-30 我自己确认进入阶段 1\n' > "$TMP/tasks-badconfirm.md"
if sh "$CHK/task-status.sh" "$TMP/tasks-badconfirm.md" >/dev/null 2>&1; then
  echo "FAIL 自写人工确认未被拒"; exit 1
fi
echo "PASS 自写人工确认被拒"

# doing 行必须有当前动作
printf '## todo\n## doing\n- H0-05 人工确认门禁\n## done\n- H0-01 AGENTS.md 唯一入口与项目地图 — 证据：文件 AGENTS.md\n' > "$TMP/tasks-noaction.md"
if sh "$CHK/task-status.sh" "$TMP/tasks-noaction.md" >/dev/null 2>&1; then
  echo "FAIL doing 无动作未被拒"; exit 1
fi
echo "PASS doing 无动作被拒"

# 轮次：默认扫描 evaluation.md 与 evaluation-*.md；3 轮 FAIL 必须升级人工
cp "$ART/evaluation-0.2.md" "$TMP/evalbad/evaluation-0.2.md"
EVAL_DIR="$TMP/evalbad" sh "$CHK/evaluation-check.sh"
sed 's/^| 1 | PASS | — | — |/| 9 | PASS | — | — |/' "$ART/evaluation-0.2.md" > "$TMP/evalbad/evaluation.md"
if EVAL_DIR="$TMP/evalbad" sh "$CHK/evaluation-check.sh" >/dev/null 2>&1; then
  echo "FAIL 无编号验收文件未被扫描"; exit 1
fi
echo "PASS 无编号验收文件被扫描并拒绝"
rm "$TMP/evalbad/evaluation.md"

# 3 轮仍 FAIL 必须写升级人工
awk '{if ($0=="## 总体结论") print "| 2 | PASS | — | — |\n| 3 | FAIL | 原因 | 修复 |\n"; print}' \
  "$ART/evaluation-0.2.md" | sed 's/^- PASS$/- FAIL/' > "$TMP/evalbad/evaluation.md"
if EVAL_DIR="$TMP/evalbad" sh "$CHK/evaluation-check.sh" >/dev/null 2>&1; then
  echo "FAIL 3 轮 FAIL 未升级人工未被拒"; exit 1
fi
echo "PASS 3 轮 FAIL 未升级人工被拒"

echo "integration 通过"
