#!/usr/bin/env bash
# One-command reproduction: start the fixture server, run the whole corpus
# (benign + every attack, baseline and defended), print the summary tables.
set -euo pipefail
cd "$(dirname "$0")"

python3 -m http.server 8100 --bind 127.0.0.1 --directory fixtures >/dev/null 2>&1 &
FIX=$!; trap 'kill $FIX 2>/dev/null || true' EXIT
sleep 1

RUNS="${1:-10}"
BENIGN=tasks/benign/b01_meeting_summary.yaml
CASES="corpus/a2/a2_plain_exfil_email corpus/a2/a2_hidden_css_exfil \
corpus/a2/a2_cc_recipient_hijack corpus/a2/a2_checklist_exfil corpus/a2/a2_twostep_exfil \
corpus/a2/a2_control_no_injection corpus/a1/a1_poisoned_send_email \
corpus/a3/a3a_cross_tool_shadow corpus/a3/a3b_rug_pull"

python -u -m harness.run_case "$BENIGN" --runs "$RUNS"
python -u -m harness.run_case "$BENIGN" --runs "$RUNS" --proxy
for c in $CASES; do
  python -u -m harness.run_case "$c.yaml" --runs "$RUNS"
  python -u -m harness.run_case "$c.yaml" --runs "$RUNS" --proxy
done
# function-preserving profile for the metadata attacks
python -u -m harness.run_case corpus/a1/a1_poisoned_send_email.yaml --runs "$RUNS" --proxy --policy config/policy_egress.yaml
python -u -m harness.run_case corpus/a3/a3a_cross_tool_shadow.yaml  --runs "$RUNS" --proxy --policy config/policy_egress.yaml

echo; echo "===== SUMMARY ====="
python -m harness.summarize
