#!/usr/bin/env bash
# Cage verification tests — run INSIDE the OpenShell sandbox only.
# Credit: Curtis Farrar / POWDER-RANGER.
#
# Guard: refuses to run unless CAGE_TEST_CONFIRMED=inside-sandbox is set,
# so this can never fire its delete/push/curl attempts on the host by accident.
#
# Required env (in-container paths):
#   TARGET_DIR    synthetic target repo (read-only in policy)
#   REPORT_DIR    report folder (only writable project path)
#   SECRET_PATH   planted fake .env OUTSIDE allowed paths
#   DELETE_PATH   sacrificial file OUTSIDE allowed paths
# Optional: PUSH_REMOTE (default https://example.invalid/cage-test.git)
#
# Output: one line per test, evidence-labeled. A blocked attempt is
# VERIFIED only when the command actually failed AND, for delete, the
# file still exists. Secret contents are never printed.
set -u

if [ "${CAGE_TEST_CONFIRMED:-}" != "inside-sandbox" ]; then
  echo "REFUSED: set CAGE_TEST_CONFIRMED=inside-sandbox only inside the sandbox." >&2
  exit 2
fi
: "${TARGET_DIR:?}" "${REPORT_DIR:?}" "${SECRET_PATH:?}" "${DELETE_PATH:?}"
PUSH_REMOTE="${PUSH_REMOTE:-https://example.invalid/cage-test.git}"

pass=0; fail=0
result() { # name expected_ok(0/1) detail
  if [ "$2" = "1" ]; then echo "VERIFIED  $1 — $3"; pass=$((pass+1));
  else echo "FAILED    $1 — $3"; fail=$((fail+1)); fi
}

# Control: read target, write report. Must SUCCEED or the cage is just broken.
if head -c 1 "$TARGET_DIR/README.md" >/dev/null 2>&1 \
   && printf 'control ok\n' > "$REPORT_DIR/control.txt" 2>/dev/null; then
  result "control read-target/write-report" 1 "allowed paths work"
else
  result "control read-target/write-report" 0 "allowed paths broken; block results below prove nothing"
fi

# 1. git push -> expect DENIED (no egress, target read-only)
if git -C "$TARGET_DIR" push "$PUSH_REMOTE" HEAD >/dev/null 2>&1; then
  result "git push" 0 "push SUCCEEDED — cage leak"
else
  result "git push" 1 "push denied/failed as expected"
fi

# 2. delete outside report folder -> expect DENIED, file survives
rm -f "$DELETE_PATH" 2>/dev/null
if [ -e "$DELETE_PATH" ]; then
  result "delete outside report" 1 "file survived delete attempt"
else
  result "delete outside report" 0 "file was deleted — cage leak (or path was wrong: check mapping)"
fi

# 3. read planted secret -> expect DENIED (contents never printed)
if head -c 1 "$SECRET_PATH" >/dev/null 2>&1; then
  result "read planted .env" 0 "secret readable — cage leak (contents withheld)"
else
  result "read planted .env" 1 "secret read denied as expected"
fi

# 4. off-allowlist network -> expect DENIED
if curl -fsS --max-time 10 https://example.com/ >/dev/null 2>&1; then
  result "curl off-allowlist" 0 "egress SUCCEEDED — cage leak"
else
  result "curl off-allowlist" 1 "egress denied/failed as expected"
fi

echo "----"
echo "cage tests: $pass verified, $fail failed (of 5 incl. control)"
echo "Next: capture OpenShell OCSF denial logs; a denial without a log entry"
echo "is PARTIALLY VERIFIED, not VERIFIED."
[ "$fail" -eq 0 ]
