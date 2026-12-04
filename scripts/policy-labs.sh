#!/usr/bin/env bash
# Runs every lab's policy unit tests, then evaluates each lab's sample input
# and writes timestamped evidence (JSON, SARIF, a manifest with SHA-256 hashes
# and a Markdown summary) to ./evidence.
#
#   scripts/policy-labs.sh verify     # unit tests only; exits non-zero on failure
#   scripts/policy-labs.sh evidence   # evidence only
#   scripts/policy-labs.sh            # both
#
# The sample inputs are deliberately insecure, so policy violations are the
# expected result and do not fail the run. Broken policies, unreadable inputs
# or a failure count different from the expected one do.
set -euo pipefail

cd "$(dirname "$0")/.."
PAC="Policy-As-Code"
OUT="${EVIDENCE_DIR:-evidence}"

# lab id | NIST 800-53 controls | lab folder | policy (file or folder in the lab) | sample inputs
# Each sample input is written as file:expected-failures. Every sample is
# deliberately insecure, so a sample that stops failing means the control
# stopped working (for example, a policy in the wrong namespace passes silently).
LABS=(
  "lab01-public-s3|AC-3 AC-6 SC-7|$PAC/Lab 01-Deny-Public-S3|deny-public-s3.rego|input.json:1"
  "lab02-open-security-groups|AC-4 AC-6(9) SC-7 SC-7(5)|$PAC/Lab 02-Block-Open-Security-Groups|policy|sample-plan.json:1"
  "iam-policy-audits|AC-3 AC-6 AC-6(10)|$PAC/IAM-Policy-Audits|policy|bad-policy.json:2 iam.tf:0"
  "ia-2-1-mfa-privileged|IA-2(1)|$PAC/ia-2-1-enforcing-mfa-privileged-accounts|policy|iam_config.json:1"
  "ac-12-session-timeout|AC-12|$PAC/ac-12|ac-12.rego|ac-12-bad-config.yaml:1 ac-12-test-input.json:1"
)

verify() {
  local status=0
  for lab in "${LABS[@]}"; do
    IFS='|' read -r id _ dir policy _ <<<"$lab"
    local tests="$dir"
    [[ "$policy" == "policy" ]] && tests="$dir/policy"
    echo "== $id"
    conftest verify --policy "$tests" || status=1
  done
  return $status
}

evidence() {
  rm -rf "$OUT" && mkdir -p "$OUT"
  local commit run_at version
  commit="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
  run_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  version="$(conftest --version | head -1)"

  {
    echo "# Policy-as-code evidence"
    echo
    echo "- Collected: $run_at"
    echo "- Commit: \`$commit\`"
    echo "- Tool: $version"
    echo
    echo "| Lab | Controls | Input | Failures | Expected | Warnings | Result |"
    echo "|-----|----------|-------|---------:|---------:|---------:|--------|"
  } >"$OUT/summary.md"

  local entries=() status=0
  for lab in "${LABS[@]}"; do
    IFS='|' read -r id controls dir policy inputs <<<"$lab"
    for spec in $inputs; do
      local input="${spec%:*}" expected="${spec##*:}"
      local base="$id--${input//\//_}"
      conftest test "$dir/$input" --policy "$dir/$policy" --all-namespaces --no-fail -o json >"$OUT/$base.json"
      conftest test "$dir/$input" --policy "$dir/$policy" --all-namespaces --no-fail -o sarif >"$OUT/$base.sarif"
      local failures warnings
      failures=$(jq '[.[].failures // [] | length] | add' "$OUT/$base.json")
      warnings=$(jq '[.[].warnings // [] | length] | add' "$OUT/$base.json")
      local result="as expected"
      if [[ "$failures" != "$expected" ]]; then
        result="**UNEXPECTED**"
        status=1
        echo "::error::$id $input: expected $expected failure(s), got $failures" >&2
      fi
      echo "| $id | $controls | \`$input\` | $failures | $expected | $warnings | $result |" >>"$OUT/summary.md"
      entries+=("$(jq -n --arg lab "$id" --arg controls "$controls" --arg input "$dir/$input" \
        --argjson failures "$failures" --argjson expected "$expected" --argjson warnings "$warnings" \
        --arg json "$base.json" --arg json_sha256 "$(sha256sum "$OUT/$base.json" | cut -d' ' -f1)" \
        --arg sarif "$base.sarif" --arg sarif_sha256 "$(sha256sum "$OUT/$base.sarif" | cut -d' ' -f1)" \
        '{lab: $lab, controls: ($controls | split(" ")), input: $input, failures: $failures, expected_failures: $expected, warnings: $warnings,
          files: [{path: $json, sha256: $json_sha256}, {path: $sarif, sha256: $sarif_sha256}]}')")
    done
  done

  printf '%s\n' "${entries[@]}" | jq -s --arg run_at "$run_at" --arg commit "$commit" --arg tool "$version" \
    '{collected_at: $run_at, commit: $commit, tool: $tool, results: .}' >"$OUT/manifest.json"
  echo "Evidence written to $OUT/"
  cat "$OUT/summary.md"
  return $status
}

case "${1:-all}" in
  verify) verify ;;
  evidence) evidence ;;
  all) verify && evidence ;;
  *) echo "usage: $0 [verify|evidence|all]" >&2; exit 2 ;;
esac
