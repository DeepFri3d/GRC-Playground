#!/usr/bin/env bash
# Collects live branch protection evidence for a GitHub repository, checks it
# against the Rego policy in ./policy and writes a timestamped evidence folder:
#
#   evidence/<repo>/<UTC timestamp>/
#     raw/*.json        every API response, exactly as GitHub returned it
#     requests.json     URL, HTTP status, time and GitHub request id per call
#     input.json        the document the policy evaluates
#     results.json      Conftest output (findings carry their 800-53 controls)
#     summary.md        human-readable result
#     manifest.json     run metadata and a SHA-256 for every file above
#     SHA256SUMS        the same hashes, for `sha256sum -c SHA256SUMS`
#
# Usage:
#   ./collect.sh [--repo owner/name] [--branch name] [--out dir] [--no-fail]
#
# The repo defaults to $GITHUB_REPOSITORY, then to the origin remote. The
# branch defaults to the repo's default branch. The token comes from
# $GITHUB_TOKEN, $GH_TOKEN or `gh auth token`. Reading classic branch
# protection needs a token with Administration: read on the repository.
#
# Exit codes: 0 compliant, 1 findings (unless --no-fail), 2 collection error.
set -euo pipefail

LAB="$(cd "$(dirname "$0")" && pwd)"
API="${GITHUB_API_URL:-https://api.github.com}"
REPO="${GITHUB_REPOSITORY:-}"
BRANCH=""
OUT_ROOT="${EVIDENCE_DIR:-$LAB/evidence}"
FAIL_ON_FINDINGS=1

OUT=""
# Stops the run. A half-written evidence folder is renamed so it is never
# mistaken for a complete one.
die() {
  echo "collect.sh: $*" >&2
  [[ -n "$OUT" && -d "$OUT" ]] && mv "$OUT" "$OUT.incomplete"
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --out) OUT_ROOT="$2"; shift 2 ;;
    --no-fail) FAIL_ON_FINDINGS=0; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

for tool in curl jq conftest; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

# sha256sum on Linux, shasum on older macOS; both print "<hash>  <file>".
if command -v sha256sum >/dev/null; then sha256() { sha256sum "$@"; }; else sha256() { shasum -a 256 "$@"; }; fi

# hash_files <dir> <paths...>: "<hash>  <path>" lines, sorted by path.
hash_files() {
  local dir="$1"; shift
  (cd "$dir" && find "$@" -type f ! -name manifest.json ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort \
    | while IFS= read -r f; do sha256 "$f"; done)
}

if [[ -z "$REPO" ]]; then
  remote="$(git -C "$LAB" remote get-url origin 2>/dev/null || true)"
  REPO="$(sed -E 's#^(https://github\.com/|git@github\.com:)##; s#\.git$##' <<<"$remote")"
fi
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "could not work out the repository; pass --repo owner/name"

TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
if [[ -z "$TOKEN" ]] && command -v gh >/dev/null; then
  TOKEN="$(gh auth token 2>/dev/null || true)"
fi
[[ -n "$TOKEN" ]] || die "no token: set GITHUB_TOKEN or sign in with gh"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_AT="$(sed -E 's/^(....)(..)(..)T(..)(..)(..)Z$/\1-\2-\3T\4:\5:\6Z/' <<<"$STAMP")"
OUT="$OUT_ROOT/${REPO//\//_}/$STAMP"
[[ -e "$OUT" ]] && die "$OUT already exists"
mkdir -p "$OUT/raw"
REQUESTS="$OUT/.requests.jsonl"
: >"$REQUESTS"

# fetch <name> <api path>: saves the body to raw/<name>.json and prints the
# HTTP status. Transport failures (no status at all) stop the run.
fetch() {
  local name="$1" path="$2" headers status
  headers="$(mktemp)"
  status="$(curl -sS --retry 3 --retry-all-errors -o "$OUT/raw/$name.json" -D "$headers" -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -H "User-Agent: grc-playground-evidence-collector" \
    "$API$path")" || { rm -f "$headers"; die "request to $path failed"; }
  [[ -s "$OUT/raw/$name.json" ]] || echo 'null' >"$OUT/raw/$name.json"
  jq -nc --arg name "$name" --arg url "$API$path" --argjson status "$status" \
    --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg request_id "$(awk 'tolower($1)=="x-github-request-id:" {print $2}' "$headers" | tr -d '\r')" \
    '{name: $name, url: $url, status: $status, fetched_at: $at, github_request_id: $request_id}' >>"$REQUESTS"
  rm -f "$headers"
  echo "$status"
}

echo "Collecting branch protection evidence for $REPO"

status="$(fetch repository "/repos/$REPO")"
[[ "$status" == 200 ]] || die "cannot read $REPO (HTTP $status): $(jq -r '.message? // empty' "$OUT/raw/repository.json")"
[[ -n "$BRANCH" ]] || BRANCH="$(jq -r .default_branch "$OUT/raw/repository.json")"
branch_path="$(jq -rn --arg b "$BRANCH" '$b | @uri')"

classic_status="$(fetch classic_protection "/repos/$REPO/branches/$branch_path/protection")"
rules_status="$(fetch branch_rules "/repos/$REPO/rules/branches/$branch_path")"

# Bypass lists live on each ruleset, not on the effective rules.
rulesets='{}'
if [[ "$rules_status" == 200 ]]; then
  for id in $(jq -r '[.[].ruleset_id] | unique | .[]' "$OUT/raw/branch_rules.json"); do
    status="$(fetch "ruleset_$id" "/repos/$REPO/rulesets/$id")"
    rulesets="$(jq -c --arg id "$id" --argjson status "$status" --slurpfile body "$OUT/raw/ruleset_$id.json" \
      '. + {($id): {status: $status, body: $body[0]}}' <<<"$rulesets")"
  done
fi

# --- build the policy input --------------------------------------------------

jq -n \
  --arg branch "$BRANCH" --arg collected_at "$RUN_AT" \
  --slurpfile repo "$OUT/raw/repository.json" \
  --argjson classic_status "$classic_status" --slurpfile classic "$OUT/raw/classic_protection.json" \
  --argjson rules_status "$rules_status" --slurpfile rules "$OUT/raw/branch_rules.json" \
  --argjson rulesets "$rulesets" \
  '{
    collected_at: $collected_at,
    repository: ($repo[0] | {full_name, html_url, default_branch, visibility, archived}),
    branch: $branch,
    classic_protection: {status: $classic_status, body: $classic[0]},
    branch_rules: {status: $rules_status, body: $rules[0]},
    rulesets: $rulesets
  }' >"$OUT/input.json"

jq -s . "$REQUESTS" >"$OUT/requests.json" && rm -f "$REQUESTS"

# --- evaluate ----------------------------------------------------------------

conftest test "$OUT/input.json" --policy "$LAB/policy" --data "$LAB/data" --no-fail -o json \
  | jq --arg f "input.json" 'map(.filename = $f)' >"$OUT/results.json"

failures="$(jq '[.[].failures // [] | length] | add // 0' "$OUT/results.json")"
warnings="$(jq '[.[].warnings // [] | length] | add // 0' "$OUT/results.json")"
successes="$(jq '[.[].successes // 0] | add // 0' "$OUT/results.json")"
result="compliant"
[[ "$failures" -gt 0 ]] && result="non-compliant"

commit="${GITHUB_SHA:-$(git -C "$LAB" rev-parse HEAD 2>/dev/null || echo unknown)}"
tool="$(conftest --version | tr '\n' ' ' | sed 's/ $//')"

{
  echo "# Branch protection evidence: $REPO"
  echo
  echo "- Branch: \`$BRANCH\`"
  echo "- Collected: $RUN_AT"
  echo "- Result: **$result** ($failures failing, $warnings warnings, $successes passing checks)"
  echo "- Classic branch protection: HTTP $classic_status; rulesets: HTTP $rules_status, $(jq 'length' <<<"$rulesets") ruleset(s) read"
  echo "- Policy commit: \`$commit\`; tool: $tool"
  echo
  if [[ "$failures" -gt 0 || "$warnings" -gt 0 ]]; then
    echo "| Severity | Check | Controls | Finding |"
    echo "|----------|-------|----------|---------|"
    jq -r '.[] | ((.failures // [])[] | ["fail", .]), ((.warnings // [])[] | ["warn", .])
      | "| \(.[0]) | \(.[1].metadata.check) | \(.[1].metadata.controls | join(", ")) | \(.[1].msg | sub("^\\[[^]]*\\] "; "")) |"' \
      "$OUT/results.json"
  else
    echo "No findings."
  fi
} >"$OUT/summary.md"

# --- manifest and hashes -------------------------------------------------------

hash_files "$OUT" . >"$OUT/SHA256SUMS"
policy_hashes="$(hash_files "$LAB" policy data | jq -Rn '[inputs | capture("^(?<sha256>[0-9a-f]{64})  (?<path>.+)$")]')"

jq -n \
  --arg collected_at "$RUN_AT" --arg repo "$REPO" --arg branch "$BRANCH" \
  --arg result "$result" --argjson failures "$failures" --argjson warnings "$warnings" --argjson successes "$successes" \
  --arg commit "$commit" --arg tool "$tool" --arg run_url "${GITHUB_SERVER_URL:-}${GITHUB_RUN_ID:+/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID}" \
  --argjson policy "$policy_hashes" \
  --argjson files "$(jq -Rn '[inputs | capture("^(?<sha256>[0-9a-f]{64})  (?<path>.+)$")]' <"$OUT/SHA256SUMS")" \
  '{
    collected_at: $collected_at,
    repository: $repo,
    branch: $branch,
    result: $result,
    failures: $failures,
    warnings: $warnings,
    passing_checks: $successes,
    collector: {commit: $commit, tool: $tool, run_url: (if $run_url == "" then null else $run_url end)},
    policy_files: $policy,
    files: $files
  }' >"$OUT/manifest.json"
(cd "$OUT" && sha256 manifest.json >>SHA256SUMS)

cat "$OUT/summary.md"
echo
echo "Evidence written to $OUT"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  { echo "evidence_dir=$OUT"; echo "result=$result"; } >>"$GITHUB_OUTPUT"
fi

[[ "$result" == "compliant" || "$FAIL_ON_FINDINGS" == 0 ]] || exit 1
