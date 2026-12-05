# Lab 01: Live Evidence from GitHub Branch Protection

Most policy-as-code labs check a file before it is deployed. This one checks a
system that is already running: it asks the GitHub API how a repository's
default branch is protected right now, judges the answer with Rego, and keeps
the answer, the judgement and their hashes as timestamped audit evidence.

That is the difference between "we have a policy that says changes are
reviewed" and "here is what GitHub reported at 06:17 UTC today, the request IDs
to prove it, and the policy version that judged it".

## Controls

| Check | NIST 800-53 | Fails when |
|-------|-------------|------------|
| `branch-protected` | CM-3, CM-5 | Neither classic branch protection nor an active ruleset covers the branch |
| `pull-request-required` | CM-3, SA-10 | Changes can be pushed without a pull request |
| `approvals` | CM-3, AC-5 | Fewer approving reviews than `min_approvals` (default 1) are required |
| `dismiss-stale-reviews` | CM-3 | An approval survives new commits pushed after it |
| `status-checks` | CM-3, CM-4, SA-11 | No status check has to pass before merge |
| `force-push` | CM-5, AU-9 | History on the branch can be rewritten |
| `deletion` | CM-5, CP-9 | The branch can be deleted |
| `admins-bound` | AC-6, CM-5 | Admins are exempt, or a ruleset has bypass actors (or its bypass list cannot be read) |
| `evidence-readable` | CA-7 | The API would not show the settings, so no conclusion is possible |
| `code-owner-review` (warn) | CM-3 | Code owners do not have to review |
| `conversation-resolution` (warn) | CM-3 | Review threads can stay unresolved at merge |
| `signed-commits` (warn) | SI-7 | Unsigned commits are accepted |

A setting counts as met if classic branch protection **or** a ruleset enforces
it, because GitHub applies both. When the evidence cannot show a setting either
way, the check fails rather than passes: "we couldn't see it" is not evidence of
a control.

## How it works

```
GitHub API ──► raw/*.json ──► input.json ──► Rego (policy/) ──► results.json
   │                                                              │
   └─ requests.json (URL, status, time, GitHub request id)        ▼
                                          summary.md, manifest.json, SHA256SUMS
```

`collect.sh` calls three endpoints, plus one per ruleset:

| Endpoint | Why |
|----------|-----|
| `GET /repos/{owner}/{repo}` | Default branch and visibility |
| `GET /repos/{owner}/{repo}/branches/{branch}/protection` | Classic branch protection. `404 "Branch not protected"` means none; `403` means the token can't see it |
| `GET /repos/{owner}/{repo}/rules/branches/{branch}` | Every active ruleset rule that applies to the branch, from the repo or its organization |
| `GET /repos/{owner}/{repo}/rulesets/{id}` | Each ruleset's bypass list |

## Run it

You need `curl`, `jq`, Conftest 0.69+ and a GitHub token. Classic branch
protection is only readable with **Administration: read** on the repository; a
fine-grained personal access token with read-only *Administration* and
*Metadata* is enough. `gh auth login` as the repo owner also works.

```bash
cd "Evidence-Automation/Lab 01-GitHub-Branch-Protection"

conftest verify --policy policy                 # 22 unit tests
./collect.sh                                     # this repo, default branch
./collect.sh --repo owner/name --branch release  # any repo you can read
```

Each run writes a new folder such as
`evidence/DeepFri3d_GRC-Playground/20261205T080354Z/` (ignored by git) and exits
`0` when compliant, `1` with findings, `2` if collection failed. A folder from a
failed collection is renamed `*.incomplete`.

Check that nobody edited the evidence afterwards:

```bash
cd evidence/<repo>/<timestamp> && sha256sum -c SHA256SUMS
```

Try the policy without calling GitHub:

```bash
conftest test samples/unprotected.json --policy policy --data data
conftest test samples/ruleset-compliant.json --policy policy --data data
```

## In CI

`.github/workflows/branch-protection-evidence.yml` runs the unit tests on every
change to this lab, and collects live evidence daily at 06:17 UTC, on manual
dispatch and on pushes to `main`. Each run:

1. writes the evidence summary to the job summary,
2. signs `manifest.json` with a [GitHub artifact attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations), so `gh attestation verify manifest.json --repo <owner>/<repo>` proves which workflow produced it and when (the manifest in turn hashes every other file),
3. keeps the folder as a 90-day workflow artifact,
4. fails if the branch is not compliant, so a drifted setting shows up as a red run.

The built-in `GITHUB_TOKEN` cannot be given Administration access, so add the
token above as the repository secret `BRANCH_PROTECTION_TOKEN`. Without it the
run still reads rulesets, but reports `evidence-readable` for classic
protection. On a fork, scheduled workflows stay off until you enable Actions on
the fork's Actions tab.

## Exercises

1. Run `./collect.sh` against your fork before changing anything and keep the
   folder: that is your baseline.
2. Protect `main` with a ruleset (Settings → Rules → Rulesets) and run it again.
   Which findings went away, and which did a ruleset alone not fix?
3. If you are the only maintainer, requiring an approval blocks your own pull
   requests. Decide whether to set `min_approvals` to `0` in `data/config.json`,
   and write down why. That note is a risk acceptance, and an auditor will ask
   for it.
4. Add a check of your own, for example that `required_linear_history` is on,
   with a unit test that fails before you write the rule.
