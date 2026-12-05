# Control catalog and coverage report

Every lab in this repo claims to satisfy some NIST SP 800-53 controls. This folder turns those claims into data, so you can answer the questions an assessor actually asks:

- Which controls do we enforce automatically, and where is the evidence?
- Which ones are only written down?
- Which ones in our baseline have nothing at all?

## What's here

| File | What it is |
|------|------------|
| [`catalog.yaml`](./catalog.yaml) | The source of truth: each policy, the controls it implements, why, and how (automated or documented). |
| [`nist/sp800-53r5.json`](./nist/sp800-53r5.json) | A trimmed copy of the official NIST 800-53 Rev. 5 catalog (id, title, family, withdrawn) with LOW / MODERATE / HIGH baseline membership. Built by `scripts/update_nist_data.py` from [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content) at a pinned commit, with the SHA-256 of every source file recorded inside. |
| [`../scripts/control_coverage.py`](../scripts/control_coverage.py) | Validates the catalog and produces the coverage report and an OSCAL component definition. |

## Run it

```bash
python3 scripts/control_coverage.py check                      # validate the catalog
python3 scripts/control_coverage.py report                     # MODERATE baseline, Markdown
python3 scripts/control_coverage.py report --baseline low --family AC IA SC
python3 scripts/control_coverage.py report --format json -o coverage.json
python3 scripts/control_coverage.py report --evidence evidence/manifest.json   # after scripts/policy-labs.sh
python3 scripts/control_coverage.py oscal -o component-definition.json
python3 -m unittest discover -s tests                           # tests for the script
```

The script needs PyYAML (`pip install pyyaml`; the devcontainer has it).

## How a control's status is decided

| Status | Rule |
|--------|------|
| **Automated** | At least one policy marked `automated` maps it, **and** that policy has unit tests **and** is wired into `scripts/policy-labs.sh` (its `evidence_lab`), so CI produces evidence for it every run. |
| **Documented** | Only mapped by `documented` entries (a write-up, a procedure), or by an "automated" policy that has no tests or no evidence. A Rego file nobody runs is not evidence. |
| **Uncovered** | In the selected baseline and mapped by nothing. |

Controls a README claims but the policy doesn't actually implement go under `disputed`, with the reason. They are shown in the report and never count as coverage. Reading those reasons is a quick lesson in why control mapping needs a second pair of eyes.

## What `check` catches

`check` (run in CI) fails when the catalog drifts from the repo:

- a file it names (policy, tests, docs) is missing;
- a control id is malformed, not in 800-53 Rev. 5, or withdrawn;
- a lab's controls differ from the `LABS` list in `scripts/policy-labs.sh` (which labels the evidence);
- a lab in `policy-labs.sh`, or a `.rego` policy under `Policy-As-Code/`, isn't in the catalog;
- a control is both mapped and disputed, or a mapping has no rationale.

## Add a policy

1. Write the policy and its `*_test.rego` unit tests.
2. Add the lab to `LABS` in `scripts/policy-labs.sh` with its sample input and expected failures.
3. Add an entry to `catalog.yaml` with the same controls and a one-line rationale for each.
4. Run `check`, then `report`, and watch the control move from uncovered to automated.

## OSCAL

`oscal` writes the catalog as an [OSCAL 1.1.3 component definition](https://pages.nist.gov/OSCAL/resources/concepts/layer/implementation/component-definition/): one component per policy, one implemented requirement per control, with stable UUIDs so the output only changes when the catalog does. CI validates it against NIST's published JSON schema with `scripts/validate_oscal.py` and uploads it with the rest of the evidence.
