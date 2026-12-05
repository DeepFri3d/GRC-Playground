#!/usr/bin/env python3
"""Control coverage for the GRC Playground.

Reads controls/catalog.yaml (which policy implements which NIST SP 800-53
controls) and reports, for every control in a baseline, whether it is
automated, only documented, or uncovered.

    python3 scripts/control_coverage.py check
    python3 scripts/control_coverage.py report [--baseline moderate] [--family AC IA]
                                               [--format md|json] [--evidence evidence/manifest.json]
                                               [-o FILE]
    python3 scripts/control_coverage.py oscal [-o FILE]

`check` exits 1 if the catalog is broken or has drifted from the repo: a file
it names is missing, a control id is not in 800-53, a lab's controls differ
from scripts/policy-labs.sh, or a Rego policy is not in the catalog at all.

`report --evidence` adds the result of the last evidence run (the manifest
written by scripts/policy-labs.sh) to each automated control.

`oscal` writes the catalog as an OSCAL 1.1.3 component definition.
"""
import argparse
import datetime as dt
import json
import pathlib
import re
import sys
import uuid

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = ROOT / "controls" / "catalog.yaml"
NIST = ROOT / "controls" / "nist" / "sp800-53r5.json"
LABS_SCRIPT = ROOT / "scripts" / "policy-labs.sh"
POLICY_DIR = "Policy-As-Code"

AUTOMATED, DOCUMENTED, UNCOVERED = "automated", "documented", "uncovered"
STATUSES = (AUTOMATED, DOCUMENTED, UNCOVERED)
BASELINES = ("low", "moderate", "high", "all")
OSCAL_VERSION = "1.1.3"
UUID_NS = uuid.UUID("6b1f1c3e-6f7a-4b55-9d0e-2f63c1a0e001")

LABEL = re.compile(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$")


def to_oscal_id(label):
    """AC-6(10) -> ac-6.10. Returns None for anything that isn't a control label."""
    m = LABEL.match(label.strip())
    if not m:
        return None
    family, num, enh = m.groups()
    return f"{family.lower()}-{num}" + (f".{enh}" if enh else "")


def sort_key(oscal_id):
    family, rest = oscal_id.split("-", 1)
    parts = rest.split(".")
    return (family, int(parts[0]), int(parts[1]) if len(parts) > 1 else 0)


# --------------------------------------------------------------------------
# Loading


def load_nist(path=NIST):
    return json.loads(pathlib.Path(path).read_text())


def load_catalog(path=CATALOG):
    return yaml.safe_load(pathlib.Path(path).read_text())


def load_labs(path=LABS_SCRIPT):
    """Lab id -> set of control labels, from the LABS array in policy-labs.sh."""
    labs = {}
    text = pathlib.Path(path).read_text()
    block = re.search(r"^LABS=\((.*?)^\)", text, re.S | re.M)
    if not block:
        return labs
    for line in block.group(1).splitlines():
        m = re.match(r'\s*"([^"|]+)\|([^"|]*)\|', line)
        if m:
            labs[m.group(1)] = set(m.group(2).split())
    return labs


# --------------------------------------------------------------------------
# Validation


def validate(catalog, nist, root=ROOT, labs=None):
    """Returns (errors, warnings). Errors make `check` fail."""
    errors, warnings = [], []
    controls = nist["controls"]
    if labs is None:
        labs = load_labs(root / "scripts" / "policy-labs.sh")

    def known(label, where):
        cid = to_oscal_id(label)
        if cid is None:
            errors.append(f"{where}: '{label}' is not a control id like AC-6 or AC-6(10)")
        elif cid not in controls:
            errors.append(f"{where}: {label} is not in {nist['source']['publication']}")
        elif controls[cid]["withdrawn"]:
            errors.append(f"{where}: {label} was withdrawn from {nist['source']['publication']}")
        else:
            return True
        return False

    def exists(rel, where):
        if not (root / rel).is_file():
            errors.append(f"{where}: file not found: {rel}")

    if catalog.get("schema_version") != 1:
        errors.append("catalog: schema_version must be 1")
    policies = catalog.get("policies") or []
    if not policies:
        errors.append("catalog: no policies")

    seen, referenced, evidence_labs = set(), set(), {}
    for i, p in enumerate(policies):
        pid = p.get("id") or f"policies[{i}]"
        if pid in seen:
            errors.append(f"{pid}: duplicate policy id")
        seen.add(pid)
        impl = p.get("implementation")
        if impl not in (AUTOMATED, DOCUMENTED):
            errors.append(f"{pid}: implementation must be automated or documented, not {impl!r}")
        if not p.get("title"):
            errors.append(f"{pid}: missing title")

        for key in ("policy", "docs"):
            if p.get(key):
                exists(p[key], pid)
        for t in p.get("tests") or []:
            exists(t, pid)
        if p.get("policy"):
            referenced.add(p["policy"])

        if impl == AUTOMATED:
            if not p.get("policy"):
                errors.append(f"{pid}: automated but names no policy file")
            if not p.get("tests"):
                warnings.append(f"{pid}: no unit tests, so its controls are reported as documented")
            if not p.get("evidence_lab"):
                warnings.append(f"{pid}: no evidence_lab, so its controls are reported as documented")
        elif not p.get("docs"):
            errors.append(f"{pid}: documented but names no docs file")

        mapped = set()
        if not p.get("controls"):
            errors.append(f"{pid}: maps no controls")
        for c in p.get("controls") or []:
            label = c.get("id", "")
            if known(label, pid):
                if label in mapped:
                    errors.append(f"{pid}: {label} is mapped twice")
                mapped.add(label)
            if not c.get("rationale"):
                errors.append(f"{pid}: {label} has no rationale")
        for d in p.get("disputed") or []:
            label = d.get("id", "")
            known(label, f"{pid} (disputed)")
            if label in mapped:
                errors.append(f"{pid}: {label} is both mapped and disputed")
            if not d.get("reason"):
                errors.append(f"{pid}: disputed {label} has no reason")
            if d.get("claimed_in"):
                exists(d["claimed_in"], f"{pid} (disputed {label})")

        lab = p.get("evidence_lab")
        if lab:
            evidence_labs[lab] = pid
            if lab not in labs:
                errors.append(f"{pid}: evidence_lab '{lab}' is not in scripts/policy-labs.sh")
            elif labs[lab] != mapped:
                errors.append(
                    f"{pid}: controls differ from scripts/policy-labs.sh "
                    f"(catalog {' '.join(sorted(mapped)) or '-'}; "
                    f"policy-labs.sh {' '.join(sorted(labs[lab])) or '-'})"
                )

    for lab in sorted(set(labs) - set(evidence_labs)):
        errors.append(f"scripts/policy-labs.sh: lab '{lab}' is not in the catalog")

    policy_root = root / POLICY_DIR
    if policy_root.is_dir():
        for rego in sorted(policy_root.rglob("*.rego")):
            rel = rego.relative_to(root).as_posix()
            if not rego.name.endswith("_test.rego") and rel not in referenced:
                errors.append(f"{rel}: policy is not in the catalog")

    return errors, warnings


# --------------------------------------------------------------------------
# Coverage


def effective(policy):
    """How a policy's controls count: automated only with tests and evidence."""
    if policy.get("implementation") == AUTOMATED and policy.get("tests") and policy.get("evidence_lab"):
        return AUTOMATED
    return DOCUMENTED


def load_evidence(path):
    """Lab id -> {ok, collected_at, commit} from a policy-labs.sh manifest."""
    manifest = json.loads(pathlib.Path(path).read_text())
    out = {}
    for r in manifest.get("results", []):
        entry = out.setdefault(r["lab"], {"ok": True, "collected_at": manifest.get("collected_at"),
                                          "commit": manifest.get("commit")})
        entry["ok"] = entry["ok"] and r.get("failures") == r.get("expected_failures")
    return out


def coverage(catalog, nist, baseline="moderate", families=None, evidence=None):
    controls = nist["controls"]
    families = {f.upper() for f in families} if families else None

    def in_scope(cid):
        c = controls[cid]
        if c["withdrawn"] or (families and c["family"] not in families):
            return False
        return baseline == "all" or baseline in c["baselines"]

    impls, disputed = {}, []
    for p in catalog["policies"]:
        how = effective(p)
        for c in p.get("controls") or []:
            cid = to_oscal_id(c["id"])
            if cid not in controls:
                continue
            ev = None
            if how == AUTOMATED and evidence is not None:
                ev = evidence.get(p["evidence_lab"], {"ok": None})
            impls.setdefault(cid, []).append({
                "policy": p["id"], "title": p["title"], "implementation": how,
                "declared": p.get("implementation"), "rationale": c.get("rationale", ""),
                "evidence": ev,
            })
        for d in p.get("disputed") or []:
            disputed.append({"policy": p["id"], "control": d["id"], "reason": d.get("reason", ""),
                             "claimed_in": d.get("claimed_in")})

    rows = []
    for cid in sorted((c for c in controls if in_scope(c)), key=sort_key):
        found = impls.get(cid, [])
        if any(i["implementation"] == AUTOMATED for i in found):
            status = AUTOMATED
        elif found:
            status = DOCUMENTED
        else:
            status = UNCOVERED
        c = controls[cid]
        rows.append({"id": cid, "label": c["label"], "title": c["title"], "family": c["family"],
                     "status": status, "implementations": found})

    scoped = {r["id"] for r in rows}
    outside = [
        {"id": cid, "label": controls[cid]["label"], "title": controls[cid]["title"],
         "baselines": controls[cid]["baselines"], "implementations": found}
        for cid, found in sorted(impls.items(), key=lambda kv: sort_key(kv[0]))
        if cid not in scoped and (not families or controls[cid]["family"] in families)
    ]

    totals = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    by_family = {}
    for r in rows:
        fam = by_family.setdefault(r["family"], {s: 0 for s in STATUSES})
        fam[r["status"]] += 1

    return {
        "framework": nist["source"]["publication"],
        "catalog_version": nist["source"]["catalog_version"],
        "baseline": baseline,
        "families": sorted(families) if families else None,
        "totals": {**totals, "total": len(rows)},
        "by_family": by_family,
        "controls": rows,
        "mapped_outside_scope": outside,
        "disputed": disputed,
    }


# --------------------------------------------------------------------------
# Output


def pct(n, total):
    return f"{(100 * n / total):.1f}%" if total else "-"


def evidence_cell(impls):
    evs = [i["evidence"] for i in impls if i["implementation"] == AUTOMATED and i["evidence"] is not None]
    if not evs:
        return "-"
    if any(e["ok"] is None for e in evs):
        return "no evidence in manifest"
    if all(e["ok"] for e in evs):
        return f"as expected ({evs[0]['collected_at']})"
    return "**UNEXPECTED**"


def markdown(cov, nist, family_names, generated_at, evidence_path=None):
    t = cov["totals"]
    scope = "all controls" if cov["baseline"] == "all" else f"{cov['baseline'].upper()} baseline"
    if cov["families"]:
        scope += f", families {', '.join(cov['families'])}"
    out = [
        "# Control coverage report",
        "",
        f"- Framework: {cov['framework']} (catalog {cov['catalog_version']}, "
        f"oscal-content `{nist['source']['oscal_content_commit'][:12]}`)",
        f"- Scope: {scope}, {t['total']} controls",
        f"- Generated: {generated_at}",
    ]
    if evidence_path:
        out.append(f"- Evidence: `{evidence_path}`")
    out += [
        "",
        "| Status | Controls | Share |",
        "|--------|---------:|------:|",
    ]
    for s in STATUSES:
        out.append(f"| {s.capitalize()} | {t[s]} | {pct(t[s], t['total'])} |")

    out += ["", "## By family", "", "| Family | Automated | Documented | Uncovered | Total |",
            "|--------|----------:|-----------:|----------:|------:|"]
    for fam in sorted(cov["by_family"]):
        f = cov["by_family"][fam]
        out.append(f"| {fam} {family_names.get(fam, '')} | {f[AUTOMATED]} | {f[DOCUMENTED]} | "
                   f"{f[UNCOVERED]} | {sum(f.values())} |")

    def impl_list(impls, how):
        return ", ".join(f"`{i['policy']}`" for i in impls if i["implementation"] == how)

    auto = [r for r in cov["controls"] if r["status"] == AUTOMATED]
    out += ["", "## Automated", ""]
    if auto:
        out += ["| Control | Title | Policies | Also documented by | Last evidence run |",
                "|---------|-------|----------|--------------------|----------|"]
        for r in auto:
            out.append(f"| {r['label']} | {r['title']} | {impl_list(r['implementations'], AUTOMATED)} | "
                       f"{impl_list(r['implementations'], DOCUMENTED) or '-'} | "
                       f"{evidence_cell(r['implementations'])} |")
    else:
        out.append("None.")

    docd = [r for r in cov["controls"] if r["status"] == DOCUMENTED]
    out += ["", "## Documented only", "",
            "Written down, but nothing in CI checks it.", ""]
    if docd:
        out += ["| Control | Title | Documented by | Why not automated |",
                "|---------|-------|---------------|-------------------|"]
        for r in docd:
            why = "; ".join(
                f"`{i['policy']}`: " + ("declared automated, but has no unit tests or evidence lab"
                                        if i["declared"] == AUTOMATED else "documentation only")
                for i in r["implementations"])
            out.append(f"| {r['label']} | {r['title']} | {impl_list(r['implementations'], DOCUMENTED)} | {why} |")
    else:
        out.append("None.")

    if cov["mapped_outside_scope"]:
        out += ["", "## Mapped but outside this scope", "",
                "| Control | Title | Baselines | Policies |", "|---------|-------|-----------|----------|"]
        for r in cov["mapped_outside_scope"]:
            out.append(f"| {r['label']} | {r['title']} | {', '.join(r['baselines']) or 'none'} | "
                       f"{', '.join('`' + i['policy'] + '`' for i in r['implementations'])} |")

    if cov["disputed"]:
        out += ["", "## Disputed claims", "",
                "Controls a lab README claims that its policy does not implement. They do not count as coverage.",
                "", "| Policy | Claimed control | Why it doesn't hold |", "|--------|-----------------|---------------------|"]
        for d in cov["disputed"]:
            out.append(f"| `{d['policy']}` | {d['control']} | {d['reason']} |")

    out += ["", "## Uncovered", ""]
    unc = [r for r in cov["controls"] if r["status"] == UNCOVERED]
    if not unc:
        out.append("None.")
    for fam in sorted({r["family"] for r in unc}):
        items = [r for r in unc if r["family"] == fam]
        out += [f"<details><summary>{fam} {family_names.get(fam, '')} ({len(items)})</summary>", ""]
        out += [f"- {r['label']} {r['title']}" for r in items]
        out += ["", "</details>", ""]
    return "\n".join(out).rstrip() + "\n"


def oscal(catalog, nist, generated_at):
    """The catalog as an OSCAL component definition: one component per policy."""
    source = nist["source"]["files"][0]["url"]
    components = []
    for p in catalog["policies"]:
        how = effective(p)
        reqs = []
        for c in p.get("controls") or []:
            cid = to_oscal_id(c["id"])
            req = {
                "uuid": str(uuid.uuid5(UUID_NS, f"{p['id']}/{cid}")),
                "control-id": cid,
                "description": c["rationale"],
                "props": [{"name": "implementation-status", "ns": "https://github.com/DeepFri3d/GRC-Playground",
                           "value": how}],
            }
            reqs.append(req)
        links = [{"href": f"../{p[k]}", "rel": "reference", "text": k}
                 for k in ("policy", "docs") if p.get(k)]
        links += [{"href": f"../{t}", "rel": "reference", "text": "tests"} for t in p.get("tests") or []]
        comp = {
            "uuid": str(uuid.uuid5(UUID_NS, p["id"])),
            "type": "software" if how == AUTOMATED else "guidance",
            "title": p["title"],
            "description": f"{p['id']} ({how})",
            "control-implementations": [{
                "uuid": str(uuid.uuid5(UUID_NS, f"{p['id']}/implementation")),
                "source": source,
                "description": f"{catalog['framework']} controls implemented by {p['id']}.",
                "implemented-requirements": reqs,
            }],
        }
        if links:
            comp["links"] = links
        components.append(comp)
    return {
        "component-definition": {
            "uuid": str(uuid.uuid5(UUID_NS, "component-definition")),
            "metadata": {
                "title": "GRC Playground policy-as-code control implementations",
                "last-modified": generated_at,
                "version": "1.0.0",
                "oscal-version": OSCAL_VERSION,
            },
            "components": components,
        }
    }


# --------------------------------------------------------------------------
# CLI


def write(text, dest):
    if dest:
        pathlib.Path(dest).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(dest).write_text(text)
    else:
        sys.stdout.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Control coverage for the GRC Playground.")
    parser.add_argument("--catalog", default=CATALOG, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="validate the catalog against the repo")
    rep = sub.add_parser("report", help="coverage report")
    rep.add_argument("--baseline", choices=BASELINES, help="default: the catalog's default_baseline")
    rep.add_argument("--family", nargs="+", metavar="FAM", help="only these families, e.g. AC IA SC")
    rep.add_argument("--format", choices=("md", "json"), default="md")
    rep.add_argument("--evidence", help="manifest.json from scripts/policy-labs.sh evidence")
    rep.add_argument("-o", "--output")
    osc = sub.add_parser("oscal", help="OSCAL component definition")
    osc.add_argument("-o", "--output")
    args = parser.parse_args(argv)

    catalog, nist = load_catalog(args.catalog), load_nist()
    errors, warnings = validate(catalog, nist)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)

    if args.cmd == "check":
        n = len(catalog.get("policies") or [])
        print(f"{'FAILED' if errors else 'OK'}: {n} policies, {len(errors)} error(s), {len(warnings)} warning(s)")
        return 1 if errors else 0
    if errors:
        print("Fix the catalog errors above first (run `check`).", file=sys.stderr)
        return 1

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if args.cmd == "oscal":
        write(json.dumps(oscal(catalog, nist, now), indent=2) + "\n", args.output)
        return 0

    evidence = load_evidence(args.evidence) if args.evidence else None
    cov = coverage(catalog, nist, args.baseline or catalog.get("default_baseline", "moderate"),
                   args.family, evidence)
    if args.format == "json":
        write(json.dumps({"generated_at": now, **cov}, indent=2) + "\n", args.output)
    else:
        write(markdown(cov, nist, nist["families"], now, args.evidence), args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
