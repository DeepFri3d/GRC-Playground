#!/usr/bin/env python3
"""Regenerate controls/nist/sp800-53r5.json from NIST's official OSCAL content.

The coverage report works offline, so it reads a trimmed copy of the NIST SP
800-53 Rev. 5 catalog (id, label, title, family, withdrawn) plus the LOW,
MODERATE and HIGH baseline membership of each control. This script builds that
copy from usnistgov/oscal-content at a pinned commit and records where it came
from and the SHA-256 of every source file, so the data can be re-derived and
checked.

    python3 scripts/update_nist_data.py                 # pinned commit
    python3 scripts/update_nist_data.py --ref <commit>  # move the pin
"""
import argparse
import hashlib
import json
import pathlib
import urllib.request

REPO = "usnistgov/oscal-content"
DEFAULT_REF = "f0de6d8d8c059d374f15e0ae07508d82e370fc1d"
BASE = "nist.gov/SP800-53/rev5/json"
CATALOG = f"{BASE}/NIST_SP-800-53_rev5_catalog.json"
PROFILES = {
    "low": f"{BASE}/NIST_SP-800-53_rev5_LOW-baseline_profile.json",
    "moderate": f"{BASE}/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json",
    "high": f"{BASE}/NIST_SP-800-53_rev5_HIGH-baseline_profile.json",
}
OUT = pathlib.Path(__file__).resolve().parent.parent / "controls" / "nist" / "sp800-53r5.json"


def fetch(ref, path):
    url = f"https://raw.githubusercontent.com/{REPO}/{ref}/{path}"
    with urllib.request.urlopen(url, timeout=60) as resp:
        raw = resp.read()
    return url, hashlib.sha256(raw).hexdigest(), json.loads(raw)


def prop(control, name):
    for p in control.get("props", []):
        if p["name"] == name and p.get("class") != "zero-padded":
            return p["value"]
    return None


def walk(controls, family, out):
    for c in controls:
        out[c["id"]] = {
            "label": prop(c, "label") or c["id"].upper(),
            "title": c["title"],
            "family": family,
            "withdrawn": prop(c, "status") == "withdrawn",
            "baselines": [],
        }
        walk(c.get("controls", []), family, out)


def dump(data):
    """One control per line, so a change to the NIST data reads well in a diff."""
    def enc(value):
        return json.dumps(value, ensure_ascii=False)

    rows = [f"  {enc(k)}: {enc(v)}" for k, v in data["controls"].items()]
    return "\n".join([
        "{",
        f' "source": {enc(data["source"])},',
        f' "families": {enc(data["families"])},',
        ' "controls": {',
        ",\n".join(rows),
        " }",
        "}",
    ]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", default=DEFAULT_REF, help="oscal-content commit to read")
    args = parser.parse_args()

    sources = []
    url, sha, doc = fetch(args.ref, CATALOG)
    catalog = doc["catalog"]
    sources.append({"url": url, "sha256": sha})

    controls, families = {}, {}
    for group in catalog["groups"]:
        families[group["id"].upper()] = group["title"]
        walk(group.get("controls", []), group["id"].upper(), controls)

    for baseline, path in PROFILES.items():
        url, sha, doc = fetch(args.ref, path)
        sources.append({"url": url, "sha256": sha})
        for imp in doc["profile"]["imports"]:
            for inc in imp.get("include-controls", []):
                for cid in inc["with-ids"]:
                    controls[cid]["baselines"].append(baseline)

    data = {
        "source": {
            "publication": "NIST SP 800-53 Rev. 5",
            "catalog_version": catalog["metadata"]["version"],
            "oscal_content_commit": args.ref,
            "files": sources,
        },
        "families": families,
        "controls": controls,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(dump(data))
    counts = {b: sum(b in c["baselines"] for c in controls.values()) for b in PROFILES}
    print(f"Wrote {OUT} ({len(controls)} controls; baselines {counts})")


if __name__ == "__main__":
    main()
