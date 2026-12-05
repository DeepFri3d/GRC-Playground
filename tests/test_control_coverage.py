"""Tests for scripts/control_coverage.py.  Run: python3 -m unittest discover -s tests"""
import copy
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))
import control_coverage as cc  # noqa: E402

NIST = {
    "source": {"publication": "NIST SP 800-53 Rev. 5", "catalog_version": "5.2.0",
               "oscal_content_commit": "0" * 40, "files": [{"url": "https://example/catalog.json"}]},
    "families": {"AC": "Access Control", "SC": "System and Communications Protection"},
    "controls": {
        "ac-1": {"label": "AC-1", "title": "Policy and Procedures", "family": "AC", "withdrawn": False,
                 "baselines": ["low", "moderate", "high"]},
        "ac-3": {"label": "AC-3", "title": "Access Enforcement", "family": "AC", "withdrawn": False,
                 "baselines": ["low", "moderate", "high"]},
        "ac-6": {"label": "AC-6", "title": "Least Privilege", "family": "AC", "withdrawn": False,
                 "baselines": ["moderate", "high"]},
        "ac-6.10": {"label": "AC-6(10)", "title": "Prohibit Non-privileged Users", "family": "AC",
                    "withdrawn": False, "baselines": ["moderate", "high"]},
        "ac-6.4": {"label": "AC-6(4)", "title": "Separate Processing Domains", "family": "AC",
                   "withdrawn": False, "baselines": []},
        "ac-13": {"label": "AC-13", "title": "Supervision and Review", "family": "AC", "withdrawn": True,
                  "baselines": []},
        "sc-7": {"label": "SC-7", "title": "Boundary Protection", "family": "SC", "withdrawn": False,
                 "baselines": ["low", "moderate", "high"]},
    },
}

CATALOG = {
    "schema_version": 1,
    "framework": "NIST SP 800-53 Rev. 5",
    "default_baseline": "moderate",
    "policies": [
        {"id": "s3", "title": "No public buckets", "implementation": "automated",
         "policy": "Policy-As-Code/s3/s3.rego", "tests": ["Policy-As-Code/s3/s3_test.rego"],
         "docs": "Policy-As-Code/s3/README.md", "evidence_lab": "lab-s3",
         "controls": [{"id": "AC-3", "rationale": "r"}, {"id": "SC-7", "rationale": "r"}],
         "disputed": [{"id": "AC-6(10)", "reason": "not it", "claimed_in": "Policy-As-Code/s3/README.md"}]},
        {"id": "breakdown", "title": "AC-6 write-up", "implementation": "documented",
         "docs": "docs/ac-6.md", "controls": [{"id": "AC-6", "rationale": "r"}, {"id": "AC-3", "rationale": "r"}]},
    ],
}

LABS = {"lab-s3": {"AC-3", "SC-7"}}


class Repo:
    """A throwaway repo tree holding the files CATALOG names."""

    def __init__(self, extra=()):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        for rel in ("Policy-As-Code/s3/s3.rego", "Policy-As-Code/s3/s3_test.rego",
                    "Policy-As-Code/s3/README.md", "docs/ac-6.md", *extra):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text("x")

    def validate(self, catalog=CATALOG, labs=LABS):
        return cc.validate(catalog, NIST, root=self.root, labs=labs)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.tmp.cleanup()


class ControlIds(unittest.TestCase):
    def test_labels_convert_to_oscal_ids(self):
        self.assertEqual(cc.to_oscal_id("AC-6"), "ac-6")
        self.assertEqual(cc.to_oscal_id("AC-6(10)"), "ac-6.10")
        self.assertEqual(cc.to_oscal_id(" IA-2(1) "), "ia-2.1")

    def test_bad_labels_rejected(self):
        for bad in ("ac-6", "AC6", "AC-6.10", "AC-6(x)", ""):
            self.assertIsNone(cc.to_oscal_id(bad), bad)

    def test_sort_is_numeric(self):
        ids = ["ac-10", "ac-2", "ac-2.10", "ac-2.2"]
        self.assertEqual(sorted(ids, key=cc.sort_key), ["ac-2", "ac-2.2", "ac-2.10", "ac-10"])


class Validation(unittest.TestCase):
    def test_valid_catalog_passes(self):
        with Repo() as repo:
            self.assertEqual(repo.validate(), ([], []))

    def test_missing_file_is_error(self):
        with Repo() as repo:
            (repo.root / "docs/ac-6.md").unlink()
            errors, _ = repo.validate()
            self.assertTrue(any("file not found: docs/ac-6.md" in e for e in errors), errors)

    def test_unknown_and_withdrawn_controls_are_errors(self):
        cat = copy.deepcopy(CATALOG)
        cat["policies"][1]["controls"] += [{"id": "AC-99", "rationale": "r"}, {"id": "AC-13", "rationale": "r"},
                                           {"id": "ac-3", "rationale": "r"}]
        with Repo() as repo:
            errors, _ = repo.validate(cat)
        self.assertTrue(any("AC-99 is not in" in e for e in errors))
        self.assertTrue(any("AC-13 was withdrawn" in e for e in errors))
        self.assertTrue(any("'ac-3' is not a control id" in e for e in errors))

    def test_drift_from_policy_labs_is_error(self):
        with Repo() as repo:
            errors, _ = repo.validate(labs={"lab-s3": {"AC-3"}, "lab-new": set()})
        self.assertTrue(any("controls differ from scripts/policy-labs.sh" in e for e in errors), errors)
        self.assertTrue(any("lab 'lab-new' is not in the catalog" in e for e in errors), errors)

    def test_unmapped_rego_is_error_but_tests_are_not(self):
        with Repo(extra=("Policy-As-Code/new/new.rego", "Policy-As-Code/new/new_test.rego")) as repo:
            errors, _ = repo.validate()
        self.assertEqual(errors, ["Policy-As-Code/new/new.rego: policy is not in the catalog"])

    def test_mapped_and_disputed_is_error(self):
        cat = copy.deepcopy(CATALOG)
        cat["policies"][0]["disputed"].append({"id": "SC-7", "reason": "r"})
        with Repo() as repo:
            errors, _ = repo.validate(cat)
        self.assertIn("s3: SC-7 is both mapped and disputed", errors)

    def test_missing_rationale_is_error(self):
        cat = copy.deepcopy(CATALOG)
        del cat["policies"][1]["controls"][0]["rationale"]
        with Repo() as repo:
            errors, _ = repo.validate(cat)
        self.assertIn("breakdown: AC-6 has no rationale", errors)

    def test_automated_without_tests_warns(self):
        cat = copy.deepcopy(CATALOG)
        del cat["policies"][0]["tests"]
        with Repo() as repo:
            errors, warnings = repo.validate(cat)
        self.assertEqual(errors, [])
        self.assertTrue(any("no unit tests" in w for w in warnings))

    def test_labs_parsed_from_policy_labs_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = pathlib.Path(tmp, "policy-labs.sh")
            script.write_text('X=1\nLABS=(\n  "a|AC-3 SC-7|dir|p|in:1"\n  # comment\n  "b||dir|p|in:0"\n)\nfoo\n')
            self.assertEqual(cc.load_labs(script), {"a": {"AC-3", "SC-7"}, "b": set()})


class Coverage(unittest.TestCase):
    def status(self, cov):
        return {r["label"]: r["status"] for r in cov["controls"]}

    def test_statuses(self):
        cov = cc.coverage(CATALOG, NIST, "moderate")
        self.assertEqual(self.status(cov), {
            "AC-1": "uncovered", "AC-3": "automated", "AC-6": "documented",
            "AC-6(10)": "uncovered", "SC-7": "automated"})
        self.assertEqual(cov["totals"], {"automated": 2, "documented": 1, "uncovered": 2, "total": 5})
        self.assertEqual(cov["by_family"]["AC"], {"automated": 1, "documented": 1, "uncovered": 2})

    def test_disputed_never_counts(self):
        cov = cc.coverage(CATALOG, NIST, "moderate")
        self.assertEqual(self.status(cov)["AC-6(10)"], "uncovered")
        self.assertEqual([d["control"] for d in cov["disputed"]], ["AC-6(10)"])

    def test_automated_without_tests_counts_as_documented(self):
        cat = copy.deepcopy(CATALOG)
        del cat["policies"][0]["tests"]
        cov = cc.coverage(cat, NIST, "moderate")
        self.assertEqual(self.status(cov)["SC-7"], "documented")
        self.assertIn("declared automated", cc.markdown(cov, NIST, NIST["families"], "now"))

    def test_baseline_and_family_filters(self):
        low = cc.coverage(CATALOG, NIST, "low")
        self.assertEqual(set(self.status(low)), {"AC-1", "AC-3", "SC-7"})
        self.assertEqual([r["label"] for r in low["mapped_outside_scope"]], ["AC-6"])
        sc = cc.coverage(CATALOG, NIST, "all", families=["sc"])
        self.assertEqual(set(self.status(sc)), {"SC-7"})
        self.assertEqual(sc["mapped_outside_scope"], [])
        everything = cc.coverage(CATALOG, NIST, "all")
        self.assertNotIn("AC-13", self.status(everything))  # withdrawn
        self.assertIn("AC-6(4)", self.status(everything))  # in no baseline

    def test_evidence_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = pathlib.Path(tmp, "manifest.json")
            results = [{"lab": "lab-s3", "failures": 1, "expected_failures": 1}]
            manifest.write_text(json.dumps({"collected_at": "T", "commit": "c", "results": results}))
            ok = cc.coverage(CATALOG, NIST, evidence=cc.load_evidence(manifest))
            self.assertIn("as expected (T)", cc.markdown(ok, NIST, {}, "now"))

            results.append({"lab": "lab-s3", "failures": 0, "expected_failures": 1})
            manifest.write_text(json.dumps({"collected_at": "T", "commit": "c", "results": results}))
            bad = cc.coverage(CATALOG, NIST, evidence=cc.load_evidence(manifest))
            self.assertIn("**UNEXPECTED**", cc.markdown(bad, NIST, {}, "now"))

            missing = cc.coverage(CATALOG, NIST, evidence={})
            self.assertIn("no evidence in manifest", cc.markdown(missing, NIST, {}, "now"))


class Oscal(unittest.TestCase):
    def test_component_definition(self):
        doc = cc.oscal(CATALOG, NIST, "2026-01-01T00:00:00Z")["component-definition"]
        self.assertEqual(doc["metadata"]["oscal-version"], "1.1.3")
        s3, breakdown = doc["components"]
        self.assertEqual(s3["type"], "software")
        self.assertEqual(breakdown["type"], "guidance")
        reqs = s3["control-implementations"][0]["implemented-requirements"]
        self.assertEqual([r["control-id"] for r in reqs], ["ac-3", "sc-7"])

    def test_uuids_are_stable(self):
        a = cc.oscal(CATALOG, NIST, "t1")
        b = cc.oscal(CATALOG, NIST, "t2")
        a["component-definition"]["metadata"]["last-modified"] = "t2"
        self.assertEqual(a, b)


class RealCatalog(unittest.TestCase):
    """The catalog in this repo must stay valid."""

    def test_repo_catalog_checks_clean(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cc.main(["check"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
