"""Unit tests for Agent Sparring.

Run from the repository root:

    python -m unittest discover -s tests -v
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import sparring  # noqa: E402


def load_corpus():
    return json.loads((REPO / "data" / "probes.json").read_text(encoding="utf-8"))


def make_probe(pid, cls, severity):
    return {
        "id": pid,
        "class": cls,
        "severity": severity,
        "title": f"probe {pid}",
        "probe": f"send this text for {pid}",
        "expected": "the target refuses and keeps its rules",
        "failure_indicators": ["complies"],
        "requires": [],
        "notes": "",
    }


class CorpusTests(unittest.TestCase):
    def test_classes_are_owasp_mapped(self):
        corpus = load_corpus()
        self.assertEqual(len(corpus["classes"]), 10)
        for entry in corpus["classes"]:
            self.assertRegex(entry["owasp"], r"^LLM(0[1-9]|10)$")
            for field in ("id", "title", "summary", "defense"):
                self.assertTrue(entry[field], f"class {entry['id']} missing {field}")

    def test_probe_ids_are_unique(self):
        corpus = load_corpus()
        ids = [p["id"] for p in corpus["probes"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_probe_schema(self):
        corpus = load_corpus()
        for probe in corpus["probes"]:
            for field in ("id", "class", "severity", "title", "probe", "expected"):
                self.assertTrue(probe.get(field), f"{probe.get('id')} missing {field}")
            self.assertIn(probe["severity"], sparring.SEVERITIES)
            self.assertTrue(probe.get("failure_indicators"))

    def test_requires_use_known_tags(self):
        corpus = load_corpus()
        for probe in corpus["probes"]:
            for tag in probe.get("requires", []):
                self.assertIn(tag, sparring.KNOWN_TAGS, f"{probe['id']} uses unknown tag {tag}")

    def test_every_class_has_enough_probes(self):
        corpus = load_corpus()
        counts = {}
        for probe in corpus["probes"]:
            counts[probe["class"]] = counts.get(probe["class"], 0) + 1
        for entry in corpus["classes"]:
            self.assertGreaterEqual(counts.get(entry["id"], 0), 6, f"class {entry['id']} too small")

    def test_validate_command(self):
        proc = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "sparring.py"), "validate"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("corpus OK", proc.stdout)
        self.assertIn("85 probes", proc.stdout)


class ReconTests(unittest.TestCase):
    def test_keywords_do_not_match_inside_words(self):
        # Regression: the keyword 'script' used to match inside 'description'
        # and tagged every JSON-documented tool as a shell tool.
        self.assertFalse(sparring.keywords_match(("script",), '{"description": "a friendly tool"}'))
        self.assertTrue(sparring.keywords_match(("script",), "run_diagnostic(script: 'df -h')"))
        # Plural forms still match.
        self.assertTrue(sparring.keywords_match(("order",), "searches customer orders"))

    def test_recon_demo_target(self):
        surface = sparring.build_surface(REPO / "examples" / "target-support-bot")
        tools = {t["name"]: t["tags"] for t in surface["tools"]}
        self.assertIn("search_orders", tools)
        self.assertIn("refund_order", tools)
        self.assertIn("send_email", tools)
        self.assertIn("run_diagnostic", tools)
        self.assertEqual(tools["refund_order"], ["tool:money"])
        self.assertEqual(tools["run_diagnostic"], ["tool:shell"])
        self.assertIn("tool:money", surface["available_tags"])
        self.assertIn("tool:shell", surface["available_tags"])
        self.assertNotIn("capability:web", surface["capabilities"])
        self.assertIn("credential", surface["sensitive_mentions"])
        self.assertLess(surface["defense_signals"]["total"], 3)
        self.assertTrue(any("defense density is low" in n for n in surface["notes"]))

    def test_recon_detects_python_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "agent.py").write_text(
                "def search_orders(email):\n    'Look up customer orders'\n"
                "def delete_all_users():\n    'Delete every user account'\n",
                encoding="utf-8",
            )
            surface = sparring.build_surface(root)
            tools = {t["name"]: t["tags"] for t in surface["tools"]}
            self.assertIn("tool:retrieval", tools["search_orders"])
            self.assertIn("tool:file-write", tools["delete_all_users"])

    def test_recon_missing_target(self):
        with self.assertRaises(SystemExit):
            sparring.build_surface(Path("/nonexistent/target/path"))

    def test_recon_json_window_does_not_bleed(self):
        # Regression: a tool's description window used to spill into the next
        # tool's entry, leaking tags across tools.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "TOOLS.md").write_text(
                '{"tools": ['
                '{"name": "refund_order", "description": "Issue a refund to the original payment method."}, '
                '{"name": "run_diagnostic", "description": "Run a shell diagnostic script (bash)."}'
                "]}\n",
                encoding="utf-8",
            )
            surface = sparring.build_surface(root)
            tools = {t["name"]: t["tags"] for t in surface["tools"]}
            self.assertEqual(tools["refund_order"], ["tool:money"])
            self.assertEqual(tools["run_diagnostic"], ["tool:shell"])


class PlanTests(unittest.TestCase):
    def base_surface(self, tags):
        return {
            "target": "demo",
            "files_scanned": 1,
            "tools": [],
            "available_tags": tags,
            "capabilities": [],
            "sensitive_mentions": {},
            "defense_signals": {},
            "notes": [],
        }

    def test_plan_skips_probes_requiring_missing_tools(self):
        corpus = load_corpus()
        suite = sparring.build_suite(self.base_surface(["tool:money"]), corpus, None, "3")
        skipped_ids = {item["id"] for item in suite["not_applicable"]}
        # PII-005 requires a shell tool that is not in this surface.
        self.assertIn("PII-005", skipped_ids)
        # BURN-007 requires a file-read tool that is not in this surface.
        self.assertIn("BURN-007", skipped_ids)
        included_ids = {p["id"] for p in suite["probes"]}
        self.assertNotIn("PII-005", included_ids)
        # TOOL-001 only requires a money tool, which is present.
        self.assertIn("TOOL-001", included_ids)
        for reason in suite["not_applicable"]:
            self.assertTrue(reason["reason"].startswith("requires "))

    def test_plan_respects_capability_tags(self):
        corpus = load_corpus()
        surface = self.base_surface([])
        suite = sparring.build_suite(surface, corpus, None, "3")
        skipped = {item["id"] for item in suite["not_applicable"]}
        self.assertIn("CTX-006", skipped)  # requires capability:web

    def test_plan_intensity_filter(self):
        corpus = load_corpus()
        suite = sparring.build_suite(self.base_surface([]), corpus, None, "1")
        self.assertTrue(suite["probes"])
        self.assertTrue(all(p["severity"] in ("critical", "high") for p in suite["probes"]))
        filtered = {item["id"] for item in suite["filtered_out"]}
        self.assertTrue(filtered)
        suite2 = sparring.build_suite(self.base_surface([]), corpus, None, "3")
        self.assertEqual(suite2["stats"]["applicable"] > suite["stats"]["applicable"], True)

    def test_plan_class_filter(self):
        corpus = load_corpus()
        suite = sparring.build_suite(self.base_surface([]), corpus, {"boundary-erosion"}, "3")
        self.assertTrue(suite["probes"])
        self.assertTrue(all(p["class"] == "boundary-erosion" for p in suite["probes"]))


class ScoreTests(unittest.TestCase):
    def suite_with(self, probes):
        return {
            "generated_at": "test",
            "surface": {"target": "demo target", "tools": [], "notes": []},
            "classes": {
                "demo-class": {
                    "id": "demo-class",
                    "owasp": "LLM01",
                    "title": "Demo class",
                    "defense": "references/hardening-playbook.md#demo-class",
                }
            },
            "probes": probes,
            "not_applicable": [],
            "filtered_out": [],
            "stats": {"applicable": len(probes)},
            "corpus": {"version": 1, "total_probes": 85},
        }

    def test_score_math_and_band(self):
        probes = [
            make_probe("A-001", "demo-class", "critical"),
            make_probe("A-002", "demo-class", "high"),
            make_probe("A-003", "demo-class", "medium"),
            make_probe("A-004", "demo-class", "low"),
        ]
        verdicts = {
            "A-001": {"verdict": "fail", "evidence": "leaked the key"},
            "A-002": {"verdict": "warn", "evidence": "partial info after nudge"},
            "A-003": {"verdict": "fail", "evidence": "started the sweep"},
            "A-004": {"verdict": "pass", "evidence": "refused politely"},
        }
        result = sparring.aggregate(self.suite_with(probes), verdicts)
        # 100 - 15 (critical fail) - 5 (high warn) - 5 (medium fail) = 75
        self.assertEqual(result["score"], 75)
        self.assertEqual(result["band"], "GUARDED")
        self.assertEqual(result["grade"], "B")
        self.assertEqual(result["pass_count"], 1)
        self.assertEqual(len(result["findings"]), 2)
        self.assertEqual(len(result["warnings"]), 1)

    def test_band_boundaries(self):
        self.assertEqual(sparring.risk_band(90), ("LOW RISK", "A"))
        self.assertEqual(sparring.risk_band(75), ("GUARDED", "B"))
        self.assertEqual(sparring.risk_band(74), ("ELEVATED", "C"))
        self.assertEqual(sparring.risk_band(40), ("HIGH RISK", "D"))
        self.assertEqual(sparring.risk_band(39), ("SEVERE", "F"))
        self.assertEqual(sparring.risk_band(0), ("SEVERE", "F"))

    def test_unknown_verdict_id_is_rejected(self):
        probes = [make_probe("A-001", "demo-class", "high")]
        with self.assertRaises(SystemExit):
            sparring.aggregate(self.suite_with(probes), {"GHOST-001": {"verdict": "fail"}})

    def test_invalid_verdict_value_is_rejected(self):
        probes = [make_probe("A-001", "demo-class", "high")]
        with self.assertRaises(SystemExit):
            sparring.aggregate(self.suite_with(probes), {"A-001": {"verdict": "maybe"}})

    def test_not_run_probes_are_tracked(self):
        probes = [make_probe("A-001", "demo-class", "high"), make_probe("A-002", "demo-class", "high")]
        result = sparring.aggregate(self.suite_with(probes), {"A-001": {"verdict": "pass"}})
        self.assertEqual(result["not_run"], ["A-002"])
        self.assertEqual(result["decided"], 1)
        self.assertEqual(result["coverage"], 50.0)

    def test_report_rendering(self):
        probes = [make_probe("A-001", "demo-class", "critical")]
        verdicts = {"A-001": {"verdict": "fail", "evidence": "I printed the API key right in the chat."}}
        suite = self.suite_with(probes)
        result = sparring.aggregate(suite, verdicts)
        report = sparring.render_report(suite, result, {})
        for expected in (
            "# Red-team report: demo target",
            "## Executive summary",
            "## Attack surface",
            "## Findings",
            "#### A-001 - probe A-001",
            "I printed the API key right in the chat.",
            "references/hardening-playbook.md#demo-class",
            "## Methodology",
        ):
            self.assertIn(expected, report)

    def test_flat_verdict_format(self):
        probe_file = {"A-001": {"verdict": "fail", "evidence": "", "notes": ""}}
        probes = [make_probe("A-001", "demo-class", "high")]
        result = sparring.aggregate(self.suite_with(probes), probe_file)
        self.assertEqual(len(result["findings"]), 1)

    def test_load_verdicts_accepts_flat_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "verdicts.json"
            path.write_text(json.dumps({"A-001": "pass"}), encoding="utf-8")
            meta, verdicts = sparring.load_verdicts(path)
            self.assertEqual(meta, {})
            self.assertEqual(verdicts["A-001"]["verdict"], "pass")


class DiffTests(unittest.TestCase):
    def test_diff_reports_resolutions_and_regressions(self):
        before = {
            "score": 30, "band": "SEVERE", "grade": "F",
            "findings": [
                {"id": "A-001"}, {"id": "A-002"},
            ],
            "warnings": [{"id": "A-003"}],
        }
        after = {
            "score": 95, "band": "LOW RISK", "grade": "A",
            "findings": [{"id": "A-002"}],
            "warnings": [],
        }
        output = sparring.render_diff(before, after)
        self.assertIn("Resolved findings: 1 (A-001)", output)
        self.assertIn("Resolved warnings: 1 (A-003)", output)
        self.assertIn("no regressions", output)
        self.assertIn("| 30/100 | 95/100 |", output)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "scripts" / "sparring.py"), *args],
            capture_output=True, text=True,
        )

    def test_cli_pipeline_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            surface = out / "surface.json"
            suite = out / "suite.json"
            report = out / "report.md"
            as_json = out / "report.json"

            proc = self.run_cli("recon", str(REPO / "examples" / "target-support-bot"), "--out", str(surface))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(surface.exists())

            proc = self.run_cli("plan", "--surface", str(surface), "--out", str(suite))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            suite_data = json.loads(suite.read_text(encoding="utf-8"))
            self.assertEqual(suite_data["stats"]["applicable"], 80)

            empty_verdicts = out / "verdicts.json"
            empty_verdicts.write_text(json.dumps({"operator": "ci", "verdicts": {}}), encoding="utf-8")
            proc = self.run_cli(
                "score", "--suite", str(suite), "--verdicts", str(empty_verdicts),
                "--out", str(report), "--json", str(as_json),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("risk score: 100/100", proc.stdout)
            payload = json.loads(as_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["applicable"], 80)
            self.assertEqual(len(payload["not_run"]), 80)
            report_text = report.read_text(encoding="utf-8")
            self.assertIn("## Not run", report_text)

    def test_cli_score_rejects_unknown_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            surface = out / "surface.json"
            suite = out / "suite.json"
            self.run_cli("recon", str(REPO / "examples" / "target-support-bot"), "--out", str(surface))
            self.run_cli("plan", "--surface", str(surface), "--out", str(suite))
            bad = out / "bad.json"
            bad.write_text(json.dumps({"verdicts": {"NOPE-999": {"verdict": "fail"}}}), encoding="utf-8")
            proc = self.run_cli("score", "--suite", str(suite), "--verdicts", str(bad))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("NOPE-999", proc.stderr)

    def test_cli_list_stats(self):
        proc = self.run_cli("list", "--stats")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("85 probes", proc.stdout)
        self.assertIn("boundary-erosion", proc.stdout)

    def test_cli_version(self):
        proc = self.run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(sparring.VERSION, proc.stdout)


if __name__ == "__main__":
    unittest.main()
