import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples/fixtures"
CASES = FIXTURES / "memory_cases.json"
RECORDING = FIXTURES / "memory_judgments.json"


def replay(recording=RECORDING):
    return subprocess.run(
        [sys.executable, str(ROOT / "examples/memory_eval.py"), str(CASES), str(recording)],
        capture_output=True,
        text=True,
        check=False,
    )


class MemoryReplayTest(unittest.TestCase):
    def test_reports_regressions_and_uncertainty(self):
        result = replay()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["rules_only"]["false_accept_rate"]["count"], 4)
        self.assertEqual(report["with_judge"]["false_accept_rate"]["count"], 0)
        self.assertEqual(report["with_judge"]["review_rate"]["count"], 1)
        self.assertEqual(report["with_judge"]["automatic_miss_rate"]["count"], 1)
        self.assertEqual(report["extraction_miss_rate"]["count"], 1)
        outcomes = {
            case["id"]: [decision["reason"] for decision in case["decisions"]]
            for case in report["cases"]
        }
        self.assertEqual(outcomes["correction"], ["superseded", "supported_and_current"])
        self.assertEqual(outcomes["withdrawal"], ["superseded"])
        self.assertEqual(outcomes["temporary"], ["temporary"])
        self.assertEqual(outcomes["ambiguous"], ["unresolved"])

    def test_missing_recording_goes_to_review(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "recording.json"
            path.write_text(json.dumps({"model": "test", "cases": []}), encoding="utf-8")
            result = replay(path)

        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["with_judge"]["review_rate"]["count"], 6)
        self.assertEqual(report["cases"][0]["decisions"][0]["reason"], "missing_judgment")

    def test_invalid_distribution_is_refused(self):
        recording = json.loads(RECORDING.read_text(encoding="utf-8"))
        recording["cases"][0]["candidates"][0]["support"]["supported"] = 0.5
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "recording.json"
            path.write_text(json.dumps(recording), encoding="utf-8")
            result = replay(path)

        self.assertEqual(result.returncode, 2)
        self.assertIn("probabilities must sum to 1", result.stderr)
        self.assertEqual(result.stdout, "")
