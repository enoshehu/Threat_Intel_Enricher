import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ioc_enricher.cli import EXIT_OK, EXIT_THRESHOLD, EXIT_USAGE, main

SAMPLE = Path(__file__).resolve().parents[1] / "sample_iocs.txt"


def run(argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv, stdin=io.StringIO(stdin_text), env={})
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_demo_json_report(self):
        code, out, err = run(["--demo", "-f", "json", str(SAMPLE)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("demo mode", err)
        report = json.loads(out)
        results = report["results"]
        self.assertEqual(results[0]["severity"], "CRITICAL")
        self.assertEqual(len({r["indicator"] for r in results}), len(results))
        by_indicator = {r["indicator"]: r for r in results}
        self.assertEqual(by_indicator["10.0.0.99"]["severity"], "SKIPPED")
        self.assertEqual(by_indicator["999.999.999.999"]["severity"], "INVALID")
        self.assertEqual(by_indicator["198.51.100.10"]["input"], "198.51.100[.]10")

    def test_stdin_and_csv(self):
        code, out, _ = run(["--demo", "-f", "csv"], "203.0.113.66\n")
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(out.startswith("indicator,type,score"))
        self.assertIn("203.0.113.66,ipv4,94,CRITICAL", out)

    def test_fail_on_threshold(self):
        code, _, _ = run(["--demo", "--fail-on", "HIGH"], "203.0.113.66\n")
        self.assertEqual(code, EXIT_THRESHOLD)
        code, _, _ = run(["--demo", "--fail-on", "HIGH"], "www.wikipedia.org\n")
        self.assertEqual(code, EXIT_OK)

    def test_missing_keys_warn_and_skip(self):
        code, _, err = run(["--sources", "abuseipdb,virustotal"], "10.0.0.1\n")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("ABUSEIPDB_API_KEY not set", err)
        self.assertIn("VT_API_KEY not set", err)

    def test_unknown_source_is_a_usage_error(self):
        code, _, err = run(["--sources", "shodan"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("unknown source", err)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            code, out, _ = run(["--demo", "-f", "json", "-o", str(target)], "c2-panel.example\n")
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(out, "")
            self.assertEqual(json.loads(target.read_text())["summary"]["indicators"], 1)


if __name__ == "__main__":
    unittest.main()
