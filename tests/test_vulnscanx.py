import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import vulnscanx


class ScannerContractTests(unittest.TestCase):
    def test_source_scan_finds_sample_issue(self):
        target = Path(__file__).parents[1] / "vulnscanx-test-sample.c"
        findings = vulnscanx.SourceCodeScanner().scan(str(target))
        self.assertTrue(any(f.id.startswith("SRC-") for f in findings))
        self.assertTrue(any(f.cwe_id == "CWE-78" for f in findings))

    def test_engine_aliases_select_expected_engine(self):
        scanner = vulnscanx.VulnScanX()
        with patch.object(vulnscanx.SourceCodeScanner, "scan", return_value=[]) as scan:
            scanner.scan("sample.c", ["source"])
        scan.assert_called_once_with("sample.c")

    def test_unknown_engine_is_rejected(self):
        with self.assertRaises(ValueError):
            vulnscanx.VulnScanX().scan(".", ["does-not-exist"])

    def test_json_and_html_reports_are_safe(self):
        finding = vulnscanx.Vulnerability(
            id="TEST-001", title="<script>alert(1)</script>",
            description="description", severity=vulnscanx.Severity.HIGH,
            category="test", file_path="x.c", line_number=1,
            evidence="<unsafe>", remediation="fix",
        )
        report = vulnscanx.ReportGenerator([finding])
        json.loads(report.generate_json_report())
        self.assertNotIn("<script>", report.generate_html_report())

    def test_config_scanner_ignores_non_config_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes.md"
            path.write_text("password = secret\n", encoding="utf-8")
            self.assertEqual(vulnscanx.ConfigurationScanner().scan(str(path)), [])

    def test_dependency_scan_reports_osv_advisory(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "results": [{"vulns": [{
                "id": "OSV-TEST-1",
                "aliases": ["CVE-2026-0001"],
                "summary": "Test dependency vulnerability",
                "severity": [{"type": "CVSS_V3", "score": "9.8"}],
                "affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}],
                "references": [{"url": "https://example.invalid/advisory"}],
            }]}]
        }).encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.txt"
            path.write_text("unsafe-package==1.0.0\n", encoding="utf-8")
            scanner = vulnscanx.DependencyScanner(query_database=True)
            with patch("vulnscanx.urllib.request.urlopen", return_value=response):
                findings = scanner.scan(str(path))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, "DEP-CVE-2026-0001")
        self.assertEqual(findings[0].severity, vulnscanx.Severity.CRITICAL)
        self.assertIn("2.0.0", findings[0].remediation)

    def test_dataflow_detects_python_input_to_system(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.py"
            path.write_text("command = input()\nimport os\nos.system(command)\n", encoding="utf-8")
            findings = vulnscanx.DataFlowScanner().scan(str(path))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe_id, "CWE-78")

    def test_container_scanner_checks_dockerfile(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("FROM alpine:latest\nUSER root\n", encoding="utf-8")
            scanner = vulnscanx.ContainerScanner()
            scanner.enabled = True
            findings = scanner.scan(str(path))
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("latest" in finding.title for finding in findings))

    def test_network_scanner_only_runs_when_enabled(self):
        scanner = vulnscanx.NetworkScanner()
        with patch("vulnscanx.socket.create_connection") as connect:
            self.assertEqual(scanner.scan("ignored"), [])
        connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
