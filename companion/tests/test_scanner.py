import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from guardian_forensics.cli import main
from guardian_forensics.scanner import scan_directory


class TestForensicsScanner(unittest.TestCase):
    def test_detects_ioc_profile_and_installed_apps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Create sample mobileconfig profile
            (root / "suspicious.mobileconfig").write_text("<plist></plist>", encoding="utf-8")

            # Create sample log with domain IOC
            (root / "net.log").write_text(
                "2026-12-27 outbound DNS query to beacon.stalkerware-sync.invalid\n",
                encoding="utf-8",
            )

            # Create sample backup Info.plist with installed apps
            with (root / "Info.plist").open("wb") as fh:
                plistlib.dump(
                    {"Installed Applications": ["com.example.safe", "com.example.chat"]},
                    fh,
                )

            report = scan_directory(root)
            self.assertEqual(report.files_scanned, 3)
            self.assertEqual(
                sorted(report.installed_apps_detected),
                ["com.example.chat", "com.example.safe"],
            )
            categories = {f.category for f in report.findings}
            self.assertIn("configuration_profile", categories)
            self.assertIn("network_ioc", categories)

    def test_cli_writes_json_report_and_returns_nonzero_on_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan_dir = root / "sysdiagnose"
            scan_dir.mkdir()
            (scan_dir / "crash.ips").write_text("process: pcsd_spyware_test", encoding="utf-8")
            out_file = root / "report.json"

            exit_code = main(["scan", str(scan_dir), "--output", str(out_file)])
            self.assertEqual(exit_code, 1)

            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["finding_count"], 1)
            self.assertEqual(data["findings"][0]["category"], "process_ioc")

    def test_clean_directory_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.log").write_text("normal system startup", encoding="utf-8")
            exit_code = main(["scan", str(root)])
            self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
