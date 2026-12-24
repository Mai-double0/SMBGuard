import json
import tempfile
import unittest

from pathlib import Path

from smbprotocol import Dialects
from impacket import smb

from smbguard.reporting import (
    build_report,
    write_json_report
)

from smbguard.models import (
    SMBPortResult,
    SMBNegotiationResult,
    SecurityFinding,
    SMBShare,
    SMBShareEnumerationResult,
    SMBShareAccessResult,
    SMBDirectoryEntry,
    SMB1DetectionResult,
    SMB1DetectionResult,
    SMBDialectResult
)


class TestSMBReporting(unittest.TestCase):

    def setUp(self):
        self.tcp_result = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True,
            response_time_ms=1.66
        )

        self.negotiation_result = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        self.finding = SecurityFinding(
            code="SMB-SIGN-001",
            severity="INFO",
            status="PASS",
            title="SMB signing is required",
            description="Signing is required.",
            recommendation="Keep signing enforced."
        )

    def test_build_basic_report(self):
        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result,
            negotiation_result=self.negotiation_result,
            signing_finding=self.finding,
            generated_at="2026-12-23T14:00:00+00:00"
        )

        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["tool"]["name"], "SMBGuard")
        self.assertEqual(report["target"]["host"], "127.0.0.1")

        results = report["results"]

        self.assertTrue(
            results["tcp_connectivity"]["reachable"]
        )

        self.assertEqual(
            results["smb_negotiation"]["dialect_name"],
            "SMB 3.1.1"
        )

        self.assertEqual(
            results["security_findings"][0]["code"],
            "SMB-SIGN-001"
        )

    def test_optional_sections(self):
        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result
        )

        results = report["results"]

        self.assertIsNone(results["smb_negotiation"])
        self.assertEqual(results["security_findings"], [])
        self.assertIsNone(results["smb1_detection"])
        self.assertIsNone(results["dialect_compatibility"])
        self.assertIsNone(results["share_enumeration"])
        self.assertIsNone(results["share_access"])

    def test_smb1_detection_serialization(self):
        smb1_result = SMB1DetectionResult(
            target="127.0.0.1",
            port=1445,
            supported=False,
            dialect=None,
            error="Server does not accept the offered SMB1 dialect."
        )

        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result,
            smb1_result=smb1_result
        )

        saved_result = report["results"]["smb1_detection"]

        self.assertFalse(saved_result["supported"])
        self.assertIsNone(saved_result["dialect"])
        self.assertIn("does not accept", saved_result["error"])

    def test_dialect_compatibility_serialization(self):
        dialect_results = (
            SMBDialectResult(
                name="SMB 2.0.2",
                dialect_id=Dialects.SMB_2_0_2,
                supported=True
            ),
            SMBDialectResult(
                name="SMB 3.1.1",
                dialect_id=Dialects.SMB_3_1_1,
                supported=True
            ),
        )

        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result,
            dialect_results=dialect_results
        )

        saved_results = report["results"]["dialect_compatibility"]

        self.assertEqual(len(saved_results), 2)
        self.assertEqual(saved_results[0]["name"], "SMB 2.0.2")
        self.assertEqual(saved_results[1]["name"], "SMB 3.1.1")
        self.assertTrue(saved_results[0]["supported"])
        self.assertTrue(saved_results[1]["supported"])

    def test_share_enumeration_serialization(self):
        share = SMBShare(
            name="smblab",
            share_type=0,
            share_type_name="DISK",
            comment="Test share",
            is_hidden=False,
            is_special=False,
            is_temporary=False
        )

        shares = SMBShareEnumerationResult(
            target="127.0.0.1",
            port=1445,
            guest_session=False,
            anonymous_session=False,
            shares=(share,)
        )

        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result,
            shares_result=shares
        )

        saved_shares = report["results"]["share_enumeration"]["shares"]

        self.assertEqual(len(saved_shares), 1)
        self.assertEqual(saved_shares[0]["name"], "smblab")

    def test_share_access_serialization(self):
        access = SMBShareAccessResult(
            target="127.0.0.1",
            port=1445,
            share_name="smblab",
            guest_session=False,
            anonymous_session=False,
            can_connect=True,
            can_list=True,
            directory_entry_count=1,
            read_test_file="access_probe.txt",
            can_read_test_file=True,
            bytes_read=38,

            directory_entries=(
                SMBDirectoryEntry(
                    name="log.txt",
                    entry_type="FILE",
                    size_bytes=12237
                ),
                SMBDirectoryEntry(
                    name="backup",
                    entry_type="DIRECTORY"
                ),
            ),
        )

        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result,
            access_result=access
        )

        saved_access = report["results"]["share_access"]

        self.assertEqual(saved_access["share_name"], "smblab")
        self.assertTrue(saved_access["can_read_test_file"])
        self.assertEqual(saved_access["bytes_read"], 38)
        self.assertEqual(
            saved_access["directory_entries"][0]["name"],
            "log.txt"
        )

        self.assertEqual(
            saved_access["directory_entries"][0]["size_bytes"],
            12237
        )

        self.assertEqual(
            saved_access["directory_entries"][1]["entry_type"],
            "DIRECTORY"
        )

    def test_json_file_creation(self):
        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "reports" / "scan.json"

            saved_path = write_json_report(
                report,
                output
            )

            self.assertTrue(saved_path.exists())

            loaded = json.loads(
                saved_path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                loaded["tool"]["name"],
                "SMBGuard"
            )

    def test_unicode_serialization(self):
        report = build_report(
            target="127.0.0.1",
            port=1445,
            tcp_result=self.tcp_result
        )

        report["custom_note"] = "SMBGuard – Security Report"

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "unicode.json"

            write_json_report(report, output)

            content = output.read_text(encoding="utf-8")

            self.assertIn("SMBGuard – Security Report", content)


if __name__ == "__main__":
    unittest.main()