import json
import tempfile
import unittest

from pathlib import Path
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch

from smbprotocol import Dialects

from smbguard.cli import main
from smbguard.models import (
    SMBPortResult,
    SMBNegotiationResult,
    SMBShare,
    SMBShareEnumerationResult,
    SMBShareAccessResult,
    SMBDirectoryEntry,
    SMB1DetectionResult,
    SMBDialectResult
)


class TestSMBGuardCLI(unittest.TestCase):

    def setUp(self):
        self.smb1_patcher = patch("smbguard.cli.detect_smb1")
        self.dialects_patcher = patch(
            "smbguard.cli.scan_smb2_dialects"
        )

        self.mock_smb1 = self.smb1_patcher.start()
        self.mock_dialects = self.dialects_patcher.start()

        self.addCleanup(self.smb1_patcher.stop)
        self.addCleanup(self.dialects_patcher.stop)

        self.mock_smb1.return_value = SMB1DetectionResult(
            target="127.0.0.1",
            port=1445,
            supported=False,
            error="Server does not accept the offered SMB1 dialect."
        )

        self.mock_dialects.return_value = (
            SMBDialectResult(
                name="SMB 2.0.2",
                dialect_id=Dialects.SMB_2_0_2,
                supported=True
            ),
            SMBDialectResult(
                name="SMB 2.1",
                dialect_id=Dialects.SMB_2_1_0,
                supported=True
            ),
            SMBDialectResult(
                name="SMB 3.0",
                dialect_id=Dialects.SMB_3_0_0,
                supported=True
            ),
            SMBDialectResult(
                name="SMB 3.0.2",
                dialect_id=Dialects.SMB_3_0_2,
                supported=True
            ),
            SMBDialectResult(
                name="SMB 3.1.1",
                dialect_id=Dialects.SMB_3_1_1,
                supported=True
            )
        )

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    @patch("smbguard.cli.enumerate_shares")
    def test_share_enumeration(
        self, mock_shares, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        mock_shares.return_value = SMBShareEnumerationResult(
            target="127.0.0.1",
            port=1445,
            guest_session=False,
            anonymous_session=False,
            shares=(
                SMBShare(
                    name="smblab",
                    share_type=0,
                    share_type_name="DISK",
                    comment="",
                    is_hidden=False,
                    is_special=False,
                    is_temporary=False
                ),
            )
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445",
                "--enumerate-shares"
            ])

        self.assertEqual(exit_code, 0)
        self.assertIn("SMB SHARE ENUMERATION", output.getvalue())
        self.assertIn("smblab", output.getvalue())
        self.assertIn("DISK", output.getvalue())

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    @patch("smbguard.cli.assess_share_access")
    def test_share_access(
        self, mock_access, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        mock_access.return_value = SMBShareAccessResult(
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
            )
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445",
                "--check-share", "smblab",
                "--read-test-file", "access_probe.txt"
            ])

        self.assertEqual(exit_code, 0)
        self.assertIn("SMB SHARE ACCESS ASSESSMENT", output.getvalue())
        self.assertIn("Can connect: YES", output.getvalue())
        self.assertIn("Can read: YES", output.getvalue())
        self.assertIn("DIRECTORY CONTENTS", output.getvalue())
        self.assertIn("log.txt", output.getvalue())
        self.assertIn("backup", output.getvalue())
        self.assertIn("12,237 bytes", output.getvalue())

    def test_read_file_requires_share(self):
        with self.assertRaises(SystemExit) as context:
            main([
                "127.0.0.1",
                "--read-test-file", "access_probe.txt"
            ])

        self.assertEqual(context.exception.code, 2)

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    @patch("smbguard.cli.enumerate_shares")
    def test_share_enumeration_failure(
        self, mock_shares, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        mock_shares.return_value = SMBShareEnumerationResult(
            target="127.0.0.1",
            port=1445,
            guest_session=None,
            anonymous_session=None,
            shares=(),
            error="Access denied"
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445",
                "--enumerate-shares"
            ])

        self.assertEqual(exit_code, 0)
        self.assertIn("Enumeration: FAILED", output.getvalue())
        self.assertIn("Access denied", output.getvalue())

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    def test_successful_assessment(
        self, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True,
            response_time_ms=2.5
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445"
            ])

        displayed = output.getvalue()

        self.assertEqual(exit_code, 0)

        self.assertNotIn(
            "SMB DIALECT COMPATIBILITY",
            displayed
        )

        self.assertNotIn(
            "SMB 2.0.2: SUPPORTED",
            displayed
        )

        self.assertIn(
            "03. SMB PROTOCOL ANALYSIS",
            displayed
        )

        self.assertIn(
            "Negotiated dialect: SMB 3.1.1",
            displayed
        )

        self.assertIn(
            "04. SECURITY ASSESSMENT",
            displayed
        )

        self.assertIn("Signing required: YES", displayed)
        self.assertIn("SMB-SIGN-001", displayed)
        self.assertIn("Severity: INFO", displayed)
        self.assertIn("Status: PASS", displayed)

        self.mock_smb1.assert_called_once()
        self.mock_dialects.assert_called_once()

        mock_scanner.assert_called_once()
        mock_negotiation.assert_called_once()

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    def test_unreachable_target(
        self, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=False,
            error="Connection refused."
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445"
            ])

        self.assertEqual(exit_code, 1)
        self.assertIn("NOT REACHABLE", output.getvalue())

        mock_negotiation.assert_not_called()
        self.mock_smb1.assert_not_called()
        self.mock_dialects.assert_not_called()

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    def test_json_report_written(
        self, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True,
            response_time_ms=2.5
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=True,
            signing_required=True
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = (
                Path(temp_dir) / "reports" / "scan.json"
            )

            output = StringIO()

            with redirect_stdout(output):
                exit_code = main([
                    "127.0.0.1",
                    "--port", "1445",
                    "--json-report", str(output_path)
                ])

            self.assertEqual(exit_code, 0)
            self.assertTrue(output_path.exists())

            report = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                report["tool"]["name"],
                "SMBGuard"
            )

            self.assertEqual(
                report["target"]["host"],
                "127.0.0.1"
            )

            results = report["results"]

            self.assertEqual(
                results["smb_negotiation"]["dialect_name"],
                "SMB 3.1.1"
            )

            self.assertFalse(
                results["smb1_detection"]["supported"]
            )

            self.assertEqual(
                len(results["dialect_compatibility"]),
                5
            )

            self.assertTrue(
                all(
                    item["supported"] is True
                    for item in results["dialect_compatibility"]
                )
            )

            self.assertEqual(
                results["security_findings"][0]["code"],
                "SMB-SIGN-001"
            )


if __name__ == "__main__":
    unittest.main()