from smbguard.models import (
    SMBShare,
    SMBShareEnumerationResult,
    SMBShareAccessResult
)
import unittest
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch

from smbguard.cli import main
from smbguard.models import SMBPortResult, SMBNegotiationResult


class TestSMBGuardCLI(unittest.TestCase):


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
            bytes_read=38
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

        self.assertEqual(exit_code, 0)
        self.assertIn("REACHABLE", output.getvalue())
        self.assertIn("SMB 3.1.1", output.getvalue())
        self.assertIn("Signing required: YES", output.getvalue())
        self.assertIn("SMB-SIGN-001", output.getvalue())
        self.assertIn("Severity: INFO", output.getvalue())
        self.assertIn("Status: PASS", output.getvalue())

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

    @patch("smbguard.cli.negotiate_smb")
    @patch("smbguard.cli.check_smb_port")
    def test_negotiation_failure(
        self, mock_scanner, mock_negotiation
    ):
        mock_scanner.return_value = SMBPortResult(
            target="127.0.0.1",
            port=1445,
            reachable=True
        )

        mock_negotiation.return_value = SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=None,
            dialect_name=None,
            signing_enabled=None,
            signing_required=None,
            error="Simulated negotiation failure"
        )

        output = StringIO()

        with redirect_stdout(output):
            exit_code = main([
                "127.0.0.1",
                "--port", "1445"
            ])

        self.assertEqual(exit_code, 2)
        self.assertIn("NEGOTIATION FAILED", output.getvalue())
        self.assertIn("Simulated negotiation failure", output.getvalue())


if __name__ == "__main__":
    unittest.main()
