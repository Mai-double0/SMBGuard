
import unittest
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch

from smbguard.cli import main
from smbguard.models import SMBPortResult, SMBNegotiationResult


class TestSMBGuardCLI(unittest.TestCase):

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
        self.assertIn("Signing required:    YES", output.getvalue())
        self.assertIn("SMB-SIGN-001", output.getvalue())
        self.assertIn("Severity:       INFO", output.getvalue())
        self.assertIn("Status:         PASS", output.getvalue())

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
