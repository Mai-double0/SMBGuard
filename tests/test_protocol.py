
import unittest
from unittest.mock import MagicMock, patch

from smbprotocol import Dialects
from smbprotocol.connection import SecurityMode

from smbguard.protocol import negotiate_smb


class TestSMBNegotiation(unittest.TestCase):

    @patch("smbguard.protocol.Connection")
    def test_successful_smb311_negotiation(self, mock_connection):
        connection = MagicMock()
        connection.dialect = Dialects.SMB_3_1_1

        connection.server_security_mode = (
            SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
            | SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
        )

        mock_connection.return_value = connection

        result = negotiate_smb("server.example", timeout=3.0)

        self.assertEqual(result.target, "server.example")
        self.assertEqual(result.port, 445)
        self.assertEqual(result.dialect_name, "SMB 3.1.1")
        self.assertTrue(result.signing_enabled)
        self.assertTrue(result.signing_required)
        self.assertIsNone(result.error)

        connection.connect.assert_called_once_with(timeout=3.0)
        connection.disconnect.assert_called_once()

    @patch("smbguard.protocol.Connection")
    def test_signing_enabled_but_not_required(self, mock_connection):
        connection = MagicMock()
        connection.dialect = Dialects.SMB_3_0_2

        connection.server_security_mode = (
            SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        )

        mock_connection.return_value = connection

        result = negotiate_smb("server.example")

        self.assertTrue(result.signing_enabled)
        self.assertFalse(result.signing_required)

    
    @patch("smbguard.protocol.Connection")
    def test_signing_not_enabled(self, mock_connection):
        connection = MagicMock()
        connection.dialect = Dialects.SMB_2_1_0
        connection.server_security_mode = 0

        mock_connection.return_value = connection

        result = negotiate_smb("server.example")

        self.assertFalse(result.signing_enabled)
        self.assertFalse(result.signing_required)


    @patch("smbguard.protocol.Connection")
    def test_unknown_dialect(self, mock_connection):
        connection = MagicMock()
        connection.dialect = 0x9999
        connection.server_security_mode = 0

        mock_connection.return_value = connection

        result = negotiate_smb("server.example")

        self.assertEqual(
            result.dialect_name,
            "Unknown dialect (0x9999)"
        )

    @patch("smbguard.protocol.Connection")
    def test_connection_failure(self, mock_connection):
        connection = MagicMock()
        connection.connect.side_effect = ValueError(
            "Simulated connection failure"
        )

        mock_connection.return_value = connection

        result = negotiate_smb("server.example")

        self.assertIsNone(result.negotiated_dialect)
        self.assertIsNone(result.dialect_name)
        self.assertIsNone(result.signing_enabled)
        self.assertIsNone(result.signing_required)
        self.assertIn("Simulated connection failure", result.error)

        connection.disconnect.assert_called_once()

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            negotiate_smb("")

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            negotiate_smb("server.example", port=70000)

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            negotiate_smb("server.example", timeout=0)


if __name__ == "__main__":
    unittest.main()
