import unittest
from unittest.mock import MagicMock, patch

from smbprotocol import Dialects
from smbprotocol.exceptions import SMBException, SMBResponseException
from smbprotocol.header import NtStatus

from smbguard.dialects import (
    SMB2_DIALECTS,
    check_smb2_dialect,
    scan_smb2_dialects
)


class TestSMBDialectDetection(unittest.TestCase):

    @patch("smbguard.dialects.Connection")
    def test_all_dialects_supported(self, mock_connection):

        connections = []

        def create_connection(*args, **kwargs):
            connection = MagicMock()
            index = len(connections)

            connection.dialect = SMB2_DIALECTS[index][0]

            connections.append(connection)

            return connection

        mock_connection.side_effect = create_connection

        results = scan_smb2_dialects("server.example")

        self.assertEqual(len(results), 5)

        for result in results:
            self.assertTrue(result.supported)
            self.assertIsNone(result.error)

        self.assertEqual(len(connections), 5)

        for connection in connections:
            connection.connect.assert_called_once()
            connection.disconnect.assert_called_once()

    @patch("smbguard.dialects.Connection")
    def test_specific_dialect_supported(self, mock_connection):

        connection = MagicMock()
        connection.dialect = Dialects.SMB_3_1_1

        mock_connection.return_value = connection

        result = check_smb2_dialect(
            target="server.example",
            dialect_id=Dialects.SMB_3_1_1,
            dialect_name="SMB 3.1.1"
        )

        self.assertTrue(result.supported)
        self.assertEqual(result.name, "SMB 3.1.1")

        connection.connect.assert_called_once_with(
            dialect=Dialects.SMB_3_1_1,
            timeout=5.0
        )

    @patch("smbguard.dialects.Connection")
    def test_server_rejects_dialect(self, mock_connection):

        connection = MagicMock()

        header = MagicMock()
        header.__getitem__.return_value.get_value.return_value = (
            NtStatus.STATUS_NOT_SUPPORTED
        )

        rejection = SMBResponseException(header)

        connection.connect.side_effect = rejection
        mock_connection.return_value = connection

        result = check_smb2_dialect(
            target="server.example",
            dialect_id=Dialects.SMB_2_0_2,
            dialect_name="SMB 2.0.2"
        )

        self.assertFalse(result.supported)
        self.assertIn("rejected", result.error)

        connection.disconnect.assert_called_once()

    @patch("smbguard.dialects.Connection")
    def test_connection_failure(self, mock_connection):

        connection = MagicMock()
        connection.connect.side_effect = TimeoutError(
            "Connection timed out"
        )

        mock_connection.return_value = connection

        result = check_smb2_dialect(
            target="server.example",
            dialect_id=Dialects.SMB_3_1_1,
            dialect_name="SMB 3.1.1"
        )

        self.assertIsNone(result.supported)
        self.assertIn("Connection timed out", result.error)

        connection.disconnect.assert_called_once()

    @patch("smbguard.dialects.Connection")
    def test_unknown_smb_error_is_inconclusive(self, mock_connection):

        connection = MagicMock()
        connection.connect.side_effect = SMBException(
            "Unexpected SMB error"
        )

        mock_connection.return_value = connection

        result = check_smb2_dialect(
            target="server.example",
            dialect_id=Dialects.SMB_3_1_1,
            dialect_name="SMB 3.1.1"
        )

        self.assertIsNone(result.supported)
        self.assertIn("Unexpected SMB error", result.error)

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            scan_smb2_dialects("")

    def test_boolean_port(self):
        with self.assertRaises(ValueError):
            scan_smb2_dialects("server.example", port=True)

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            scan_smb2_dialects("server.example", port=70000)

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            scan_smb2_dialects("server.example", timeout=0)


if __name__ == "__main__":
    unittest.main()