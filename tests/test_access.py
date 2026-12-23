
import unittest
from unittest.mock import MagicMock, patch

from impacket.smb3structs import SMB2_SESSION_FLAG_IS_GUEST

from smbguard.access import assess_share_access


class TestSMBShareAccess(unittest.TestCase):

    def create_connection(self, entries=None, session_flags=0):
        connection = MagicMock()

        server = MagicMock()
        server._Session = {"SessionFlags": session_flags}

        connection.getSMBServer.return_value = server
        connection.connectTree.return_value = 123
        connection.listPath.return_value = entries or []

        return connection

    @patch("smbguard.access.SMBConnection")
    def test_successful_access_and_read(
        self, mock_smb
    ):
        entry = MagicMock()
        entry.get_longname.return_value = "test.txt"

        connection = self.create_connection([entry])

        def fake_get_file(share, path, callback):
            callback(b"test file content")

        connection.getFile.side_effect = fake_get_file
        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "smblab",
            port=1445,
            read_test_file="test.txt"
        )

        self.assertTrue(result.can_connect)
        self.assertTrue(result.can_list)
        self.assertEqual(result.directory_entry_count, 1)
        self.assertTrue(result.can_read_test_file)
        self.assertEqual(result.bytes_read, 17)
        self.assertIsNone(result.error)

        connection.disconnectTree.assert_called_once_with(123)
        connection.close.assert_called_once()

    @patch("smbguard.access.SMBConnection")
    def test_connection_denied(self, mock_smb):
        connection = self.create_connection()

        connection.connectTree.side_effect = PermissionError(
            "Access denied"
        )

        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "smblab"
        )

        self.assertFalse(result.can_connect)
        self.assertIsNone(result.can_list)
        self.assertIn("PermissionError", result.error)

        connection.close.assert_called_once()

    @patch("smbguard.access.SMBConnection")
    def test_directory_listing_denied(self, mock_smb):
        connection = self.create_connection()

        connection.listPath.side_effect = PermissionError(
            "Listing denied"
        )

        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "smblab"
        )

        self.assertTrue(result.can_connect)
        self.assertFalse(result.can_list)
        self.assertIn("PermissionError", result.listing_error)

        connection.disconnectTree.assert_called_once()
        connection.close.assert_called_once()

    @patch("smbguard.access.SMBConnection")
    def test_file_read_denied(self, mock_smb):
        connection = self.create_connection()

        connection.getFile.side_effect = PermissionError(
            "Read denied"
        )

        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "smblab",
            read_test_file="secret.txt"
        )

        self.assertTrue(result.can_connect)
        self.assertTrue(result.can_list)
        self.assertFalse(result.can_read_test_file)
        self.assertIn("PermissionError", result.read_error)

    @patch("smbguard.access.SMBConnection")
    def test_guest_session(self, mock_smb):
        connection = self.create_connection(
            session_flags=SMB2_SESSION_FLAG_IS_GUEST
        )

        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "smblab"
        )

        self.assertTrue(result.guest_session)

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            assess_share_access("", "smblab")

    def test_empty_share_name(self):
        with self.assertRaises(ValueError):
            assess_share_access("127.0.0.1", "")

    def test_invalid_share_name(self):
        with self.assertRaises(ValueError):
            assess_share_access("127.0.0.1", "folder/share")

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            assess_share_access(
                "127.0.0.1", "smblab", port=70000
            )

    def test_boolean_port(self):
        with self.assertRaises(ValueError):
            assess_share_access(
                "127.0.0.1", "smblab", port=True
            )

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            assess_share_access(
                "127.0.0.1", "smblab", timeout=0
            )

    def test_unsafe_read_path(self):
        with self.assertRaises(ValueError):
            assess_share_access(
                "127.0.0.1",
                "smblab",
                read_test_file="../secret.txt"
            )


if __name__ == "__main__":
    unittest.main()
