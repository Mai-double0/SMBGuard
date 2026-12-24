
import unittest
from unittest.mock import MagicMock, patch

from impacket.smb3structs import SMB2_SESSION_FLAG_IS_GUEST

from smbguard.access import assess_share_access
from smbguard.models import SMBDirectoryEntry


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
        entry.is_directory.return_value = False
        entry.get_filesize.return_value = 17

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
        self.assertEqual(
            result.directory_entries,
            (
                SMBDirectoryEntry(
                    name="test.txt",
                    entry_type="FILE",
                    size_bytes=17
                ),
            )
        )
        self.assertTrue(result.can_read_test_file)
        self.assertEqual(result.bytes_read, 17)
        self.assertIsNone(result.error)

        connection.disconnectTree.assert_called_once_with(123)
        connection.close.assert_called_once()

    @patch("smbguard.access.SMBConnection")
    def test_directory_listing_captures_files_and_directories(
        self, mock_smb
    ):
        file_entry = MagicMock()
        file_entry.get_longname.return_value = "log.txt"
        file_entry.is_directory.return_value = False
        file_entry.get_filesize.return_value = 12237

        directory_entry = MagicMock()
        directory_entry.get_longname.return_value = "backup"
        directory_entry.is_directory.return_value = True

        current_entry = MagicMock()
        current_entry.get_longname.return_value = "."

        parent_entry = MagicMock()
        parent_entry.get_longname.return_value = ".."

        connection = self.create_connection([
            file_entry,
            directory_entry,
            current_entry,
            parent_entry
        ])
        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "anonymous"
        )

        self.assertTrue(result.can_list)
        self.assertEqual(result.directory_entry_count, 2)

        self.assertEqual(
            result.directory_entries,
            (
                SMBDirectoryEntry(
                    name="log.txt",
                    entry_type="FILE",
                    size_bytes=12237
                ),
                SMBDirectoryEntry(
                    name="backup",
                    entry_type="DIRECTORY",
                    size_bytes=None
                ),
            )
        )

        current_entry.is_directory.assert_not_called()
        parent_entry.is_directory.assert_not_called()

    @patch("smbguard.access.SMBConnection")
    def test_empty_directory_listing(self, mock_smb):
        connection = self.create_connection([])
        mock_smb.return_value = connection

        result = assess_share_access(
            "127.0.0.1",
            "anonymous"
        )

        self.assertTrue(result.can_list)
        self.assertEqual(result.directory_entry_count, 0)
        self.assertEqual(result.directory_entries, ())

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
