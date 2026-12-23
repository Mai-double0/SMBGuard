
import unittest
from unittest.mock import MagicMock, patch

from impacket.smb3structs import (
    SMB2_SESSION_FLAG_IS_GUEST,
    SMB2_SESSION_FLAG_IS_NULL,
)

from smbguard.shares import enumerate_shares


class TestSMBShareEnumeration(unittest.TestCase):

    def create_connection(self, session_flags=0, shares=None):
        connection = MagicMock()

        server = MagicMock()
        server._Session = {"SessionFlags": session_flags}

        connection.getSMBServer.return_value = server
        connection.listShares.return_value = shares or []

        return connection

    @patch("smbguard.shares.SMBConnection")
    def test_successful_enumeration(self, mock_smb):
        fake_shares = [
            {
                "shi1_netname": "smblab\x00",
                "shi1_type": 0,
                "shi1_remark": ""
            },
            {
                "shi1_netname": b"IPC$\x00",
                "shi1_type": 0x80000003,
                "shi1_remark": b"IPC Service\x00"
            }
        ]

        connection = self.create_connection(
            shares=fake_shares
        )

        mock_smb.return_value = connection

        result = enumerate_shares(
            "127.0.0.1",
            port=1445
        )

        self.assertIsNone(result.error)
        self.assertEqual(len(result.shares), 2)

        self.assertEqual(result.shares[0].name, "smblab")
        self.assertEqual(result.shares[0].share_type_name, "DISK")

        self.assertEqual(result.shares[1].name, "IPC$")
        self.assertEqual(result.shares[1].share_type_name, "IPC")

        self.assertTrue(result.shares[1].is_hidden)
        self.assertTrue(result.shares[1].is_special)

        connection.close.assert_called_once()

    @patch("smbguard.shares.SMBConnection")
    def test_guest_session(self, mock_smb):
        connection = self.create_connection(
            session_flags=SMB2_SESSION_FLAG_IS_GUEST
        )

        mock_smb.return_value = connection

        result = enumerate_shares("127.0.0.1")

        self.assertTrue(result.guest_session)
        self.assertFalse(result.anonymous_session)

    @patch("smbguard.shares.SMBConnection")
    def test_anonymous_session(self, mock_smb):
        connection = self.create_connection(
            session_flags=SMB2_SESSION_FLAG_IS_NULL
        )

        mock_smb.return_value = connection

        result = enumerate_shares("127.0.0.1")

        self.assertFalse(result.guest_session)
        self.assertTrue(result.anonymous_session)

    @patch("smbguard.shares.SMBConnection")
    def test_connection_failure(self, mock_smb):
        connection = MagicMock()
        connection.login.side_effect = OSError(
            "Simulated connection failure"
        )

        mock_smb.return_value = connection

        result = enumerate_shares("127.0.0.1")

        self.assertIsNotNone(result.error)
        self.assertEqual(result.shares, ())
        connection.close.assert_called_once()

    @patch("smbguard.shares.SMBConnection")
    def test_share_enumeration_failure(self, mock_smb):
        connection = self.create_connection()

        connection.listShares.side_effect = PermissionError(
            "Access denied"
        )

        mock_smb.return_value = connection

        result = enumerate_shares("127.0.0.1")

        self.assertIn("PermissionError", result.error)
        self.assertEqual(result.shares, ())
        connection.close.assert_called_once()

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            enumerate_shares("")

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            enumerate_shares("127.0.0.1", port=70000)

    def test_boolean_port(self):
        with self.assertRaises(ValueError):
            enumerate_shares("127.0.0.1", port=True)

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            enumerate_shares("127.0.0.1", timeout=0)


if __name__ == "__main__":
    unittest.main()
