import unittest
from unittest.mock import MagicMock, patch

from impacket import smb

from smbguard.smb1 import detect_smb1


class TestSMB1Detection(unittest.TestCase):

    def make_response(self, dialect_index=0, status=0):
        response = bytearray(35)

        response[0:4] = b"\xffSMB"
        response[4] = smb.SMB.SMB_COM_NEGOTIATE

        response[5:9] = status.to_bytes(4, "little")

        response[10:12] = int(
            smb.SMB.FLAGS2_NT_STATUS
        ).to_bytes(2, "little")

        response[32] = 1
        response[33:35] = dialect_index.to_bytes(2, "little")

        return bytes(response)

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_server_supports_smb1(self, mock_session):

        session = MagicMock()

        session.recv_packet.return_value.get_trailer.return_value = (
            self.make_response(dialect_index=0)
        )

        mock_session.return_value = session

        result = detect_smb1("server.example")

        self.assertTrue(result.supported)
        self.assertEqual(result.dialect, "NT LM 0.12")
        self.assertIsNone(result.error)

        session.send_packet.assert_called_once()
        session.close.assert_called_once()

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_server_rejects_smb1(self, mock_session):

        session = MagicMock()

        session.recv_packet.return_value.get_trailer.return_value = (
            self.make_response(dialect_index=0xFFFF)
        )

        mock_session.return_value = session

        result = detect_smb1("server.example")

        self.assertFalse(result.supported)
        self.assertIn("does not accept", result.error)

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_explicit_not_supported_status(self, mock_session):

        session = MagicMock()

        session.recv_packet.return_value.get_trailer.return_value = (
            self.make_response(status=0xC00000BB)
        )

        mock_session.return_value = session

        result = detect_smb1("server.example")

        self.assertFalse(result.supported)
        self.assertIn("rejected SMB1", result.error)

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_unexpected_protocol_response(self, mock_session):

        session = MagicMock()

        session.recv_packet.return_value.get_trailer.return_value = (
            b"\xfeSMB" + b"\x00" * 60
        )

        mock_session.return_value = session

        result = detect_smb1("server.example")

        self.assertIsNone(result.supported)
        self.assertIn("unexpected protocol", result.error)

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_incomplete_response(self, mock_session):

        session = MagicMock()

        session.recv_packet.return_value.get_trailer.return_value = (
            b"\xffSMB"
        )

        mock_session.return_value = session

        result = detect_smb1("server.example")

        self.assertIsNone(result.supported)
        self.assertIn("Incomplete", result.error)

    @patch("smbguard.smb1.nmb.NetBIOSTCPSession")
    def test_connection_failure(self, mock_session):

        mock_session.side_effect = TimeoutError(
            "Connection timed out"
        )

        result = detect_smb1("server.example")

        self.assertIsNone(result.supported)
        self.assertIn("Connection timed out", result.error)

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            detect_smb1("")

    def test_boolean_port(self):
        with self.assertRaises(ValueError):
            detect_smb1("server.example", port=True)

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            detect_smb1("server.example", port=70000)

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            detect_smb1("server.example", timeout=0)


if __name__ == "__main__":
    unittest.main()