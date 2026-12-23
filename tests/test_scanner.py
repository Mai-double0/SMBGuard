import unittest
from unittest.mock import MagicMock, patch

from smbguard.scanner import check_smb_port

class TestSMBScanner(unittest.TestCase):


    @patch("smbguard.scanner.socket.create_connection")
    def test_custom_port(self, mock_connection):
        mock_connection.return_value = MagicMock()

        result = check_smb_port("127.0.0.1", port=1445)

        self.assertTrue(result.reachable)
        self.assertEqual(result.port, 1445)

        mock_connection.assert_called_once_with(
            ("127.0.0.1", 1445),
            timeout=2.0
        )

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            check_smb_port("127.0.0.1", port=70000)

    @patch("smbguard.scanner.socket.create_connection")
    def test_successful_connection(self, mock_connection):
        mock_connection.return_value = MagicMock()

        result = check_smb_port("127.0.0.1")

        self.assertTrue(result.reachable)
        self.assertEqual(result.target, "127.0.0.1")
        self.assertEqual(result.port, 445)
        self.assertIsNone(result.error)

    @patch(
        "smbguard.scanner.socket.create_connection",
        side_effect=ConnectionRefusedError
    )
    def test_connection_refused(self, mock_connection):
        result = check_smb_port("127.0.0.1")

        self.assertFalse(result.reachable)
        self.assertEqual(result.port, 445)
        self.assertEqual(result.error, "Connection refused.")

    @patch(
        "smbguard.scanner.socket.create_connection",
        side_effect=TimeoutError
    )
    def test_connection_timeout(self, mock_connection):
        result = check_smb_port("192.0.2.1")

        self.assertFalse(result.reachable)
        self.assertEqual(result.error, "Connection timed out.")

    @patch(
        "smbguard.scanner.socket.create_connection",
        side_effect=OSError("Simulated network failure")
    )
    def test_network_error(self, mock_connection):
        result = check_smb_port("127.0.0.1")

        self.assertFalse(result.reachable)
        self.assertIn("Network error:", result.error)

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            check_smb_port("")

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            check_smb_port("127.0.0.1", timeout=0)


if __name__ == "__main__":
    unittest.main()
