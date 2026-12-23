
import unittest

from smbguard.assessment import assess_smb_signing
from smbguard.models import SMBNegotiationResult


class TestSMBSigningAssessment(unittest.TestCase):

    def create_result(
        self,
        enabled,
        required,
        error=None
    ):
        return SMBNegotiationResult(
            target="127.0.0.1",
            port=1445,
            negotiated_dialect=0x0311,
            dialect_name="SMB 3.1.1",
            signing_enabled=enabled,
            signing_required=required,
            error=error
        )

    def test_signing_required(self):
        result = self.create_result(True, True)

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "PASS")
        self.assertEqual(finding.severity, "INFO")

    def test_signing_optional(self):
        result = self.create_result(True, False)

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "WARNING")
        self.assertEqual(finding.severity, "MEDIUM")

    def test_signing_not_advertised(self):
        result = self.create_result(False, False)

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "FAIL")
        self.assertEqual(finding.severity, "HIGH")

    def test_connection_failure(self):
        result = self.create_result(
            None,
            None,
            error="Connection refused"
        )

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "UNKNOWN")

    def test_missing_signing_information(self):
        result = self.create_result(None, None)

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "UNKNOWN")

    def test_inconsistent_signing_flags(self):
        result = self.create_result(False, True)

        finding = assess_smb_signing(result)

        self.assertEqual(finding.status, "UNKNOWN")
        self.assertEqual(
            finding.code,
            "SMB-SIGN-INCONSISTENT"
        )


if __name__ == "__main__":
    unittest.main()
