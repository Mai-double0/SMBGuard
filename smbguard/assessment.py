from .models import SMBNegotiationResult, SecurityFinding

def assess_smb_signing(
    result: SMBNegotiationResult
) -> SecurityFinding:
    """
    Assess SMB signing based on the server's
    SMB2/SMB3 negotiation response.
    """

    if (
        result.error is not None
        or result.signing_enabled is None
        or result.signing_required is None
    ):
        return SecurityFinding(
            code="SMB-SIGN-UNKNOWN",
            severity="UNKNOWN",
            status="UNKNOWN",
            title="SMB signing could not be assessed",
            description=(
                "The server's SMB signing configuration "
                "could not be determined."
            ),
            recommendation=(
                "Verify server availability and repeat "
                "the assessment."
            )
        )

    if result.signing_required and not result.signing_enabled:
        return SecurityFinding(
            code="SMB-SIGN-INCONSISTENT",
            severity="UNKNOWN",
            status="UNKNOWN",
            title="Inconsistent SMB signing flags",
            description=(
                "The server reports signing as required "
                "without advertising it as enabled."
            ),
            recommendation=(
                "Investigate the SMB server implementation "
                "and verify its negotiation response."
            )
        )

    if result.signing_required:
        return SecurityFinding(
            code="SMB-SIGN-001",
            severity="INFO",
            status="PASS",
            title="SMB signing is required",
            description=(
                "The server advertises signing support "
                "and requires SMB signing."
            ),
            recommendation=(
                "Keep signing enforcement enabled and "
                "verify signed session traffic."
            )
        )

    if result.signing_enabled:
        return SecurityFinding(
            code="SMB-SIGN-002",
            severity="MEDIUM",
            status="WARNING",
            title="SMB signing is optional",
            description=(
                "The server supports SMB signing but "
                "does not require it."
            ),
            recommendation=(
                "Review your environment and consider "
                "requiring SMB signing."
            )
        )

    return SecurityFinding(
        code="SMB-SIGN-003",
        severity="HIGH",
        status="FAIL",
        title="SMB signing is not advertised",
        description=(
            "The server does not advertise SMB signing "
            "support in its negotiation response."
        ),
        recommendation=(
            "Investigate the server configuration and "
            "verify SMB protocol compliance."
        )
    )
