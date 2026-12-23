import uuid

from smbprotocol import Dialects
from smbprotocol.connection import Connection, SecurityMode
from smbprotocol.exceptions import SMBException

from .models import SMBNegotiationResult


DIALECT_NAMES = {
    Dialects.SMB_2_0_2: "SMB 2.0.2",
    Dialects.SMB_2_1_0: "SMB 2.1",
    Dialects.SMB_3_0_0: "SMB 3.0",
    Dialects.SMB_3_0_2: "SMB 3.0.2",
    Dialects.SMB_3_1_1: "SMB 3.1.1",
}


def negotiate_smb(
    target: str,
    port: int = 445,
    timeout: float = 5.0
) -> SMBNegotiationResult:
    """
    Negotiate an SMB2/SMB3 connection and inspect
    the server's negotiated dialect and signing flags.

    No authentication or file access is performed.
    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    connection = Connection(
        uuid.uuid4(),
        target,
        port,
        require_signing=False
    )

    try:
        connection.connect(timeout=timeout)

        dialect = connection.dialect
        security_mode = connection.server_security_mode or 0

        return SMBNegotiationResult(
            target=target,
            port=port,
            negotiated_dialect=dialect,
            dialect_name=DIALECT_NAMES.get(
                dialect,
                f"Unknown dialect (0x{dialect:04x})"
            ),
            signing_enabled=bool(
                security_mode &
                SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
            ),
            signing_required=bool(
                security_mode &
                SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            )
        )

    except (OSError, SMBException, ValueError) as exc:
        return SMBNegotiationResult(
            target=target,
            port=port,
            negotiated_dialect=None,
            dialect_name=None,
            signing_enabled=None,
            signing_required=None,
            error=str(exc) or exc.__class__.__name__
        )

    finally:
        if connection.transport is not None:
            try:
                connection.disconnect()
            except (OSError, SMBException, ValueError):
                pass
