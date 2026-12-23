import uuid

from smbprotocol import Dialects
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBException, SMBResponseException
from smbprotocol.header import NtStatus

from .models import SMBDialectResult


SMB2_DIALECTS = (
    (Dialects.SMB_2_0_2, "SMB 2.0.2"),
    (Dialects.SMB_2_1_0, "SMB 2.1"),
    (Dialects.SMB_3_0_0, "SMB 3.0"),
    (Dialects.SMB_3_0_2, "SMB 3.0.2"),
    (Dialects.SMB_3_1_1, "SMB 3.1.1"),
)


def check_smb2_dialect(
    target: str,
    dialect_id: int,
    dialect_name: str,
    port: int = 445,
    timeout: float = 5.0
) -> SMBDialectResult:
    """
    Test whether a server accepts one specific SMB2/SMB3 dialect.

    Each connection offers only the requested dialect.
    No authentication or file access is performed.
    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("Port must be an integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be greater than zero.")

    connection = None

    try:
        connection = Connection(
            uuid.uuid4(),
            target,
            port,
            require_signing=False
        )

        connection.connect(
            dialect=dialect_id,
            timeout=timeout
        )

        negotiated_dialect = connection.dialect

        if negotiated_dialect == dialect_id:
            return SMBDialectResult(
                name=dialect_name,
                dialect_id=dialect_id,
                supported=True
            )

        return SMBDialectResult(
            name=dialect_name,
            dialect_id=dialect_id,
            supported=None,
            error=(
                f"Requested {dialect_name}, but the server "
                f"reported dialect 0x{negotiated_dialect:04x}."
            )
        )

    except SMBResponseException as exc:

        if exc.status == NtStatus.STATUS_NOT_SUPPORTED:
            return SMBDialectResult(
                name=dialect_name,
                dialect_id=dialect_id,
                supported=False,
                error="Server explicitly rejected this dialect."
            )

        return SMBDialectResult(
            name=dialect_name,
            dialect_id=dialect_id,
            supported=None,
            error=(
                f"Server returned SMB status "
                f"0x{exc.status:08x}."
            )
        )

    except Exception as exc:
        return SMBDialectResult(
            name=dialect_name,
            dialect_id=dialect_id,
            supported=None,
            error=f"{type(exc).__name__}: {exc}"
        )

    finally:
        if connection is not None:
            if connection.transport is not None:
                try:
                    connection.disconnect()
                except Exception:
                    pass


def scan_smb2_dialects(
    target: str,
    port: int = 445,
    timeout: float = 5.0
) -> tuple[SMBDialectResult, ...]:
    """
    Test all supported SMB2 and SMB3 dialects individually.
    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("Port must be an integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be greater than zero.")

    results = []

    for dialect_id, dialect_name in SMB2_DIALECTS:
        result = check_smb2_dialect(
            target=target,
            dialect_id=dialect_id,
            dialect_name=dialect_name,
            port=port,
            timeout=timeout
        )

        results.append(result)

    return tuple(results)