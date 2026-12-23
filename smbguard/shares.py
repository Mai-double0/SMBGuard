
from impacket.smbconnection import SMBConnection
from impacket.smb3structs import (
    SMB2_SESSION_FLAG_IS_GUEST,
    SMB2_SESSION_FLAG_IS_NULL,
)

from .models import SMBShare, SMBShareEnumerationResult


SHARE_TYPES = {
    0: "DISK",
    1: "PRINT",
    2: "DEVICE",
    3: "IPC",
}


def clean_text(value) -> str:
    """Convert Impacket share values into readable text."""

    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")

    return str(value).rstrip("\x00")


def enumerate_shares(
    target: str,
    port: int = 445,
    timeout: float = 5.0
) -> SMBShareEnumerationResult:
    """
    Enumerate SMB shares using an empty-credential
    SMB session.

    This does not prove that the session is anonymous.
    Session flags are recorded separately.
    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("Port must be an integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    connection = None
    guest_session = None
    anonymous_session = None

    try:
        connection = SMBConnection(
            remoteName=target,
            remoteHost=target,
            sess_port=port,
            timeout=timeout
        )

        # Attempt a session using empty credentials.
        connection.login("", "")

        smb_server = connection.getSMBServer()
        session_flags = smb_server._Session["SessionFlags"]

        guest_session = bool(
            session_flags & SMB2_SESSION_FLAG_IS_GUEST
        )

        anonymous_session = bool(
            session_flags & SMB2_SESSION_FLAG_IS_NULL
        )

        raw_shares = connection.listShares()

        discovered = []

        for item in raw_shares:
            name = clean_text(item["shi1_netname"])
            comment = clean_text(item["shi1_remark"])

            share_type = int(item["shi1_type"])
            base_type = share_type & 0xFF

            discovered.append(
                SMBShare(
                    name=name,
                    share_type=share_type,
                    share_type_name=SHARE_TYPES.get(
                        base_type,
                        "UNKNOWN"
                    ),
                    comment=comment,
                    is_hidden=name.endswith("$"),
                    is_special=bool(
                        share_type & 0x80000000
                    ),
                    is_temporary=bool(
                        share_type & 0x40000000
                    )
                )
            )

        return SMBShareEnumerationResult(
            target=target,
            port=port,
            guest_session=guest_session,
            anonymous_session=anonymous_session,
            shares=tuple(discovered)
        )

    except Exception as exc:
        return SMBShareEnumerationResult(
            target=target,
            port=port,
            guest_session=guest_session,
            anonymous_session=anonymous_session,
            shares=(),
            error=f"{type(exc).__name__}: {exc}"
        )

    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
