from impacket.smbconnection import SMBConnection
from impacket.smb3structs import (
    SMB2_SESSION_FLAG_IS_GUEST,
    SMB2_SESSION_FLAG_IS_NULL,
)

from .models import SMBDirectoryEntry, SMBShareAccessResult


def assess_share_access(
    target: str,
    share_name: str,
    port: int = 445,
    timeout: float = 5.0,
    read_test_file: str | None = None
) -> SMBShareAccessResult:
    """
    Assess SMB share connectivity, directory listing,
    and optionally reading a known test file.

    Uses empty credentials. Does not modify remote files.
    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if not share_name or not share_name.strip():
        raise ValueError("Share name cannot be empty.")

    share_name = share_name.strip()

    if "/" in share_name or "\\" in share_name:
        raise ValueError("Share name must not contain path separators.")

    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("Port must be an integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    if read_test_file is not None:
        if not isinstance(read_test_file, str) or not read_test_file.strip():
            raise ValueError("Test file path cannot be empty.")

        normalized = read_test_file.replace("\\", "/")

        if (
            normalized.startswith("/")
            or any(part == ".." for part in normalized.split("/"))
            or ":" in normalized
        ):
            raise ValueError("Test file path must be relative and safe.")

    connection = None
    tree_id = None

    guest_session = None
    anonymous_session = None

    can_connect = None
    can_list = None
    entry_count = None

    directory_entries = ()

    can_read = None
    bytes_read = None

    error = None
    listing_error = None
    read_error = None

    try:
        connection = SMBConnection(
            remoteName=target,
            remoteHost=target,
            sess_port=port,
            timeout=timeout
        )

        connection.login("", "")

        server = connection.getSMBServer()
        session_flags = server._Session["SessionFlags"]

        guest_session = bool(
            session_flags & SMB2_SESSION_FLAG_IS_GUEST
        )

        anonymous_session = bool(
            session_flags & SMB2_SESSION_FLAG_IS_NULL
        )

        # Test whether the current session can connect to the share.
        try:
            tree_id = connection.connectTree(share_name)
            can_connect = True

        except Exception as exc:
            can_connect = False
            error = f"{type(exc).__name__}: {exc}"

            return SMBShareAccessResult(
                target=target,
                port=port,
                share_name=share_name,
                guest_session=guest_session,
                anonymous_session=anonymous_session,
                can_connect=can_connect,
                can_list=None,
                directory_entry_count=None,
                read_test_file=read_test_file,
                can_read_test_file=None,
                bytes_read=None,
                error=error
            )

        # List directory contents and retain entry information.
        try:
            entries = connection.listPath(share_name, "*")

            discovered_entries = []

            for entry in entries:
                name = entry.get_longname()

                if isinstance(name, bytes):
                    name = name.decode("utf-8", errors="replace")

                if name in (".", ".."):
                    continue

                is_directory = bool(entry.is_directory())

                size_bytes = None

                if not is_directory:
                    try:
                        size_bytes = int(entry.get_filesize())
                    except (TypeError, ValueError):
                        pass

                discovered_entries.append(
                    SMBDirectoryEntry(
                        name=str(name),
                        entry_type=(
                            "DIRECTORY" if is_directory else "FILE"
                        ),
                        size_bytes=size_bytes
                    )
                )

            directory_entries = tuple(discovered_entries)
            entry_count = len(directory_entries)
            can_list = True

        except Exception as exc:
            can_list = False
            listing_error = f"{type(exc).__name__}: {exc}"

        # Optionally test reading a known file.
        if read_test_file is not None:
            try:
                content = bytearray()

                connection.getFile(
                    share_name,
                    read_test_file,
                    content.extend
                )

                can_read = True
                bytes_read = len(content)

            except Exception as exc:
                can_read = False
                read_error = f"{type(exc).__name__}: {exc}"

        return SMBShareAccessResult(
            target=target,
            port=port,
            share_name=share_name,
            guest_session=guest_session,
            anonymous_session=anonymous_session,
            can_connect=can_connect,
            can_list=can_list,
            directory_entry_count=entry_count,
            read_test_file=read_test_file,
            can_read_test_file=can_read,
            bytes_read=bytes_read,
            error=error,
            listing_error=listing_error,
            read_error=read_error,
            directory_entries=directory_entries
        )

    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

        return SMBShareAccessResult(
            target=target,
            port=port,
            share_name=share_name,
            guest_session=guest_session,
            anonymous_session=anonymous_session,
            can_connect=can_connect,
            can_list=can_list,
            directory_entry_count=entry_count,
            read_test_file=read_test_file,
            can_read_test_file=can_read,
            bytes_read=bytes_read,
            error=error,
            listing_error=listing_error,
            read_error=read_error,
            directory_entries=directory_entries
        )

    finally:
        if connection is not None:
            if tree_id is not None:
                try:
                    connection.disconnectTree(tree_id)
                except Exception:
                    pass

            try:
                connection.close()
            except Exception:
                pass