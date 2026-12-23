import socket

from impacket import nmb, smb

from .models import SMB1DetectionResult


SMB1_DIALECT = "NT LM 0.12"
SMB1_SIGNATURE = b"\xffSMB"
SMB1_NEGOTIATE_COMMAND = smb.SMB.SMB_COM_NEGOTIATE
STATUS_NOT_SUPPORTED = 0xC00000BB


def detect_smb1(
    target: str,
    port: int = 445,
    timeout: float = 5.0
) -> SMB1DetectionResult:
    """
    Test SMB1 support using a raw SMB1 negotiation request.

    Does not authenticate or access shares or files.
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

    session = None

    try:
        local_name = socket.gethostname().split(".")[0][:15]

        session = nmb.NetBIOSTCPSession(
            local_name,
            target,
            target,
            remote_type=nmb.TYPE_SERVER,
            sess_port=port,
            timeout=timeout
        )

        request = smb.NewSMBPacket()

        request["Flags1"] = (
            smb.SMB.FLAGS1_PATHCASELESS
            | smb.SMB.FLAGS1_CANONICALIZED_PATHS
        )

        request["Flags2"] = (
            smb.SMB.FLAGS2_EXTENDED_SECURITY
            | smb.SMB.FLAGS2_NT_STATUS
            | smb.SMB.FLAGS2_LONG_NAMES
            | smb.SMB.FLAGS2_UNICODE
        )

        negotiate = smb.SMBCommand(
            smb.SMB.SMB_COM_NEGOTIATE
        )

        # Offer exactly one dialect: SMB1 NT LM 0.12.
        negotiate["Data"] = b"\x02NT LM 0.12\x00"

        request.addCommand(negotiate)

        session.send_packet(request.getData())

        response = session.recv_packet(
            timeout=timeout
        ).get_trailer()

        # The SMB1 header must contain at least 33 bytes
        # to include the WordCount field.
        if len(response) < 33:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=None,
                error="Incomplete SMB negotiation response."
            )

        if response[:4] != SMB1_SIGNATURE:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=None,
                error="Server returned an unexpected protocol response."
            )

        if response[4] != SMB1_NEGOTIATE_COMMAND:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=None,
                error="Unexpected SMB command in response."
            )

        flags2 = int.from_bytes(
            response[10:12],
            "little"
        )

        status = int.from_bytes(
            response[5:9],
            "little"
        )

        if status != 0:

            if (
                flags2 & smb.SMB.FLAGS2_NT_STATUS
                and status == STATUS_NOT_SUPPORTED
            ):
                return SMB1DetectionResult(
                    target=target,
                    port=port,
                    supported=False,
                    error="Server explicitly rejected SMB1."
                )

            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=None,
                error=f"Server returned status 0x{status:08x}."
            )

        word_count = response[32]

        if word_count < 1 or len(response) < 35:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=None,
                error="Incomplete SMB1 dialect negotiation response."
            )

        dialect_index = int.from_bytes(
            response[33:35],
            "little"
        )

        if dialect_index == 0xFFFF:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=False,
                error="Server does not accept the offered SMB1 dialect."
            )

        if dialect_index == 0:
            return SMB1DetectionResult(
                target=target,
                port=port,
                supported=True,
                dialect=SMB1_DIALECT
            )

        return SMB1DetectionResult(
            target=target,
            port=port,
            supported=None,
            error=f"Unexpected SMB1 dialect index: {dialect_index}."
        )

    except Exception as exc:
        return SMB1DetectionResult(
            target=target,
            port=port,
            supported=None,
            error=f"{type(exc).__name__}: {exc}"
        )

    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass