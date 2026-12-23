import socket
import time

from .models import SMBPortResult

SMB_PORT = 445

def check_smb_port(
    target: str,
    timeout: float = 2.0
) -> SMBPortResult:
    """
    Check whether TCP port 445 is reachable on a target.

    """

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    start_time = time.perf_counter()

    try:
        with socket.create_connection(
            (target, SMB_PORT),
            timeout=timeout
        ):
            elapsed = (time.perf_counter() - start_time) * 1000

            return SMBPortResult(
                target=target,
                port=SMB_PORT,
                reachable=True,
                response_time_ms=round(elapsed, 2)
            )

    except TimeoutError:
        error = "Connection timed out."

    except socket.gaierror:
        error = "Hostname could not be resolved."

    except ConnectionRefusedError:
        error = "Connection refused."

    except OSError as exc:
        error = f"Network error: {exc}"

    elapsed = (time.perf_counter() - start_time) * 1000

    return SMBPortResult(
        target=target,
        port=SMB_PORT,
        reachable=False,
        response_time_ms=round(elapsed, 2),
        error=error
    )
