import socket
import time

from .models import SMBPortResult

SMB_PORT = 445

def check_smb_port(
    target: str,
    timeout: float = 2.0,
    port: int = SMB_PORT
) -> SMBPortResult:
    """
    Check whether a TCP port is reachable on a target.
    Defaults to SMB port 445.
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

    start_time = time.perf_counter()

    try:
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ):
            elapsed = (time.perf_counter() - start_time) * 1000

            return SMBPortResult(
                target=target,
                port=port,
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
        port=port,
        reachable=False,
        response_time_ms=round(elapsed, 2),
        error=error
    )
