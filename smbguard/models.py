from dataclasses import dataclass

@dataclass(frozen=True)
class SMBPortResult:
    """Store the result of an SMB port connectivity check."""

    target: str
    port: int
    reachable: bool
    response_time_ms: float | None = None
    error: str | None = None
