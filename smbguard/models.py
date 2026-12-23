from dataclasses import dataclass

@dataclass(frozen=True)
class SMBPortResult:
    """Store the result of an SMB port connectivity check."""

    target: str
    port: int
    reachable: bool
    response_time_ms: float | None = None
    error: str | None = None

@dataclass(frozen=True)
class SMBNegotiationResult:
    """Store information returned by SMB protocol negotiation."""

    target: str
    port: int
    negotiated_dialect: int | None
    dialect_name: str | None
    signing_enabled: bool | None
    signing_required: bool | None
    error: str | None = None
