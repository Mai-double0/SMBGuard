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


@dataclass(frozen=True)
class SecurityFinding:
    """Represent an SMB security assessment finding."""

    code: str
    severity: str
    status: str
    title: str
    description: str
    recommendation: str


@dataclass(frozen=True)
class SMBShare:
    """Represent an SMB share discovered on a server."""

    name: str
    share_type: int
    share_type_name: str
    comment: str
    is_hidden: bool
    is_special: bool
    is_temporary: bool


@dataclass(frozen=True)
class SMBShareEnumerationResult:
    """Store the result of SMB share enumeration."""

    target: str
    port: int
    guest_session: bool | None
    anonymous_session: bool | None
    shares: tuple[SMBShare, ...]
    error: str | None = None

