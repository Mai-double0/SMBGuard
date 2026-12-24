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


@dataclass(frozen=True)
class SMBDirectoryEntry:
    """Represent a file or directory discovered inside an SMB share."""

    name: str
    entry_type: str
    size_bytes: int | None = None


@dataclass(frozen=True)
class SMBShareAccessResult:
    """Store the access assessment of an SMB share."""

    target: str
    port: int
    share_name: str

    guest_session: bool | None
    anonymous_session: bool | None

    can_connect: bool | None
    can_list: bool | None
    directory_entry_count: int | None

    read_test_file: str | None
    can_read_test_file: bool | None
    bytes_read: int | None

    error: str | None = None
    listing_error: str | None = None
    read_error: str | None = None
    directory_entries: tuple[SMBDirectoryEntry, ...] = ()


@dataclass(frozen=True)
class SMB1DetectionResult:
    """Store the result of an SMB1 support detection check."""

    target: str
    port: int
    supported: bool | None
    dialect: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class SMBDialectResult:
    """Store the result of testing one SMB dialect."""

    name: str
    dialect_id: int
    supported: bool | None
    error: str | None = None