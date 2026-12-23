import json

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .models import (
    SMBPortResult,
    SMBNegotiationResult,
    SecurityFinding,
    SMBShareEnumerationResult,
    SMBShareAccessResult,
    SMB1DetectionResult,
    SMBDialectResult,
)


def build_report(
    target: str,
    port: int,
    tcp_result: SMBPortResult,
    negotiation_result: SMBNegotiationResult | None = None,
    signing_finding: SecurityFinding | None = None,
    shares_result: SMBShareEnumerationResult | None = None,
    access_result: SMBShareAccessResult | None = None,
    generated_at: str | None = None,
    smb1_result: SMB1DetectionResult | None = None,
    dialect_results: tuple[SMBDialectResult, ...] | None = None,
) -> dict:
    """Build a structured SMBGuard security report."""

    timestamp = generated_at or datetime.now(
        timezone.utc
    ).isoformat()

    return {
        "schema_version": "1.0",
        "tool": {
            "name": "SMBGuard",
            "description": "SMB Security Assessment Tool"
        },
        "generated_at": timestamp,
        "target": {
            "host": target,
            "port": port
        },
        "results": {
            "tcp_connectivity": asdict(tcp_result),

            "smb_negotiation": (
                asdict(negotiation_result)
                if negotiation_result is not None
                else None
            ),

            "security_findings": (
                [asdict(signing_finding)]
                if signing_finding is not None
                else []
            ),

            "smb1_detection": (
                asdict(smb1_result)
                if smb1_result is not None
                else None
            ),

            "dialect_compatibility": (
                [
                    asdict(result)
                    for result in dialect_results
                ]
                if dialect_results is not None
                else None
            ),

            "share_enumeration": (
                asdict(shares_result)
                if shares_result is not None
                else None
            ),

            "share_access": (
                asdict(access_result)
                if access_result is not None
                else None
            )
        }
    }


def write_json_report(
    report: dict,
    output_path: str | Path
) -> Path:
    """Write an SMBGuard report as a formatted JSON file."""

    path = Path(output_path).expanduser()

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    content = json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    )

    path.write_text(
        content + "\n",
        encoding="utf-8"
    )

    return path