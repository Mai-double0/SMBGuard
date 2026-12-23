
import argparse

from .scanner import check_smb_port
from .protocol import negotiate_smb
from .assessment import assess_smb_signing


def display_flag(value: bool | None) -> str:
    """Convert a security setting into readable output."""

    if value is None:
        return "UNKNOWN"

    return "YES" if value else "NO"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="SMBGuard",
        description="SMB Security Assessment Tool"
    )

    parser.add_argument(
        "target",
        help="Target IP address or hostname."
    )

    parser.add_argument(
        "--port",
        type=int,
        default=445,
        help="SMB server TCP port (default: 445)."
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)."
    )

    args = parser.parse_args(argv)

    try:
        tcp_result = check_smb_port(
            target=args.target,
            port=args.port,
            timeout=args.timeout
        )
    except ValueError as exc:
        parser.error(str(exc))

    print("\n========================================")
    print("                SMBGuard")
    print("========================================")

    print("\nTARGET INFORMATION")
    print(f"Target: {tcp_result.target}")
    print(f"Port:   {tcp_result.port}")

    print("\nTCP CONNECTIVITY")

    if not tcp_result.reachable:
        print("Status: NOT REACHABLE")
        print(f"Error:  {tcp_result.error}")
        print("========================================\n")
        return 1

    print("Status: REACHABLE")
    print(f"Time:   {tcp_result.response_time_ms} ms")

    print("\nSMB PROTOCOL ANALYSIS")

    result = negotiate_smb(
        target=args.target,
        port=args.port,
        timeout=args.timeout
    )

    if result.error:
        print("Status: NEGOTIATION FAILED")
        print(f"Error:  {result.error}")
        print("========================================\n")
        return 2

    print("Status:              SUCCESSFUL")
    print(f"Dialect:             {result.dialect_name}")
    print(f"Signing enabled:     {display_flag(result.signing_enabled)}")
    print(f"Signing required:    {display_flag(result.signing_required)}")

    finding = assess_smb_signing(result)

    print("\nSECURITY ASSESSMENT")
    print(f"Finding:        {finding.code}")
    print(f"Severity:       {finding.severity}")
    print(f"Status:         {finding.status}")
    print(f"Title:          {finding.title}")
    print(f"Description:    {finding.description}")
    print(f"Recommendation: {finding.recommendation}")

    print("\n========================================\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
