import argparse

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .scanner import check_smb_port
from .protocol import negotiate_smb
from .assessment import assess_smb_signing
from .shares import enumerate_shares
from .access import assess_share_access
from .smb1 import detect_smb1
from .dialects import scan_smb2_dialects
from .reporting import build_report, write_json_report


def display_flag(value: bool | None) -> str:
    """Convert a security setting into readable output."""

    if value is None:
        return "UNKNOWN"

    return "YES" if value else "NO"


def print_panel(
    console: Console,
    title: str,
    lines: list[str],
    border_style: str = "cyan"
) -> None:
    """Display information inside a formatted terminal panel."""

    content = Text()

    for index, line in enumerate(lines):
        if index:
            content.append("\n")

        if ":" in line:
            label, value = line.split(":", 1)
            content.append(label + ":", style="bold cyan")
            content.append(value)
        else:
            content.append(line)

    console.print(
        Panel(
            content,
            title=Text(title, style="bold white"),
            border_style=border_style,
            box=box.ROUNDED,
            expand=True,
            padding=(0, 1)
        )
    )


def save_json_report_if_requested(
    console,
    output_path,
    target,
    port,
    tcp_result,
    negotiation_result=None,
    signing_finding=None,
    shares_result=None,
    access_result=None,
    smb1_result=None,
    dialect_results=None
) -> bool:
    """Build and save a JSON assessment report."""

    if not output_path:
        return True

    try:
        report = build_report(
            target=target,
            port=port,
            tcp_result=tcp_result,
            negotiation_result=negotiation_result,
            signing_finding=signing_finding,
            shares_result=shares_result,
            access_result=access_result,
            smb1_result=smb1_result,
            dialect_results=dialect_results
        )

        saved_path = write_json_report(
            report,
            output_path
        )

        print_panel(
            console,
            "JSON REPORT",
            [
                "Status: SAVED",
                f"File: {saved_path}"
            ],
            border_style="green"
        )

        return True

    except (OSError, TypeError, ValueError) as exc:
        print_panel(
            console,
            "JSON REPORT",
            [
                "Status: FAILED",
                f"Error: {exc}"
            ],
            border_style="red"
        )

        return False


def main(argv: list[str] | None = None) -> int:
    console = Console()

    parser = argparse.ArgumentParser(
        prog="SMBGuard",
        description="SMB Security Assessment Tool"
    )

    parser.add_argument(
        "target",
        help="Target IP address or hostname."
    )

    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=445,
        help="SMB server TCP port (default: 445)."
    )

    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds."
    )

    parser.add_argument(
        "-e",
        "--enumerate-shares",
        action="store_true",
        help="Enumerate available SMB shares."
    )

    parser.add_argument(
        "-s",
        "--check-share",
        metavar="SHARE",
        help="Assess access to a specific SMB share."
    )

    parser.add_argument(
        "-r",
        "--read-test-file",
        metavar="PATH",
        help="Read a known test file inside the selected share."
    )

    parser.add_argument(
        "-o",
        "--json-report",
        metavar="PATH",
        help="Save the assessment report as a JSON file."
    )

    args = parser.parse_args(argv)

    if args.read_test_file and not args.check_share:
        parser.error("--read-test-file requires --check-share.")

    console.print(
        Panel.fit(
            Text(
                "SMBGuard\nSMB SECURITY ASSESSMENT TOOL",
                justify="center",
                style="bold white"
            ),
            border_style="bright_blue",
            box=box.DOUBLE,
            padding=(1, 5)
        )
    )

    # 01. Target information
    try:
        tcp_result = check_smb_port(
            target=args.target,
            port=args.port,
            timeout=args.timeout
        )
    except ValueError as exc:
        parser.error(str(exc))

    print_panel(
        console,
        "01. TARGET INFORMATION",
        [
            f"Target: {tcp_result.target}",
            f"Port: {tcp_result.port}"
        ]
    )

    # 02. TCP connectivity
    if not tcp_result.reachable:
        print_panel(
            console,
            "02. TCP CONNECTIVITY",
            [
                "Status: NOT REACHABLE",
                f"Error: {tcp_result.error}"
            ],
            border_style="red"
        )

        save_json_report_if_requested(
            console,
            args.json_report,
            args.target,
            args.port,
            tcp_result
        )

        return 1

    print_panel(
        console,
        "02. TCP CONNECTIVITY",
        [
            "Status: REACHABLE",
            f"Response time: {tcp_result.response_time_ms} ms"
        ],
        border_style="green"
    )

    # 03. Background SMB dialect compatibility checks.
    # Results are kept for JSON reporting but are not displayed individually.
    smb1_result = detect_smb1(
        target=args.target,
        port=args.port,
        timeout=args.timeout
    )

    dialect_results = scan_smb2_dialects(
        target=args.target,
        port=args.port,
        timeout=args.timeout
    )

    # 03. SMB protocol analysis
    result = negotiate_smb(
        target=args.target,
        port=args.port,
        timeout=args.timeout
    )

    if result.error:
        print_panel(
            console,
            "03. SMB PROTOCOL ANALYSIS",
            [
                "Status: NEGOTIATION FAILED",
                f"Error: {result.error}"
            ],
            border_style="red"
        )

        save_json_report_if_requested(
            console,
            args.json_report,
            args.target,
            args.port,
            tcp_result,
            negotiation_result=result,
            smb1_result=smb1_result,
            dialect_results=dialect_results
        )

        return 2

    print_panel(
        console,
        "03. SMB PROTOCOL ANALYSIS",
        [
            "Status: SUCCESSFUL",
            f"Negotiated dialect: {result.dialect_name}",
            f"Signing enabled: {display_flag(result.signing_enabled)}",
            f"Signing required: {display_flag(result.signing_required)}"
        ],
        border_style="green"
    )

    # 04. Security assessment
    finding = assess_smb_signing(result)

    finding_style = {
        "PASS": "green",
        "WARNING": "yellow",
        "FAIL": "red",
        "UNKNOWN": "yellow"
    }.get(finding.status, "cyan")

    print_panel(
        console,
        "04. SECURITY ASSESSMENT",
        [
            f"Finding: {finding.code}",
            f"Severity: {finding.severity}",
            f"Status: {finding.status}",
            f"Title: {finding.title}",
            f"Description: {finding.description}",
            f"Recommendation: {finding.recommendation}"
        ],
        border_style=finding_style
    )

    # Initialise optional report results.
    shares_result = None
    access_result = None

    # 05. SMB share enumeration
    next_section = 5

    if args.enumerate_shares:
        shares_result = enumerate_shares(
            target=args.target,
            port=args.port,
            timeout=args.timeout
        )

        lines = [
            "Authentication: Empty credentials",
            f"Guest session: {display_flag(shares_result.guest_session)}",
            f"Anonymous session: {display_flag(shares_result.anonymous_session)}"
        ]

        if shares_result.error:
            lines.extend([
                "Enumeration: FAILED",
                f"Error: {shares_result.error}"
            ])
        else:
            lines.extend([
                "Enumeration: SUCCESSFUL",
                f"Total shares: {len(shares_result.shares)}"
            ])

        print_panel(
            console,
            f"{next_section:02d}. SMB SHARE ENUMERATION",
            lines,
            border_style="green" if not shares_result.error else "red"
        )

        next_section += 1

        if not shares_result.error:
            for share in shares_result.shares:
                print_panel(
                    console,
                    f"SHARE: {share.name}",
                    [
                        f"Type: {share.share_type_name}",
                        f"Hidden: {display_flag(share.is_hidden)}",
                        f"Special: {display_flag(share.is_special)}",
                        f"Temporary: {display_flag(share.is_temporary)}",
                        f"Comment: {share.comment or 'None'}"
                    ],
                    border_style="blue"
                )

    # SMB share access assessment
    if args.check_share:
        access_result = assess_share_access(
            target=args.target,
            share_name=args.check_share,
            port=args.port,
            timeout=args.timeout,
            read_test_file=args.read_test_file
        )

        access_lines = [
            "Authentication: Empty credentials",
            f"Share: {access_result.share_name}",
            f"Guest session: {display_flag(access_result.guest_session)}",
            f"Anonymous session: {display_flag(access_result.anonymous_session)}",
            "",
            "ACCESS TESTS",
            f"Can connect: {display_flag(access_result.can_connect)}",
            f"Can list directory: {display_flag(access_result.can_list)}",
            f"Directory entries: {access_result.directory_entry_count if access_result.directory_entry_count is not None else 'UNKNOWN'}"
        ]

        if access_result.error:
            access_lines.append(
                f"Connection error: {access_result.error}"
            )

        if access_result.listing_error:
            access_lines.append(
                f"Listing error: {access_result.listing_error}"
            )

        if args.read_test_file:
            access_lines.extend([
                "",
                "FILE READ TEST",
                f"Test file: {args.read_test_file}",
                f"Can read: {display_flag(access_result.can_read_test_file)}",
                f"Bytes read: {access_result.bytes_read if access_result.bytes_read is not None else 'UNKNOWN'}"
            ])

            if access_result.read_error:
                access_lines.append(
                    f"Read error: {access_result.read_error}"
                )

        access_success = (
            access_result.can_connect is True
            and access_result.can_list is True
            and (
                not args.read_test_file
                or access_result.can_read_test_file is True
            )
        )

        print_panel(
            console,
            f"{next_section:02d}. SMB SHARE ACCESS ASSESSMENT",
            access_lines,
            border_style="green" if access_success else "yellow"
        )

        # Display discovered files and directories.
        if access_result.can_list is True:
            directory_lines = []

            for entry in access_result.directory_entries:
                size = (
                    f"{entry.size_bytes:,} bytes"
                    if entry.size_bytes is not None
                    else "-"
                )

                directory_lines.append(
                    f"{entry.entry_type:<10} {entry.name} ({size})"
                )

            if not directory_lines:
                directory_lines.append("(Directory is empty.)")

            print_panel(
                console,
                "DIRECTORY CONTENTS",
                directory_lines,
                border_style="blue"
            )

    # Save JSON report, if requested.
    report_saved = save_json_report_if_requested(
        console,
        args.json_report,
        args.target,
        args.port,
        tcp_result,
        negotiation_result=result,
        signing_finding=finding,
        shares_result=shares_result,
        access_result=access_result,
        smb1_result=smb1_result,
        dialect_results=dialect_results
    )

    if not report_saved:
        return 3

    console.print(
        "\n[bold bright_blue]SMBGuard assessment completed.[/bold bright_blue]\n",
        justify="center"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())