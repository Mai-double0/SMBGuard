import argparse

from .scanner import check_smb_port

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="SMBGuard",
        description="SMB Security Assessment Tool"
    )

    parser.add_argument(
        "target",
        help="Target IP address or hostname to check."
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Connection timeout in seconds (default: 2.0)."
    )

    args = parser.parse_args(argv)

    try:
        result = check_smb_port(
            target=args.target,
            timeout=args.timeout
        )
    except ValueError as exc:
        parser.error(str(exc))

    print("\n================================")
    print("          SMBGuard")
    print("================================")
    print(f"Target: {result.target}")
    print(f"Port:   {result.port}/TCP")

    if result.reachable:
        print("Status: REACHABLE")
    else:
        print("Status: NOT REACHABLE!!!")
        print(f"Error:  {result.error}")

    if result.response_time_ms is not None:
        print(f"Time:   {result.response_time_ms} ms")

    print("================================\n")

    return 0 if result.reachable else 1


if __name__ == "__main__":
    raise SystemExit(main())
