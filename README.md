# SMBGuard

**A Python-based SMB Security Assessment Tool**

SMBGuard is a command-line tool designed to assess the security configuration and accessibility of Server Message Block (SMB) services.

It performs SMB protocol analysis, identifies supported SMB dialects, checks SMB signing configuration, detects SMB1 support, and evaluates access to available SMB shares.

## Features

- **SMB Connectivity Testing** – Check whether an SMB service is reachable over TCP.
- **SMB Protocol Analysis** – Identify the negotiated SMB dialect.
- **SMB1 Detection** – Check whether the target supports the legacy SMB1 protocol.
- **SMB Dialect Compatibility** – Test support for SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1.
- **SMB Signing Assessment** – Examine whether SMB signing is enabled and required by the server.
- **Share Enumeration** – Discover available SMB shares.
- **Guest and Anonymous Session Assessment** – Report guest and anonymous session behavior during share assessment.
- **Share Access Assessment** – Test whether a share can be accessed and its directory contents listed.
- **File Read Testing** – Optionally test whether a known file inside a share can be read.
- **JSON Reporting** – Export assessment results into a structured JSON report.
- **Terminal Interface** – Display assessment results using formatted terminal output.

## Requirements

- Python 3
- Network access to the target SMB service
- Permission to assess the target system

## Installation

Clone the repository:

```bash
git clone https://github.com/Mai-double0/SMBGuard.git
cd SMBGuard
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows**

```powershell
.venv\Scripts\activate
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run SMBGuard from the project root directory:

```bash
python -m smbguard.cli <target>
```

Replace `<target>` with the IP address or hostname of the SMB server.

### Basic assessment

```bash
python -m smbguard.cli 192.168.1.100
```

This performs the standard SMB assessment, including connectivity testing, protocol analysis and security checks.

### Specify a custom port

```bash
python -m smbguard.cli 192.168.1.100 --port 1445
```

The default SMB port is `445`.

### Set a connection timeout

```bash
python -m smbguard.cli 192.168.1.100 --timeout 10
```

### Enumerate SMB shares

```bash
python -m smbguard.cli 192.168.1.100 --enumerate-shares
```

This attempts to enumerate the shares available to the session used by SMBGuard.

### Assess access to a specific share

```bash
python -m smbguard.cli 192.168.1.100 --check-share Public
```

This checks whether SMBGuard can connect to the selected share and list its directory contents.

### Test file read access

```bash
python -m smbguard.cli 192.168.1.100 \
    --check-share Public \
    --read-test-file test.txt
```

This additionally attempts to read the specified file from the selected share.

### Generate a JSON report

```bash
python -m smbguard.cli 192.168.1.100 \
    --enumerate-shares \
    --json-report reports/assessment.json
```

The assessment results are saved as a JSON file.

### View available options

```bash
python -m smbguard.cli --help
```

## Example Scripts

SMBGuard includes standalone Python examples in the `examples/` directory:

| File | Description |
|---|---|
| `test_share_enum.py` | Demonstrates SMB share enumeration. |
| `test_share_access.py` | Demonstrates SMB share access and file read testing. |

These examples currently use a local test server at `127.0.0.1:1445` and a share named `smblab`. Adjust their connection settings to match your own test environment.

## Project Structure

```text
SMBGuard/
│
├── .gitignore
├── smbguard/
│   ├── __init__.py
│   ├── access.py
│   ├── assessment.py
│   ├── cli.py
│   ├── dialects.py
│   ├── models.py
│   ├── protocol.py
│   ├── reporting.py
│   ├── scanner.py
│   ├── shares.py
│   └── smb1.py
│
├── tests/
├── examples/
│   ├── test_share_enum.py
│   └── test_share_access.py
│
├── docs/
├── requirements.txt
├── LICENSE
└── README.md
```

## Limitations

- SMBGuard performs security configuration and access assessments; it is not an exploitation framework.
- SMB signing results represent the server's advertised configuration. They do not independently verify that every SMB session message is signed.
- Share access results depend on the permissions and authentication behavior of the target server.
- File read testing requires the user to specify a known file.
- SMBGuard does not currently perform SMB encryption assessment or password cracking.
- Results may vary depending on network connectivity, server configuration and access permissions.

## Responsible Use

Use SMBGuard only against systems you own or have explicit permission to assess.

Unauthorized testing of SMB services may violate applicable laws and organizational policies.

## License

This project is distributed under the license included in the repository.