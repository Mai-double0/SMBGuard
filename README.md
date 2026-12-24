# SMBGuard

**A Python-based SMB Security Assessment Tool**

SMBGuard is a command-line tool designed to assess the security configuration and accessibility of Server Message Block (SMB) services.

It performs SMB protocol analysis, identifies supported SMB dialects, checks SMB signing configuration, detects SMB1 support, enumerates SMB shares, inspects directory contents and tests file read access.

## Features

- **SMB Connectivity Testing** – Check whether an SMB service is reachable over TCP.
- **SMB Protocol Analysis** – Identify the negotiated SMB dialect.
- **SMB1 Detection** – Detect support for the legacy SMB1 protocol.
- **SMB Dialect Compatibility** – Test SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1.
- **SMB Signing Assessment** – Examine whether SMB signing is enabled and required.
- **Share Enumeration** – Discover available SMB shares.
- **Share Access Assessment** – Test whether a selected share can be accessed.
- **Directory Content Listing** – Display filenames, directory names, entry types and file sizes.
- **File Read Testing** – Optionally test whether a known file can be read.
- **JSON Reporting** – Export assessment results into structured JSON reports.
- **Rich Terminal Interface** – Display assessment results in a readable format.

## Requirements

- Linux (Kali Linux, Debian or Ubuntu recommended).
- Python 3.10 or newer.
- pipx.
- Network access to the target SMB service.

## Installation

### 1. Install prerequisites

```bash
sudo apt update
sudo apt install -y git pipx
```

### 2. Configure pipx

```bash
pipx ensurepath
```

Restart your terminal if required so that the pipx executable directory is available in PATH.

### 3. Clone SMBGuard

```bash
git clone https://github.com/Mai-double0/SMBGuard.git
cd SMBGuard
```

### 4. Install SMBGuard

```bash
pipx install .
```

SMBGuard and its dependencies will be installed in an isolated Python environment managed by pipx.

No manual virtual environment creation or activation is required.

## Usage

Run SMBGuard using:

```bash
smbguard <target> [options]
```

Replace `<target>` with the IP address or hostname of the SMB server.

### Basic assessment

```bash
smbguard 192.168.1.100
```

Performs the standard SMB connectivity, protocol and security assessment.

### Command-line options

| Short option | Long option | Description |
|---|---|---|
| `-p PORT` | `--port PORT` | Specify SMB server port. |
| `-t TIMEOUT` | `--timeout TIMEOUT` | Set connection timeout. |
| `-e` | `--enumerate-shares` | Enumerate available SMB shares. |
| `-s SHARE` | `--check-share SHARE` | Assess a specific share and display its contents. |
| `-r PATH` | `--read-test-file PATH` | Test reading a known file inside the selected share. |
| `-o PATH` | `--json-report PATH` | Save assessment results as a JSON report. |
| `-h` | `--help` | Display available options. |

### Specify a custom port

```bash
smbguard 192.168.1.100 -p 1445
```

Default port: `445`.

### Set a connection timeout

```bash
smbguard 192.168.1.100 -t 10
```

### Enumerate available SMB shares

```bash
smbguard 192.168.1.100 -e
```

### Inspect a specific SMB share

```bash
smbguard 192.168.1.100 -s Public
```

This checks share accessibility and automatically displays the directory contents when listing succeeds.

Displayed information includes:

- Filename or directory name.
- Entry type (FILE or DIRECTORY).
- File size in bytes, when available.

### Test file read access

```bash
smbguard 192.168.1.100 -s Public -r readme.txt
```

This attempts to read the specified file and reports whether the operation succeeded and how many bytes were read.

The file must exist inside the selected share. SMBGuard does not automatically read every discovered file.

### Generate a JSON report

```bash
smbguard 192.168.1.100 -e -s Public -o reports/assessment.json
```

The JSON report includes connectivity, SMB negotiation, security findings, dialect compatibility, share enumeration and share access information, including discovered directory entries when available.

### Combine multiple options

```bash
smbguard 192.168.1.100 -p 445 -t 10 -e -s Public -r readme.txt -o reports/assessment.json
```

### Display help

```bash
smbguard --help
```

## Example Output

Example directory listing:

```text
SMB SHARE ACCESS ASSESSMENT

Share: anonymous

ACCESS TESTS
Can connect: YES
Can list directory: YES
Directory entries: 1

DIRECTORY CONTENTS
FILE       log.txt (12,237 bytes)
```

The actual output depends on the target server and its permissions.

## Project Structure

```text
SMBGuard/
│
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
├── docs/
├── pyproject.toml
├── requirements.txt
├── LICENSE
└── README.md
```

## Limitations

- SMBGuard performs security configuration and access assessments; it is not an exploitation framework.
- SMB signing results represent advertised server configuration and do not independently verify every signed SMB message.
- Guest and anonymous session indicators reflect the session flags reported by the server.
- Share access results depend on the target server's permissions and authentication behavior.
- File read testing requires the user to specify a known file.
- SMB encryption assessment is not currently implemented.
- Results may vary depending on network connectivity and server configuration.

## Responsible Use

Use SMBGuard only against systems you own or have explicit permission to assess.

Unauthorized testing of SMB services may violate applicable laws and organizational policies.

## License

This project is distributed under the license included in the repository.