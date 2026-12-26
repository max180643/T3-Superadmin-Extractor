# T3 Superadmin Extractor

A CLI tool for extracting `superadmin` and standard `admin` passwords from supported T3 router backups.

## Supported backups

| Router           | Backup format                  | Additional input                                 |
| ---------------- | ------------------------------ | ------------------------------------------------ |
| T623L            | T623L configuration backup     | None                                             |
| T626 Pro V1 / V2 | Legacy backup                  | None                                             |
| T626 Pro V2      | AES backup (firmware V1.0.12+) | Router MAC address and GPON/device serial number |

## Requirements

- Python 3.8 or newer
- OpenSSL on your `PATH` for T623L backups
- For T626 Pro V2 AES backups: `cryptography`, `pycryptodome`, or OpenSSL on your `PATH`

No Python packages are required when OpenSSL is available.

## Usage

```bash
python3 main.py
```

Select the router model, enter the path to its backup file, and provide the MAC address and serial number when prompted. Both values are required for T626 Pro V2 AES backups.

Results show **Credentials** (`superadmin` and recoverable `admin`) and **Device information** (GPON SN and device MAC, when available).
