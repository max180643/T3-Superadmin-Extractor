#!/usr/bin/env python3
"""Interactive console for reading web passwords from a router backup."""

import os
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

from decoders import t623l, t626_pro_v1, t626_pro_v2


USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
WIDTH = min(max(shutil.get_terminal_size(fallback=(72, 24)).columns - 2, 48), 72)


def style(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def divider() -> None:
    print(style("─" * WIDTH, "90"))


def heading(number: str, title: str) -> None:
    print()
    print(f"  {style(number, '1;36')}  {style(title, '1')}")
    divider()


def prompt(label: str) -> str:
    return input(f"  {style('›', '1;36')} {label} ").strip()


def banner() -> None:
    print()
    print(style("╭" + "─" * WIDTH + "╮", "36"))
    for text, color in (
        ("T3  /  ADMIN PASSWORD EXTRACTOR", "1;36"),
        ("Router backup password reader", "90"),
    ):
        print(style("│", "36") + "  " + style(text, color) + " " * (WIDTH - len(text) - 2) + style("│", "36"))
    print(style("╰" + "─" * WIDTH + "╯", "36"))


def main() -> None:
    banner()
    heading("01", "Select router model")
    print(f"  {style('1', '1;36')}  T623L")
    print(f"  {style('2', '1;36')}  T626 Pro V1 / V2  {style('· legacy backup', '90')}")
    print(f"  {style('3', '1;36')}  T626 Pro V2       {style('· FW V1.0.12+ / AES backup', '90')}")

    choice = prompt("Model [1-3]:")
    if choice not in {"1", "2", "3"}:
        print(f"\n  {style('✖', '1;31')} Select 1, 2 or 3.\n")
        return

    heading("02", "Choose backup file")
    print(style("  Tip: drag a file into the terminal to paste its path.", "90"))
    path = Path(prompt("File path:").strip('"').strip("'")).expanduser()

    try:
        config = path.read_bytes()
        if choice == "1":
            credentials, device_info = t623l.extract_backup(config)
        elif choice == "2":
            credentials, device_info = t626_pro_v1.extract_backup(config)
        else:
            heading("03", "Router details")
            mac = prompt("MAC address:")
            sn = prompt("GPON / Device SN:")
            if not mac:
                raise ValueError("MAC address is required for T626 Pro V2")
            if not sn:
                raise ValueError("GPON / Device SN is required for T626 Pro V2")
            credentials, device_info = t626_pro_v2.extract_backup(config, mac, sn)
            if "gpon_sn" not in device_info:
                device_info["gpon_sn_input"] = sn
            if "mac" not in device_info:
                device_info["mac_input"] = mac

        print()
        divider()
        print(f"  {style('✓', '1;32')} {style('Backup decoded', '1;32')}")
        print()
        print(f"  {style('Credentials', '1')}")
        for username in ("superadmin", "admin"):
            if username in credentials:
                print(f"  {style('User', '90')}      {username}")
                print(f"  {style('Password', '90')}  {style(credentials[username], '1')}")
                print()
        if choice == "1" and "admin" not in credentials:
            print(style("  admin: no plaintext password in this backup (possibly a salted hash)", "90"))
            print()
        print(f"  {style('Device information', '1')}")
        for key, input_key, label in (
            ("gpon_sn", "gpon_sn_input", "GPON SN"),
            ("mac", "mac_input", "Device MAC"),
        ):
            if key in device_info:
                value = device_info[key]
            elif input_key in device_info:
                value = f"{device_info[input_key]} (input)"
            else:
                value = "not found in this backup"
            print(f"  {style(label.ljust(13), '90')} {value}")
        print()
        divider()
        print()
    except (OSError, ValueError, UnicodeError, ET.ParseError) as exc:
        print()
        divider()
        print(f"  {style('✖', '1;31')} {style('Could not read password', '1;31')}")
        print(f"  {exc}")
        divider()
        print()


if __name__ == "__main__":
    main()
