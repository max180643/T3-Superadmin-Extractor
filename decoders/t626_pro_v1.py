"""Extract web account passwords from a T626 Pro legacy backup."""

import base64
import re

from .t626.device_info import extract_device_info

CUSTOM_ALPHA = b"edcbaZYXWVUTSRQPONMLKJIHGFEDCBA+9876543210zyxwvutsrqponmlkjihgf/"
STD_ALPHA = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
TRANS_TABLE = bytes.maketrans(CUSTOM_ALPHA, STD_ALPHA)


def _decrypt_config(config: bytes) -> str:
    data = bytearray(config)
    offset = 0
    while offset < len(data):
        if offset % 9 == 0:
            data[offset] = (~(data[offset] ^ 0x75)) & 0xFF
            if offset + 3 < len(data):
                data[offset + 1] = (~(data[offset + 1] ^ 0x7B)) & 0xFF
                data[offset + 3] = (~(data[offset + 3] ^ 0x77)) & 0xFF
        elif offset % 12 == 0:
            data[offset] = (~(data[offset] ^ 0x53)) & 0xFF
            if offset + 3 < len(data):
                data[offset + 1] = (~(data[offset + 1] ^ 0x77)) & 0xFF
                data[offset + 3] = (~(data[offset + 3] ^ 0x5B)) & 0xFF
        offset += 6

    encoded = bytes(data).translate(TRANS_TABLE)
    encoded += b"=" * (-len(encoded) % 4)
    return base64.b64decode(encoded).decode("latin-1", errors="replace")


def extract_backup(config: bytes) -> tuple:
    if not config:
        raise ValueError("The T626 Pro V1 backup is empty")
    xml = _decrypt_config(config)
    accounts = re.findall(
        r'<Entry[01]\s+[^>]*username="([^"]+)"[^>]*web_passwd="([^"]+)"',
        xml,
    )
    users = [password for username, password in accounts if username.strip().lower() == "superadmin"]
    if len(users) != 1:
        raise ValueError(f"Expected one superadmin account in T626 Pro V1 backup; found {len(users)}")
    credentials = {"superadmin": users[0]}
    admins = [password for username, password in accounts if username.strip().lower() == "admin"]
    if len(admins) == 1:
        credentials["admin"] = admins[0]
    return credentials, extract_device_info(xml)


def extract_credentials(config: bytes) -> dict:
    return extract_backup(config)[0]


def extract_password(config: bytes) -> str:
    return extract_credentials(config)["superadmin"]
