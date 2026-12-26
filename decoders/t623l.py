"""Extract web account passwords from a T623L backup."""

import gzip
import hashlib
import hmac
import re
import subprocess
import xml.etree.ElementTree as ET

FIELD_KEY = bytes.fromhex("6fc6e3436a53b6310dc09a475494ac774e7afb21b9e58fc8e58b5660e48e2498")
CONFIG_SECRET = b"hex:13395537D2730554A176799F6D56A239"
MAGIC = b"\x01\x00\x00\x00"


def _checksum(data: bytes) -> int:
    crc = 0
    for offset in range(0, len(data), 1024):
        for byte in data[offset:offset + 1024] + bytes(4):
            top = crc & 0xFF000000
            crc = ((crc << 8) | byte) & 0xFFFFFFFF
            for _ in range(8):
                top = ((top << 1) ^ (0x04C11DB7 if top & 0x80000000 else 0)) & 0xFFFFFFFF
            crc ^= top
    return crc


def _aes_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    try:
        return subprocess.run(
            ["openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-K", key.hex(), "-iv", iv.hex()],
            input=data,
            capture_output=True,
            check=True,
        ).stdout
    except FileNotFoundError as exc:
        raise ValueError("OpenSSL was not found. Install it and add it to PATH.") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError("AES decryption failed") from exc


def _decrypt_config(data: bytes) -> bytes:
    if not data.startswith(MAGIC) and data[32:36] == MAGIC:
        data = data[32:]
    if not data.startswith(MAGIC) or len(data) < 72:
        raise ValueError("Unsupported configuration format or file is too short")
    container = data[8:]
    if _checksum(container) != int.from_bytes(data[4:8], "little"):
        raise ValueError("Checksum mismatch; the file may be corrupt or use a different format")
    iv, ciphertext, signature = container[:16], container[16:-32], container[-32:]
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("Invalid ciphertext length")
    key = iv + bytes(16)
    for _ in range(8192):
        key = hashlib.sha256(key + CONFIG_SECRET).digest()
    if not hmac.compare_digest(hmac.new(key, ciphertext, hashlib.sha256).digest(), signature):
        raise ValueError("HMAC verification failed")
    payload = _aes_decrypt(ciphertext, key, iv)
    remainder = iv[-1] & 15
    if remainder:
        payload = payload[:-(16 - remainder)]
    try:
        return gzip.decompress(payload)
    except (OSError, EOFError) as exc:
        raise ValueError("Gzip decompression failed") from exc


def _decode_block(chars: str) -> bytes:
    out = bytearray()
    for offset in range(0, 20, 5):
        value = sum(
            (30 if char == "~" else ord(char) - 33) * 93**index
            for index, char in enumerate(chars[offset:offset + 5])
        )
        out.extend((value & 0xFFFFFFFF).to_bytes(4, "little"))
    return bytes(out)


def _decrypt_field(value: str) -> str:
    if not value.startswith("$2") or not value.endswith("$"):
        raise ValueError("FactoryPassword is not in the supported $2 format")
    encoded = value[2:-1]
    if len(encoded) < 40 or len(encoded) % 20 or any(not 33 <= ord(char) <= 126 for char in encoded):
        raise ValueError("Invalid FactoryPassword format")
    blocks = [_decode_block(encoded[i:i + 20]) for i in range(0, len(encoded), 20)]
    return _aes_decrypt(b"".join(blocks[:-1]), FIELD_KEY, blocks[-1]).split(b"\0", 1)[0].decode("utf-8")


def _device_info(root: ET.Element) -> dict:
    info = {}
    for tag in ("X_HW_XgponDeviceInfo", "X_HW_GponDeviceInfo", "X_HW_ONTInfo"):
        for element in root.iter(tag):
            for field in ("GPONSerialNumber", "GPONSN", "ONTSN", "SerialNumber", "SN"):
                if element.get(field):
                    info.setdefault("gpon_sn", element.get(field).strip())
            for field in ("MACAddress", "MacAddress", "BaseMACAddress", "DeviceMac"):
                value = element.get(field, "").strip()
                if re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{12}", value):
                    info.setdefault("mac", value)
    for element in root.iter("DeviceInfo"):
        for field in ("MACAddress", "MacAddress", "BaseMACAddress", "DeviceMac"):
            value = element.get(field, "").strip()
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{12}", value):
                info.setdefault("mac", value)
    return info


def extract_backup(config: bytes) -> tuple:
    root = ET.fromstring(_decrypt_config(config))
    accounts = {}
    for user in root.iter("X_HW_WebUserInfoInstance"):
        name = user.get("UserName", "").strip().lower()
        if name in {"superadmin", "admin"}:
            accounts.setdefault(name, []).append(user)
    users = accounts.get("superadmin", [])
    if len(users) != 1:
        raise ValueError(f"Expected one superadmin account; found {len(users)}")
    encrypted = users[0].get("FactoryPassword")
    if not encrypted:
        raise ValueError("FactoryPassword not found for superadmin")
    credentials = {"superadmin": _decrypt_field(encrypted)}
    admins = accounts.get("admin", [])
    if len(admins) == 1:
        admin = admins[0]
        # Password can contain an AES-wrapped hash when PassMode is 1, 2 or 3.
        # FactoryPassword contains the recoverable factory credential.
        factory = admin.get("FactoryPassword")
        if factory:
            credentials["admin"] = _decrypt_field(factory) if factory.startswith("$2") else factory
        elif admin.get("PassMode") == "0" and admin.get("Password"):
            value = admin.get("Password")
            credentials["admin"] = _decrypt_field(value) if value.startswith("$2") else value
    return credentials, _device_info(root)


def extract_credentials(config: bytes) -> dict:
    return extract_backup(config)[0]


def extract_password(config: bytes) -> str:
    return extract_credentials(config)["superadmin"]
