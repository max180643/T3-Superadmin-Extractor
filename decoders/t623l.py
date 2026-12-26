"""Extract the superadmin factory password from a T623L backup."""

import gzip
import hashlib
import hmac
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


def extract_password(config: bytes) -> str:
    root = ET.fromstring(_decrypt_config(config))
    users = [
        user for user in root.iter("X_HW_WebUserInfoInstance")
        if user.get("UserName", "").strip().lower() == "superadmin"
    ]
    if len(users) != 1:
        raise ValueError(f"Expected one superadmin account; found {len(users)}")
    encrypted = users[0].get("FactoryPassword")
    if not encrypted:
        raise ValueError("FactoryPassword not found for superadmin")
    return _decrypt_field(encrypted)
