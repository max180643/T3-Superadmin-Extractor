"""Extract web account passwords from a T626 Pro V2 (FW V1.0.12+) backup."""

import hashlib
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

from .t626.device_info import extract_device_info


def _derive_key(mac: str, sn: str) -> bytes:
    first = hashlib.md5((mac + sn).encode("utf-8")).digest()
    second = hashlib.md5((sn + mac).encode("utf-8")).digest()
    return first + second


def _aes_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        pass
    else:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(data) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()

    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
    except ImportError:
        pass
    else:
        return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)

    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("Install cryptography or pycryptodome, or add OpenSSL to PATH")
    result = subprocess.run(
        [openssl, "enc", "-aes-256-cbc", "-d", "-K", key.hex(), "-iv", iv.hex()],
        input=data,
        capture_output=True,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode("utf-8", errors="replace").strip() or "AES decryption failed")
    return result.stdout


def _decrypt_config(config: bytes, mac: str, sn: str) -> str:
    clean_sn = sn.strip()
    if not clean_sn:
        raise ValueError("GPON / Device SN is required for T626 Pro V2")
    if not config.startswith(b"AES:"):
        prefix = config[:4].hex() or "empty file"
        raise ValueError(
            f"T626 Pro V2 requires an AES: backup; file starts with {prefix}. "
            "Check the selected path and firmware/export format"
        )
    if len(config) < 36 or (len(config) - 20) % 16:
        raise ValueError(
            f"Invalid AES: backup length ({len(config)} bytes); the file may be incomplete"
        )
    iv, ciphertext = config[4:20], config[20:]
    clean_mac = re.sub(r"[:\-\s]", "", mac.strip())
    for candidate_mac in dict.fromkeys((clean_mac.upper(), clean_mac.lower())):
        for candidate_sn in dict.fromkeys((clean_sn, clean_sn.upper(), clean_sn.lower())):
            try:
                plaintext = _aes_decrypt(ciphertext, _derive_key(candidate_mac, candidate_sn), iv)
                xml = plaintext.decode("utf-8", errors="replace")
                if "<ROMFILE" in xml or "<?xml" in xml:
                    return xml
            except (ValueError, UnicodeError):
                continue
    raise ValueError("Decryption failed. Verify the router MAC address and GPON serial number")


def extract_backup(config: bytes, mac: str, sn: str) -> tuple:
    xml = _decrypt_config(config, mac, sn)
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        # The reference script can read entries even when other XML is malformed.
        accounts = re.findall(r'<Entry\d+\b[^>]*username="([^"]+)"[^>]*web_passwd="([^"]*)"', xml)
    else:
        accounts = [
            (user.get("username", ""), user.get("web_passwd", ""))
            for user in root.iter()
            if user.get("username") is not None and user.get("web_passwd") is not None
        ]
    users = [password for username, password in accounts if username.strip().lower() == "superadmin"]
    if len(users) != 1:
        available = ", ".join(username for username, _ in accounts) or "none"
        raise ValueError(f"Expected one superadmin account; found {len(users)} (web accounts: {available})")
    password = users[0]
    if not password:
        raise ValueError("web_passwd not found for superadmin")
    credentials = {"superadmin": password}
    admins = [password for username, password in accounts if username.strip().lower() == "admin"]
    if len(admins) == 1 and admins[0]:
        credentials["admin"] = admins[0]
    return credentials, extract_device_info(xml)


def extract_credentials(config: bytes, mac: str, sn: str) -> dict:
    return extract_backup(config, mac, sn)[0]


def extract_password(config: bytes, mac: str, sn: str) -> str:
    return extract_credentials(config, mac, sn)["superadmin"]
