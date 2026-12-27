"""Read device identifiers from decrypted T626 Pro XML."""

import html
import re


MAC_RE = re.compile(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{12}')
USERNAME_MAC_RE = re.compile(r'([0-9a-fA-F]{12})@[^\s@]+')


def _format_mac(value: str) -> str:
    if not MAC_RE.fullmatch(value):
        return ""
    digits = re.sub(r'[:-]', '', value).upper()
    return ':'.join(digits[i:i + 2] for i in range(0, 12, 2))


def _attribute(tag: str, name: str) -> str:
    match = re.search(r'\b' + re.escape(name) + r'="([^"]*)"', tag, re.I)
    return html.unescape(match.group(1)).strip() if match else ""


def _from_tag(xml: str, tag_name: str, names: tuple) -> str:
    for match in re.finditer(r'<' + re.escape(tag_name) + r'\b[^>]*>', xml, re.I):
        for name in names:
            value = _attribute(match.group(0), name)
            if value:
                return value
    return ""


def extract_device_info(xml: str) -> dict:
    info = {}
    gpon = re.search(r'<GPON\b[^>]*>(.*?)</GPON\s*>', xml, re.I | re.S)
    if gpon:
        value = _from_tag(gpon.group(1), "ONU", ("SerialNumber",))
        if value:
            info["gpon_sn"] = value

    mac = _format_mac(_from_tag(xml, "DeviceInfo", ("MACAddress", "MacAddress")))
    if not mac:
        # Some T626 backups carry the sticker MAC as the first 12 hex digits
        # of a WAN account username. Ignore this hint if accounts disagree.
        candidates = set()
        for entry in re.finditer(r'<Entry\d+\b[^>]*>', xml, re.I):
            username = _attribute(entry.group(0), "Username")
            match = USERNAME_MAC_RE.fullmatch(username)
            if match:
                candidates.add(_format_mac(match.group(1)))
        if len(candidates) == 1:
            mac = candidates.pop()
    if mac:
        info["mac"] = mac

    return info
