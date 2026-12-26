"""Read GPON serial number and device MAC from decrypted T626 Pro XML."""

import html
import re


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

    mac = _from_tag(xml, "mapcfg", ("AL-MAC",))
    mac_block = re.search(r'<Mac\b[^>]*>(.*?)</Mac\s*>', xml, re.I | re.S)
    if not mac and mac_block:
        mac = _from_tag(mac_block.group(1), "Entry", ("WAN_MAC",))
    if not mac:
        mac = _from_tag(xml, "DeviceInfo", ("MACAddress", "MacAddress"))
    if re.fullmatch(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{12}', mac):
        info["mac"] = mac

    return info
