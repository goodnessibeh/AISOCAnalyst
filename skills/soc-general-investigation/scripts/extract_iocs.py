#!/usr/bin/env python3
"""Extract and defang IOCs from pasted logs / alert text.

Usage:
    python extract_iocs.py <file>        # read a file
    cat log.txt | python extract_iocs.py # read stdin

Output: JSON with unique, sorted IOCs per type, each as {"value", "defanged"},
plus counts. IPs are split into public and private. Standard library only.
"""
import ipaddress
import json
import re
import sys

# Refang common defang styles so already-defanged IOCs are still found.
REFANG = [
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
    (re.compile(r"\[/\]"), "/"),
]

TLDS_NOT_FILES = {
    "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jse", "hta", "lnk", "msi", "scr",
    "sys", "tmp", "log", "txt", "csv", "json", "xml", "ini", "dat", "zip", "rar", "7z",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "png", "jpg",
    "gif", "iso", "img", "py", "sh", "jar", "cab", "evtx", "etl", "config", "local",
}

RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[A-Fa-f0-9]{64}\b"),
    "sha1": re.compile(r"\b[A-Fa-f0-9]{40}\b"),
    "md5": re.compile(r"\b[A-Fa-f0-9]{32}\b"),
    "domain": re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "win_path": re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|]+"),
    "registry": re.compile(r"\b(?:HKLM|HKCU|HKU|HKCR|HKEY_[A-Z_]+)\\[^\s\"'<>|]+", re.I),
}


def refang(text: str) -> str:
    for rx, repl in REFANG:
        text = rx.sub(repl, text)
    return text


def _defang_last_dot(v: str) -> str:
    idx = v.rfind(".")
    return v if idx == -1 else v[:idx] + "[.]" + v[idx + 1:]


def defang(value: str, kind: str) -> str:
    if kind == "url":
        m = re.match(r"^([a-z]+)://([^/?#]+)(.*)$", value, flags=re.I)
        if not m:
            return value
        scheme, host, rest = m.groups()
        scheme = re.sub(r"^http", "hxxp", scheme, flags=re.I)
        return f"{scheme}://{host.replace('.', '[.]')}{rest}"
    if kind == "email":
        user, _, host = value.partition("@")
        return f"{user}[@]{host.replace('.', '[.]')}"
    if kind in ("domain", "ipv4_public", "ipv4_private"):
        return _defang_last_dot(value)
    return value


def looks_like_code_token(token: str) -> bool:
    """Heuristic: .NET/PowerShell class names (Net.WebClient, System.IO.File) are not domains."""
    if token.lower().startswith("system."):
        return True
    for label in token.split("."):
        if any(c.isupper() for c in label[1:]) and any(c.islower() for c in label):
            return True  # CamelCase label such as WebClient
    return False


def extract(text: str) -> dict:
    text = refang(text)
    found = {}

    urls = set(m.rstrip(".,;") for m in RX["url"].findall(text))
    emails = set(RX["email"].findall(text))
    sha256 = set(h.lower() for h in RX["sha256"].findall(text))
    sha1 = set(h.lower() for h in RX["sha1"].findall(text))
    md5 = set(h.lower() for h in RX["md5"].findall(text))

    pub, priv = set(), set()
    for ip in RX["ipv4"].findall(text):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        (priv if (addr.is_private or addr.is_loopback or addr.is_link_local) else pub).add(ip)

    # Domains: exclude those that are really file names, email hosts already captured, or IPs.
    email_hosts = {e.split("@", 1)[1].lower() for e in emails}
    domains = set()
    for d in RX["domain"].findall(text):
        if looks_like_code_token(d):
            continue
        dl = d.lower()
        if dl.rsplit(".", 1)[-1] in TLDS_NOT_FILES:
            continue
        if dl in email_hosts:
            continue
        domains.add(dl)
    url_hosts = set()
    for u in urls:
        host = re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/", 1)[0].split(":", 1)[0].lower()
        url_hosts.add(host)
    domains |= {h for h in url_hosts if not RX["ipv4"].fullmatch(h)}

    found["url"] = urls
    found["domain"] = domains
    found["email"] = emails
    found["ipv4_public"] = pub
    found["ipv4_private"] = priv
    found["sha256"] = sha256
    found["sha1"] = sha1
    found["md5"] = md5
    found["cve"] = set(c.upper() for c in RX["cve"].findall(text))
    found["win_path"] = set(RX["win_path"].findall(text))
    found["registry"] = set(RX["registry"].findall(text))

    out = {"counts": {}, "iocs": {}}
    for kind, values in found.items():
        items = [{"value": v, "defanged": defang(v, kind)} for v in sorted(values)]
        out["iocs"][kind] = items
        out["counts"][kind] = len(items)
    return out


def main() -> None:
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()
    print(json.dumps(extract(text), indent=2))


if __name__ == "__main__":
    main()
