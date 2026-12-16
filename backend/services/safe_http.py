"""
Outbound HTTP safety helpers.

* `redact()` strips API keys from error text so secrets never reach logs/UI.
* `is_public_host()` is an SSRF guard: CyberShield only ever connects to hosts
  that resolve exclusively to public internet addresses.
"""
import ipaddress
import re
import socket


_SECRET_ENV = ("VIRUSTOTAL_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY", "GEMINI_API_KEY", "URLHAUS_AUTH_KEY")


def redact(text: str) -> str:
    import os
    text = str(text)
    for name in _SECRET_ENV:  # scrub the actual configured secrets wherever they appear
        val = os.environ.get(name, "").strip()
        if len(val) >= 4:
            text = text.replace(val, "***")
    text = re.sub(r"(key|apikey|x-apikey|auth-key|token)=([^&\s]+)", r"\1=***", str(text), flags=re.I)
    return text[:300]


def resolve(host: str, timeout_note: bool = False):
    """Return a list of IP strings for host (DNS only - no connection to the site)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({i[4][0] for i in infos})


def _ip_is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified)


def is_public_host(host: str):
    """(ok, ips, reason)"""
    try:
        ipaddress.ip_address(host.strip("[]"))
        ips = [host.strip("[]")]
    except ValueError:
        ips = resolve(host)
    if not ips:
        return False, [], "The domain name does not resolve (it may not exist or may have been taken down)."
    if not all(_ip_is_public(i) for i in ips):
        return False, ips, "The address points to a private/internal network, so CyberShield will not connect to it."
    return True, ips, ""
