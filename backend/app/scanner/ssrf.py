"""Target validation — the SSRF guard.

A scanner that fetches arbitrary URLs can be abused to reach internal
services (cloud metadata endpoints, admin panels on localhost, ...). Every
target is therefore resolved and rejected if it points at a non-public
address, unless ALLOW_PRIVATE_TARGETS is explicitly switched on (dev only).
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .common import TargetError

# Some networks only have IPv6 connectivity to the internet and use NAT64 /
# DNS64 to reach IPv4-only sites. That shows up here as an IPv6 address that
# embeds the real IPv4 destination in its last 32 bits — RFC 6052 defines a
# global "Well-Known Prefix" for this, and RFC 8215 defines prefixes for an
# operator's own internal NAT64 setup. Both are just a translation
# mechanism, not a reserved or dangerous range, so we unwrap them and judge
# the address actually being connected to — otherwise every target on an
# IPv6-only network gets incorrectly blocked as "reserved".
_NAT64_PREFIXES = [
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
]


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    netloc: str
    ips: list[str]
    is_private: bool


def _unwrap(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """Return the real address embedded in an IPv4-mapped or NAT64 IPv6
    address, or the address itself if it isn't one of those."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ipaddress.ip_address(ip.ipv4_mapped)
        for net in _NAT64_PREFIXES:
            if ip in net:
                return ipaddress.ip_address(ip.packed[12:])
    return ip


def _ip_status(ip: ipaddress._BaseAddress) -> str:
    """Return 'public', 'private' or 'forbidden'."""
    ip = _unwrap(ip)
    # Never allowed, even in dev mode (cloud metadata lives in link-local space).
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "forbidden"
    if ip.is_loopback or ip.is_private or not ip.is_global:
        return "private"
    return "public"


def resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetError(f"Could not resolve host '{host}'.") from exc
    return sorted({info[4][0] for info in infos})


def validate_target(raw: str, allow_private: bool) -> Target:
    raw = (raw or "").strip()
    if len(raw) > 2048:
        raise TargetError("URL is too long.")
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raise TargetError("Target must start with http:// or https://")

    parts = urlsplit(raw)
    host = parts.hostname
    if not host:
        raise TargetError("Target URL has no host name.")
    if parts.username or parts.password:
        raise TargetError("URLs containing credentials are not allowed.")
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        raise TargetError("Target URL has an invalid port.") from None

    ips = resolve(host, port)
    private = False
    for addr in ips:
        status = _ip_status(ipaddress.ip_address(addr))
        if status == "forbidden":
            raise TargetError(f"Target resolves to a reserved address ({addr}) and cannot be scanned.")
        if status == "private":
            private = True
            if not allow_private:
                raise TargetError(
                    "Target resolves to a private/loopback address, which is blocked to prevent "
                    "server-side request forgery. For local testing set ALLOW_PRIVATE_TARGETS=true "
                    "in backend/.env and restart the server."
                )

    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    url = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return Target(url=url, scheme=scheme, host=host.lower(), port=port, netloc=netloc, ips=ips, is_private=private)