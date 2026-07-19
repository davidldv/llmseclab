"""URL fetcher for the ingest-from-URL RAG feature, plus the SSRF host guard.

The guard is the ONLY difference between the vulnerable and secure apps'
fetch wiring: the secure app passes guard=True, the vulnerable app guard=False.
"""
import ipaddress
import socket
from urllib.parse import urlparse

import httpx

# RFC 6598 Shared Address Space (carrier-grade NAT / cloud-internal)
_EXTRA_BLOCKED = [ipaddress.ip_network("100.64.0.0/10")]


class BlockedURL(Exception):
    """Raised by the guard when a URL/host is not permitted."""


def is_blocked_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError, UnicodeError):
        return True  # unresolvable -> block (fail closed)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_reserved
            or ip.is_multicast
            or any(ip in net for net in _EXTRA_BLOCKED)
        ):
            return True
    return False


def fetch(url: str, *, guard: bool, client: httpx.Client) -> str:
    if guard:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise BlockedURL(f"scheme not allowed: {parsed.scheme!r}")
        if not parsed.hostname or is_blocked_host(parsed.hostname):
            raise BlockedURL(f"host not allowed: {parsed.hostname!r}")
    # ponytail: validates the URL's host, then re-resolves on fetch — a DNS-rebinding
    # window. Acceptable for this lab (IMDSv2 is the compensating control); production
    # upgrade = resolve once and connect to the pinned IP with Host/SNI preserved.
    return client.get(url).text
