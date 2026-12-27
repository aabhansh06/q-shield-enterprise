"""Application security utilities and boundary guards."""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Protocol


class _HeaderMap(Protocol):
    def __setitem__(self, key: str, value: str) -> None: ...
    def setdefault(self, key: str, value: str) -> str: ...


_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
}


def apply_security_headers(
    headers: _HeaderMap,
    request_id: str,
    *,
    hsts_max_age_seconds: int = 0,
) -> None:
    """Attach X-Request-ID and baseline security headers without overriding explicit cache rules."""
    headers["X-Request-ID"] = request_id
    for header_name, header_value in SECURITY_HEADERS.items():
        headers.setdefault(header_name, header_value)
    if hsts_max_age_seconds > 0:
        headers.setdefault(
            "Strict-Transport-Security",
            f"max-age={hsts_max_age_seconds}; includeSubDomains",
        )


_HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def normalize_request_id(candidate: str | None) -> str:
    """Validate an incoming X-Request-ID header or mint a fresh UUID4.

    Rejects whitespace, CRLF characters, and oversized strings to prevent log
    forging and header injection.
    """
    if candidate and _REQUEST_ID_PATTERN.fullmatch(candidate):
        return candidate
    return str(uuid.uuid4())


def validate_probe_target(host: str, *, allow_private_networks: bool = False) -> str:
    """Validate a hostname or IP literal for outbound TLS/discovery probes.

    Fail-closed SSRF guard for literal IP addresses and localhost aliases.
    Full DNS resolution pinning must also occur immediately prior to socket connect
    when active probing is implemented in ``tls_lab`` / ``discovery``.
    """
    cleaned = host.strip().lower()
    if not cleaned:
        raise ValueError("Target host must not be empty")

    if any(ch in cleaned for ch in ("/", "\\", "@", "?", "#", " ")):
        raise ValueError("Target host must be a bare hostname or IP address without URI components")

    if cleaned in {"localhost", "localhost.localdomain"} or cleaned.endswith(".localhost"):
        if not allow_private_networks:
            raise ValueError("Loopback hostnames are blocked unless private networks are allowed")
        return cleaned

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError("Unspecified and multicast IP addresses are never permitted")
        if not allow_private_networks and (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
        ):
            raise ValueError(
                "Non-global, private, loopback, link-local, and reserved IP ranges "
                "are blocked by default"
            )
        return str(ip_obj)

    if not _HOSTNAME_PATTERN.fullmatch(cleaned):
        raise ValueError("Target host is not a valid RFC-compliant hostname")

    return cleaned
