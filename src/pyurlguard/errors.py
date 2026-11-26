"""Structured error types raised by :mod:`pyurlguard`.

Every rejection carries a stable machine readable ``code`` so callers can map
failures onto their own error handlers without string matching prose.
"""

from __future__ import annotations

from typing import Dict, Optional

__all__ = ["UrlGuardError", "CODES"]


#: Mapping of every ``UrlGuardError.code`` to a short human readable summary.
CODES: Dict[str, str] = {
    "empty_url": "URL is empty or not a string",
    "url_too_long": "URL exceeds the configured maximum length",
    "malformed_url": "URL cannot be parsed",
    "scheme_missing": "URL is missing a scheme",
    "scheme_not_allowed": "URL scheme is not on the allowlist",
    "host_missing": "URL is missing a host",
    "malformed_host": "Host is not a valid DNS name or IP literal",
    "host_not_allowed": "Host is not on the allowlist",
    "host_blocked": "Host is on the blocklist",
    "userinfo_not_allowed": "URL carries userinfo credentials",
    "control_char": "URL contains control characters",
    "null_byte": "URL contains a null byte",
    "backslash": "URL contains a backslash",
    "whitespace": "URL contains whitespace",
    "port_invalid": "URL port is not a valid TCP port",
    "port_not_allowed": "URL port is not on the allowlist",
    "ip_blocked": "Address is in a non-public range",
    "metadata_blocked": "Address is a cloud metadata endpoint",
    "cidr_blocked": "Address matches a caller supplied blocked CIDR",
    "zone_id": "IPv6 address carries a zone identifier",
    "dns_failure": "DNS resolution failed",
    "dns_empty": "DNS resolution returned no addresses",
    "dns_invalid": "DNS resolution returned an unparseable address",
    "redirect_limit": "Redirect chain exceeds the hop limit",
    "redirect_invalid": "Redirect location is not a valid URL",
    "insecure_redirect": "Redirect downgrades HTTPS to plain HTTP",
}


class UrlGuardError(Exception):
    """Raised when a URL fails a security policy check.

    Attributes:
        code: stable identifier, always one of the keys in :data:`CODES`.
        reason: human readable explanation of the rejection.
        url: the offending URL when it is known.
    """

    __slots__ = ("code", "reason", "url")

    def __init__(self, code: str, reason: str, url: Optional[str] = None) -> None:
        self.code = code
        self.reason = reason
        self.url = url
        message = "%s: %s" % (code, reason)
        if url is not None:
            message = "%s (url=%r)" % (message, url)
        super().__init__(message)

    def to_dict(self) -> Dict[str, Optional[str]]:
        """Return a JSON serialisable representation of the failure."""
        return {"code": self.code, "reason": self.reason, "url": self.url}

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return "UrlGuardError(code=%r, url=%r)" % (self.code, self.url)
