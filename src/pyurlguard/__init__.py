"""pyurlguard: SSRF, DNS rebinding, and redirect chain protection.

Zero runtime dependencies. Standard library only.

    >>> from pyurlguard import validate_url, UrlGuardError
    >>> validate_url("https://example.com/").url
    'https://example.com/'
    >>> validate_url("http://169.254.169.254/latest/meta-data/")
    Traceback (most recent call last):
        ...
    pyurlguard.errors.UrlGuardError: metadata_blocked: cloud metadata endpoint 169.254.169.254 ...
"""

from __future__ import annotations

from .errors import CODES, UrlGuardError
from .ipguard import classify_ip, classify_hostname, parse_ipv4_legacy
from .normalize import NormalizedHost, normalize_host
from .policy import DEFAULT_POLICY, GuardPolicy
from .redirect import (
    SENSITIVE_HEADERS,
    RedirectChain,
    RedirectDecision,
    RedirectHop,
    check_redirect,
    strip_sensitive_headers,
    validate_redirect_chain,
)
from .resolver import (
    ResolvedUrl,
    resolve_and_validate,
    resolve_and_validate_async,
    system_resolver,
)
from .validator import ValidatedUrl, check_ip, is_same_origin, validate_url

__version__ = "1.0.0"

__all__ = [
    "CODES",
    "DEFAULT_POLICY",
    "GuardPolicy",
    "NormalizedHost",
    "RedirectChain",
    "RedirectDecision",
    "RedirectHop",
    "ResolvedUrl",
    "SENSITIVE_HEADERS",
    "UrlGuardError",
    "ValidatedUrl",
    "__version__",
    "check_ip",
    "check_redirect",
    "classify_hostname",
    "classify_ip",
    "is_same_origin",
    "normalize_host",
    "parse_ipv4_legacy",
    "resolve_and_validate",
    "resolve_and_validate_async",
    "strip_sensitive_headers",
    "system_resolver",
    "validate_redirect_chain",
    "validate_url",
]
