"""Redirect chain validation and cross origin credential stripping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin

from .errors import UrlGuardError
from .policy import DEFAULT_POLICY, GuardPolicy
from .resolver import Resolver, ResolvedUrl, resolve_and_validate
from .validator import ValidatedUrl, validate_url

__all__ = [
    "SENSITIVE_HEADERS",
    "RedirectDecision",
    "RedirectHop",
    "RedirectChain",
    "check_redirect",
    "strip_sensitive_headers",
    "validate_redirect_chain",
]

#: Headers that must never follow a redirect across an origin boundary.
SENSITIVE_HEADERS: FrozenSet[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "x-api-key",
        "x-auth-token",
        "x-amz-security-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)


def strip_sensitive_headers(
    headers: Mapping[str, str],
    origin_changed: bool,
) -> "dict[str, str]":
    """Copy ``headers``, dropping credentials when the origin changed."""
    if not origin_changed:
        return dict(headers)
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in SENSITIVE_HEADERS
    }


def _reject(code: str, reason: str, url: Optional[str]) -> "UrlGuardError":
    return UrlGuardError(code, reason, url)


@dataclass(frozen=True)
class RedirectDecision:
    """The result of checking a single redirect hop."""

    from_url: ValidatedUrl
    to_url: ValidatedUrl
    origin_changed: bool
    stripped_headers: Tuple[str, ...]

    @property
    def url(self) -> str:
        return self.to_url.url


@dataclass(frozen=True)
class RedirectHop:
    """One validated hop of a redirect chain."""

    index: int
    location: str
    url: str
    origin_changed: bool
    stripped_headers: Tuple[str, ...]
    resolved: Optional[ResolvedUrl] = None


@dataclass(frozen=True)
class RedirectChain:
    """A fully validated redirect chain."""

    start: ValidatedUrl
    hops: Tuple[RedirectHop, ...]
    final_url: str
    final_resolved: Optional[ResolvedUrl]
    downgraded: bool

    @property
    def total_hops(self) -> int:
        return len(self.hops)

    @property
    def cross_origin_hops(self) -> Tuple[RedirectHop, ...]:
        return tuple(hop for hop in self.hops if hop.origin_changed)

    @property
    def stripped_headers(self) -> Tuple[str, ...]:
        """Union of every header removed at any cross origin hop."""
        seen = []
        for hop in self.hops:
            for name in hop.stripped_headers:
                if name not in seen:
                    seen.append(name)
        return tuple(seen)


def check_redirect(
    from_url: object,
    location: str,
    policy: Optional[GuardPolicy] = None,
) -> RedirectDecision:
    """Validate a single ``Location`` header against ``policy``.

    ``from_url`` may be a :class:`ValidatedUrl` or a URL string.
    """
    policy = policy or DEFAULT_POLICY
    if isinstance(from_url, ValidatedUrl):
        source = from_url
    else:
        source = validate_url(from_url, policy)  # type: ignore[arg-type]

    if not isinstance(location, str) or not location.strip():
        raise _reject("redirect_invalid", "redirect location is empty", source.url)

    target_text = urljoin(source.url, location)
    target = validate_url(target_text, policy)

    downgraded = source.scheme == "https" and target.scheme == "http"
    if downgraded and not policy.allow_downgrade:
        raise _reject(
            "insecure_redirect",
            "redirect downgrades from https to http",
            target.url,
        )

    origin_changed = target.origin != source.origin
    stripped = tuple(sorted(SENSITIVE_HEADERS)) if origin_changed else ()
    return RedirectDecision(
        from_url=source,
        to_url=target,
        origin_changed=origin_changed,
        stripped_headers=stripped,
    )


def validate_redirect_chain(
    start_url: str,
    locations: Sequence[str],
    policy: Optional[GuardPolicy] = None,
    resolver: Optional[Resolver] = None,
) -> RedirectChain:
    """Validate every hop of a redirect chain, in order.

    Args:
        start_url: the URL that produced the first redirect.
        locations: ``Location`` header values in the order received.
        policy: the policy to enforce.
        resolver: optional DNS resolver. When supplied every hop is resolved
            and checked, and ``final_resolved`` pins the address to connect to.
    """
    policy = policy or DEFAULT_POLICY
    if locations is None:
        locations = []

    if len(locations) > policy.max_redirects:
        raise _reject(
            "redirect_limit",
            "redirect chain has %d hops, limit is %d"
            % (len(locations), policy.max_redirects),
            start_url,
        )

    start = validate_url(start_url, policy)
    current = start
    hops = []
    downgraded = False
    last_resolved: Optional[ResolvedUrl] = None

    for index, location in enumerate(locations):
        decision = check_redirect(current, location, policy)
        target = decision.to_url

        if current.scheme == "https" and target.scheme == "http":
            downgraded = True

        resolved: Optional[ResolvedUrl] = None
        if resolver is not None or target.host_is_ip:
            resolved = resolve_and_validate(target.url, policy, resolver)
        last_resolved = resolved

        hops.append(
            RedirectHop(
                index=index,
                location=location,
                url=target.url,
                origin_changed=decision.origin_changed,
                stripped_headers=decision.stripped_headers,
                resolved=resolved,
            )
        )
        current = target

    return RedirectChain(
        start=start,
        hops=tuple(hops),
        final_url=current.url,
        final_resolved=last_resolved,
        downgraded=downgraded,
    )
