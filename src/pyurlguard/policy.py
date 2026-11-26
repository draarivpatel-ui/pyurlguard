"""Immutable policy objects describing what a URL is allowed to be."""

from __future__ import annotations

import functools
import ipaddress
from dataclasses import dataclass, field, replace
from typing import FrozenSet, Iterable, Optional, Tuple, Union

from .ipguard import IPAddress, embedded_ipv4

__all__ = ["GuardPolicy", "DEFAULT_POLICY", "DEFAULT_PORTS"]

DEFAULT_PORTS = {"https": 443, "http": 80}


@functools.lru_cache(maxsize=64)
def _compile_cidrs(
    cidrs: Tuple[str, ...],
) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    networks = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as exc:
            raise ValueError("invalid blocked CIDR %r: %s" % (cidr, exc))
    return tuple(networks)


def _normalize_pattern(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


@dataclass(frozen=True)
class GuardPolicy:
    """Rules applied by :func:`pyurlguard.validate_url` and friends.

    The default policy is deliberately strict: HTTPS only, no credentials,
    standard ports only, and every non public address rejected.
    """

    allow_http: bool = False
    allow_private_networks: bool = False
    allow_metadata_endpoints: bool = False
    allow_downgrade: bool = False
    allow_userinfo: bool = False
    allowed_hosts: Optional[FrozenSet[str]] = None
    blocked_hosts: FrozenSet[str] = field(default_factory=frozenset)
    allowed_ports: Optional[FrozenSet[int]] = None
    blocked_cidrs: Tuple[str, ...] = ()
    max_redirects: int = 5
    max_url_length: int = 8192

    def __post_init__(self) -> None:
        if self.max_redirects < 0:
            raise ValueError("max_redirects must be zero or greater")
        if self.max_url_length < 1:
            raise ValueError("max_url_length must be positive")

        if self.allowed_hosts is not None:
            normalized = frozenset(
                _normalize_pattern(host) for host in self.allowed_hosts
            )
            object.__setattr__(self, "allowed_hosts", normalized)
        if self.blocked_hosts:
            object.__setattr__(
                self,
                "blocked_hosts",
                frozenset(_normalize_pattern(host) for host in self.blocked_hosts),
            )
        if self.allowed_ports is not None:
            for port in self.allowed_ports:
                if not isinstance(port, int) or isinstance(port, bool):
                    raise ValueError("allowed_ports must contain integers")
                if not 1 <= port <= 65535:
                    raise ValueError("allowed port %r is outside 1-65535" % (port,))
            object.__setattr__(
                self, "allowed_ports", frozenset(int(port) for port in self.allowed_ports)
            )
        _compile_cidrs(tuple(self.blocked_cidrs))

    @property
    def schemes(self) -> FrozenSet[str]:
        """Schemes accepted by this policy."""
        if self.allow_http:
            return frozenset({"https", "http"})
        return frozenset({"https"})

    def default_port(self, scheme: str) -> Optional[int]:
        return DEFAULT_PORTS.get(scheme)

    def is_port_allowed(self, scheme: str, port: int) -> bool:
        if self.allowed_ports is not None:
            return port in self.allowed_ports
        default = self.default_port(scheme)
        return default is not None and port == default

    def is_host_allowed(self, host: str) -> bool:
        """Check the allowlist. An empty allowlist means every host is allowed."""
        if self.allowed_hosts is None:
            return True
        candidate = _normalize_pattern(host)
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                if candidate.endswith(pattern[1:]) and candidate != pattern[2:]:
                    return True
            elif candidate == pattern:
                return True
        return False

    def is_host_explicitly_blocked(self, host: str) -> bool:
        if not self.blocked_hosts:
            return False
        candidate = _normalize_pattern(host)
        for pattern in self.blocked_hosts:
            if pattern.startswith("*."):
                if candidate.endswith(pattern[1:]) and candidate != pattern[2:]:
                    return True
            elif candidate == pattern:
                return True
        return False

    def matched_blocked_cidr(self, address: IPAddress) -> Optional[str]:
        """Return the blocked CIDR containing ``address``, or ``None``.

        IPv6 addresses that tunnel an IPv4 address are also checked through
        every embedded IPv4 address. Without that step a caller who blocks
        ``10.1.0.0/16`` would still accept ``https://[::ffff:10.1.2.3]/``,
        because the outer address is IPv6 and never compares equal to an
        IPv4 network.
        """
        networks = _compile_cidrs(tuple(self.blocked_cidrs))
        if not networks:
            return None
        candidates: Tuple[IPAddress, ...] = (address,)
        if isinstance(address, ipaddress.IPv6Address):
            embedded = tuple(inner for _label, inner in embedded_ipv4(address))
            if embedded:
                candidates = (address,) + embedded
        for candidate in candidates:
            for network in networks:
                if candidate in network:
                    return str(network)
        return None

    def with_overrides(self, **changes: object) -> "GuardPolicy":
        """Return a copy of this policy with ``changes`` applied."""
        return replace(self, **changes)

    @classmethod
    def allowlist(cls, hosts: Iterable[str], **kwargs: object) -> "GuardPolicy":
        """Build a policy that only accepts the given hosts."""
        return cls(allowed_hosts=frozenset(hosts), **kwargs)  # type: ignore[arg-type]


#: The policy used when a caller does not supply one.
DEFAULT_POLICY = GuardPolicy()
