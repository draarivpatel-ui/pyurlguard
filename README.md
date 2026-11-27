# pyurlguard

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyurlguard/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyurlguard)

`pyurlguard` is a zero-dependency URL security library for Python 3.9 and
newer. It rejects server-side request forgery (SSRF) targets before your code
opens a socket, and it narrows the DNS rebinding window by returning the exact
address to connect to.

The package uses only the Python standard library at runtime. It ships type
information through `py.typed`.

## What it catches

- Loopback, private, link local, carrier grade NAT, multicast, documentation,
  benchmark, and reserved IPv4 and IPv6 ranges.
- Cloud metadata endpoints by address and by hostname, including AWS, GCP,
  Azure, Alibaba Cloud, Oracle Cloud, and the AWS IPv6 endpoint.
- Alternate IPv4 spellings: bare integers, octal, hexadecimal, shorthand, and
  mixed forms such as `2130706433`, `0177.0.0.1`, and `0x7f.1`.
- IPv6 forms that carry an IPv4 address: mapped, compatible, 6to4, Teredo, and
  NAT64.
- Host allowlists and blocklists with exact and `*.example.com` wildcard
  matching.
- Caller supplied blocked CIDRs, including IPv4 CIDRs applied to IPv4
  addresses embedded in IPv6 literals.
- DNS rebinding through resolver injection and address pinning.
- Redirect chains that exceed a hop limit, downgrade HTTPS to HTTP, or carry
  credentials across an origin boundary.

## Install

From a checkout:

```
python3 -m pip install .
```

The project has no runtime dependencies and is not yet published on PyPI.

## Quick start

```python
from pyurlguard import GuardPolicy, UrlGuardError, validate_url

policy = GuardPolicy.allowlist(["api.example.com", "*.example.org"])

try:
    result = validate_url("https://API.example.com/v1/items", policy)
except UrlGuardError as exc:
    print(exc.code, exc.reason)
else:
    print(result.url)  # https://api.example.com/v1/items
```

Every rejection raises `UrlGuardError` with a stable `code`, a human readable
`reason`, and the offending `url` when it is known. `CODES` maps every code to
a short description.

A metadata URL is rejected before any network access:

```python
try:
    validate_url("https://169.254.169.254/latest/meta-data/")
except UrlGuardError as exc:
    assert exc.code == "metadata_blocked"
```

`validate_url` is a pure function. It does not resolve DNS.

## Pin the DNS answer

Resolving a name twice, once for the check and once for the connection, is the
classic DNS rebinding window. `resolve_and_validate` resolves once, checks
every answer, and returns the address to connect to.

```python
from pyurlguard import resolve_and_validate

resolved = resolve_and_validate("https://example.com/")
print(resolved.pinned_ip)  # connect to this address
print(resolved.host)       # send this value in the Host header and SNI

resolved.verify()          # re-check immediately before connecting
```

If any answer is blocked, the whole result is rejected. A name that returns
one public address and one private address does not pass.

`resolve_and_validate_async` is the async counterpart and accepts a coroutine
resolver. Custom resolvers are plain callables that take a hostname and return
a sequence of address strings, which keeps tests offline and deterministic.

## Redirects

```python
from pyurlguard import validate_redirect_chain

chain = validate_redirect_chain(
    "https://example.com/login",
    ["https://example.com/next", "https://cdn.example.net/asset"],
)

assert chain.total_hops == 2
assert len(chain.cross_origin_hops) == 1
assert "authorization" in chain.stripped_headers
```

`strip_sensitive_headers(headers, origin_changed=True)` returns a copy of a
header mapping with `Authorization`, `Cookie`, API key, and CSRF headers
removed. The default policy rejects an HTTPS to HTTP downgrade.

A single hop can be checked with `check_redirect(from_url, location, policy)`.

## Allowlists and policies

```python
from pyurlguard import GuardPolicy

policy = GuardPolicy(
    allow_http=False,
    allow_private_networks=False,
    allowed_hosts=frozenset({"api.example.com", "*.example.org"}),
    blocked_hosts=frozenset({"internal.example.com"}),
    blocked_cidrs=("203.0.113.0/24",),
    max_redirects=3,
    max_url_length=4096,
)
```

`*.example.org` matches subdomains but not the apex. An empty allowlist denies
every host. `None` means no allowlist. Allowlist and blocklist entries are
folded to the canonical host form before comparison, so case, trailing dots,
IDNA spellings, legacy IPv4 forms, and IPv6 spellings all compare equal.
Blocklist entries also apply to IP literal URLs. The default policy accepts
HTTPS only, on the scheme default port, with no userinfo.

Useful policy fields:

| Field | Default | Purpose |
| ----- | ------- | ------- |
| `allow_http` | `False` | Permit plain HTTP on the default port |
| `allow_private_networks` | `False` | Permit RFC 1918 and IPv6 unique local addresses |
| `allow_metadata_endpoints` | `False` | Permit metadata endpoints, dangerous |
| `allow_downgrade` | `False` | Permit HTTPS to HTTP redirects |
| `allow_userinfo` | `False` | Permit `user:password@host` URLs |
| `allowed_hosts` | `None` | Exact and wildcard host allowlist |
| `blocked_hosts` | empty | Exact and wildcard host blocklist |
| `allowed_ports` | `None` | Replace the scheme default with explicit ports |
| `blocked_cidrs` | empty | Extra networks to reject |
| `max_redirects` | `5` | Redirect hop limit |
| `max_url_length` | `8192` | Reject longer URL strings |

## Command line

```
python3 -m pyurlguard check https://example.com/
OK https://example.com/

python3 -m pyurlguard check https://169.254.169.254/
BLOCKED metadata_blocked: cloud metadata endpoint 169.254.169.254
```

The command exits with 0 when the URL is allowed, 1 when it is blocked, and 2
for a usage error. `--json` emits one machine readable object. `--resolve`
resolves DNS and prints the pinned address. Redirect chains can be supplied
with repeated `--redirect LOCATION` options.

After installation the same commands are available as `pyurlguard check ...`.

## Security model

- The canonical URL returned by `validate_url` is the URL to fetch. Do not
  fetch the original string and do not re-parse a host yourself.
- Static validation cannot see DNS. Use `resolve_and_validate` for any name
  that will be fetched, and call `ResolvedUrl.verify` immediately before the
  connection.
- Connect to `pinned_ip` and send `resolved.host` as the Host header and TLS
  SNI value. A second lookup by the HTTP client reopens the rebinding window.
- CIDR and range checks are applied to IPv4 addresses embedded in IPv6 forms.
- Path normalization collapses literal `.` and `..` segments. It is not a
  path traversal defense and it does not decode percent escapes in paths.
- This library does not fetch URLs, inspect responses, enforce egress rules,
  or replace a network level allowlist. Use it as one layer in a defense in
  depth design.

## Tests

```
PYTHONPATH=src python3 -m unittest discover -s tests
```

The suite contains 355 deterministic tests. It makes no network access and
runs in well under a second. Tests that involve DNS inject a resolver or patch
`socket.getaddrinfo`.

## License

MIT. See `LICENSE`.
