# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |
| < 1.0   | No        |

Security fixes land on the latest 1.x release. Upgrade before reporting an
issue that only reproduces on an older release.

## Reporting a vulnerability

Use the repository's private vulnerability reporting form, available from the
Security tab as "Report a vulnerability". Do not open a public issue for a
bypass that is not fixed yet.

Please include:

- The pyurlguard version or commit.
- The Python version and operating system.
- The exact URL, policy configuration, and resolver answers involved.
- Expected behavior and observed behavior.
- A minimal reproduction script when possible.

We aim to acknowledge a report within 5 business days. For a confirmed bypass
of a security check we aim to publish a fix or a documented mitigation within
30 days, and to credit the reporter unless they prefer otherwise.

## In scope

- Bypasses of scheme, host, port, userinfo, or length checks.
- Bypasses of the IP range and cloud metadata checks, including alternate
  IPv4 spellings and IPv4 addresses embedded in IPv6 forms.
- Bypasses of `GuardPolicy.blocked_hosts`, including alternate host spellings
  and IP literals.
- Bypasses of `GuardPolicy.blocked_cidrs`, including cross family encodings.
- Weaknesses in DNS pinning, `ResolvedUrl.verify`, or the resolver contract
  that permit a DNS rebinding attack.
- Redirect handling flaws: missing hop limits, HTTPS downgrade, or failure to
  strip sensitive headers when the origin changes.
- Crashes or uncaught exceptions caused by hostile URL input.

## Out of scope

- Vulnerabilities in an application that calls pyurlguard incorrectly, for
  example by fetching the original URL instead of the canonical URL.
- Missing network egress controls. pyurlguard is one layer, not a firewall.
- TLS certificate validation, HTTP protocol parsing, and response handling.
- Denial of service through inputs that exceed documented limits such as
  `max_url_length`, unless the limit itself is bypassed.
- Reports that require a malicious local resolver and no other weakness.
  Resolver output is untrusted by design and every answer is checked.

## Design assumptions

- `validate_url` is pure and performs no network access.
- DNS answers are untrusted. `resolve_and_validate` checks every answer and
  refuses the whole result when any answer is blocked.
- The canonical URL returned by `validate_url` must be the URL that is
  fetched. Connecting to a different spelling of the host reopens the gap
  between validation and use.
- `ResolvedUrl.verify` must be called immediately before opening a
  connection when a name was resolved earlier.
- Host and CIDR rules are evaluated on canonical forms. Percent escapes,
  IDNA names, legacy IPv4 spellings, and IPv6 tunnels are folded first.
