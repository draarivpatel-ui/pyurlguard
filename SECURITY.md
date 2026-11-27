# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pyurlguard/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pyurlguard version or commit.
- The Python version and operating system.
- A minimal proof of concept or input that demonstrates the problem.
- The expected behavior and the observed behavior.
- A short assessment of impact and any preconditions.

Do not include real credentials, tokens, cookies, private keys, customer data or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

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
