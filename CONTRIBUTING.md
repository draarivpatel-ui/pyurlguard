# Contributing

Thanks for improving pyurlguard. The project is small on purpose: one pure
validation pipeline, one resolver layer, one redirect layer, and a command
line interface.

## Ground rules

- Runtime code must use only the Python standard library. A pull request that
  adds a runtime dependency will be closed. Framework integrations must be
  optional, import guarded, and tested with the framework absent.
- Support Python 3.9 and newer. Do not use syntax that requires a newer
  interpreter, even when a local machine has one.
- Keep validation pure. `validate_url` and `check_redirect` must not open
  sockets, read files, or depend on the clock.
- Tests must be deterministic and offline. Inject a resolver or patch
  `socket.getaddrinfo`. Never call a live DNS name in a test.
- A security fix needs a regression test that fails before the fix. Name the
  test after the bypass, not the patch.
- Use ASCII punctuation in code and documentation.
- Do not weaken an existing check to make a new test pass.

## Setup

```
python3 -m pip install -e .
PYTHONPATH=src python3 -m unittest discover -s tests
```

There are no test dependencies. The editable install is only needed if you
want the `pyurlguard` console script. Running from `src` with `PYTHONPATH` is
enough for the library and the test suite.

## Adding a test

Reuse `tests/_support.py`. `GuardTestCase.assertBlocked` checks the error code
as well as the rejection, and `assertAllowed` checks the canonical URL.

```python
class MyBypassTests(GuardTestCase):
    def test_octal_loopback_is_blocked(self):
        self.assertBlocked("https://0177.0.0.1/", "ip_blocked")
```

Prefer a table of inputs inside one test when the cases share a behavior, and
a dedicated test when a case explains a distinct threat.

## Adding a check

1. Describe the threat in the pull request: the input, the code path that
   misses it, and the consequence.
2. Add the rule to the narrowest layer. Host spelling belongs in
   `normalize.py`, address ranges in `ipguard.py`, policy matching in
   `policy.py`, and sequencing in `validator.py` or `redirect.py`.
3. Add the error code to `CODES` when a new code is needed. Codes are part of
   the public API and must remain stable.
4. Cover the canonical form, the bypass variant, and at least one nearby
   public value that must still pass.
5. Update the README when the public behavior changes.

## Style

- PEP 8, four space indentation, double quotes for strings.
- Type hints on public functions and dataclasses.
- `from __future__ import annotations` at the top of every module.
- Docstrings on modules, public classes, and public functions.
- Errors use `UrlGuardError(code, reason, url)`. Do not raise bare exceptions.
- Keep comments about why a rule exists. The code already shows what it does.

## Review checklist

- The suite passes on the oldest supported interpreter, 3.9.
- No test depends on network access, order, timing, or the current directory.
- New checks fail closed. An unparseable value is rejected, not skipped.
- The canonical URL and the Connect address remain consistent.
- Documentation states any deliberate over-blocking.
- The README test count is still accurate.

## Commit messages

Use an imperative subject under 72 characters, then a body that explains the
threat and the fix. Reference the affected error code when one exists.

```
Reject IPv4 mapped addresses against blocked CIDRs

An IPv6 literal that embeds a blocked IPv4 address slipped past
GuardPolicy.blocked_cidrs because the outer address never compares equal
to an IPv4 network. Check every embedded IPv4 address as well.
```

## Good first issues

See `GOOD_FIRST_ISSUES.md` for scoped framework and security integration
specs, including acceptance criteria and the files each one touches.
