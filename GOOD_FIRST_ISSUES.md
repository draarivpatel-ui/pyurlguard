# Good first issues

Fifteen scoped specs for Python frameworks and HTTP clients. Each one adds a
thin, security focused integration around the existing validation pipeline.
None of them may add a runtime dependency to the core package.

## Shared definition of done

- Runtime code imports only the standard library, unless the module is an
  optional integration. Optional integrations must not be imported from
  `pyurlguard/__init__.py` or from the core modules.
- Integration modules import the framework inside the module or inside the
  function, so the rest of the package keeps working when it is absent.
- Tests that need a framework use `unittest.skipUnless` with an import check.
  Tests for the pure helper logic run everywhere.
- Tests are deterministic and offline. Inject a resolver or a fake object.
- Public functions have type hints and docstrings and parse on Python 3.9.
- The README gets a short usage snippet when a public name is added.
- No check is weakened to make an integration pass.

Add `src/pyurlguard/contrib/__init__.py` as an empty package marker with a
one line docstring before starting any item below.

## 1. Django: guarded URL form field

**Area:** forms and request input

**Scope:** Add `src/pyurlguard/contrib/django.py` with `GuardedURLField`, a
subclass of `django.forms.URLField`. `clean(value)` calls `validate_url` with
`settings.PYURLGUARD_POLICY` when that setting exists, otherwise
`DEFAULT_POLICY`. Convert `UrlGuardError` into `forms.ValidationError` and
preserve the error code.

**Acceptance criteria:**
- A metadata URL raises a field error with code `metadata_blocked`.
- A valid public HTTPS URL returns the canonical URL.
- A test proves that `settings.PYURLGUARD_POLICY` changes the outcome.
- The module is not imported by `pyurlguard.contrib.__init__`.
- The test module skips cleanly when Django is not installed.

## 2. Flask: safe redirect helper

**Area:** open redirect prevention

**Scope:** Add `src/pyurlguard/contrib/flask.py` with
`safe_redirect(current_url, location, policy=None, code=302)`. Validate the
Location with `check_redirect`, then return `flask.redirect` for the canonical
target. Rejections raise `UrlGuardError`. The caller supplies `current_url`
so the helper stays testable without a request context.

**Acceptance criteria:**
- `//evil.example` and `https://evil.example` are rejected under an allowlist.
- A relative path on the same origin is accepted.
- CRLF, backslash, and non HTTPS locations are rejected.
- The function does not import Flask until it is called.
- Tests cover the pure decision path with Flask absent.

## 3. FastAPI: guarded URL dependency

**Area:** query and body validation

**Scope:** Add `src/pyurlguard/contrib/fastapi.py` with
`make_guarded_url(policy=None)`. It returns a callable that accepts a string
and returns a `ValidatedUrl`. Also provide `guarded_url_error(exc)` that maps
`UrlGuardError` to an HTTP 400 response body. Do not import FastAPI in the
factory itself.

**Acceptance criteria:**
- The factory works and is tested without FastAPI installed.
- A metadata URL raises `UrlGuardError` with a stable code.
- The optional adapter test skips when FastAPI is absent.
- The documentation example shows `Depends(make_guarded_url(policy))`.
- A valid URL keeps its canonical form.

## 4. Starlette: safe next URL helper

**Area:** login and OAuth redirects

**Scope:** Add `src/pyurlguard/contrib/starlette.py` with
`safe_next_url(current_url, candidate, policy=None, fallback="/")`. Validate
`candidate` with `check_redirect`. Return the canonical target on success and
`fallback` on `UrlGuardError`. The helper is pure, so it needs no Starlette
import.

**Acceptance criteria:**
- `https://evil.example` and `//evil.example` return the fallback.
- A same origin path is returned unchanged after canonicalisation.
- A fallback that is itself unsafe raises instead of being returned.
- Percent encoded control characters and backslashes are rejected.
- Tests run without Starlette installed.

## 5. aiohttp: validating resolver

**Area:** outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/aiohttp.py` with
`PyUrlGuardResolver`, a subclass of `aiohttp.abc.AbstractResolver` that wraps
another resolver. Validate every answer with `check_ip` and raise
`UrlGuardError` when any answer is blocked. Keep the answer dictionaries and
their order intact. Extract the checking logic into
`validate_resolver_answers(answers, policy)` so it can be tested alone.

**Acceptance criteria:**
- One private answer causes the whole resolution to fail.
- Duplicate answers are preserved or removed according to a documented rule.
- An IP literal host is checked directly and skips the inner resolver.
- The pure helper is tested with no aiohttp import.
- The integration test skips when aiohttp is absent.

## 6. httpx: pinned request builder

**Area:** outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/httpx.py` with
`pinned_request(url, policy=None, resolver=None)`. Return
`(pinned_url, headers, extensions)` where the URL host is replaced by the
pinned address, `headers["Host"]` is the validated name, and
`extensions["sni_hostname"]` is the validated name. Preserve the port, path,
and query.

**Acceptance criteria:**
- A public name produces a URL with the pinned IP and the original Host.
- SNI and certificate hostname checks use the validated name.
- IPv6 pins are bracketed in the URL.
- A private answer raises before any client is created.
- Tests use an injected resolver and need no httpx install.

## 7. requests: guarded session

**Area:** outbound HTTP and redirects

**Scope:** Add `src/pyurlguard/contrib/requests.py` with `GuardedSession`, a
`requests.Session` subclass. Override `resolve_redirects` so every response
Location is checked with `check_redirect`, the hop limit is enforced, and
`Authorization`, `Cookie`, and the other sensitive headers are dropped when
the origin changes.

**Acceptance criteria:**
- A redirect to a metadata URL raises `UrlGuardError`.
- A redirect chain above the policy limit raises `redirect_limit`.
- Credentials survive a same origin redirect and are dropped across origins.
- The session performs no DNS in tests because responses are fabricated.
- The test module skips when requests is not installed.

## 8. urllib.request: guarded opener

**Area:** standard library outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/urllib_request.py` with
`GuardedRedirectHandler`, an `HTTPRedirectHandler` subclass, and
`guarded_urlopen(url, policy=None, resolver=None)`. The handler validates each
redirect with `check_redirect` and raises `urllib.error.HTTPError` with status
403 on rejection. The opener validates the first URL and resolves it once.

**Acceptance criteria:**
- A redirect to a blocked address raises `HTTPError` with status 403.
- The hop limit is enforced with `redirect_limit`.
- Sensitive headers are not copied to a cross origin request.
- No test opens a socket. Use fabricated `Request` and response objects.
- The pure decision logic is tested separately from the handler.

## 9. urllib3: pinned pool helper

**Area:** outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/urllib3_pool.py` with
`pinned_pool(resolved, policy=None)`. Return `(pool, headers)` where the pool
connects to `resolved.pinned_ip`, uses `resolved.host` for SNI and hostname
assertion, and headers contain the matching Host value. Call
`resolved.verify(policy)` before building the pool.

**Acceptance criteria:**
- The pool host is the pinned address, not the validated name.
- SNI and assertion use the validated name.
- A pin rejected by the policy raises before a pool is returned.
- IPv6 pins use the compressed address without brackets in the pool host.
- Tests inspect pool attributes and skip when urllib3 is absent.

## 10. Tornado: validating resolver

**Area:** async outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/tornado.py` with `GuardedResolver`, a
`tornado.netutil.Resolver` subclass that wraps an inner resolver and checks
every answer with `check_ip`. Raise `UrlGuardError` on the first blocked
answer, and short circuit IP literal hosts without calling the inner
resolver.

**Acceptance criteria:**
- Every answer is checked, not only the first.
- A blocked answer fails the whole resolution.
- An IP literal is checked directly.
- The class is import safe when Tornado is absent.
- The integration test skips without Tornado.

## 11. Sanic: safe redirect helper

**Area:** open redirect prevention

**Scope:** Add `src/pyurlguard/contrib/sanic.py` with
`safe_redirect(request, location, policy=None, status=302)`. Read
`request.url` and `request.app.config.PYURLGUARD_POLICY`, validate with
`check_redirect`, and return `sanic.response.redirect` for the canonical
target. Rejections raise `UrlGuardError`.

**Acceptance criteria:**
- An external host is rejected under an allowlist.
- A relative path is accepted.
- The app config policy is honored.
- The helper works with a fake request object in tests.
- No network access in any test.

## 12. Pyramid: request method

**Area:** request input and redirects

**Scope:** Add `src/pyurlguard/contrib/pyramid.py` with
`add_pyurlguard(config, policy=None, fallback="/")`. Register
`request.safe_url(candidate)` with `config.add_request_method`. The method
validates `candidate` against `request.url` and returns the fallback on
rejection. It reads `settings["pyurlguard.policy"]` when present.

**Acceptance criteria:**
- The method is registered on a configurator.
- A cross origin candidate returns the fallback.
- A same origin candidate is canonicalised.
- The setting overrides the default policy.
- Tests skip when Pyramid is absent and use `DummyRequest` when present.

## 13. Bottle: safe redirect helper

**Area:** open redirect prevention

**Scope:** Add `src/pyurlguard/contrib/bottle.py` with
`safe_redirect(current_url, location, policy=None, code=302)` and
`install(app, policy=None)`. `install` stores the policy in
`app.config["pyurlguard.policy"]`. The helper validates with
`check_redirect` and calls `bottle.redirect` for the canonical target.

**Acceptance criteria:**
- A cross origin target is rejected under an allowlist.
- A relative target is accepted.
- `install` makes the policy available to later calls.
- Tests use a fake app object and need no Bottle install.
- The response status code is preserved.

## 14. Quart: async outbound fetch guard

**Area:** async outbound HTTP

**Scope:** Add `src/pyurlguard/contrib/quart.py` with
`async def guarded_fetch(url, policy=None, resolver=None)`. Use
`resolve_and_validate_async` and return `(resolved, headers)` where headers
contain the validated Host value. Do not perform the request and do not
import Quart.

**Acceptance criteria:**
- A private answer raises `ip_blocked` before a client is created.
- A public answer returns the pinned address and Host header.
- IPv6 hosts produce a bracketed URL and an unbracketed Host header.
- Tests use `IsolatedAsyncioTestCase` and an async resolver.
- No test opens a socket.

## 15. Litestar: guarded URL dependency

**Area:** request input validation

**Scope:** Add `src/pyurlguard/contrib/litestar.py` with
`make_guarded_url(policy=None)`, returning a callable that validates a string
and returns a `ValidatedUrl`, plus `raise_validation_error(exc)` that converts
`UrlGuardError` into a Litestar `ValidationException` when Litestar is
installed. Keep both import safe without Litestar.

**Acceptance criteria:**
- The factory is tested without Litestar installed.
- Metadata URLs are rejected with the original error code.
- The optional adapter test skips when Litestar is absent.
- The docstring shows the dependency in a route signature.
- Canonical URLs are returned for valid input.
