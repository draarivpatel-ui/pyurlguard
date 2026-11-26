"""Redirect chain validation and cross origin header stripping."""

import unittest

from pyurlguard import (
    GuardPolicy,
    SENSITIVE_HEADERS,
    UrlGuardError,
    check_redirect,
    strip_sensitive_headers,
    validate_redirect_chain,
    validate_url,
)

from _support import GuardTestCase


def fixed(*addresses):
    def resolver(host):
        return list(addresses)

    return resolver


class SingleHopTests(GuardTestCase):
    def test_relative_redirect_stays_on_host(self):
        decision = check_redirect("https://example.com/a", "/b")
        self.assertEqual(decision.url, "https://example.com/b")
        self.assertFalse(decision.origin_changed)
        self.assertEqual(decision.stripped_headers, ())

    def test_absolute_same_origin_redirect(self):
        decision = check_redirect("https://example.com/a", "https://example.com/b")
        self.assertFalse(decision.origin_changed)

    def test_cross_origin_redirect_is_flagged(self):
        decision = check_redirect("https://example.com/a", "https://other.com/b")
        self.assertTrue(decision.origin_changed)

    def test_cross_origin_strips_all_sensitive_headers(self):
        decision = check_redirect("https://example.com/a", "https://other.com/b")
        self.assertEqual(set(decision.stripped_headers), set(SENSITIVE_HEADERS))

    def test_port_change_is_cross_origin(self):
        policy = GuardPolicy(allowed_ports=frozenset({443, 8443}))
        decision = check_redirect(
            "https://example.com/a", "https://example.com:8443/b", policy
        )
        self.assertTrue(decision.origin_changed)

    def test_scheme_change_is_cross_origin(self):
        policy = GuardPolicy(allow_http=True, allow_downgrade=True)
        decision = check_redirect("https://example.com/a", "http://example.com/b", policy)
        self.assertTrue(decision.origin_changed)

    def test_decision_exposes_source_url(self):
        decision = check_redirect("https://example.com/a", "/b")
        self.assertEqual(decision.from_url.url, "https://example.com/a")

    def test_accepts_pre_validated_source(self):
        source = validate_url("https://example.com/a")
        decision = check_redirect(source, "/b")
        self.assertEqual(decision.url, "https://example.com/b")

    def test_empty_location_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            check_redirect("https://example.com/a", "")
        self.assertEqual(caught.exception.code, "redirect_invalid")

    def test_none_location_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            check_redirect("https://example.com/a", None)
        self.assertEqual(caught.exception.code, "redirect_invalid")

    def test_integer_location_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            check_redirect("https://example.com/a", 302)
        self.assertEqual(caught.exception.code, "redirect_invalid")

    def test_downgrade_is_rejected_by_default(self):
        policy = GuardPolicy(allow_http=True)
        with self.assertRaises(UrlGuardError) as caught:
            check_redirect("https://example.com/a", "http://example.com/b", policy)
        self.assertEqual(caught.exception.code, "insecure_redirect")

    def test_downgrade_allowed_when_opted_in(self):
        policy = GuardPolicy(allow_http=True, allow_downgrade=True)
        decision = check_redirect("https://example.com/a", "http://example.com/b", policy)
        self.assertEqual(decision.url, "http://example.com/b")


class RedirectChainTests(GuardTestCase):
    def test_relative_chain(self):
        chain = validate_redirect_chain("https://example.com/a", ["/b", "/c"])
        self.assertEqual(chain.final_url, "https://example.com/c")
        self.assertEqual(chain.total_hops, 2)

    def test_absolute_chain(self):
        chain = validate_redirect_chain(
            "https://example.com/a", ["https://example.com/b", "https://example.com/c"]
        )
        self.assertEqual(chain.final_url, "https://example.com/c")

    def test_protocol_relative_chain(self):
        chain = validate_redirect_chain("https://example.com/a", ["//cdn.example.com/x"])
        self.assertEqual(chain.final_url, "https://cdn.example.com/x")

    def test_cross_origin_hops_are_reported(self):
        chain = validate_redirect_chain(
            "https://example.com/a", ["/b", "https://other.com/c", "https://third.com/d"]
        )
        self.assertEqual(chain.total_hops, 3)
        self.assertEqual(len(chain.cross_origin_hops), 2)

    def test_stripped_headers_are_aggregated(self):
        chain = validate_redirect_chain(
            "https://example.com/a", ["https://other.com/c"]
        )
        self.assertEqual(set(chain.stripped_headers), set(SENSITIVE_HEADERS))

    def test_same_origin_chain_strips_nothing(self):
        chain = validate_redirect_chain("https://example.com/a", ["/b", "/c"])
        self.assertEqual(chain.stripped_headers, ())

    def test_hop_records_index_and_location(self):
        chain = validate_redirect_chain("https://example.com/a", ["/b", "/c"])
        self.assertEqual(chain.hops[0].index, 0)
        self.assertEqual(chain.hops[0].location, "/b")
        self.assertEqual(chain.hops[1].index, 1)

    def test_start_url_is_validated(self):
        chain = validate_redirect_chain("https://example.com/a", [])
        self.assertEqual(chain.start.url, "https://example.com/a")
        self.assertEqual(chain.final_url, "https://example.com/a")

    def test_invalid_start_url_is_rejected(self):
        with self.assertRaises(UrlGuardError):
            validate_redirect_chain("https://127.0.0.1/a", [])

    def test_hop_limit_is_enforced(self):
        policy = GuardPolicy(max_redirects=2)
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain("https://example.com/a", ["/1", "/2", "/3"], policy)
        self.assertEqual(caught.exception.code, "redirect_limit")

    def test_hop_limit_exact_boundary_is_allowed(self):
        policy = GuardPolicy(max_redirects=2)
        chain = validate_redirect_chain("https://example.com/a", ["/1", "/2"], policy)
        self.assertEqual(chain.total_hops, 2)

    def test_zero_hop_limit_rejects_any_redirect(self):
        policy = GuardPolicy(max_redirects=0)
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain("https://example.com/a", ["/1"], policy)
        self.assertEqual(caught.exception.code, "redirect_limit")

    def test_zero_hop_limit_allows_empty_chain(self):
        policy = GuardPolicy(max_redirects=0)
        chain = validate_redirect_chain("https://example.com/a", [], policy)
        self.assertEqual(chain.total_hops, 0)

    def test_redirect_to_metadata_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain(
                "https://example.com/a", ["https://169.254.169.254/latest/"]
            )
        self.assertEqual(caught.exception.code, "metadata_blocked")

    def test_protocol_relative_redirect_to_metadata_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain(
                "https://example.com/a", ["//169.254.169.254/latest/"]
            )
        self.assertEqual(caught.exception.code, "metadata_blocked")

    def test_redirect_to_loopback_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain("https://example.com/a", ["https://127.0.0.1/"])
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_redirect_to_javascript_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain("https://example.com/a", ["javascript:alert(1)"])
        self.assertEqual(caught.exception.code, "scheme_not_allowed")

    def test_redirect_to_userinfo_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain(
                "https://example.com/a", ["https://user:pass@other.com/"]
            )
        self.assertEqual(caught.exception.code, "userinfo_not_allowed")

    def test_redirect_with_backslash_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain("https://example.com/a", ["/x\\y"])
        self.assertEqual(caught.exception.code, "backslash")

    def test_downgrade_flag_is_recorded_when_allowed(self):
        policy = GuardPolicy(allow_http=True, allow_downgrade=True)
        chain = validate_redirect_chain(
            "https://example.com/a", ["http://example.com/b"], policy
        )
        self.assertTrue(chain.downgraded)
        self.assertEqual(chain.final_url, "http://example.com/b")

    def test_no_downgrade_flag_for_same_scheme_chain(self):
        chain = validate_redirect_chain("https://example.com/a", ["/b"])
        self.assertFalse(chain.downgraded)

    def test_hop_is_resolved_when_resolver_supplied(self):
        chain = validate_redirect_chain(
            "https://example.com/a", ["/b"], resolver=fixed("93.184.216.34")
        )
        self.assertIsNotNone(chain.final_resolved)
        self.assertEqual(chain.final_resolved.pinned_ip, "93.184.216.34")

    def test_private_answer_on_final_hop_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_redirect_chain(
                "https://example.com/a", ["/b"], resolver=fixed("10.0.0.5")
            )
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_every_hop_is_resolved(self):
        hosts = []

        def resolver(host):
            hosts.append(host)
            return ["93.184.216.34"]

        validate_redirect_chain(
            "https://example.com/a", ["/b", "https://other.com/c"], resolver=resolver
        )
        self.assertEqual(hosts, ["example.com", "other.com"])

    def test_ip_literal_final_hop_is_pinned_without_resolver(self):
        chain = validate_redirect_chain("https://8.8.8.8/a", ["https://1.1.1.1/b"])
        self.assertIsNotNone(chain.final_resolved)
        self.assertEqual(chain.final_resolved.pinned_ip, "1.1.1.1")

    def test_no_resolution_without_resolver(self):
        chain = validate_redirect_chain("https://example.com/a", ["/b"])
        self.assertIsNone(chain.final_resolved)


class HeaderStrippingTests(GuardTestCase):
    def test_same_origin_keeps_authorization(self):
        headers = {"Authorization": "Bearer token", "Accept": "application/json"}
        result = strip_sensitive_headers(headers, False)
        self.assertEqual(result, headers)

    def test_cross_origin_removes_authorization(self):
        headers = {"Authorization": "Bearer token", "Accept": "application/json"}
        result = strip_sensitive_headers(headers, True)
        self.assertEqual(result, {"Accept": "application/json"})

    def test_cross_origin_removes_cookie(self):
        result = strip_sensitive_headers({"Cookie": "session=1"}, True)
        self.assertEqual(result, {})

    def test_header_matching_is_case_insensitive(self):
        result = strip_sensitive_headers({"AUTHORIZATION": "x", "X-Api-Key": "k"}, True)
        self.assertEqual(result, {})

    def test_cross_origin_keeps_unrelated_headers(self):
        headers = {"Content-Type": "text/plain", "User-Agent": "agent/1.0"}
        self.assertEqual(strip_sensitive_headers(headers, True), headers)

    def test_returns_a_copy(self):
        headers = {"Accept": "application/json"}
        result = strip_sensitive_headers(headers, False)
        self.assertIsNot(result, headers)

    def test_empty_headers(self):
        self.assertEqual(strip_sensitive_headers({}, True), {})

    def test_sensitive_header_list_contents(self):
        self.assertIn("authorization", SENSITIVE_HEADERS)
        self.assertIn("cookie", SENSITIVE_HEADERS)
        self.assertIn("proxy-authorization", SENSITIVE_HEADERS)
        self.assertIn("x-api-key", SENSITIVE_HEADERS)
