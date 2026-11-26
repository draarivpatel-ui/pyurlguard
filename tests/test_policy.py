"""GuardPolicy construction, validation, and matching helpers."""

import dataclasses
import ipaddress

from pyurlguard import DEFAULT_POLICY, GuardPolicy

from _support import GuardTestCase


class PolicyDefaultsTests(GuardTestCase):
    def test_https_only_by_default(self):
        self.assertEqual(DEFAULT_POLICY.schemes, frozenset({"https"}))

    def test_http_opt_in_adds_http_scheme(self):
        policy = GuardPolicy(allow_http=True)
        self.assertEqual(policy.schemes, frozenset({"https", "http"}))

    def test_default_has_no_allowlist(self):
        self.assertIsNone(DEFAULT_POLICY.allowed_hosts)

    def test_default_has_no_port_override(self):
        self.assertIsNone(DEFAULT_POLICY.allowed_ports)

    def test_default_redirect_limit_is_five(self):
        self.assertEqual(DEFAULT_POLICY.max_redirects, 5)

    def test_default_port_lookup(self):
        self.assertEqual(DEFAULT_POLICY.default_port("https"), 443)
        self.assertEqual(DEFAULT_POLICY.default_port("http"), 80)

    def test_unknown_scheme_has_no_default_port(self):
        self.assertIsNone(DEFAULT_POLICY.default_port("gopher"))

    def test_policy_is_frozen(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            DEFAULT_POLICY.allow_http = True

    def test_policy_equality(self):
        self.assertEqual(GuardPolicy(), GuardPolicy())
        self.assertNotEqual(GuardPolicy(), GuardPolicy(allow_http=True))


class PolicyValidationTests(GuardTestCase):
    def test_invalid_cidr_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(blocked_cidrs=("not-a-cidr",))

    def test_negative_redirect_limit_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(max_redirects=-1)

    def test_zero_redirect_limit_is_allowed(self):
        self.assertEqual(GuardPolicy(max_redirects=0).max_redirects, 0)

    def test_zero_url_length_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(max_url_length=0)

    def test_string_port_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_ports=frozenset({"443"}))

    def test_boolean_port_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_ports=frozenset({True}))

    def test_out_of_range_port_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_ports=frozenset({70000}))

    def test_zero_port_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_ports=frozenset({0}))


class PolicyNormalisationTests(GuardTestCase):
    def test_allowlist_hosts_are_lowercased(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"API.Example.COM"}))
        self.assertTrue(policy.is_host_allowed("api.example.com"))

    def test_allowlist_trailing_dot_is_removed(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"example.com."}))
        self.assertTrue(policy.is_host_allowed("example.com"))

    def test_blocklist_hosts_are_lowercased(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"EVIL.com"}))
        self.assertTrue(policy.is_host_explicitly_blocked("evil.com"))

    def test_allowlist_unicode_pattern_is_folded_to_punycode(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"bücher.example"}))
        self.assertTrue(policy.is_host_allowed("xn--bcher-kva.example"))

    def test_blocklist_unicode_pattern_is_folded_to_punycode(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"bücher.example"}))
        self.assertTrue(policy.is_host_explicitly_blocked("xn--bcher-kva.example"))

    def test_blocklist_unicode_wildcard_is_folded_to_punycode(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"*.bücher.example"}))
        self.assertTrue(policy.is_host_explicitly_blocked("a.xn--bcher-kva.example"))

    def test_allowlist_legacy_ipv4_pattern_is_folded(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"134744072"}))
        self.assertTrue(policy.is_host_allowed("8.8.8.8"))

    def test_blocklist_uncompressed_ipv6_pattern_is_folded(self):
        policy = GuardPolicy(
            blocked_hosts=frozenset({"2606:4700:0:0:0:0:0:1111"})
        )
        self.assertTrue(policy.is_host_explicitly_blocked("2606:4700::1111"))

    def test_non_string_allowlist_pattern_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_hosts=frozenset({1}))

    def test_non_string_blocklist_pattern_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(blocked_hosts=frozenset({None}))

    def test_invalid_host_pattern_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(blocked_hosts=frozenset({"bad host"}))

    def test_empty_host_pattern_raises_value_error(self):
        with self.assertRaises(ValueError):
            GuardPolicy(allowed_hosts=frozenset({""}))

    def test_allowed_ports_are_ints(self):
        policy = GuardPolicy(allowed_ports=frozenset({443, 8443}))
        self.assertIn(443, policy.allowed_ports)
        self.assertIn(8443, policy.allowed_ports)

    def test_port_check_with_override(self):
        policy = GuardPolicy(allowed_ports=frozenset({8443}))
        self.assertTrue(policy.is_port_allowed("https", 8443))
        self.assertFalse(policy.is_port_allowed("https", 443))

    def test_port_check_without_override_uses_scheme_default(self):
        self.assertTrue(DEFAULT_POLICY.is_port_allowed("https", 443))
        self.assertFalse(DEFAULT_POLICY.is_port_allowed("https", 8443))

    def test_matched_blocked_cidr_returns_network(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        self.assertEqual(
            str(policy.matched_blocked_cidr(ipaddress.ip_address("8.8.8.8"))),
            "8.8.8.0/24",
        )

    def test_matched_blocked_cidr_returns_none(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        self.assertIsNone(policy.matched_blocked_cidr(ipaddress.ip_address("1.1.1.1")))

    def test_matched_blocked_cidr_sees_embedded_ipv4(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        mapped = ipaddress.ip_address("::ffff:8.8.8.8")
        self.assertEqual(policy.matched_blocked_cidr(mapped), "8.8.8.0/24")

    def test_matched_blocked_cidr_sees_siit_embedded_ipv4(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        translated = ipaddress.ip_address("::ffff:0:8.8.8.8")
        self.assertEqual(policy.matched_blocked_cidr(translated), "8.8.8.0/24")

    def test_matched_blocked_cidr_sees_siit_private_ipv4(self):
        policy = GuardPolicy(blocked_cidrs=("10.1.0.0/16",))
        translated = ipaddress.ip_address("::ffff:0:10.1.2.3")
        self.assertEqual(policy.matched_blocked_cidr(translated), "10.1.0.0/16")

    def test_matched_blocked_cidr_sees_isatap_embedded_ipv4(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        isatap = ipaddress.ip_address("2001:4860::5efe:8.8.8.8")
        self.assertEqual(policy.matched_blocked_cidr(isatap), "8.8.8.0/24")


class PolicyBuilderTests(GuardTestCase):
    def test_with_overrides_returns_a_new_policy(self):
        base = GuardPolicy()
        updated = base.with_overrides(allow_http=True)
        self.assertIsNot(base, updated)
        self.assertTrue(updated.allow_http)
        self.assertFalse(base.allow_http)

    def test_with_overrides_keeps_other_fields(self):
        base = GuardPolicy(max_redirects=9)
        updated = base.with_overrides(allow_http=True)
        self.assertEqual(updated.max_redirects, 9)

    def test_allowlist_classmethod(self):
        policy = GuardPolicy.allowlist(["example.com", "api.example.org"])
        self.assertTrue(policy.is_host_allowed("example.com"))
        self.assertTrue(policy.is_host_allowed("api.example.org"))
        self.assertFalse(policy.is_host_allowed("other.example.com"))

    def test_allowlist_classmethod_accepts_extra_options(self):
        policy = GuardPolicy.allowlist(["example.com"], allow_http=True)
        self.assertTrue(policy.allow_http)
        self.assertIsNotNone(policy.allowed_hosts)

    def test_empty_allowlist_is_not_none(self):
        policy = GuardPolicy(allowed_hosts=frozenset())
        self.assertEqual(policy.allowed_hosts, frozenset())
        self.assertFalse(policy.is_host_allowed("example.com"))
