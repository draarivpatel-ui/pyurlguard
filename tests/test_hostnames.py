"""Reserved hostnames, IDNA handling, and host allowlists."""

from pyurlguard import GuardPolicy, normalize_host

from _support import GuardTestCase


class ReservedHostnameTests(GuardTestCase):
    def test_localhost_is_blocked(self):
        self.assertBlocked("https://localhost/", "host_blocked")

    def test_localhost_with_trailing_dot_is_blocked(self):
        self.assertBlocked("https://localhost./", "host_blocked")

    def test_localhost_uppercase_is_blocked(self):
        self.assertBlocked("https://LOCALHOST/", "host_blocked")

    def test_localhost_with_port_is_blocked(self):
        self.assertBlocked("https://localhost:443/", "host_blocked")

    def test_subdomain_of_localhost_is_blocked(self):
        self.assertBlocked("https://app.localhost/", "host_blocked")

    def test_ip6_localhost_is_blocked(self):
        self.assertBlocked("https://ip6-localhost/", "host_blocked")

    def test_google_metadata_name_is_blocked(self):
        self.assertBlocked("https://metadata.google.internal/", "metadata_blocked")

    def test_google_metadata_short_name_is_blocked(self):
        self.assertBlocked("https://metadata.goog/", "metadata_blocked")

    def test_bare_metadata_name_is_blocked(self):
        self.assertBlocked("https://metadata/", "metadata_blocked")

    def test_instance_data_name_is_blocked(self):
        self.assertBlocked("https://instance-data/", "metadata_blocked")

    def test_ec2_internal_name_is_blocked(self):
        self.assertBlocked("https://instance-data.ec2.internal/", "metadata_blocked")

    def test_dot_local_is_blocked(self):
        self.assertBlocked("https://printer.local/", "host_blocked")

    def test_dot_internal_is_blocked(self):
        self.assertBlocked("https://service.internal/", "host_blocked")

    def test_home_arpa_is_blocked(self):
        self.assertBlocked("https://router.home.arpa/", "host_blocked")

    def test_name_containing_localhost_is_allowed(self):
        self.assertAllowed("https://notlocalhost.example.com/")

    def test_name_containing_metadata_is_allowed(self):
        self.assertAllowed("https://metadata.example.com/")


class HostnameSyntaxTests(GuardTestCase):
    def test_ordinary_domain_is_allowed(self):
        self.assertAllowed("https://example.com/")

    def test_subdomain_is_allowed(self):
        self.assertAllowed("https://api.example.com/v1")

    def test_uppercase_domain_is_lowercased(self):
        self.assertAllowed("https://Example.COM/X", expected="https://example.com/X")

    def test_trailing_dot_is_removed(self):
        self.assertAllowed("https://example.com./x", expected="https://example.com/x")

    def test_underscore_label_is_allowed(self):
        self.assertAllowed("https://a_b.example.com/")

    def test_unicode_domain_is_punycoded(self):
        result = self.assertAllowed("https://münchen.de/")
        self.assertEqual(result.host, "xn--mnchen-3ya.de")

    def test_punycoded_domain_is_allowed(self):
        self.assertAllowed("https://xn--mnchen-3ya.de/")

    def test_invalid_punycode_is_rejected(self):
        self.assertBlocked("https://xn--zz/", "malformed_host")

    def test_empty_label_is_rejected(self):
        self.assertBlocked("https://a..b.com/", "malformed_host")

    def test_leading_dot_is_rejected(self):
        self.assertBlocked("https://.example.com/", "malformed_host")

    def test_dot_only_host_is_rejected(self):
        self.assertBlocked("https://../", "malformed_host")

    def test_label_longer_than_63_is_rejected(self):
        host = "a" * 64 + ".com"
        self.assertBlocked("https://%s/" % host, "malformed_host")

    def test_host_longer_than_253_is_rejected(self):
        host = ".".join(["a" * 50] * 6)
        self.assertBlocked("https://%s/" % host, "malformed_host")

    def test_percent_encoded_domain_is_decoded(self):
        self.assertAllowed("https://exa%6dple.com/", expected="https://example.com/")

    def test_percent_encoded_slash_in_host_is_rejected(self):
        self.assertBlocked("https://a%2fb.com/", "malformed_host")

    def test_invalid_percent_escape_is_rejected(self):
        self.assertBlocked("https://%ff.com/", "malformed_host")

    def test_normalize_host_marks_addresses(self):
        result = normalize_host("127.0.0.1")
        self.assertTrue(result.is_ip)
        self.assertEqual(str(result.ip), "127.0.0.1")

    def test_normalize_host_marks_names(self):
        result = normalize_host("Example.COM.")
        self.assertFalse(result.is_ip)
        self.assertEqual(result.host, "example.com")


class HostAllowlistTests(GuardTestCase):
    def test_exact_allowlist_permits_member(self):
        policy = GuardPolicy.allowlist(["api.example.com"])
        self.assertAllowed("https://api.example.com/v1", policy)

    def test_exact_allowlist_denies_other(self):
        policy = GuardPolicy.allowlist(["api.example.com"])
        self.assertBlocked("https://other.example.com/", "host_not_allowed", policy)

    def test_exact_allowlist_does_not_cover_subdomains(self):
        policy = GuardPolicy.allowlist(["example.com"])
        self.assertBlocked("https://api.example.com/", "host_not_allowed", policy)

    def test_wildcard_allowlist_covers_subdomains(self):
        policy = GuardPolicy.allowlist(["*.example.com"])
        self.assertAllowed("https://api.example.com/", policy)

    def test_wildcard_allowlist_does_not_cover_apex(self):
        policy = GuardPolicy.allowlist(["*.example.com"])
        self.assertBlocked("https://example.com/", "host_not_allowed", policy)

    def test_wildcard_does_not_match_suffix_lookalike(self):
        policy = GuardPolicy.allowlist(["*.example.com"])
        self.assertBlocked("https://example.com.evil.net/", "host_not_allowed", policy)

    def test_allowlist_accepts_ip_literals(self):
        policy = GuardPolicy.allowlist(["93.184.216.34"])
        self.assertAllowed("https://93.184.216.34/", policy)

    def test_allowlist_denies_other_ip_literals(self):
        policy = GuardPolicy.allowlist(["93.184.216.34"])
        self.assertBlocked("https://8.8.8.8/", "host_not_allowed", policy)

    def test_empty_allowlist_denies_everything(self):
        policy = GuardPolicy(allowed_hosts=frozenset())
        self.assertBlocked("https://example.com/", "host_not_allowed", policy)

    def test_blocklist_wins_over_allowlist(self):
        policy = GuardPolicy(
            allowed_hosts=frozenset({"api.example.com"}),
            blocked_hosts=frozenset({"api.example.com"}),
        )
        self.assertBlocked("https://api.example.com/", "host_blocked", policy)

    def test_custom_blocklist_wildcard(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"*.evil.com"}))
        self.assertBlocked("https://cdn.evil.com/", "host_blocked", policy)

    def test_custom_blocklist_leaves_other_hosts(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"*.evil.com"}))
        self.assertAllowed("https://cdn.good.com/", policy)


class HostPatternCanonicalisationTests(GuardTestCase):
    """Patterns are compared against canonical hosts, never raw spellings."""

    def test_blocklist_unicode_pattern_blocks_punycode_url(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"bücher.example"}))
        self.assertBlocked("https://xn--bcher-kva.example/", "host_blocked", policy)

    def test_blocklist_unicode_wildcard_blocks_punycode_url(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"*.bücher.example"}))
        self.assertBlocked("https://a.xn--bcher-kva.example/", "host_blocked", policy)

    def test_blocklist_uncompressed_ipv6_blocks_canonical_url(self):
        policy = GuardPolicy(
            blocked_hosts=frozenset({"2606:4700:0:0:0:0:0:1111"})
        )
        self.assertBlocked("https://[2606:4700::1111]/", "host_blocked", policy)

    def test_blocklist_legacy_ipv4_blocks_canonical_url(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"134744072"}))
        self.assertBlocked("https://8.8.8.8/", "host_blocked", policy)

    def test_blocklist_applies_to_ip_literal_urls(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"8.8.8.8"}))
        self.assertBlocked("https://8.8.8.8/", "host_blocked", policy)

    def test_blocklist_applies_to_ipv6_literal_urls(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"[2606:4700::1111]"}))
        self.assertBlocked("https://[2606:4700::1111]/", "host_blocked", policy)

    def test_allowlist_unicode_pattern_accepts_punycode_url(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"bücher.example"}))
        self.assertAllowed(
            "https://xn--bcher-kva.example/",
            policy,
            "https://xn--bcher-kva.example/",
        )

    def test_allowlist_legacy_ipv4_pattern_accepts_canonical_url(self):
        policy = GuardPolicy(allowed_hosts=frozenset({"134744072"}))
        self.assertAllowed("https://8.8.8.8/", policy)


class UserInfoTests(GuardTestCase):
    def test_username_password_is_rejected(self):
        self.assertBlocked("https://user:pass@example.com/", "userinfo_not_allowed")

    def test_username_only_is_rejected(self):
        self.assertBlocked("https://user@example.com/", "userinfo_not_allowed")

    def test_userinfo_hiding_private_ip_is_rejected(self):
        self.assertBlocked("https://example.com@127.0.0.1/", "userinfo_not_allowed")

    def test_userinfo_allowed_when_opted_in(self):
        policy = GuardPolicy(allow_userinfo=True)
        self.assertAllowed("https://user:pass@example.com/", policy)

    def test_at_sign_in_path_is_not_userinfo(self):
        self.assertAllowed("https://example.com/users/@me")
