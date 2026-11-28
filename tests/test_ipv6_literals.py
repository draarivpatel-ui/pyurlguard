"""IPv6 range blocking, embedded IPv4 tunnels, and zone identifiers."""

import ipaddress

from pyurlguard import GuardPolicy, UrlGuardError, check_ip, classify_ip, validate_url

from _support import GuardTestCase


class IPv6RangeTests(GuardTestCase):
    def test_loopback_is_blocked(self):
        self.assertBlocked("https://[::1]/", "ip_blocked")

    def test_unspecified_is_blocked(self):
        self.assertBlocked("https://[::]/", "ip_blocked")

    def test_link_local_is_blocked(self):
        self.assertBlocked("https://[fe80::1]/", "ip_blocked")

    def test_unique_local_fc00_is_blocked(self):
        self.assertBlocked("https://[fc00::1]/", "ip_blocked")

    def test_unique_local_fd00_is_blocked(self):
        self.assertBlocked("https://[fd12:3456:789a::1]/", "ip_blocked")

    def test_multicast_is_blocked(self):
        self.assertBlocked("https://[ff02::1]/", "ip_blocked")

    def test_documentation_range_is_blocked(self):
        self.assertBlocked("https://[2001:db8::1]/", "ip_blocked")

    def test_pcp_anycast_is_blocked(self):
        self.assertBlocked("https://[2001:1::1]/", "ip_blocked")

    def test_turn_anycast_is_blocked(self):
        self.assertBlocked("https://[2001:1::2]/", "ip_blocked")

    def test_dns_sd_service_registration_anycast_is_blocked(self):
        self.assertBlocked("https://[2001:1::3]/", "ip_blocked")

    def test_ipv6_benchmarking_range_is_blocked(self):
        self.assertBlocked("https://[2001:2::1]/", "ip_blocked")

    def test_amt_ipv6_range_is_blocked(self):
        self.assertBlocked("https://[2001:3::1]/", "ip_blocked")

    def test_as112_ipv6_range_is_blocked(self):
        self.assertBlocked("https://[2001:4:112::1]/", "ip_blocked")

    def test_deprecated_orchid_range_is_blocked(self):
        self.assertBlocked("https://[2001:10::1]/", "ip_blocked")

    def test_orchidv2_range_is_blocked(self):
        self.assertBlocked("https://[2001:20::1]/", "ip_blocked")

    def test_drone_remote_id_range_is_blocked(self):
        self.assertBlocked("https://[2001:30::1]/", "ip_blocked")

    def test_current_ipv6_documentation_range_is_blocked(self):
        self.assertBlocked("https://[3fff::1]/", "ip_blocked")

    def test_srv6_range_is_blocked(self):
        self.assertBlocked("https://[5f00::1]/", "ip_blocked")

    def test_direct_delegation_as112_ipv6_range_is_blocked(self):
        self.assertBlocked("https://[2620:4f:8000::1]/", "ip_blocked")

    def test_deprecated_site_local_range_is_blocked(self):
        self.assertBlocked("https://[fec0::1]/", "ip_blocked")

    def test_dummy_ipv6_prefix_is_blocked(self):
        self.assertBlocked("https://[100:0:0:1::1]/", "ip_blocked")

    def test_unassigned_ietf_protocol_assignment_space_is_blocked(self):
        for address in (
            "2001:1::4",
            "2001:5::1",
            "2001:f::1",
            "2001:40::1",
            "2001:100::1",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            with self.subTest(address=address):
                self.assertBlocked("https://[%s]/" % address, "ip_blocked")

    def test_pinned_iana_protocol_assignment_entries_are_blocked(self):
        pinned_iana_snapshot_2025_10_09 = (
            "2001::/23",
            "2001::/32",
            "2001:1::1/128",
            "2001:1::2/128",
            "2001:1::3/128",
            "2001:2::/48",
            "2001:3::/32",
            "2001:4:112::/48",
            "2001:10::/28",
            "2001:20::/28",
            "2001:30::/28",
        )
        for cidr in pinned_iana_snapshot_2025_10_09:
            network = ipaddress.IPv6Network(cidr)
            for address in (network.network_address, network.broadcast_address):
                with self.subTest(cidr=cidr, address=str(address)):
                    self.assertIsNotNone(classify_ip(address), cidr)

    def test_discard_range_is_blocked(self):
        self.assertBlocked("https://[100::1]/", "ip_blocked")

    def test_aws_ipv6_metadata_is_blocked(self):
        self.assertBlocked("https://[fd00:ec2::254]/", "metadata_blocked")

    def test_public_ipv6_cloudflare_is_allowed(self):
        self.assertAllowed("https://[2606:4700:4700::1111]/")

    def test_public_ipv6_google_is_allowed(self):
        self.assertAllowed("https://[2001:4860:4860::8888]/")


class IPv6EmbeddedIPv4Tests(GuardTestCase):
    def test_ipv4_mapped_loopback_is_blocked(self):
        self.assertBlocked("https://[::ffff:127.0.0.1]/", "ip_blocked")

    def test_ipv4_mapped_loopback_hex_form_is_blocked(self):
        self.assertBlocked("https://[::ffff:7f00:1]/", "ip_blocked")

    def test_ipv4_mapped_private_is_blocked(self):
        self.assertBlocked("https://[::ffff:10.0.0.1]/", "ip_blocked")

    def test_ipv4_mapped_metadata_is_blocked(self):
        self.assertBlocked("https://[::ffff:169.254.169.254]/", "metadata_blocked")

    def test_ipv4_mapped_public_is_allowed(self):
        self.assertAllowed("https://[::ffff:8.8.8.8]/")

    def test_ipv4_compatible_loopback_is_blocked(self):
        self.assertBlocked("https://[::127.0.0.1]/", "ip_blocked")

    def test_six_to_four_loopback_is_blocked(self):
        self.assertBlocked("https://[2002:7f00:1::]/", "ip_blocked")

    def test_six_to_four_public_is_blocked_as_transition(self):
        error = self.assertBlocked("https://[2002:0808:0808::]/", "ip_blocked")
        self.assertIn("six_to_four", error.reason)

    def test_nat64_loopback_is_blocked(self):
        self.assertBlocked("https://[64:ff9b::127.0.0.1]/", "ip_blocked")

    def test_nat64_public_is_blocked_as_transition(self):
        self.assertBlocked("https://[64:ff9b::8.8.8.8]/", "ip_blocked")

    def test_teredo_is_blocked(self):
        self.assertBlocked(
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", "ip_blocked"
        )

    def test_teredo_with_private_client_is_blocked(self):
        self.assertBlocked("https://[2001:0:4136:e378:8000:63bf:fffe:0201]/", "ip_blocked")

    def test_isatap_with_private_client_is_blocked(self):
        self.assertBlocked("https://[2001:4860::5efe:10.1.2.3]/", "ip_blocked")

    def test_isatap_with_public_client_is_blocked(self):
        self.assertBlocked("https://[2001:4860::5efe:8.8.8.8]/", "ip_blocked")

    def test_isatap_with_universal_bit_is_blocked(self):
        self.assertBlocked("https://[2001:4860::0200:5efe:8.8.8.8]/", "ip_blocked")

    def test_ipv4_mapped_address_cannot_bypass_blocked_cidr(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        self.assertBlocked("https://[::ffff:8.8.8.8]/", "cidr_blocked", policy)

    def test_ipv4_mapped_address_cannot_bypass_allowed_private_cidr(self):
        policy = GuardPolicy(
            allow_private_networks=True,
            blocked_cidrs=("10.1.0.0/16",),
        )
        self.assertBlocked("https://[::ffff:10.1.2.3]/", "cidr_blocked", policy)

    def test_check_ip_sees_embedded_ipv4_against_blocked_cidr(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        with self.assertRaises(UrlGuardError) as caught:
            check_ip("::ffff:8.8.8.8", policy)
        self.assertEqual(caught.exception.code, "cidr_blocked")


class IPv6ZoneAndSyntaxTests(GuardTestCase):
    def test_percent_25_zone_is_rejected(self):
        self.assertBlocked("https://[fe80::1%25eth0]/", "zone_id")

    def test_raw_percent_zone_is_rejected(self):
        self.assertBlocked("https://[fe80::1%eth0]/", "zone_id")

    def test_zone_on_public_address_is_rejected(self):
        self.assertBlocked("https://[2001:4860:4860::8888%25en0]/", "zone_id")

    def test_empty_zone_is_rejected(self):
        self.assertBlocked("https://[fe80::1%25]/", "zone_id")

    def test_invalid_ipv6_literal_is_malformed(self):
        self.assertBlocked("https://[gggg::1]/", "malformed_host")

    def test_bracketed_domain_is_malformed(self):
        self.assertBlocked("https://[example.com]/", "malformed_host")

    def test_unclosed_bracket_is_malformed(self):
        with self.assertRaises(UrlGuardError) as caught:
            validate_url("https://[::1/")
        self.assertIn(caught.exception.code, ("malformed_url", "malformed_host"))

    def test_ipv6_with_disallowed_port_is_rejected(self):
        self.assertBlocked("https://[::1]:8443/")

    def test_ipv6_with_private_range_disable_still_blocks_loopback(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertBlocked("https://[::1]/", "ip_blocked", policy)

    def test_ipv6_unique_local_allowed_by_private_override(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertAllowed("https://[fd12:3456:789a::1]/", policy)
