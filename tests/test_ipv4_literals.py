"""IPv4 range blocking and legacy numeric encodings."""

from pyurlguard import GuardPolicy, parse_ipv4_legacy

from _support import GuardTestCase


class IPv4RangeTests(GuardTestCase):
    def test_loopback_address_is_blocked(self):
        self.assertBlocked("https://127.0.0.1/", "ip_blocked")

    def test_loopback_second_address_is_blocked(self):
        self.assertBlocked("https://127.0.0.2/", "ip_blocked")

    def test_loopback_last_address_is_blocked(self):
        self.assertBlocked("https://127.255.255.254/", "ip_blocked")

    def test_private_ten_range_is_blocked(self):
        self.assertBlocked("https://10.0.0.1/", "ip_blocked")

    def test_private_ten_last_octet_is_blocked(self):
        self.assertBlocked("https://10.255.255.255/", "ip_blocked")

    def test_private_172_16_is_blocked(self):
        self.assertBlocked("https://172.16.0.1/", "ip_blocked")

    def test_private_172_31_is_blocked(self):
        self.assertBlocked("https://172.31.255.254/", "ip_blocked")

    def test_private_192_168_is_blocked(self):
        self.assertBlocked("https://192.168.1.1/", "ip_blocked")

    def test_unspecified_address_is_blocked(self):
        self.assertBlocked("https://0.0.0.0/", "ip_blocked")

    def test_zero_network_address_is_blocked(self):
        self.assertBlocked("https://0.1.2.3/", "ip_blocked")

    def test_link_local_is_blocked(self):
        self.assertBlocked("https://169.254.1.1/", "ip_blocked")

    def test_multicast_is_blocked(self):
        self.assertBlocked("https://224.0.0.1/", "ip_blocked")

    def test_multicast_ssdp_is_blocked(self):
        self.assertBlocked("https://239.255.255.250/", "ip_blocked")

    def test_reserved_range_is_blocked(self):
        self.assertBlocked("https://240.0.0.1/", "ip_blocked")

    def test_broadcast_is_blocked(self):
        self.assertBlocked("https://255.255.255.255/", "ip_blocked")

    def test_documentation_test_net_one_is_blocked(self):
        self.assertBlocked("https://192.0.2.1/", "ip_blocked")

    def test_documentation_test_net_two_is_blocked(self):
        self.assertBlocked("https://198.51.100.5/", "ip_blocked")

    def test_documentation_test_net_three_is_blocked(self):
        self.assertBlocked("https://203.0.113.9/", "ip_blocked")

    def test_benchmark_range_is_blocked(self):
        self.assertBlocked("https://198.18.0.1/", "ip_blocked")

    def test_six_to_four_relay_anycast_is_blocked(self):
        self.assertBlocked("https://192.88.99.1/", "ip_blocked")

    def test_ietf_protocol_assignment_is_blocked(self):
        self.assertBlocked("https://192.0.0.8/", "ip_blocked")

    def test_as112_ipv4_range_is_blocked(self):
        self.assertBlocked("https://192.31.196.1/", "ip_blocked")

    def test_amt_ipv4_range_is_blocked(self):
        self.assertBlocked("https://192.52.193.1/", "ip_blocked")

    def test_direct_delegation_as112_ipv4_range_is_blocked(self):
        self.assertBlocked("https://192.175.48.1/", "ip_blocked")

    def test_public_resolver_is_allowed(self):
        self.assertAllowed("https://8.8.8.8/", expected="https://8.8.8.8/")

    def test_public_quad_nine_is_allowed(self):
        self.assertAllowed("https://9.9.9.9/")

    def test_public_cdn_address_is_allowed(self):
        self.assertAllowed("https://93.184.216.34/")


class IPv4MetadataTests(GuardTestCase):
    def test_aws_metadata_is_blocked(self):
        self.assertBlocked("https://169.254.169.254/latest/meta-data/", "metadata_blocked")

    def test_ecs_metadata_is_blocked(self):
        self.assertBlocked("https://169.254.170.2/v2/credentials", "metadata_blocked")

    def test_aws_dns_metadata_is_blocked(self):
        self.assertBlocked("https://169.254.169.253/", "metadata_blocked")

    def test_aws_ntp_metadata_is_blocked(self):
        self.assertBlocked("https://169.254.169.123/", "metadata_blocked")

    def test_alibaba_metadata_is_blocked(self):
        self.assertBlocked("https://100.100.100.200/", "metadata_blocked")

    def test_oracle_metadata_is_blocked(self):
        self.assertBlocked("https://192.0.0.192/", "metadata_blocked")

    def test_metadata_allowed_with_explicit_opt_in(self):
        policy = GuardPolicy(allow_metadata_endpoints=True)
        self.assertAllowed("https://169.254.169.254/", policy)

    def test_opt_in_does_not_unblock_loopback(self):
        policy = GuardPolicy(allow_metadata_endpoints=True)
        self.assertBlocked("https://127.0.0.1/", "ip_blocked", policy)


class IPv4LegacyEncodingTests(GuardTestCase):
    def test_octal_dotted_is_blocked(self):
        self.assertBlocked("https://0177.0.0.1/", "ip_blocked")

    def test_octal_full_address_is_blocked(self):
        self.assertBlocked("https://017700000001/", "ip_blocked")

    def test_hex_integer_is_blocked(self):
        self.assertBlocked("https://0x7f000001/", "ip_blocked")

    def test_decimal_integer_is_blocked(self):
        self.assertBlocked("https://2130706433/", "ip_blocked")

    def test_shorthand_two_part_is_blocked(self):
        self.assertBlocked("https://127.1/", "ip_blocked")

    def test_shorthand_three_part_is_blocked(self):
        self.assertBlocked("https://127.0.1/", "ip_blocked")

    def test_hex_shorthand_is_blocked(self):
        self.assertBlocked("https://0x7f.1/", "ip_blocked")

    def test_mixed_hex_and_octal_is_blocked(self):
        self.assertBlocked("https://0x7f.0x0.0x0.0x1/", "ip_blocked")

    def test_private_shorthand_is_blocked(self):
        self.assertBlocked("https://10.1/", "ip_blocked")

    def test_trailing_dot_ipv4_is_blocked(self):
        self.assertBlocked("https://127.0.0.1./", "ip_blocked")

    def test_percent_encoded_ipv4_is_blocked(self):
        self.assertBlocked("https://%31%32%37.0.0.1/", "ip_blocked")

    def test_parse_legacy_octal(self):
        self.assertEqual(str(parse_ipv4_legacy("0177.0.0.1")), "127.0.0.1")

    def test_parse_legacy_hex(self):
        self.assertEqual(str(parse_ipv4_legacy("0x7f000001")), "127.0.0.1")

    def test_parse_legacy_integer(self):
        self.assertEqual(str(parse_ipv4_legacy("2130706433")), "127.0.0.1")

    def test_parse_legacy_returns_none_for_domain(self):
        self.assertIsNone(parse_ipv4_legacy("example.com"))

    def test_parse_legacy_rejects_too_many_parts(self):
        self.assertIsNone(parse_ipv4_legacy("1.2.3.4.5"))

    def test_ambiguous_numeric_host_is_malformed(self):
        self.assertBlocked("https://999.999.999.999/", "malformed_host")

    def test_too_many_parts_is_malformed(self):
        self.assertBlocked("https://1.2.3.4.5/", "malformed_host")

    def test_out_of_range_octet_is_malformed(self):
        self.assertBlocked("https://256.1.1.1/", "malformed_host")

    def test_invalid_octal_is_malformed(self):
        self.assertBlocked("https://0178.0.0.1/", "malformed_host")

    def test_numeric_tld_is_malformed(self):
        self.assertBlocked("https://example.123/", "malformed_host")


class IPv4PolicyOverrideTests(GuardTestCase):
    def test_private_networks_can_be_allowed(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertAllowed("https://10.0.0.1/", policy)

    def test_private_override_covers_192_168(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertAllowed("https://192.168.1.5/", policy)

    def test_private_override_does_not_cover_loopback(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertBlocked("https://127.0.0.1/", "ip_blocked", policy)

    def test_private_override_does_not_cover_metadata(self):
        policy = GuardPolicy(allow_private_networks=True)
        self.assertBlocked("https://169.254.169.254/", "metadata_blocked", policy)

    def test_blocked_cidr_blocks_public_address(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        self.assertBlocked("https://8.8.8.8/", "cidr_blocked", policy)

    def test_blocked_cidr_leaves_other_public_addresses(self):
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        self.assertAllowed("https://1.1.1.1/", policy)

    def test_blocked_ipv6_cidr_is_supported(self):
        policy = GuardPolicy(blocked_cidrs=("2606:4700::/32",))
        self.assertBlocked("https://[2606:4700:4700::1111]/", "cidr_blocked", policy)
