"""DNS resolver hooks, address pinning, and async support."""

import socket
import unittest
from unittest import mock

from pyurlguard import (
    GuardPolicy,
    ResolvedUrl,
    UrlGuardError,
    check_ip,
    resolve_and_validate,
    resolve_and_validate_async,
    system_resolver,
)

from _support import GuardTestCase


def fixed(*addresses):
    def resolver(host):
        return list(addresses)

    return resolver


class SyncResolverTests(GuardTestCase):
    def test_ip_literal_skips_the_resolver(self):
        def exploding(host):
            raise AssertionError("resolver must not be called for an IP literal")

        result = resolve_and_validate("https://8.8.8.8/", resolver=exploding)
        self.assertEqual(result.pinned_ip, "8.8.8.8")
        self.assertEqual(result.addresses, ("8.8.8.8",))

    def test_single_public_address_is_pinned(self):
        result = resolve_and_validate("https://example.com/", resolver=fixed("93.184.216.34"))
        self.assertEqual(result.pinned_ip, "93.184.216.34")

    def test_first_address_is_pinned(self):
        result = resolve_and_validate(
            "https://example.com/", resolver=fixed("93.184.216.34", "1.1.1.1")
        )
        self.assertEqual(result.pinned_ip, "93.184.216.34")
        self.assertEqual(result.addresses, ("93.184.216.34", "1.1.1.1"))

    def test_duplicate_addresses_are_collapsed(self):
        result = resolve_and_validate(
            "https://example.com/", resolver=fixed("93.184.216.34", "93.184.216.34")
        )
        self.assertEqual(result.addresses, ("93.184.216.34",))

    def test_ipv6_answer_is_accepted(self):
        result = resolve_and_validate(
            "https://example.com/", resolver=fixed("2606:4700:4700::1111")
        )
        self.assertEqual(result.pinned_ip, "2606:4700:4700::1111")

    def test_private_answer_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=fixed("10.0.0.5"))
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_one_private_answer_poisons_the_whole_result(self):
        with self.assertRaises(UrlGuardError):
            resolve_and_validate(
                "https://example.com/", resolver=fixed("93.184.216.34", "127.0.0.1")
            )

    def test_metadata_answer_is_blocked(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate(
                "https://example.com/", resolver=fixed("169.254.169.254")
            )
        self.assertEqual(caught.exception.code, "metadata_blocked")

    def test_empty_answer_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=fixed())
        self.assertEqual(caught.exception.code, "dns_empty")

    def test_bare_string_answer_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=lambda host: "8.8.8.8")
        self.assertEqual(caught.exception.code, "dns_invalid")

    def test_non_string_answer_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=fixed(42))
        self.assertEqual(caught.exception.code, "dns_invalid")

    def test_unparseable_address_is_rejected(self):
        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate(
                "https://example.com/", resolver=fixed("not-an-address")
            )
        self.assertEqual(caught.exception.code, "dns_invalid")

    def test_non_iterable_answer_is_rejected(self):
        for answer in (None, 7, object()):
            resolver = fixed(answer)
            with self.assertRaises(UrlGuardError) as caught:
                resolve_and_validate("https://example.com/", resolver=resolver)
            self.assertEqual(caught.exception.code, "dns_invalid")

    def test_gaierror_becomes_dns_failure(self):
        def resolver(host):
            raise socket.gaierror("no such host")

        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_failure")

    def test_os_error_becomes_dns_failure(self):
        def resolver(host):
            raise OSError("network down")

        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_failure")

    def test_url_guard_error_is_propagated(self):
        def resolver(host):
            raise UrlGuardError("dns_failure", "custom failure")

        with self.assertRaises(UrlGuardError) as caught:
            resolve_and_validate("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.reason, "custom failure")

    def test_async_resolver_in_sync_api_raises_type_error(self):
        async def resolver(host):
            return ["8.8.8.8"]

        with self.assertRaises(TypeError):
            resolve_and_validate("https://example.com/", resolver=resolver)

    def test_resolved_url_properties(self):
        result = resolve_and_validate(
            "https://example.com:443/v1", resolver=fixed("93.184.216.34")
        )
        self.assertEqual(result.scheme, "https")
        self.assertEqual(result.host, "example.com")
        self.assertEqual(result.port, 443)
        self.assertIsInstance(result, ResolvedUrl)


class PinnedAddressTests(GuardTestCase):
    def test_verify_accepts_public_pin(self):
        result = resolve_and_validate("https://example.com/", resolver=fixed("8.8.8.8"))
        self.assertIs(result.verify(), result)

    def test_verify_rejects_pin_against_new_policy(self):
        result = resolve_and_validate("https://example.com/", resolver=fixed("8.8.8.8"))
        policy = GuardPolicy(blocked_cidrs=("8.8.8.0/24",))
        with self.assertRaises(UrlGuardError):
            result.verify(policy)

    def test_check_ip_accepts_public_address(self):
        self.assertEqual(str(check_ip("8.8.8.8")), "8.8.8.8")

    def test_check_ip_accepts_bracketed_address(self):
        self.assertEqual(str(check_ip("[2606:4700:4700::1111]")), "2606:4700:4700::1111")

    def test_check_ip_rejects_private_address(self):
        with self.assertRaises(UrlGuardError) as caught:
            check_ip("192.168.0.1")
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_check_ip_rejects_metadata_address(self):
        with self.assertRaises(UrlGuardError) as caught:
            check_ip("169.254.169.254")
        self.assertEqual(caught.exception.code, "metadata_blocked")


class SystemResolverTests(GuardTestCase):
    def test_deduplicates_answers(self):
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1::1", 0, 0, 0)),
        ]
        with mock.patch("socket.getaddrinfo", return_value=answers):
            self.assertEqual(
                system_resolver("example.com"),
                ("93.184.216.34", "2606:2800:220:1::1"),
            )

    def test_gaierror_is_wrapped(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("nope")):
            with self.assertRaises(UrlGuardError) as caught:
                system_resolver("example.com")
        self.assertEqual(caught.exception.code, "dns_failure")

    def test_system_resolver_is_used_when_none_given(self):
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("1.1.1.1", 0))]):
            result = resolve_and_validate("https://example.com/")
        self.assertEqual(result.pinned_ip, "1.1.1.1")


class AsyncResolverTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_coroutine_resolver(self):
        async def resolver(host):
            return ["93.184.216.34"]

        result = await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(result.pinned_ip, "93.184.216.34")

    async def test_async_accepts_sync_resolver(self):
        result = await resolve_and_validate_async(
            "https://example.com/", resolver=fixed("93.184.216.34")
        )
        self.assertEqual(result.pinned_ip, "93.184.216.34")

    async def test_async_ip_literal_short_circuits(self):
        result = await resolve_and_validate_async("https://8.8.8.8/")
        self.assertEqual(result.pinned_ip, "8.8.8.8")

    async def test_async_private_answer_is_blocked(self):
        async def resolver(host):
            return ["10.0.0.1"]

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "ip_blocked")

    async def test_async_empty_answer_is_rejected(self):
        async def resolver(host):
            return []

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_empty")

    async def test_async_gaierror_becomes_dns_failure(self):
        async def resolver(host):
            raise socket.gaierror("no such host")

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_failure")

    async def test_async_os_error_becomes_dns_failure(self):
        def resolver(host):
            raise OSError("network down")

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_failure")

    async def test_async_non_iterable_answer_is_rejected(self):
        async def resolver(host):
            return None

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.code, "dns_invalid")

    async def test_async_url_guard_error_is_propagated(self):
        async def resolver(host):
            raise UrlGuardError("dns_failure", "custom failure")

        with self.assertRaises(UrlGuardError) as caught:
            await resolve_and_validate_async("https://example.com/", resolver=resolver)
        self.assertEqual(caught.exception.reason, "custom failure")

    async def test_async_uses_executor_when_no_resolver(self):
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("1.0.0.1", 0))]):
            result = await resolve_and_validate_async("https://example.com/")
        self.assertEqual(result.pinned_ip, "1.0.0.1")
