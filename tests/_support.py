"""Shared assertions for the pyurlguard test suite."""

import unittest

from pyurlguard import UrlGuardError, validate_url


class GuardTestCase(unittest.TestCase):
    def assertBlocked(self, url, code=None, policy=None):
        with self.assertRaises(UrlGuardError) as caught:
            validate_url(url, policy)
        error = caught.exception
        if code is not None:
            self.assertEqual(
                error.code,
                code,
                "%r raised %s (%s), expected %s"
                % (url, error.code, error.reason, code),
            )
        return error

    def assertAllowed(self, url, policy=None, expected=None):
        result = validate_url(url, policy)
        if expected is not None:
            self.assertEqual(result.url, expected)
        return result
