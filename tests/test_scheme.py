"""Scheme allowlist behaviour."""

from pyurlguard import GuardPolicy

from _support import GuardTestCase


class SchemeAllowlistTests(GuardTestCase):
    def test_https_is_allowed_by_default(self):
        self.assertAllowed("https://example.com/", expected="https://example.com/")

    def test_http_is_rejected_by_default(self):
        self.assertBlocked("http://example.com/", "scheme_not_allowed")

    def test_http_is_allowed_when_opted_in(self):
        policy = GuardPolicy(allow_http=True)
        self.assertAllowed("http://example.com/", policy, "http://example.com/")

    def test_file_scheme_is_rejected(self):
        self.assertBlocked("file:///etc/passwd", "scheme_not_allowed")

    def test_gopher_scheme_is_rejected(self):
        self.assertBlocked("gopher://127.0.0.1:6379/_INFO", "scheme_not_allowed")

    def test_ftp_scheme_is_rejected(self):
        self.assertBlocked("ftp://example.com/pub", "scheme_not_allowed")

    def test_data_scheme_is_rejected(self):
        self.assertBlocked("data:text/html,<script>alert(1)</script>", "scheme_not_allowed")

    def test_javascript_scheme_is_rejected(self):
        self.assertBlocked("javascript:alert(document.cookie)", "scheme_not_allowed")

    def test_ws_scheme_is_rejected(self):
        self.assertBlocked("ws://example.com/socket", "scheme_not_allowed")

    def test_wss_scheme_is_rejected_by_default(self):
        self.assertBlocked("wss://example.com/socket", "scheme_not_allowed")

    def test_jar_scheme_is_rejected(self):
        self.assertBlocked("jar:https://example.com/a.jar!/x", "scheme_not_allowed")

    def test_phar_scheme_is_rejected(self):
        self.assertBlocked("phar://example.com/a.phar/x", "scheme_not_allowed")

    def test_dict_scheme_is_rejected(self):
        self.assertBlocked("dict://127.0.0.1:11211/stat", "scheme_not_allowed")

    def test_ldap_scheme_is_rejected(self):
        self.assertBlocked("ldap://127.0.0.1:389/", "scheme_not_allowed")

    def test_tftp_scheme_is_rejected(self):
        self.assertBlocked("tftp://127.0.0.1/x", "scheme_not_allowed")

    def test_blob_scheme_is_rejected(self):
        self.assertBlocked("blob:https://example.com/uuid", "scheme_not_allowed")

    def test_scheme_is_case_insensitive(self):
        self.assertAllowed("HTTPS://example.com/x", expected="https://example.com/x")

    def test_mixed_case_http_is_rejected(self):
        self.assertBlocked("HtTp://example.com/", "scheme_not_allowed")

    def test_missing_scheme_is_rejected(self):
        self.assertBlocked("example.com/path", "scheme_missing")

    def test_protocol_relative_url_is_rejected(self):
        self.assertBlocked("//example.com/path", "scheme_missing")

    def test_host_port_without_scheme_is_rejected(self):
        self.assertBlocked("example.com:8080/path", "scheme_missing")

    def test_single_slash_https_has_no_host(self):
        self.assertBlocked("https:/example.com/path", "host_missing")

    def test_empty_authority_has_no_host(self):
        self.assertBlocked("https://", "host_missing")

    def test_unknown_scheme_is_rejected(self):
        self.assertBlocked("httpx://example.com/", "scheme_not_allowed")

    def test_scheme_only_string_is_rejected(self):
        self.assertBlocked("https", "scheme_missing")

    def test_leading_slash_path_without_scheme_is_rejected(self):
        self.assertBlocked("/just/a/path", "scheme_missing")

    def test_allow_http_does_not_enable_other_schemes(self):
        policy = GuardPolicy(allow_http=True)
        self.assertBlocked("gopher://example.com/", "scheme_not_allowed", policy)
        self.assertBlocked("file:///etc/hosts", "scheme_not_allowed", policy)
