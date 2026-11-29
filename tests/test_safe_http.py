import ipaddress
import ssl
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlsplit


MONITORING_AGENT = Path(__file__).resolve().parents[1] / "monitoring-agent"
sys.path.insert(0, str(MONITORING_AGENT))

import safe_http


class SafeHttpTests(unittest.TestCase):
    def setUp(self):
        self.validated_url = (
            urlsplit("http://example.test/health"),
            "example.test",
            80,
            [ipaddress.ip_address("8.8.8.8")],
        )

    def test_structured_check_reports_status_and_latency(self):
        response = Mock(status=204)
        response.getheader.return_value = None
        with (
            patch.object(safe_http, "validate_public_url", return_value=self.validated_url),
            patch.object(safe_http.socket, "create_connection", return_value=Mock()),
            patch.object(safe_http.http.client, "HTTPResponse", return_value=response),
        ):
            result = safe_http.safe_check("http://example.test/health")

        self.assertEqual(result["status_code"], 204)
        self.assertIsNone(result["error_type"])
        self.assertGreaterEqual(result["response_time_ms"], 0)

    def test_dns_failure_is_classified_and_legacy_safe_get_raises_value_error(self):
        with patch.object(
            safe_http, "validate_public_url",
            side_effect=ValueError("Website DNS lookup failed."),
        ):
            result = safe_http.safe_check("https://missing.example")
            self.assertEqual(result["error_type"], "dns_failure")

        with patch.object(
            safe_http, "safe_check",
            return_value={
                "error_type": "invalid_target",
                "error_message": "Private target rejected.",
            },
        ):
            with self.assertRaises(ValueError):
                safe_http.safe_get("http://localhost")

    def test_private_targets_remain_blocked(self):
        with self.assertRaises(ValueError):
            safe_http.validate_public_url("http://127.0.0.1/")

    def test_socket_timeout_is_classified(self):
        with (
            patch.object(safe_http, "validate_public_url", return_value=self.validated_url),
            patch.object(
                safe_http.socket, "create_connection",
                side_effect=TimeoutError("timeout"),
            ),
        ):
            result = safe_http.safe_check("http://example.test/health", timeout=1)
        self.assertEqual(result["error_type"], "timeout")

    def test_tls_failure_remains_distinct_and_can_record_certificate_expiry(self):
        context = Mock()
        context.wrap_socket.side_effect = ssl.SSLError("certificate expired")
        expiry = "2030-01-01T00:00:00+00:00"
        with (
            patch.object(safe_http, "validate_public_url", return_value=(
                urlsplit("https://example.test/health"),
                "example.test",
                443,
                [ipaddress.ip_address("8.8.8.8")],
            )),
            patch.object(safe_http.socket, "create_connection", return_value=Mock()),
            patch.object(safe_http.ssl, "create_default_context", return_value=context),
            patch.object(safe_http, "_read_certificate_expiry", return_value=expiry),
        ):
            result = safe_http.safe_check("https://example.test/health")
        self.assertEqual(result["error_type"], "tls_error")
        self.assertEqual(result["ssl_expires_at"], expiry)


if __name__ == "__main__":
    unittest.main()
