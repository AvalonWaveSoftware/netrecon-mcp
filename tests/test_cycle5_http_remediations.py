"""Cycle 5 HTTP security regressions; all networking and clocks are simulated."""

import asyncio
import ipaddress
import json
import sys
import types
import unittest
from unittest.mock import patch

from oauth_helpers import cached_rsa_keypair, make_oauth_config, make_oauth_validator, mint_jwt

from netrecon_mcp import http_check
from netrecon_mcp.config import load_config
from netrecon_mcp.http_security import HttpSecurityMiddleware
from netrecon_mcp.runner import CommandTimeoutError

BROAD_CIDRS = tuple(map(ipaddress.ip_network, ("0.0.0.0/0", "::/0")))


class ResponseSocket:
    def __init__(self, response=b"HTTP/1.1 200 OK\r\n\r\n"):
        self.response = response
        self.requests = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def settimeout(self, timeout):
        pass

    def sendall(self, request):
        self.requests.append(request)

    def recv(self, size):
        data, self.response = self.response[:size], self.response[size:]
        return data

    def close(self):
        pass


class Cycle5HttpRemediationTests(unittest.TestCase):
    def test_embedded_ipv4_targets_and_public_policy(self):
        denied = (
            "::ffff:0:169.254.1.1", "::ffff:0:127.0.0.1",
            "64:ff9b::169.254.169.254", "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1", "64:ff9b:1:cafe::169.254.169.254",
            "::ffff:169.254.169.254", "::127.0.0.1", "2002:a9fe:a9fe::1",
            "2002:7f00:0001::1", "2001:0000:4136:e378:8000:63bf:5601:5601",
        )
        # A fake connector both prevents network access and distinguishes a permitted target.
        with patch.object(http_check, "_connect", side_effect=lambda *args: ResponseSocket()):
            results = {ip: http_check.run_http_check(f"http://[{ip}]/", "GET",
                                                    allowed_cidrs=BROAD_CIDRS)
                       for ip in denied}
            public = http_check.run_http_check("http://[::ffff:0:8.8.8.8]/", "GET",
                                               allowed_cidrs=BROAD_CIDRS)
            default_cidrs = load_config({}).allowed_cidrs
            protected = {ip: http_check.run_http_check(f"http://[{ip}]/", "GET",
                                                       allowed_cidrs=default_cidrs)
                         for ip in ("::ffff:127.0.0.1", "::ffff:169.254.169.254",
                                    "::ffff:0.0.0.0")}
            private = http_check.run_http_check("http://[::ffff:0:10.0.0.1]/", "GET",
                                                allowed_cidrs=default_cidrs)
            restricted = http_check.run_http_check(
                "http://[::ffff:0:10.0.0.1]/", "GET",
                allowed_cidrs=load_config({"MCP_ALLOWED_CIDRS": "192.168.0.0/16"}).allowed_cidrs,
            )
            local_prefix = http_check.run_http_check("http://[64:ff9b:1::808:808]/", "GET",
                                                     allowed_cidrs=BROAD_CIDRS)
        for ip, result in protected.items():
            self.assertEqual(result["error"]["code"], "TARGET_DENIED", (ip, result))
        self.assertTrue(private["ok"], private)
        self.assertEqual(restricted["error"]["code"], "TARGET_DENIED", restricted)
        self.assertTrue(public["ok"], public)
        self.assertEqual(local_prefix["error"]["code"], "TARGET_DENIED")
        failures = {ip: result for ip, result in results.items()
                    if not result["error"] or result["error"]["code"] != "TARGET_DENIED"}
        self.assertEqual(failures, {})

    def test_response_credentials_are_redacted_case_insensitively(self):
        response = (b"HTTP/1.1 200 OK\r\nAuthorization: bearer-secret\r\n"
                    b"aUtHoRiZaTiOn: second-secret\r\n"
                    b"Proxy-Authorization: proxy-secret\r\n"
                    b"pRoXy-AuThOrIzAtIoN: second-proxy-secret\r\n"
                    b"Set-Cookie: cookie-secret\r\nX-Safe: visible\r\n\r\n")
        with patch.object(http_check, "_connect", return_value=ResponseSocket(response)):
            result = http_check.run_http_check("http://8.8.8.8/", "GET", allowed_cidrs=BROAD_CIDRS)
        self.assertTrue(result["ok"], result)
        headers = result["data"]["headers"]
        self.assertEqual([h["value"] for h in headers], ["[redacted]"] * 5 + ["visible"])
        for secret in ("bearer-secret", "second-secret", "proxy-secret", "second-proxy-secret", "cookie-secret"):
            self.assertNotIn(secret, json.dumps(result))

    def test_tls_timeout_is_refreshed_after_context_creation(self):
        clock = [0.0]
        sock = ResponseSocket()
        wrapped = []

        class Context:
            def wrap_socket(self, *args, **kwargs):
                wrapped.append(True)
                raise AssertionError("TLS handshake started after deadline")

        def context(verified):
            clock[0] = 11.0
            return Context()

        with patch.object(http_check.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(http_check, "_connect", return_value=sock), \
             patch.object(http_check, "_context", side_effect=context):
            result = http_check.run_http_check("https://8.8.8.8/", "GET", timeout_s=10,
                                               allowed_cidrs=BROAD_CIDRS)
        self.assertEqual(result["error"]["code"], "TIMEOUT", result)
        self.assertEqual(wrapped, [])

    def test_tls_certificate_parsing_obeys_deadline(self):
        clock = [0.0]
        sock = types.SimpleNamespace(getpeercert=lambda **kwargs: b"certificate")
        x509 = types.ModuleType("cryptography.x509")

        def parse(der):
            self.assertEqual(der, b"certificate")
            clock[0] = 11.0
            return object()

        x509.load_der_x509_certificate = parse
        cryptography = types.ModuleType("cryptography")
        cryptography.x509 = x509
        with (
            patch.dict(sys.modules, {"cryptography": cryptography, "cryptography.x509": x509}),
            patch.object(http_check.time, "monotonic", side_effect=lambda: clock[0]),
            self.assertRaises(CommandTimeoutError),
        ):
            http_check._tls_details(sock, "verified_connection", 10.0)
        self.assertEqual(clock[0], 11.0)

    def test_duplicate_json_keys_rejected_and_valid_json_replayed(self):
        async def exercise(body):
            delivered = []
            messages = []

            async def app(scope, receive, send):
                delivered.append((await receive())["body"])
                await send({"type": "http.response.start", "status": 204, "headers": []})
                await send({"type": "http.response.body", "body": b""})

            async def receive():
                return {"type": "http.request", "body": body, "more_body": False}

            async def send(message):
                messages.append(message)

            priv, jwk = cached_rsa_keypair("key-1")
            cfg = make_oauth_config()
            validator = make_oauth_validator(cfg, [jwk])
            token = mint_jwt(priv)
            middleware = HttpSecurityMiddleware(app, cfg, oauth_validator=validator)
            scope = {"type": "http", "path": "/mcp", "method": "POST", "query_string": b"",
                     "client": ("127.0.0.1", 1234),
                     "headers": [(b"host", b"127.0.0.1:8080"),
                                 (b"authorization", b"Bearer " + token.encode("ascii")),
                                 (b"content-type", b"application/json")]}
            await middleware(scope, receive, send)
            return messages[0]["status"], delivered

        valid = b'{"a":1,"x":{"k":2}}'
        self.assertEqual(asyncio.run(exercise(valid)), (204, [valid]))
        for body in (b'{"a":1,"a":2}', b'{"x":{"k":1,"k":2}}'):
            with self.subTest(body=body):
                self.assertEqual(asyncio.run(exercise(body)), (400, []))

    def test_malformed_redirects_rejected_before_join_and_relative_redirect_works(self):
        original_join = http_check.urljoin
        for location in ("https:///other", "http:///admin", "https://:443/path"):
            with self.subTest(location=location):
                sock = ResponseSocket(f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode())
                with patch.object(http_check, "_connect", return_value=sock), \
                     patch.object(http_check, "urljoin", wraps=original_join) as join:
                    result = http_check.run_http_check("http://8.8.8.8/", "GET", max_redirects=1,
                                                       allowed_cidrs=BROAD_CIDRS)
                self.assertEqual(result["error"]["code"], "TOOL_FAILED", result)
                join.assert_not_called()
        first = ResponseSocket(b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n")
        second = ResponseSocket()
        with patch.object(http_check, "_connect", side_effect=[first, second]):
            result = http_check.run_http_check("http://8.8.8.8/", "GET", max_redirects=1,
                                               allowed_cidrs=BROAD_CIDRS)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["final_url"], "http://8.8.8.8/next")
        self.assertTrue(second.requests[0].startswith(b"GET /next HTTP/1.1\r\n"))
