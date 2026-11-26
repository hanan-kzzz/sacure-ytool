"""Tests for target safety validation, configuration clamping, and redaction."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from config import (
    AuditorConfig,
    HARD_MAX_AUTH_CHECKS,
    HARD_MAX_REQUESTS,
    TargetValidationError,
    validate_target,
)
from modules.reporting import (
    BudgetExceededError,
    RequestBudget,
    redact_cookie_header,
    redact_sensitive,
    redact_www_authenticate,
)


class TestSafetyAndConfig(unittest.TestCase):
    def test_localhost_targets_allowed_by_default(self) -> None:
        for host in ("127.0.0.1", "localhost", "::1"):
            res = validate_target(host)
            self.assertTrue(res.allowed)
            self.assertTrue(res.is_loopback)

    def test_public_and_unsafe_targets_blocked(self) -> None:
        blocked = [
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "192.168.1.0/24",
            "*",
            "127.0.0.1:8080",
            "http://127.0.0.1",
            "admin:pass@127.0.0.1",
            "192.168.1.50",  # RFC1918 not in default allowlist
        ]
        for candidate in blocked:
            with self.subTest(candidate=candidate):
                with self.assertRaises(TargetValidationError):
                    validate_target(candidate)

    def test_explicit_rfc1918_allowlist_works(self) -> None:
        cfg = AuditorConfig()
        res = cfg.add_allowed_target("192.168.10.25")
        self.assertTrue(res.allowed)
        self.assertTrue(res.is_private_lab)
        cfg.target_host = "192.168.10.25"
        self.assertTrue(cfg.validate_target().allowed)

        with self.assertRaises(TargetValidationError):
            cfg.add_allowed_target("8.8.4.4")

    def test_limits_are_clamped_and_authorization_not_persisted(self) -> None:
        cfg = AuditorConfig(
            timeout_seconds=999.0,
            max_requests=9999,
            max_auth_checks=500,
            authorized_confirmed=True,
        )
        self.assertEqual(cfg.timeout_seconds, 30.0)
        self.assertEqual(cfg.max_requests, HARD_MAX_REQUESTS)
        self.assertEqual(cfg.max_auth_checks, HARD_MAX_AUTH_CHECKS)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "cfg.json"
            cfg.save_json(path)
            loaded = AuditorConfig.load_json(path)
            self.assertFalse(loaded.authorized_confirmed)

    def test_request_budget_enforces_cap(self) -> None:
        budget = RequestBudget(max_requests=2, delay_seconds=0.0)
        self.assertEqual(budget.consume("req1"), 1)
        self.assertEqual(budget.consume("req2"), 0)
        with self.assertRaises(BudgetExceededError):
            budget.consume("req3")

    def test_redaction_strips_secrets_and_preserves_cookie_flags(self) -> None:
        cookie_line = redact_cookie_header("session_id=super_secret_token; Path=/; HttpOnly; SameSite=Strict")
        self.assertIn("session_id=[REDACTED]", cookie_line)
        self.assertIn("HttpOnly", cookie_line)
        self.assertIn("SameSite=Strict", cookie_line)
        self.assertNotIn("super_secret_token", cookie_line)

        www = redact_www_authenticate('Digest realm="Lab", qop="auth", nonce="secret_nonce_abc", opaque="op123"')
        self.assertIn('nonce="[REDACTED]"', www)
        self.assertIn('opaque="[REDACTED]"', www)
        self.assertNotIn("secret_nonce_abc", www)

        combined = redact_sensitive(
            "Authorization: Basic dXNlcjpwYXNz\n"
            "Set-Cookie: sid=xyz999; HttpOnly\n"
            "Session: 987654321;timeout=60\n"
            "password=MyLabPassword123"
        )
        self.assertIn("Set-Cookie: sid=[REDACTED]; HttpOnly", combined)
        self.assertIn("Session: [REDACTED];timeout=60", combined)
        self.assertNotIn("dXNlcjpwYXNz", combined)
        self.assertNotIn("xyz999", combined)
        self.assertNotIn("987654321", combined)
        self.assertNotIn("MyLabPassword123", combined)


if __name__ == "__main__":
    unittest.main()
