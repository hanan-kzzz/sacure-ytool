"""Tests for HTTP/HTTPS auditing, security headers, cookies, and TLS evaluation."""

from __future__ import annotations

import socket
import unittest

from config import AuditorConfig
from examples.simulated_cctv_server import SimulatedCctvLab, SimulationState
from modules.authentication import evaluate_challenge_configuration
from modules.http_audit import TlsInspectionResult, _evaluate_tls_findings, run_http_audit


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestHttpAndHeaders(unittest.TestCase):
    def test_http_audit_detects_vulnerable_simulated_camera(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, res = run_http_audit(cfg)
            codes = {f.finding_code for f in findings}

            self.assertTrue(res.http_open)
            self.assertFalse(res.https_open)
            self.assertIn("HTTP-NO-HTTPS", codes)
            self.assertIn("HDR-CSP-MISSING", codes)
            self.assertIn("HDR-XFO-MISSING", codes)
            self.assertIn("COOKIE-NO-HTTPONLY", codes)
            self.assertIn("COOKIE-NO-SECURE", codes)
            self.assertIn("COOKIE-NO-SAMESITE", codes)
            self.assertIn("HTTP-LOGIN-CLEARTEXT-FORM", codes)
            self.assertIn("HTTP-UNAUTH-DEVICE-INFO", codes)

            # Verify no raw simulated cookie value leaked into any finding evidence
            for finding in findings:
                self.assertNotIn("sim_cookie_value_999", finding.evidence)

    def test_http_audit_recognizes_hardened_headers_and_digest(self) -> None:
        state = SimulationState.from_preset("hardened")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, _ = run_http_audit(cfg)
            codes = {f.finding_code for f in findings}

            self.assertNotIn("HDR-CSP-MISSING", codes)
            self.assertNotIn("HDR-XFO-MISSING", codes)
            self.assertNotIn("COOKIE-NO-HTTPONLY", codes)
            self.assertNotIn("COOKIE-NO-SAMESITE", codes)
            self.assertNotIn("HTTP-UNAUTH-DEVICE-INFO", codes)
            self.assertIn("HTTP-DIGEST-OK", codes)

    def test_http_audit_dry_run_sends_zero_requests(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                dry_run=True,
            )
            findings, res = run_http_audit(cfg)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].finding_code, "HTTP-DRY-RUN")
            self.assertFalse(res.http_open)

    def test_tls_and_challenge_evaluators(self) -> None:
        weak_tls = TlsInspectionResult(
            reachable=True,
            tls_version="TLSv1.0",
            cipher_name="RC4-SHA",
            cipher_bits=128,
            verified=False,
            verify_error="self-signed certificate",
        )
        tls_findings = _evaluate_tls_findings("https://127.0.0.1:8443", weak_tls)
        tls_codes = {f.finding_code for f in tls_findings}
        self.assertIn("HTTPS-WEAK-TLS-VERSION", tls_codes)
        self.assertIn("HTTPS-WEAK-CIPHER", tls_codes)
        self.assertIn("HTTPS-CERT-UNTRUSTED", tls_codes)

        chal_findings = evaluate_challenge_configuration(
            "HTTP",
            "http://127.0.0.1:8080/",
            'Digest realm="Cam", nonce="STATIC123"',
            is_encrypted_transport=False,
            second_www_authenticate='Digest realm="Cam", nonce="STATIC123"',
        )
        chal_codes = {f.finding_code for f in chal_findings}
        self.assertIn("HTTP-DIGEST-NO-QOP", chal_codes)
        self.assertIn("HTTP-DIGEST-MD5", chal_codes)
        self.assertIn("HTTP-DIGEST-STATIC-NONCE", chal_codes)


if __name__ == "__main__":
    unittest.main()
