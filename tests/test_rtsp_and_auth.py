"""Tests for RTSP security auditing and authentication assessment."""

from __future__ import annotations

import socket
import unittest

from config import AuditorConfig
from examples.simulated_cctv_server import SimulatedCctvLab, SimulationState
from modules.authentication import run_authentication_assessment
from modules.rtsp_audit import run_rtsp_audit


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestRtspAndAuth(unittest.TestCase):
    def test_rtsp_vulnerable_unauthenticated_and_session_probe(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                timeout_seconds=1.0,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, res = run_rtsp_audit(cfg, include_rate_limit=False)
            codes = {f.finding_code for f in findings}

            self.assertTrue(res.port_open)
            self.assertIn("SET_PARAMETER", res.public_methods)
            self.assertIn("RTSP-UNAUTHENTICATED-STREAM", codes)
            self.assertIn("RTSP-EXCESSIVE-METHODS", codes)
            self.assertIn("RTSP-UNAUTH-SESSION-PROBE", codes)

    def test_rtsp_basic_over_cleartext_flagged_critical(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        state.rtsp_auth_mode = "basic"
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                timeout_seconds=1.0,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, res = run_rtsp_audit(cfg, include_rate_limit=False)
            codes = {f.finding_code for f in findings}
            self.assertEqual(res.auth_scheme, "Basic")
            self.assertIn("RTSP-AUTH-BASIC-CLEARTEXT", codes)

    def test_rtsp_hardened_digest_and_rate_limit(self) -> None:
        state = SimulationState.from_preset("hardened")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                timeout_seconds=2.0,
                max_auth_checks=6,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, res = run_rtsp_audit(cfg, include_rate_limit=True)
            codes = {f.finding_code for f in findings}

            self.assertEqual(res.auth_scheme, "Digest")
            self.assertNotIn("RTSP-UNAUTHENTICATED-STREAM", codes)
            self.assertNotIn("RTSP-UNAUTH-SESSION-PROBE", codes)
            self.assertIn("RTSP-DIGEST-OK", codes)
            self.assertIn("RTSP-PLAINTEXT-TRANSPORT", codes)
            self.assertIn("RATE-RTSP-PROTECTED", codes)

    def test_standalone_authentication_assessment(self) -> None:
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
            findings, summary = run_authentication_assessment(cfg)
            codes = {f.finding_code for f in findings}
            self.assertIn("HTTP-LOGIN-CLEARTEXT-FORM", codes)
            self.assertIn("HTTP-UNAUTH-DEVICE-INFO", codes)
            self.assertIn("RTSP-UNAUTHENTICATED-STREAM", codes)
            self.assertEqual(summary["rtsp_auth_mechanism"], "None (Unauthenticated)")


if __name__ == "__main__":
    unittest.main()
