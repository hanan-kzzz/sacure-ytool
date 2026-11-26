"""Tests for rate-limit resistance and harmless SQL injection prevention checks."""

from __future__ import annotations

import socket
import unittest

from config import AuditorConfig
from examples.simulated_cctv_server import SimulatedCctvLab, SimulationState
from modules.rate_limit import run_rate_limit_assessment
from modules.sql_safety import run_sql_safety_assessment


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestRateLimitAndSqlSafety(unittest.TestCase):
    def test_rate_limit_detects_missing_throttling(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                max_auth_checks=4,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, summary = run_rate_limit_assessment(cfg)
            codes = {f.finding_code for f in findings}

            self.assertEqual(len(summary.http_attempts), 4)
            self.assertFalse(summary.http_throttled)
            self.assertIn("RATE-HTTP-MISSING", codes)

    def test_rate_limit_stops_immediately_on_429_lockout(self) -> None:
        state = SimulationState.from_preset("hardened")
        state.rate_limit_threshold = 3
        with SimulatedCctvLab(sim_state=state) as lab:
            cfg = AuditorConfig(
                target_host="127.0.0.1",
                profile="simulated",
                http_port=lab.http_port,
                https_port=_unused_port(),
                rtsp_port=lab.rtsp_port,
                max_auth_checks=8,
                request_delay_seconds=0.0,
                authorized_confirmed=True,
            )
            findings, summary = run_rate_limit_assessment(cfg)
            codes = {f.finding_code for f in findings}

            # Stopped immediately at threshold 3 instead of running all 8 checks
            self.assertEqual(len(summary.http_attempts), 3)
            self.assertTrue(summary.http_throttled)
            self.assertEqual(len(summary.rtsp_attempts), 3)
            self.assertTrue(summary.rtsp_throttled)
            self.assertIn("RATE-HTTP-PROTECTED", codes)
            self.assertIn("RATE-RTSP-PROTECTED", codes)

    def test_sql_safety_detects_simulated_db_error_disclosure(self) -> None:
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
            findings, res = run_sql_safety_assessment(cfg)
            codes = {f.finding_code for f in findings}

            self.assertGreater(res.probes_run, 0)
            self.assertIn("SQL-ERROR-DISCLOSURE", codes)
            self.assertIn("SQL-UNHANDLED-500", codes)

    def test_sql_safety_passes_on_clean_validation(self) -> None:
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
            findings, res = run_sql_safety_assessment(cfg)
            codes = {f.finding_code for f in findings}

            self.assertGreater(res.probes_run, 0)
            self.assertEqual(codes, {"SQL-INPUT-VALIDATION-OK"})


if __name__ == "__main__":
    unittest.main()
