import subprocess
import unittest
from unittest.mock import Mock, patch

import wifi_recovery


class WiFiCleanupTests(unittest.TestCase):
    off = {"mode": "off", "enabled": False}
    locked_trial = {"mode": "locked", "enabled": True, "trialDeadline": 100}

    def test_waits_until_guard_reports_off_after_a_lost_reply(self):
        report = Mock()
        timeout = subprocess.TimeoutExpired("--status", 2)
        with patch.object(wifi_recovery, "query", side_effect=[timeout, self.locked_trial, self.off]) as query:
            with patch.object(wifi_recovery.time, "sleep"):
                self.assertEqual(wifi_recovery.wait_for_guard(report, 100), self.off)
        self.assertEqual(query.call_count, 3)
        report.add.assert_called_once_with("status_gap", stage="cleanup", error="TimeoutExpired")

    def test_replacement_trial_and_continuous_protection_stop_observation(self):
        for deadline in (120, None):
            with self.subTest(deadline=deadline):
                other = dict(self.locked_trial, trialDeadline=deadline)
                with patch.object(wifi_recovery, "query", return_value=other) as query:
                    self.assertEqual(wifi_recovery.wait_for_guard(Mock(), 100), other)
                query.assert_called_once_with(timeout=2)

    def test_lost_start_reply_does_not_claim_an_active_trial(self):
        with patch.object(wifi_recovery, "query", return_value=self.locked_trial) as query:
            self.assertEqual(wifi_recovery.wait_for_guard(Mock(), None), self.locked_trial)
        query.assert_called_once_with(timeout=2)

    def test_wait_stops_if_the_service_never_replies(self):
        timeout = subprocess.TimeoutExpired("--status", 2)
        with patch.object(wifi_recovery, "query", side_effect=timeout):
            with patch.object(wifi_recovery.time, "monotonic", side_effect=[0, 9]):
                self.assertEqual(wifi_recovery.wait_for_guard(Mock(), None), {"mode": "unknown"})

    def test_cleanup_skips_network_checks_when_off_remains_unconfirmed(self):
        report = Mock()
        errors = []
        lost = {"mode": "unknown"}
        config = Mock()
        config.read_bytes.return_value = b"original"
        with patch.multiple(wifi_recovery, CONFIG=config, wait_for_guard=Mock(return_value=lost),
                            power=Mock(return_value="on"), command=Mock(), probe=Mock(), https_country=Mock()):
            result = wifi_recovery.finish_trial(report, None, "en0", None, b"original", "CA", 100, errors)
            self.assertEqual(result, (False, True, None, None))
            wifi_recovery.command.assert_not_called()
            wifi_recovery.probe.assert_not_called()
            wifi_recovery.https_country.assert_not_called()
        report.add.assert_called_once_with("cleanup", status=lost, pf_restored=True,
                                           radio="on", post_trial_checks_skipped=True)
        self.assertEqual(len(errors), 1)
