import unittest
from unittest.mock import patch

import auditor


class AuditorParserTests(unittest.TestCase):
    @patch("auditor.run_command", return_value=(0, "FileVault is On.", ""))
    def test_filevault_on_is_pass(self, _mock):
        self.assertEqual(auditor.check_filevault()["status"], "pass")

    @patch("auditor.run_command", return_value=(0, "FileVault is Off.", ""))
    def test_filevault_off_is_warning(self, _mock):
        self.assertEqual(auditor.check_filevault()["status"], "warning")

    @patch("auditor.run_command", return_value=(0, "Firewall is enabled. (State = 1)", ""))
    def test_firewall_enabled_is_pass(self, _mock):
        self.assertEqual(auditor.check_firewall()["status"], "pass")

    @patch("auditor.run_command", return_value=(0, "assessments enabled", ""))
    def test_gatekeeper_enabled_is_pass(self, _mock):
        self.assertEqual(auditor.check_gatekeeper()["status"], "pass")

    @patch("auditor.run_command", return_value=(0, "System Integrity Protection status: enabled.", ""))
    def test_sip_enabled_is_pass(self, _mock):
        self.assertEqual(auditor.check_sip()["status"], "pass")

    @patch("auditor.run_command", return_value=(0, "Automatic check is off", ""))
    def test_update_check_off_is_warning(self, _mock):
        self.assertEqual(auditor.check_update_schedule()["status"], "warning")

    @patch("auditor.run_command", return_value=(None, "", "Command not found"))
    def test_unavailable_check_is_unknown(self, _mock):
        self.assertEqual(auditor.check_gatekeeper()["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
