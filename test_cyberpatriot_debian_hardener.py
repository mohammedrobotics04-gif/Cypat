#!/usr/bin/env python3
"""Safe parser regression tests for cyberpatriot_debian_hardener.py.

These tests only create temporary README fixtures. They do not inspect or
modify the host OS, install packages, change accounts, or touch firewall rules.
Run with: python3 test_cyberpatriot_debian_hardener.py
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("cyberpatriot_debian_hardener.py")
SPEC = importlib.util.spec_from_file_location("cp_hardener_under_test", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load hardener module at {SCRIPT}")
MODULE = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class ReadmeParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def write(self, name: str, content: str) -> Path:
        path = self.folder / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_html_values_are_derived_from_input_not_hardcoded(self) -> None:
        html = """<!doctype html><html><body>
        <h1>Competition Image - Debian 13</h1>
        <p>The default web browser should be Firefox.
        The only approved firewall for this machine is nftables.
        The display manager must remain GDM.</p>
        <h2>Critical Services</h2>
        <ul><li>nginx.service</li><li>OpenSSH Server</li><li>postgresql</li></ul>
        <h2>Authorized Administrators:</h2><ul><li>team_admin_47</li><li>netops_82</li></ul>
        <h2>Authorized Users:</h2><ol><li>student_19</li><li>student_24</li></ol>
        <h2>Required Software</h2><ul><li>Firefox ESR</li><li>nftables</li><li>GDM</li></ul>
        <h2>Prohibited Software</h2><ul><li>telnet-client</li></ul>
        <p>For official business use only by authorized users.</p>
        <table><tr><td>Password:</td><td>THIS-MUST-NEVER-REMAIN</td></tr></table>
        </body></html>"""
        path = self.write("different-image.html", html)
        profile = MODULE.ReadmeProfile.load(path)

        self.assertEqual(profile.debian_major, 13)
        self.assertEqual(profile.admins, {"team_admin_47", "netops_82"})
        self.assertEqual(profile.users, {"student_19", "student_24"})
        self.assertEqual(profile.critical_services, {"nginx", "sshd", "postgresql"})
        self.assertTrue(profile.ssh_required)
        self.assertEqual(profile.browser_name, "Firefox")
        self.assertEqual(profile.firewall_name, "nftables")
        self.assertEqual(profile.display_manager_name, "GDM")
        self.assertIn("telnet-client", profile.prohibited_software)
        self.assertTrue(profile.only_authorized_users)
        self.assertTrue(profile.parsed_nonempty)
        self.assertEqual(profile.text, "", "Raw README text should be discarded after parsing")
        self.assertNotIn("THIS-MUST-NEVER-REMAIN", repr(profile))

        source = SCRIPT.read_text(encoding="utf-8")
        for username in profile.authorized:
            self.assertNotIn(username, source, f"{username} appears hard-coded in the script")

    def test_mhtml_is_read_at_runtime(self) -> None:
        body = """<html><body>
        <h1>Debian 12</h1>
        <h2>Authorized Administrators:</h2><ul><li>mhtml_admin_73</li></ul>
        <h2>Authorized Users:</h2><ul><li>mhtml_user_91</li></ul>
        <h2>Critical Services</h2><ul><li>sshd.service</li></ul>
        </body></html>"""
        mhtml = (
            'MIME-Version: 1.0\r\n'
            'Content-Type: multipart/related; boundary="cp-test-boundary"\r\n\r\n'
            '--cp-test-boundary\r\n'
            'Content-Type: text/html; charset="utf-8"\r\n'
            'Content-Transfer-Encoding: 8bit\r\n\r\n'
            + body + '\r\n'
            '--cp-test-boundary--\r\n'
        )
        path = self.write("dynamic-readme.mhtml", mhtml)
        profile = MODULE.ReadmeProfile.load(path)
        self.assertEqual(profile.debian_major, 12)
        self.assertEqual(profile.admins, {"mhtml_admin_73"})
        self.assertEqual(profile.users, {"mhtml_user_91"})
        self.assertEqual(profile.critical_services, {"sshd"})
        self.assertTrue(profile.ssh_required)

    def test_empty_critical_services_section_fails_closed(self) -> None:
        html = """<html><body>
        <h1>Debian 12</h1>
        <h2>Critical Services</h2><p>None listed.</p>
        <h2>Authorized Administrators</h2><ul><li>only_admin_01</li></ul>
        <h2>Authorized Users</h2><ul><li>only_user_01</li></ul>
        </body></html>"""
        profile = MODULE.ReadmeProfile.load(self.write("no-critical-services.html", html))
        self.assertFalse(profile.critical_services_section_found)
        self.assertEqual(profile.critical_services, set())

    def test_password_table_cell_is_not_misread_as_username(self) -> None:
        html = """<html><body>
        <h1>Debian 12</h1>
        <h2>Authorized Administrators</h2>
        <table><tr><td>safe_admin_26</td><td>Password:</td><td>HIDDEN-CREDENTIAL-938</td></tr></table>
        <h2>Authorized Users</h2><ul><li>safe_user_64</li></ul>
        </body></html>"""
        profile = MODULE.ReadmeProfile.load(self.write("password-table.html", html))
        self.assertEqual(profile.admins, {"safe_admin_26"})
        self.assertEqual(profile.users, {"safe_user_64"})
        self.assertNotIn("HIDDEN-CREDENTIAL-938", repr(profile))


if __name__ == "__main__":
    unittest.main(verbosity=2)
