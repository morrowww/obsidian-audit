import unittest

from obsidian_audit import audit_python_source, scan_secrets_in_text


class TestObsidianAudit(unittest.TestCase):
    def test_ast_taint_flow_catches_code_and_sql_injection(self):
        vuln = """
import os, sqlite3, pickle
user_in = input("cmd: ")
eval(user_in)
os.system(user_in)
conn = sqlite3.connect(":memory:")
conn.execute(f"SELECT * FROM users WHERE name = '{user_in}'")
pickle.loads(b"test")
"""
        findings = audit_python_source(vuln, "vuln_sample.py")
        cwes = {f.cwe for f in findings}
        self.assertIn("CWE-94", cwes)
        self.assertIn("CWE-78", cwes)
        self.assertIn("CWE-89", cwes)
        self.assertIn("CWE-502", cwes)

    def test_secret_scanner_detects_high_entropy_key(self):
        sample = 'API_SECRET = "x9K2mP8qL4vR7nW1zB5cT0yF3hJ6dG"\n'
        findings = scan_secrets_in_text(sample, "config.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-798")


if __name__ == "__main__":
    unittest.main()
