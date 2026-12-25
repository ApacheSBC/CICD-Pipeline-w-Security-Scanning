import unittest

from scripts.verify_rejection import verify


class VerifierTests(unittest.TestCase):
    def test_rejects_success_exit_even_with_finding(self):
        report = {"dependencies": [{"name": "urllib3", "vulns": [{"id": "fixture"}]}]}
        with self.assertRaisesRegex(ValueError, "expected policy rejection"):
            verify("pip-audit", 0, report)

    def test_rejects_failure_with_no_finding(self):
        with self.assertRaisesRegex(ValueError, "no expected structured findings"):
            verify("bandit", 1, {"results": []})

    def test_rejects_scanner_error_code(self):
        with self.assertRaisesRegex(ValueError, "expected policy rejection"):
            verify("trivy", 2, {"Results": []})

    def test_accepts_expected_structured_detection(self):
        report = {"Results": [{"Vulnerabilities": [{
            "PkgName": "urllib3", "Severity": "HIGH", "VulnerabilityID": "fixture"
        }]}]}
        self.assertEqual(verify("trivy", 1, report), 1)


if __name__ == "__main__":
    unittest.main()


class SecretReportTests(unittest.TestCase):
    def test_secret_values_not_in_published_report(self):
        from scripts.redact_trivy import redact
        import json
        report = {"Results": [{"Target": "fixture.py", "Secrets": [{
            "RuleID": "fixture-rule", "Severity": "HIGH", "Match": "fixture-sensitive-value",
            "Code": {"Lines": [{"Content": "fixture-sensitive-value"}]}
        }]}]}
        result = redact(report)
        self.assertNotIn("fixture-sensitive-value", json.dumps(result))
        self.assertEqual(result["Results"][0]["Secrets"][0]["RuleID"], "fixture-rule")
