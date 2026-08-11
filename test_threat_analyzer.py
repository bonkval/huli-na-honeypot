import unittest

from threat_analyzer import ThreatAnalyzer, invalid_allowlist_entries


class ThreatAnalyzerTests(unittest.TestCase):
    def test_single_browser_request_is_informational(self) -> None:
        event = ThreatAnalyzer().analyze(
            {"ip": "203.0.113.2", "service": "http-decoy", "event": "request", "method": "GET", "path": "/", "user_agent": "Mozilla/5.0"}
        )
        self.assertEqual(event["severity"], "informational")
        self.assertEqual(event["classification"], "Browser-like client")

    def test_trusted_source(self) -> None:
        event = ThreatAnalyzer(["127.0.0.1", "10.0.0.0/8"]).analyze(
            {"ip": "127.0.0.1", "service": "http-decoy", "event": "request", "path": "/.env"}
        )
        self.assertEqual(event["severity"], "trusted")
        self.assertEqual(event["risk_score"], 0)

    def test_attack_path_is_high_risk(self) -> None:
        event = ThreatAnalyzer().analyze(
            {"ip": "203.0.113.8", "service": "http-decoy", "event": "request", "method": "GET", "path": "/.env", "user_agent": "curl/8"}
        )
        self.assertEqual(event["severity"], "critical")
        self.assertIn("Environment-file probe", event["risk_reasons"])

    def test_cross_service_activity_increases_score(self) -> None:
        analyzer = ThreatAnalyzer()
        analyzer.analyze({"ip": "203.0.113.9", "service": "ssh-decoy", "event": "connect"})
        event = analyzer.analyze({"ip": "203.0.113.9", "service": "http-decoy", "event": "connect"})
        self.assertEqual(event["severity"], "suspicious")
        self.assertIn("Targeted both SSH and HTTP decoys", event["risk_reasons"])

    def test_scanner_signature(self) -> None:
        event = ThreatAnalyzer().analyze(
            {"ip": "203.0.113.10", "service": "http-decoy", "event": "request", "method": "GET", "path": "/", "user_agent": "Nikto/2.5"}
        )
        self.assertEqual(event["classification"], "Nikto web scanner")
        self.assertEqual(event["severity"], "high")

    def test_automation_is_suspicious(self) -> None:
        event = ThreatAnalyzer().analyze(
            {"ip": "203.0.113.11", "service": "http-decoy", "event": "request", "method": "GET", "path": "/", "user_agent": "python-requests/2.32"}
        )
        self.assertEqual(event["classification"], "Automated HTTP client")
        self.assertEqual(event["severity"], "suspicious")

    def test_allowlist_validation(self) -> None:
        self.assertEqual(invalid_allowlist_entries("127.0.0.1, bad-value\n10.0.0.0/8"), ["bad-value"])


if __name__ == "__main__":
    unittest.main()
