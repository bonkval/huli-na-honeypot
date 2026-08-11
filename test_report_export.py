import importlib.util
import tempfile
import unittest
from pathlib import Path

from report_export import generate_pdf_report


@unittest.skipUnless(importlib.util.find_spec("reportlab") and importlib.util.find_spec("pypdf"), "PDF test dependencies not installed")
class ReportExportTests(unittest.TestCase):
    def test_pdf_report_is_readable(self) -> None:
        from pypdf import PdfReader

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.pdf"
            analytics = {
                "hours": 24, "total": 1, "unique_ips": 1, "average_risk": 85,
                "severity": {"critical": 1}, "top_ips": [("203.0.113.1", 1)],
            }
            events = [{
                "timestamp": "2099-01-01T00:00:00+00:00", "severity": "critical",
                "risk_score": 85, "ip": "203.0.113.1", "event": "request", "method": "GET", "path": "/.env",
            }]
            generate_pdf_report(path, analytics, events)
            reader = PdfReader(path)
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
            self.assertEqual(reader.metadata.title, "Huli na! Incident Report")
            self.assertIn("Severity distribution", text)
            self.assertIn("/.env", text)


if __name__ == "__main__":
    unittest.main()
