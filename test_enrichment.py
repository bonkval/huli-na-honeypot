import unittest

from enrichment import IPEnricher


class EnrichmentTests(unittest.TestCase):
    def test_local_scope_without_external_lookup(self) -> None:
        enricher = IPEnricher(enable_external_lookup=False)
        self.assertEqual(enricher.lookup("127.0.0.1")["scope"], "loopback")
        self.assertEqual(enricher.lookup("192.168.1.2")["scope"], "private")

    def test_invalid_address(self) -> None:
        self.assertEqual(IPEnricher().lookup("not-an-ip")["scope"], "invalid")


if __name__ == "__main__":
    unittest.main()
