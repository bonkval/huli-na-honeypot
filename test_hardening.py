import unittest

from honeypot import ConnectionGuard


class ConnectionGuardTests(unittest.TestCase):
    def test_concurrency_and_release(self) -> None:
        guard = ConnectionGuard(max_clients=1, per_ip_clients=1, per_ip_per_minute=10)
        self.assertIsNone(guard.admit("203.0.113.1"))
        self.assertEqual(guard.admit("203.0.113.2"), "global_concurrency_limit")
        guard.release("203.0.113.1")
        self.assertIsNone(guard.admit("203.0.113.2"))

    def test_rate_limit(self) -> None:
        guard = ConnectionGuard(max_clients=10, per_ip_clients=10, per_ip_per_minute=2)
        for _ in range(2):
            self.assertIsNone(guard.admit("203.0.113.3"))
            guard.release("203.0.113.3")
        self.assertEqual(guard.admit("203.0.113.3"), "per_ip_rate_limit")


if __name__ == "__main__":
    unittest.main()
