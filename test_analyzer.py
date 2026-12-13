import unittest
from analyzer import analyze_url


class TestPhishGuard(unittest.TestCase):

    def test_valid_public_domain(self):
        result = analyze_url("https://example.com")
        self.assertTrue(result["valid"])
        self.assertEqual(result["domain"], "example.com")

    def test_domain_without_https(self):
        result = analyze_url("example.com")
        self.assertTrue(result["valid"])

    def test_invalid_domain(self):
        result = analyze_url("abc..com")
        self.assertFalse(result["valid"])

    def test_localhost_rejected(self):
        result = analyze_url("localhost")
        self.assertFalse(result["valid"])

    def test_empty_url(self):
        result = analyze_url("")
        self.assertFalse(result["valid"])

    def test_ip_address_detected(self):
        result = analyze_url("https://192.168.1.1")
        self.assertTrue(result["valid"])
        self.assertIn(
            "URL uses an IP address instead of a domain",
            result["reasons"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)