import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unittest
from main import detect

def row(qid, domain, resolved, expected, ttl=300, ms=10):
    return {"query_id": qid, "domain": domain, "resolved_ip": resolved,
            "expected_ip": expected, "ttl_seconds": str(ttl),
            "response_ms": str(ms)}

class TestDnsSpoofingDetector(unittest.TestCase):
    def test_matching_ip_is_ok(self):
        r, inc, _ = detect([row("Q1", "a.com", "1.1.1.1", "1.1.1.1")])
        self.assertEqual(r[0]["verdict"], "OK")
        self.assertEqual(inc, [])

    def test_mismatched_ip_is_spoofed(self):
        r, _, _ = detect([row("Q1", "a.com", "9.9.9.9", "1.1.1.1")])
        self.assertEqual(r[0]["verdict"], "SPOOFED")

    def test_low_ttl_is_suspicious(self):
        r, _, _ = detect([row("Q1", "a.com", "1.1.1.1", "1.1.1.1", ttl=30)])
        self.assertEqual(r[0]["verdict"], "SUSPICIOUS")

    def test_spoofed_beats_low_ttl(self):
        r, _, _ = detect([row("Q1", "a.com", "9.9.9.9", "1.1.1.1", ttl=30)])
        self.assertEqual(r[0]["verdict"], "SPOOFED")

    def test_inconsistent_domain_detected(self):
        _, inc, _ = detect([row("Q1", "a.com", "1.1.1.1", "1.1.1.1"),
                            row("Q2", "a.com", "2.2.2.2", "1.1.1.1")])
        self.assertEqual(inc, ["a.com"])

    def test_ttl_60_is_not_suspicious(self):
        r, _, _ = detect([row("Q1", "a.com", "1.1.1.1", "1.1.1.1", ttl=60)])
        self.assertEqual(r[0]["verdict"], "OK")

    def test_invalid_row_is_skipped(self):
        r, _, skipped = detect([row("Q1", "a.com", "1.1.1.1", "1.1.1.1"),
                                {"query_id": "Q2", "domain": "b.com",
                                 "resolved_ip": "1.1.1.1",
                                 "expected_ip": "1.1.1.1",
                                 "ttl_seconds": "bad", "response_ms": "10"}])
        self.assertEqual((len(r), skipped), (1, 1))

    def test_empty_input(self):
        self.assertEqual(detect([]), ([], [], 0))

if __name__ == "__main__":
    unittest.main()
