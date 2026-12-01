import unittest

try:
    import scapy  # noqa: F401
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy не установлен в тестовой среде")
class TimelineTests(unittest.TestCase):
    def test_sparkline(self):
        from timeline import sparkline
        result = sparkline([0, 1, 2, 3, 4])
        self.assertTrue(result)
        self.assertEqual(len(result), 5)


if __name__ == "__main__":
    unittest.main()
