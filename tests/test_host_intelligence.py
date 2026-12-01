import unittest

import host_intelligence


class HostIntelligenceTests(unittest.TestCase):
    def setUp(self):
        host_intelligence.reset()

    def test_host_inventory_is_observed_from_flow(self):
        host_intelligence.observe_flow({
            "src_ip": "192.0.2.10", "src_port": 50000,
            "dst_ip": "192.0.2.20", "dst_port": 443,
            "protocol": "TCP", "packets": 4, "bytes": 400,
        })
        hosts = host_intelligence.snapshot()
        self.assertEqual(len(hosts), 2)
        local = host_intelligence.get("192.0.2.10")
        self.assertEqual(local["packets"], 4)
        self.assertIn(("192.0.2.20", 1), local["peers"])


if __name__ == "__main__":
    unittest.main()
