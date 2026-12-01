import unittest

import process_intelligence


class ProcessIntelligenceTests(unittest.TestCase):
    def setUp(self):
        process_intelligence.reset()

    def test_only_matched_processes_are_recorded(self):
        flow = {
            "flow_id": "flow-1", "protocol": "TCP", "packets": 10,
            "bytes": 1000, "tx_packets": 5, "tx_bytes": 400,
            "rx_packets": 5, "rx_bytes": 600,
        }
        self.assertIsNone(process_intelligence.observe_flow(flow, {"status": "UNKNOWN"}))
        self.assertEqual(process_intelligence.snapshot(), [])

    def test_matched_process_is_aggregated(self):
        flow = {
            "flow_id": "flow-2", "protocol": "TCP", "packets": 10,
            "bytes": 1000, "tx_packets": 5, "tx_bytes": 400,
            "rx_packets": 5, "rx_bytes": 600,
            "application": "HTTPS",
        }
        info = {
            "status": "MATCHED", "pid": 1234, "process_name": "python.exe",
            "executable": "C:/Python/python.exe", "parent_pid": 100,
            "remote_ip": "203.0.113.10", "remote_port": 443,
        }
        self.assertEqual(process_intelligence.observe_flow(flow, info), 1234)
        process_intelligence.observe_packet(flow | {"process_status": "MATCHED", "pid": 1234}, 1000, "TX")
        item = process_intelligence.snapshot()[0]
        self.assertEqual(item["pid"], 1234)
        self.assertEqual(item["bytes"], 1000)
        self.assertEqual(item["remote_ips"], [("203.0.113.10", 1)])


if __name__ == "__main__":
    unittest.main()
