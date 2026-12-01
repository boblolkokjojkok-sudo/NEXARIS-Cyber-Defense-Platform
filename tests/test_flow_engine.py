import unittest

import flow_engine
import state


class FlowEngineTests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()

    def test_bidirectional_key_is_stable(self):
        a = flow_engine.make_flow_key("10.0.0.1", 50000, "10.0.0.2", 443, "TCP")
        b = flow_engine.make_flow_key("10.0.0.2", 443, "10.0.0.1", 50000, "TCP")
        self.assertEqual(a, b)

    def test_protocol_is_part_of_key(self):
        tcp = flow_engine.make_flow_key("10.0.0.1", 53, "10.0.0.2", 53, "TCP")
        udp = flow_engine.make_flow_key("10.0.0.1", 53, "10.0.0.2", 53, "UDP")
        self.assertNotEqual(tcp, udp)

    def test_flow_id_is_deterministic(self):
        key = flow_engine.make_flow_key("192.168.1.10", 40000, "8.8.8.8", 443, "TCP")
        self.assertEqual(flow_engine.flow_id_from_key(key), flow_engine.flow_id_from_key(key))
        self.assertEqual(len(flow_engine.flow_id_from_key(key)), 16)


if __name__ == "__main__":
    unittest.main()
