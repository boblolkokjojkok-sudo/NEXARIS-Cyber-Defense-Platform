import unittest
from collections import deque
import state


class MemorySafetyTests(unittest.TestCase):
    def test_tcp_seen_segments_are_bounded(self):
        data = state.tcp_connections["memory-test"]
        self.assertIsInstance(data["seen_segments"]["initiator"], deque)
        self.assertEqual(data["seen_segments"]["initiator"].maxlen, 500)
        for i in range(1000):
            data["seen_segments"]["initiator"].append((i, 100))
        self.assertEqual(len(data["seen_segments"]["initiator"]), 500)
        self.assertEqual(data["seen_segments"]["initiator"][0], (500, 100))

    def test_security_lock_exists(self):
        self.assertTrue(hasattr(state, "security_lock"))

    def test_packet_print_is_suppressed_by_default(self):
        self.assertTrue(state.suppress_packet_print)


if __name__ == "__main__":
    unittest.main()
