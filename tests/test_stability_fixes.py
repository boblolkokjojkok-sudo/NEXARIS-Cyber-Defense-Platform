import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class StabilityFixTests(unittest.TestCase):
    def test_capture_sets_local_interface_addresses_after_runtime_reset(self):
        source = (ROOT / "capture.py").read_text(encoding="utf-8")
        self.assertIn("state.local_interface_ip = get_interface_ip(interface)", source)
        self.assertIn("state.local_interface_ipv6 = get_interface_ipv6(interface)", source)
        self.assertLess(
            source.index("state.reset_runtime()"),
            source.index("state.local_interface_ip = get_interface_ip(interface)"),
        )

    def test_tcp_state_has_bounded_segment_deques_and_window_tracking(self):
        source = (ROOT / "state.py").read_text(encoding="utf-8")
        self.assertIn('deque(maxlen=500)', source)
        self.assertIn('"last_window_size"', source)

    def test_live_tcp_snapshot_does_not_expose_nested_mutables(self):
        source = (ROOT / "statistics.py").read_text(encoding="utf-8")
        self.assertNotIn('dict(data)\n            for connection, data in state.tcp_connections.items()', source)
        self.assertIn('"rtt_samples_count": len(data.get("rtt_samples", ()))', source)

    def test_interfaces_use_debug_logging_instead_of_silent_passes(self):
        source = (ROOT / "interfaces.py").read_text(encoding="utf-8")
        self.assertIn("logger.debug(", source)
        self.assertNotIn("except Exception:\n\n        pass", source)
        self.assertNotIn("except Exception:\n\n            pass", source)

    def test_duplicate_ack_requires_unchanged_window(self):
        source = (ROOT / "tcp_analyzer.py").read_text(encoding="utf-8")
        self.assertIn('previous_window = tcp_data["last_window_size"][side]', source)
        self.assertIn('window_size == previous_window', source)
        self.assertIn('tcp_data["last_window_size"][side] = window_size', source)


if __name__ == "__main__":
    unittest.main()
