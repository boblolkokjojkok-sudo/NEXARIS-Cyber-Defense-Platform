import unittest
from unittest.mock import patch


class TestPacketPipelineCallback(unittest.TestCase):
    def test_submit_returns_none_for_scapy_callback(self):
        with patch.dict("sys.modules", {}):
            from packet_pipeline import PacketPipeline
            from scapy.all import IP
            import state
            state.local_interface_ip = "192.0.2.10"
            state.local_interface_ipv6 = None
            pipeline = PacketPipeline(maxsize=100, workers=1)
            result = pipeline.submit(IP(src="192.0.2.10", dst="192.0.2.20"))
            self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
