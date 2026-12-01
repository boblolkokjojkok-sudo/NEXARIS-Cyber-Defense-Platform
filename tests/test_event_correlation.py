import unittest

import state
import event_correlation
from security_events import create_event, add_event


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        state.security_events.clear()
        state.security_event_counts.clear()
        event_correlation.reset()

    def tearDown(self):
        state.security_events.clear()
        state.security_event_counts.clear()
        event_correlation.reset()

    def test_correlation(self):
        add_event(create_event(
            "Possible TCP SYN scan",
            "LOW",
            "scan indicator",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2"
        ))
        add_event(create_event(
            "Unusual TCP RST activity",
            "MEDIUM",
            "rst indicator",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2"
        ))

        self.assertTrue(event_correlation.correlate())
        self.assertTrue(any(
            item.event_type == "Correlated network anomaly"
            for item in state.security_events
        ))


if __name__ == "__main__":
    unittest.main()
