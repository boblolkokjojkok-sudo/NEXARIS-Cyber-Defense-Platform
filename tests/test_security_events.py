import unittest

import state
from security_events import create_event, add_event


class SecurityEventTests(unittest.TestCase):
    def setUp(self):
        state.security_events.clear()
        state.security_event_counts.clear()

    def tearDown(self):
        state.security_events.clear()
        state.security_event_counts.clear()

    def test_grouping(self):
        first = create_event(
            "Test event",
            "LOW",
            "test",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=443,
            evidence=["one"]
        )
        second = create_event(
            "Test event",
            "LOW",
            "test",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=443,
            evidence=["two"]
        )

        self.assertTrue(add_event(first))
        self.assertFalse(add_event(second))
        self.assertEqual(len(state.security_events), 1)
        self.assertEqual(state.security_events[0].occurrences, 2)
        self.assertIn("two", state.security_events[0].evidence)

    def test_severity_upgrade(self):
        low = create_event(
            "Test event",
            "LOW",
            "test",
            source_ip="10.0.0.1"
        )
        high = create_event(
            "Test event",
            "HIGH",
            "test",
            source_ip="10.0.0.1"
        )

        add_event(low)
        add_event(high)

        self.assertEqual(state.security_events[0].severity, "HIGH")
        self.assertEqual(state.security_event_counts.get("HIGH"), 1)
        self.assertEqual(state.security_event_counts.get("LOW", 0), 0)


if __name__ == "__main__":
    unittest.main()
