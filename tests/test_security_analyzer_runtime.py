from collections import defaultdict, deque

import security_analyzer


def test_purge_map_deque_handles_timestamp_tuples():
    mapping = defaultdict(deque)
    mapping["src"].extend([(90.0, "10.0.0.1"), (105.0, "10.0.0.2")])

    security_analyzer._purge_map_deque(mapping, now=120.0, max_age=20.0)

    assert list(mapping["src"]) == [(105.0, "10.0.0.2")]


def test_purge_map_deque_handles_plain_timestamps():
    mapping = defaultdict(deque)
    mapping["src"].extend([90.0, 105.0])

    security_analyzer._purge_map_deque(mapping, now=120.0, max_age=20.0)

    assert list(mapping["src"]) == [105.0]


def test_window_duration_uses_real_observation_span():
    items = deque([100.0, 102.0, 104.0])
    duration = security_analyzer._window_duration(105.0, items)
    assert duration == 5.0


def test_window_duration_has_minimum_one_second():
    items = deque([104.9])
    duration = security_analyzer._window_duration(104.9, items)
    assert duration == 1.0


def test_source_syn_targets_keep_destination_port():
    mapping = defaultdict(deque)
    mapping["src"].append((105.0, "10.0.0.2", 443))

    security_analyzer._purge_map_deque(mapping, now=106.0, max_age=30.0)

    assert mapping["src"][0] == (105.0, "10.0.0.2", 443)
