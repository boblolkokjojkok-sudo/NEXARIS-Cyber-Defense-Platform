import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import packet_store


def test_packet_store_starts_bounded_and_empty():
    packet_store.reset()
    snap = packet_store.snapshot()
    assert snap["buffer_size"] == 0
    assert snap["buffer_capacity"] == 2500
    assert snap["captured"] == 0
