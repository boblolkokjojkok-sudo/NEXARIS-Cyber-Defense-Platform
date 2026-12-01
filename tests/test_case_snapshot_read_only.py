from pathlib import Path

import case_manager
import state


def test_case_snapshot_does_not_create_database(tmp_path):
    old_path = state.database_path
    missing = tmp_path / "missing.db"
    try:
        state.database_path = str(missing)
        assert case_manager.snapshot() == []
        assert not missing.exists()
    finally:
        state.database_path = old_path