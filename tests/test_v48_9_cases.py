import tempfile
from pathlib import Path

import state
import case_manager


def test_case_lifecycle_and_persistence():
    old = state.database_path
    with tempfile.TemporaryDirectory() as td:
        state.database_path = str(Path(td) / "cases.db")
        c = case_manager.create_case("Test investigation", priority="HIGH", tags=["network", "network"])
        assert c["case_id"].startswith("CASE-")
        assert c["status"] == "OPEN"
        assert c["tags"] == ["network"]
        case_manager.add_note(c["case_id"], "Observed evidence requires review")
        case_manager.add_evidence(c["case_id"], "flow", "flow-123", "Primary flow")
        c2 = case_manager.update_case(c["case_id"], status="IN_PROGRESS", assignee="analyst", priority="CRITICAL")
        assert c2["status"] == "IN_PROGRESS"
        assert c2["priority"] == "CRITICAL"
        assert c2["assignee"] == "analyst"
        assert len(c2["notes"]) == 1
        assert len(c2["evidence"]) == 1
        assert case_manager.list_cases(status="IN_PROGRESS")[0]["case_id"] == c["case_id"]
    state.database_path = old
