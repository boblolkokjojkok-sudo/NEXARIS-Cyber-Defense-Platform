import pytest
from response import approvals


def test_reload_and_maker_checker(tmp_path):
    path = tmp_path / "ledger.db"
    try:
        approvals.configure_storage(path)
        action = approvals.request_action("ISOLATE_HOST", "192.0.2.1", "alice")
        approvals.configure_storage(None)
        approvals.reset()
        approvals.configure_storage(path)
        with pytest.raises(ValueError, match="maker-checker"):
            approvals.approve(action["action_id"], "alice")
        approvals.approve(action["action_id"], "bob")
        approvals.configure_storage(path)
        restored = approvals.get(action["action_id"])
        assert restored["status"] == approvals.APPROVED
        assert restored["approvals"][0]["approver"] == "bob"
        approvals.reset()
        assert approvals.snapshot() == []
    finally:
        approvals.configure_storage(None)
        approvals.reset()


def test_write_failure_rolls_back_memory(tmp_path):
    path = tmp_path / "ledger.db"
    try:
        approvals.configure_storage(path)
        action = approvals.request_action("ISOLATE_HOST", "192.0.2.1", "alice")
        # Make the configured file unavailable without touching user databases.
        path.rename(tmp_path / "saved.db")
        with pytest.raises(Exception):
            approvals.approve(action["action_id"], "bob")
        assert approvals.get(action["action_id"])["status"] == approvals.PENDING
    finally:
        approvals.configure_storage(None)
        approvals.reset()
