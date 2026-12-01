import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6 import QtWidgets

from app.ui.response_workspace import ResponseWorkspace


def _app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def _snapshot():
    return {
        "playbooks": {
            "playbooks": [
                {
                    "playbook_id": "NEW_EXTERNAL_FLOW",
                    "title": "New External Flow",
                    "response_actions": [
                        {"action_type": "MONITOR", "risk_level": "LOW", "requires_approval": False},
                        {"action_type": "COLLECT_EVIDENCE", "risk_level": "LOW", "requires_approval": False},
                    ],
                    "requires_approval": False,
                    "max_risk_level": "LOW",
                },
                {
                    "playbook_id": "CORRELATED_INDICATORS",
                    "title": "Correlated Indicators",
                    "response_actions": [
                        {"action_type": "RESTRICT_SESSION", "risk_level": "HIGH", "requires_approval": True},
                    ],
                    "requires_approval": True,
                    "max_risk_level": "HIGH",
                },
            ],
            "action_types": [{"action_type": "MONITOR"}, {"action_type": "ISOLATE_HOST"}],
        },
        "actions": {
            "actions": [
                {"action_id": "a1", "action_type": "ISOLATE_HOST", "target": "10.0.0.5",
                 "risk_level": "CRITICAL", "status": "PENDING_APPROVAL", "requested_by": "alice",
                 "verification_outcome": None},
                {"action_id": "a2", "action_type": "MONITOR", "target": "10.0.0.6",
                 "risk_level": "LOW", "status": "EXECUTED", "requested_by": "bob",
                 "verification_outcome": None},
            ],
        },
    }


class ResponseWorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = _app()

    def _widget(self):
        widget = ResponseWorkspace("http://127.0.0.1:1", auto_refresh=False)
        widget.render_snapshot(_snapshot())
        return widget

    def test_renders_actions_and_playbooks(self):
        widget = self._widget()
        self.assertEqual(widget.action_table.rowCount(), 2)
        self.assertEqual(widget.playbook_table.rowCount(), 2)
        self.assertEqual(widget.action_table.item(0, 0).text(), "a1")
        self.assertEqual(widget.playbook_table.item(0, 0).text(), "NEW_EXTERNAL_FLOW")
        self.assertIn("RESTRICT_SESSION", widget.playbook_table.item(1, 2).text())

    def test_action_types_parsed_from_list(self):
        widget = self._widget()
        self.assertEqual(widget._action_types, ["ISOLATE_HOST", "MONITOR"])

    def test_transition_buttons_follow_status(self):
        widget = self._widget()
        widget.action_table.selectRow(0)  # PENDING_APPROVAL
        self.assertTrue(widget.btn_approve.isEnabled())
        self.assertTrue(widget.btn_reject.isEnabled())
        self.assertTrue(widget.btn_cancel.isEnabled())
        self.assertFalse(widget.btn_execute.isEnabled())
        self.assertFalse(widget.btn_verify.isEnabled())

        widget.action_table.selectRow(1)  # EXECUTED
        self.assertFalse(widget.btn_approve.isEnabled())
        self.assertFalse(widget.btn_reject.isEnabled())
        self.assertFalse(widget.btn_cancel.isEnabled())
        self.assertFalse(widget.btn_execute.isEnabled())
        self.assertTrue(widget.btn_verify.isEnabled())

    def test_detail_pane_shows_selected_action(self):
        widget = self._widget()
        widget.action_table.selectRow(0)
        self.assertIn("ISOLATE_HOST", widget.action_detail.toPlainText())

    def test_empty_snapshot_reports_empty(self):
        widget = ResponseWorkspace("http://127.0.0.1:1", auto_refresh=False)
        widget.render_snapshot({"playbooks": {"playbooks": [], "action_types": []}, "actions": {"actions": []}})
        self.assertEqual(widget.action_table.rowCount(), 0)
        self.assertIn("EMPTY", widget.status.text())


if __name__ == "__main__":
    unittest.main()
