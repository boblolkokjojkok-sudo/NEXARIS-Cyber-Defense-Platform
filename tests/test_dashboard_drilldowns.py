import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.ui.telemetry_dialogs import TrafficAnalysisDialog, HostExplorerDialog


def test_traffic_and_hosts_dialogs_build_from_live_flow_data():
    app = QApplication.instance() or QApplication([])
    dashboard = {
        "bytes": 4096,
        "packets_per_second": 12.5,
        "bytes_per_second": 2048,
        "rx_bytes_per_second": 1024,
        "tx_bytes_per_second": 1024,
    }
    flows = [{
        "src_ip": "192.0.2.145", "src_port": 50000,
        "dst_ip": "1.1.1.1", "dst_port": 443,
        "protocol": "TCP", "packets": 10, "bytes": 2000,
        "duration": 2.5,
    }]
    traffic = TrafficAnalysisDialog(dashboard, flows)
    hosts = HostExplorerDialog(dashboard, flows)
    assert traffic.proto_table.rowCount() == 1
    assert traffic.flow_table.rowCount() == 1
    assert hosts.table.rowCount() == 2
    assert hosts.table.item(0, 0).text() in {"192.0.2.145", "1.1.1.1"}
    traffic.close(); hosts.close()
