"""Create metadata-only evidence packs with integrity hashes.

No application payload is invented or retained. A saved PCAP is referenced or
copied only when the user explicitly enabled PCAP capture.
"""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from datetime import datetime
from hashlib import sha256
import json
import state
import flow_engine
import network_map
import soc_dashboard
import analyzer_health
import server_monitor
import behavior_baseline
import alert_manager
import incident_manager
import investigation_engine


def _raw(data):
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, default=str).encode("utf-8")


def create(path=None, incident_id=None):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(path or f"evidence_pack_{ts}.zip")
    files = {
        "manifest.json": None,
        "flows.json": flow_engine.snapshot(),
        "servers.json": server_monitor.snapshot(),
        "baseline.json": behavior_baseline.snapshot(),
        "alerts.json": alert_manager.snapshot(),
        "incidents.json": incident_manager.snapshot(),
        "network_map.json": network_map.snapshot(),
        "dashboard.json": soc_dashboard.snapshot(),
        "health.json": analyzer_health.snapshot(),
    }
    if incident_id:
        case = investigation_engine.build_incident(incident_id)
        if case:
            files["investigation.json"] = case

    manifest = {
        "session_id": state.session_id,
        "mode": state.capture_mode,
        "interface": state.capture_interface_name,
        "local_ip": state.local_interface_ip,
        "created": datetime.now().isoformat(timespec="seconds"),
        "payload_storage": False,
        "pcap_reference": state.pcap_path if state.pcap_path else None,
        "incident_id": incident_id,
        "files": {},
    }

    with ZipFile(out, "w", ZIP_DEFLATED) as z:
        for name, data in files.items():
            if name == "manifest.json":
                continue
            raw = _raw(data)
            z.writestr(name, raw)
            manifest["files"][name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        z.writestr("manifest.json", _raw(manifest))
    return str(out)
