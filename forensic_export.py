"""Deterministic, metadata-only forensic export helpers."""
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import json
import investigation_engine
import evidence_pack


def _json_bytes(data):
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, default=str).encode("utf-8")


def export_incident(incident_id, path=None):
    case = investigation_engine.build_incident(incident_id)
    if not case:
        return None
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(path or f"incident_{incident_id}_{stamp}.zip")
    payload = {
        "case.json": case,
        "readme.txt": "Defensive metadata-only incident export. Payload contents are not included.",
    }
    manifest = {"created": datetime.now().isoformat(timespec="seconds"), "incident_id": incident_id, "payload_storage": False, "files": {}}
    with ZipFile(out, "w", ZIP_DEFLATED) as z:
        for name, data in payload.items():
            raw = _json_bytes(data) if name.endswith(".json") else data.encode("utf-8")
            z.writestr(name, raw)
            manifest["files"][name] = {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)}
        raw = _json_bytes(manifest)
        z.writestr("manifest.json", raw)
    return str(out)
