"""Passive TLS SNI intelligence derived only from observed metadata."""
from collections import Counter, defaultdict
import time
import state
import flow_engine


def snapshot(limit=200):
    flows = flow_engine.snapshot(limit=5000)
    rows = {}
    for f in flows:
        sni = f.get("tls_sni") or f.get("sni")
        if not sni:
            continue
        row = rows.setdefault(sni, {
            "sni": sni, "flows": 0, "packets": 0, "bytes": 0,
            "destinations": Counter(), "protocols": Counter(),
            "tls_fingerprints": Counter(), "first_seen": f.get("start_time"),
            "last_seen": f.get("last_seen"), "state": "OBSERVED",
        })
        row["flows"] += 1
        row["packets"] += int(f.get("packets", 0) or 0)
        row["bytes"] += int(f.get("bytes", 0) or 0)
        if f.get("dst_ip"): row["destinations"][f["dst_ip"]] += 1
        if f.get("protocol"): row["protocols"][f["protocol"]] += 1
        if f.get("tls_fingerprint"): row["tls_fingerprints"][f["tls_fingerprint"]] += 1
        starts = [x for x in (row["first_seen"], f.get("start_time")) if x is not None]
        lasts = [x for x in (row["last_seen"], f.get("last_seen")) if x is not None]
        if starts: row["first_seen"] = min(starts)
        if lasts: row["last_seen"] = max(lasts)

    known = set(state.security_tls_sni.keys())
    out = []
    now = time.time()
    for sni, row in rows.items():
        item = dict(row)
        item["destinations"] = row["destinations"].most_common(20)
        item["protocols"] = row["protocols"].most_common(10)
        item["tls_fingerprints"] = row["tls_fingerprints"].most_common(10)
        item["observation"] = "OBSERVED" if sni in known else "FLOW_OBSERVED"
        item["age_seconds"] = max(0, now - float(item["last_seen"])) if item["last_seen"] else None
        out.append(item)
    out.sort(key=lambda x: (x["bytes"], x["flows"]), reverse=True)
    return out[:max(1, int(limit))]


def search(query=None, limit=100):
    q = str(query).lower().strip() if query else ""
    rows = snapshot(1000)
    if not q:
        return rows[:limit]
    return [x for x in rows if q in str(x.get("sni", "")).lower()][:limit]
