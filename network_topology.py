"""Observed network topology derived strictly from captured flow metadata."""
from collections import defaultdict
import flow_engine


def snapshot(limit=5000):
    flows = flow_engine.snapshot(limit=limit); nodes = {}; edges = {}
    for f in flows:
        a, b = f.get("src_ip"), f.get("dst_ip")
        if not a or not b: continue
        for ip in (a, b):
            n = nodes.setdefault(ip, {"ip": ip, "degree": 0, "packets": 0, "bytes": 0, "protocols": set()})
            n["packets"] += int(f.get("packets", 0) or 0); n["bytes"] += int(f.get("bytes", 0) or 0)
        key = (a, b, f.get("protocol", "UNKNOWN")); e = edges.setdefault(key, {"src": a, "dst": b, "protocol": f.get("protocol", "UNKNOWN"), "packets": 0, "bytes": 0, "flows": 0})
        e["packets"] += int(f.get("packets", 0) or 0); e["bytes"] += int(f.get("bytes", 0) or 0); e["flows"] += 1
        nodes[a]["degree"] += 1; nodes[b]["degree"] += 1; nodes[a]["protocols"].add(e["protocol"]); nodes[b]["protocols"].add(e["protocol"])
    out_nodes = []
    for n in nodes.values():
        n = dict(n); n["protocols"] = sorted(n["protocols"]); out_nodes.append(n)
    out_nodes.sort(key=lambda x: (x["degree"], x["bytes"]), reverse=True)
    return {"nodes": out_nodes, "edges": list(edges.values()), "observed_flows": len(flows)}
