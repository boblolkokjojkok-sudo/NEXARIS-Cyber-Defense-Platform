"""Compatibility facade for server-specific behavioral rules and Rule Engine 2.0."""
import behavior_baseline, security_events, server_monitor, rule_engine

def _emit(kind, sid, desc, evidence, f, severity="LOW"):
    rule_id = next((str(item).split("=", 1)[1] for item in evidence if str(item).startswith("rule_id=")), None)
    return security_events.add_event(security_events.create_event(
        kind,
        severity,
        desc,
        source_ip=f.get("src_ip"),
        destination_ip=f.get("dst_ip"),
        source_port=f.get("src_port"),
        destination_port=f.get("dst_port"),
        evidence=[f"server_id={sid}", *evidence],
        flow_id=f.get("flow_id"),
        rule_id=rule_id,
    ))

def inspect_flow(ids, f, process=None, dns_name=None, tls_name=None):
    for sid in ids:
        if not behavior_baseline.is_warm(sid):
            behavior_baseline.observe([sid], f, process, dns_name, tls_name); continue
        profile = server_monitor.get_profile(sid); ips = set(profile.ips) if profile else set()
        client = f.get("src_ip") if f.get("dst_ip") in ips else f.get("dst_ip") if f.get("src_ip") in ips else None
        destination = f.get("dst_ip") if f.get("src_ip") in ips else f.get("src_ip") if f.get("dst_ip") in ips else f.get("dst_ip")
        checks = [("NEW_SERVER_CLIENT", "clients", client, "New client observed for server profile"), ("NEW_SERVER_PROTOCOL", "protocols", f.get("protocol"), "New protocol observed for server profile"), ("NEW_SERVER_PORT", "ports", f.get("dst_port") if f.get("src_ip") not in ips else f.get("src_port"), "New port observed for server profile"), ("NEW_SERVER_DESTINATION", "destinations", destination, "New destination observed for server profile")]
        for kind, cat, val, desc in checks:
            if val is not None and not behavior_baseline.contains(sid, cat, val): _emit(kind, sid, desc, [f"value={val}", f"protocol={f.get('protocol')}"], f)
        if process and not behavior_baseline.contains(sid, "processes", process): _emit("NEW_SERVER_PROCESS", sid, "New local process observed in server traffic", [f"process={process}"], f)
        if dns_name and not behavior_baseline.contains(sid, "dns", dns_name): _emit("NEW_SERVER_DNS_DOMAIN", sid, "New DNS domain observed in server context", [f"domain={dns_name}"], f)
        if tls_name and not behavior_baseline.contains(sid, "tls", tls_name): _emit("NEW_SERVER_TLS_PROFILE", sid, "New TLS profile observed in server context", [f"tls={tls_name}"], f)
        behavior_baseline.observe([sid], f, process, dns_name, tls_name)


def inspect_rule_engine(flow, new_flow=False):
    external = bool(flow.get("src_ip") and flow.get("dst_ip") and flow.get("src_ip") != flow.get("dst_ip"))
    data = dict(flow); data["new_flow"] = bool(new_flow); data["external"] = external
    matches = rule_engine.evaluate(data)
    for match in matches:
        _emit("RULE_INDICATOR", "GLOBAL", match["description"], [f"rule_id={match['rule_id']}", f"protocol={flow.get('protocol')}", f"flow_id={flow.get('flow_id')}"], flow, match["severity"])
    return matches
