"""Local HTTP API for the dashboard and authorized defensive sensor metadata ingestion."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import os
import uuid
import hmac
from security import api_access

import alert_manager
import audit_log
import flow_engine
import incident_manager
import investigation_engine
import privacy
import soc_dashboard
import state
import network_topology
import rule_engine
import feature_pipeline
import session_compare
import server_monitor
import rule_builder
import detection_playbooks
import event_flow_diff
import sensor_registry
import central_soc
import sni_intelligence
import event_intelligence
import packet_store
import investigation_context
import investigation_graph
import investigation_explanation
import investigation_timeline
import case_manager
import investigation_lifecycle
import attack_path
import origin_analysis
import investigation_bundle
import investigation_report
import mitre_attack
import reports.registry as report_registry
import response.playbooks as response_playbooks
import response.approvals as response_approvals
import response.blast_radius as response_blast_radius
import response.recovery as response_recovery
from core import evidence
from security import detection_pipeline

_SERVER = None
_THREAD = None
_CAPTURE_THREAD = None
_CAPTURE_INTERFACE = None
_CAPTURE_LOCK = threading.RLock()


def _platform_payload():
    from core.contracts import platform_snapshot
    return platform_snapshot()


def _investigation_graph_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None

    depth_value = first("depth")
    depth = investigation_graph.DEFAULT_DEPTH if depth_value is None else int(depth_value)
    return investigation_graph.build_graph(
        focus_id=first("focus_id"),
        depth=depth,
        packet_id=first("packet_id"),
        flow_id=first("flow_id"),
        host_id=first("host_id"),
        process_id=first("process_id"),
        event_id=first("event_id"),
        detection_id=first("detection_id"),
        alert_id=first("alert_id"),
        incident_id=first("incident_id"),
        case_id=first("case_id"),
        evidence_id=first("evidence_id"),
    )


def _investigation_explanation_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    return investigation_explanation.explain(
        event_id=first("event_id"),
        detection_id=first("detection_id"),
        alert_id=first("alert_id"),
        incident_id=first("incident_id"),
    )


def _investigation_attack_path_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    return attack_path.build_attack_path(
        focus_id=first("focus_id"),
        depth=int(first("depth") or 6),
        packet_id=first("packet_id"), flow_id=first("flow_id"),
        host_id=first("host_id"), process_id=first("process_id"),
        event_id=first("event_id"), detection_id=first("detection_id"),
        alert_id=first("alert_id"), incident_id=first("incident_id"),
        case_id=first("case_id"), evidence_id=first("evidence_id"),
    )


def _investigation_origin_analysis_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    return origin_analysis.build_origin_analysis(
        focus_id=first("focus_id"),
        depth=int(first("depth") or 6),
        packet_id=first("packet_id"), flow_id=first("flow_id"),
        host_id=first("host_id"), process_id=first("process_id"),
        event_id=first("event_id"), detection_id=first("detection_id"),
        alert_id=first("alert_id"), incident_id=first("incident_id"),
        case_id=first("case_id"), evidence_id=first("evidence_id"),
    )


def _investigation_case_bundle_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    return investigation_bundle.build_case_bundle(
        first("case_id"),
        depth=int(first("depth") or 6),
        timeline_limit=int(first("timeline_limit") or 200),
    )


def _investigation_case_report_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    return investigation_report.build_case_report(
        first("case_id"),
        depth=int(first("depth") or 6),
        timeline_limit=int(first("timeline_limit") or 200),
    )


def _response_action_post(path, payload):
    """Dispatch a controlled response-action mutation. Records only; no enforcement."""
    if path == "/api/v1/response/actions":
        return response_approvals.request_action(
            payload.get("action_type", ""),
            payload.get("target", ""),
            payload.get("requested_by", payload.get("actor", "local")),
            reason=payload.get("reason", ""),
            playbook_id=payload.get("playbook_id"),
            incident_id=payload.get("incident_id"),
            case_id=payload.get("case_id"),
            blast_radius=payload.get("blast_radius"),
        )
    parts = path.strip("/").split("/")
    if len(parts) < 6:
        raise ValueError("invalid response action endpoint")
    action_id = parts[4]
    verb = parts[5]
    actor = payload.get("actor", "local")
    if verb == "approve":
        return response_approvals.approve(action_id, actor, payload.get("note", ""))
    if verb == "reject":
        return response_approvals.reject(action_id, actor, payload.get("reason", ""))
    if verb == "execute":
        return response_approvals.mark_executed(action_id, actor, payload.get("note", ""))
    if verb == "verify":
        return response_approvals.verify(action_id, actor, payload.get("outcome", "UNKNOWN"), payload.get("note", ""))
    if verb == "cancel":
        return response_approvals.cancel(action_id, actor, payload.get("reason", ""))
    raise ValueError(f"unknown response action verb: {verb}")


def _investigation_timeline_payload(params):
    def first(name):
        value = params.get(name, [None])[0]
        return value if value not in ("", None) else None
    values = {
        "start": first("start"), "end": first("end"),
        "focus_id": first("focus_id"), "object_type": first("object_type"),
        "severity": first("severity"), "source": first("source"),
        "limit": int(first("limit") or investigation_timeline.DEFAULT_LIMIT),
        "offset": int(first("offset") or 0),
    }
    for name in investigation_timeline.OBJECT_FILTERS:
        values[name] = first(name)
    return investigation_timeline.build_timeline(**values)


def _interface_payload():
    try:
        import interfaces
        rows = []
        for index, iface in enumerate(interfaces.get_interfaces()):
            rows.append({
                "index": index,
                "name": getattr(iface, "name", None),
                "description": getattr(iface, "description", None),
                "ip": interfaces.get_interface_ip(iface),
                "ipv6": interfaces.get_interface_ipv6(iface),
                "mac": interfaces.get_interface_mac(iface),
                "type": interfaces.get_interface_type(iface),
            })
        return privacy.sanitize(rows)
    except Exception as exc:
        return {"error": type(exc).__name__}


def _capture_thread_alive():
    thread = _CAPTURE_THREAD
    return thread is not None and thread.is_alive()

def _capture_payload():
    # A stop request sets state.running=False before capture.py finishes its
    # pipeline/database shutdown. The worker is authoritative until its thread
    # exits. If no worker exists but state still says RUNNING/STARTING, mark it
    # as an orphaned terminal state instead of locking the UI in STARTING.
    thread_alive = _capture_thread_alive()
    if not thread_alive and state.running:
        state.running = False
        if state.capture_status in {"STARTING", "CAPTURING", "STOPPING"}:
            state.capture_status = "ERROR"
            state.capture_error = state.capture_error or "Capture worker завершился без финального состояния"
    return {
        "running": bool(state.running or thread_alive),
        "status": state.capture_status or "IDLE",
        "interface": state.capture_interface_name,
        "local_ip": state.local_interface_ip,
        "started_at": state.capture_started_at,
        "error": state.capture_error,
    }

def _start_capture(payload):
    global _CAPTURE_THREAD, _CAPTURE_INTERFACE
    with _CAPTURE_LOCK:
        # Never start a second capture while the previous worker is still
        # unwinding. Starting another worker here races on the shared state
        # object and was the reason a second LIVE capture could immediately
        # fall back to IDLE/STARTING.
        if state.running or _capture_thread_alive():
            return _capture_payload()
    import interfaces
    requested = str(payload.get("interface", "")).strip()
    selected = None
    for iface in interfaces.get_interfaces():
        name = str(getattr(iface, "name", ""))
        description = str(getattr(iface, "description", ""))
        if requested and requested in {name, description}:
            selected = iface
            break
    if selected is None:
        try:
            from scapy.all import conf
            selected = conf.iface
        except Exception:
            selected = None
    if selected is None:
        raise RuntimeError("No network interface is available")
    import capture
    import state as _state
    _state.api_enabled = True
    _state.api_host = "127.0.0.1"
    _state.api_port = 8765
    # The WPF host already owns this API process. Capture must not shut the
    # API down from capture.py when a desktop capture session ends/errors.
    _state.api_persistent = True
    _CAPTURE_INTERFACE = getattr(selected, "name", None) or getattr(selected, "description", None)
    def _desktop_capture_worker():
        try:
            capture.start_analyzer(selected, interactive=False)
        finally:
            # Legacy capture cleanup stops api_server. The WPF desktop host needs
            # the API to remain available after a capture error/stop so the UI can
            # report the final capture state instead of becoming disconnected.
            try:
                if _SERVER is None:
                    start(state.api_host, state.api_port)
            except Exception:
                pass

    _CAPTURE_THREAD = threading.Thread(
        target=_desktop_capture_worker,
        name="nexaris-live-capture",
        daemon=True,
    )
    _CAPTURE_THREAD.start()
    return _capture_payload()

def _prepare_capture():
    """Prepare a local desktop session with capture explicitly idle.

    This endpoint is intentionally idempotent. Every new WPF session calls it
    once before showing dashboard telemetry, so a reused ``main.py --soc``
    process can never leak a capture worker into the new UI session. API
    availability is independent from the capture lifecycle.
    """
    global _CAPTURE_THREAD, _CAPTURE_INTERFACE
    with _CAPTURE_LOCK:
        thread_alive = _capture_thread_alive()
        if state.running or thread_alive:
            state.capture_status = "STOPPING"
            state.running = False
            thread = _CAPTURE_THREAD
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=8.0)
            if thread is not None and thread.is_alive():
                return {**_capture_payload(), "ready": False, "error": "Предыдущий worker захвата ещё завершается"}
            _CAPTURE_THREAD = None
            _CAPTURE_INTERFACE = None
        state.running = False
        state.capture_status = "IDLE"
        state.capture_error = None
        state.capture_mode = "IDLE"
        state.capture_interface_name = None
        state.local_interface_ip = None
        state.local_interface_ipv6 = None
        state.capture_started_at = None
        return {**_capture_payload(), "ready": True}


def _stop_capture():
    global _CAPTURE_THREAD, _CAPTURE_INTERFACE
    with _CAPTURE_LOCK:
        state.capture_status = "STOPPING" if state.running or _capture_thread_alive() else (state.capture_status or "IDLE")
        state.running = False
        thread = _CAPTURE_THREAD
        if thread is not None and thread is not threading.current_thread():
            # capture.py can drain the analysis pipeline and SQLite writer on
            # shutdown, so 1.5s was too short and allowed an overlapping start.
            thread.join(timeout=8.0)
        if thread is not None and thread.is_alive():
            # Keep the worker reference. The next START request will be
            # rejected until the old worker really exits.
            return _capture_payload()
        _CAPTURE_THREAD = None
        _CAPTURE_INTERFACE = None
        if state.capture_status == "STOPPING":
            state.capture_status = "IDLE"
        return _capture_payload()


def _payload(path):
    if path == "/api/v1/interfaces":
        return _interface_payload()
    if path == "/api/v1/capture":
        return _capture_payload()
    if path == "/api/v1/platform":
        return _platform_payload()
    if path == "/api/v1/health":
        try:
            import analyzer_health
            data = analyzer_health.snapshot()
        except Exception:
            data = {}
        return privacy.sanitize(data)
    if path == "/api/v1/dashboard":
        return privacy.sanitize(soc_dashboard.snapshot())
    if path == "/api/v1/alerts":
        return privacy.sanitize(alert_manager.snapshot())
    if path == "/api/v1/incidents":
        return privacy.sanitize(incident_manager.snapshot())
    if path == "/api/v1/investigations":
        return privacy.sanitize(investigation_engine.list_incidents(limit=100))
    if path == "/api/v1/cases":
        return privacy.sanitize(case_manager.snapshot(limit=200))
    if path == "/api/v1/flows":
        return privacy.sanitize(flow_engine.snapshot(limit=500))
    if path == "/api/v1/hosts":
        try:
            import host_intelligence
            return privacy.sanitize(host_intelligence.snapshot())
        except Exception:
            return []
    if path == "/api/v1/processes":
        try:
            import process_intelligence
            return privacy.sanitize(process_intelligence.snapshot())
        except Exception:
            return []
    if path == "/api/v1/process-history":
        try:
            import process_intelligence
            limit = 500
            return privacy.sanitize(process_intelligence.history(limit))
        except Exception:
            return []
    if path == "/api/v1/audit":
        return privacy.sanitize(audit_log.recent(100))
    if path == "/api/v1/audit/integrity":
        return privacy.sanitize(audit_log.verify())
    if path == "/api/v1/session":
        return {"session_id": state.session_id, "mode": state.capture_mode, "interface": state.capture_interface_name}
    if path == "/api/v1/topology":
        return privacy.sanitize(network_topology.snapshot())
    if path == "/api/v1/rules":
        return privacy.sanitize(rule_engine.rules())
    if path == "/api/v1/detection":
        return privacy.sanitize(detection_pipeline.snapshot(200))
    if path == "/api/v1/rule-history":
        return privacy.sanitize(rule_engine.recent(100))
    if path == "/api/v1/features":
        return privacy.sanitize(feature_pipeline.snapshot(500))
    if path == "/api/v1/session-compare":
        return privacy.sanitize(session_compare.compare_current())
    if path == "/api/v1/server-compare":
        return privacy.sanitize(server_monitor.compare_all())
    if path == "/api/v1/server-drift":
        return privacy.sanitize(server_monitor.drift_all())
    if path == "/api/v1/rule-builder":
        return privacy.sanitize(rule_builder.list_rules())
    if path == "/api/v1/playbooks":
        return privacy.sanitize(detection_playbooks.all_playbooks())
    if path == "/api/v1/sensors":
        return privacy.sanitize(sensor_registry.snapshot())
    if path == "/api/v1/central/overview":
        return privacy.sanitize(central_soc.overview())
    if path == "/api/v1/central/events":
        return privacy.sanitize(central_soc.recent_events(200))
    if path == "/api/v1/central/flows":
        return privacy.sanitize(central_soc.recent_flows(200))
    if path == "/api/v1/central/correlations":
        return privacy.sanitize(central_soc.correlation_window())
    if path == "/api/v1/sni":
        return privacy.sanitize(sni_intelligence.snapshot(200))
    if path == "/api/v1/events/intelligence":
        return privacy.sanitize(event_intelligence.snapshot(200))
    if path == "/api/v1/events/timeline":
        return privacy.sanitize(event_intelligence.timeline(300))
    if path == "/api/v1/packet-explorer":
        return privacy.sanitize(__import__("packet_explorer").search())
    if path == "/api/v1/reports":
        return privacy.sanitize({"reports": report_registry.list_reports()})
    if path == "/api/v1/reports/posture":
        return privacy.sanitize(report_registry.build_report("SECURITY_POSTURE"))
    if path == "/api/v1/reports/executive":
        return privacy.sanitize(report_registry.build_report("EXECUTIVE"))
    if path == "/api/v1/reports/lessons":
        return privacy.sanitize(report_registry.build_report("LESSONS"))
    if path == "/api/v1/evidence/classes":
        return privacy.sanitize({
            "evidence_classes": list(evidence.EVIDENCE_CLASSES),
            "confidence_levels": list(evidence.CONFIDENCE_LEVELS),
            "note": "CONFIRMED/HIGH require independent confirmation and are never fabricated.",
        })
    if path == "/api/v1/mitre/techniques":
        return privacy.sanitize({
            "techniques": mitre_attack.catalog(),
            "coverage": mitre_attack.coverage(),
            "catalog_version": mitre_attack.CATALOG_VERSION,
            "limitations": list(mitre_attack.LIMITATIONS),
        })
    if path == "/api/v1/response/playbooks":
        return privacy.sanitize({
            "playbooks": response_playbooks.catalog(),
            "action_types": response_playbooks.action_types(),
        })
    if path == "/api/v1/response/actions":
        return privacy.sanitize({"actions": response_approvals.snapshot(200)})
    if path == "/api/v1/soc":
        return _soc_html()
    return None


def _soc_html():
    return {"html": """<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Network Analyzer SOC v43</title><style>body{font-family:system-ui;background:#0b1020;color:#e8eefc;margin:0;padding:20px}.nav{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}.nav button{background:#18233b;color:#dce7ff;border:1px solid #30415f;border-radius:8px;padding:9px 12px;cursor:pointer}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}.card{background:#141b2d;border:1px solid #273452;border-radius:12px;padding:14px;margin-bottom:12px}.n{font-size:26px;font-weight:700}.muted{color:#94a3b8}.wrap{overflow:auto}table{width:100%;border-collapse:collapse}td,th{padding:7px;border-bottom:1px solid #273452;text-align:left;white-space:nowrap}.sev{font-weight:700}.hidden{display:none}.pill{display:inline-block;padding:3px 7px;border-radius:999px;background:#1d2b48;margin:2px}</style></head><body><h1>Network Analyzer — Web SOC 2.0</h1><div class='nav'><button onclick=tab('overview')>Dashboard</button><button onclick=tab('events')>Events</button><button onclick=tab('flows')>Flows</button><button onclick=tab('sni')>TLS / SNI</button><button onclick=tab('incidents')>Incidents</button><button onclick=tab('servers')>Servers</button><button onclick=tab('health')>Health</button></div><section id='overview'><div id='cards' class='grid'></div><div class='card'><h2>Recent events</h2><div id='recent'></div></div></section><section id='events' class='hidden'><div class='card'><h2>Security event timeline</h2><div class='wrap'><table><thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Source</th><th>Destination</th><th>Evidence</th></tr></thead><tbody id='eventRows'></tbody></table></div></div></section><section id='flows' class='hidden'><div class='card'><h2>Observed flows</h2><div class='wrap'><table><thead><tr><th>Protocol</th><th>Flow</th><th>Packets</th><th>Bytes</th><th>State</th><th>Application</th></tr></thead><tbody id='flowRows'></tbody></table></div></div></section><section id='sni' class='hidden'><div class='card'><h2>Passive TLS SNI intelligence</h2><div class='wrap'><table><thead><tr><th>SNI</th><th>Flows</th><th>Packets</th><th>Bytes</th><th>Destinations</th><th>Fingerprint</th></tr></thead><tbody id='sniRows'></tbody></table></div></div></section><section id='incidents' class='hidden'><div class='card'><h2>Incidents</h2><div class='wrap'><table><thead><tr><th>Status</th><th>Risk</th><th>Title</th><th>Alerts</th><th>Events</th><th>ID</th></tr></thead><tbody id='incidentRows'></tbody></table></div></div></section><section id='servers' class='hidden'><div class='card'><h2>Server profiles</h2><div id='serverRows'></div></div></section><section id='health' class='hidden'><div class='card'><h2>Analyzer health</h2><pre id='healthData'></pre></div></section><script>async function get(p){const r=await fetch(p,{cache:'no-store'});return r.json()}function esc(x){return String(x??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}function tab(id){for(const x of ['overview','events','flows','sni','incidents','servers','health'])document.getElementById(x).classList.toggle('hidden',x!==id);refresh(id)}function rowEvidence(x){return esc((x.evidence||[]).join('; '))}async function refresh(active='overview'){try{const [d,e,f,s,i,h]=await Promise.all([get('/api/v1/dashboard'),get('/api/v1/events/timeline'),get('/api/v1/flows'),get('/api/v1/sni'),get('/api/v1/incidents'),get('/api/v1/health')]);document.getElementById('cards').innerHTML=[['Packets',d.packets],['Bytes',d.bytes],['Flows',d.flows],['Alerts',d.alerts],['Incidents',d.incidents],['Security events',d.security_events]].map(x=>`<div class='card'><div class='muted'>${esc(x[0])}</div><div class='n'>${esc(x[1])}</div></div>`).join('');document.getElementById('recent').innerHTML=e.slice(0,10).map(x=>`<div class='pill'>${esc(x.severity||'INFO')} · ${esc(x.event_type||x.kind)} · ${esc(x.source_ip||'UNKNOWN')} → ${esc(x.destination_ip||'UNKNOWN')}</div>`).join('')||'<span class=muted>No events</span>';document.getElementById('eventRows').innerHTML=e.map(x=>`<tr><td>${esc(new Date((x.timestamp||x.created_at||0)*1000).toLocaleTimeString())}</td><td class=sev>${esc(x.severity||'INFO')}</td><td>${esc(x.event_type||x.kind)}</td><td>${esc(x.source_ip)}</td><td>${esc(x.destination_ip)}</td><td>${rowEvidence(x)}</td></tr>`).join('');document.getElementById('flowRows').innerHTML=f.map(x=>`<tr><td>${esc(x.protocol)}</td><td>${esc(x.src_ip)}:${esc(x.src_port)} ↔ ${esc(x.dst_ip)}:${esc(x.dst_port)}</td><td>${esc(x.packets)}</td><td>${esc(x.bytes)}</td><td>${esc(x.state)}</td><td>${esc(x.application)}</td></tr>`).join('');document.getElementById('sniRows').innerHTML=s.map(x=>`<tr><td>${esc(x.sni)}</td><td>${esc(x.flows)}</td><td>${esc(x.packets)}</td><td>${esc(x.bytes)}</td><td>${esc((x.destinations||[]).map(y=>y[0]).join(', '))}</td><td>${esc((x.tls_fingerprints||[]).map(y=>y[0]).join(', '))}</td></tr>`).join('');document.getElementById('incidentRows').innerHTML=i.map(x=>`<tr><td>${esc(x.status)}</td><td>${esc(x.risk_label)} ${esc(x.risk_score)}/100</td><td>${esc(x.title)}</td><td>${esc((x.alert_ids||[]).length)}</td><td>${esc((x.event_types||[]).join(', '))}</td><td>${esc(x.incident_id)}</td></tr>`).join('');const servers=await get('/api/v1/server-compare');document.getElementById('serverRows').innerHTML=servers.length?servers.map(x=>`<div class='card'><b>${esc(x.configured?.name||x.server_id)}</b><div class=muted>${esc(x.server_id)} · ports: ${esc((x.configured?.ports||[]).join(', '))} · protocols: ${esc((x.configured?.protocols||[]).join(', '))}</div><div>New ports: ${esc((x.new_ports||[]).join(', ')||'none')}</div><div>New protocols: ${esc((x.new_protocols||[]).join(', ')||'none')}</div></div>`).join(''):'<span class=muted>No explicit server profiles configured</span>';document.getElementById('healthData').textContent=JSON.stringify(h,null,2)}catch(err){document.body.insertAdjacentHTML('beforeend','<p>API error</p>')}}refresh();setInterval(()=>refresh(document.querySelector('section:not(.hidden)')?.id||'overview'),3000)</script></body></html>"""}


def _host_allowed(handler):
    host = str(handler.headers.get("Host", "")).split(":", 1)[0].strip().lower()
    return host in {"127.0.0.1", "localhost", "::1"}


class _Handler(BaseHTTPRequestHandler):
    def _authorize(self, method):
        self.request_id = getattr(self, "request_id", None) or uuid.uuid4().hex
        path = self.path.split("?", 1)[0]
        status, self.principal = api_access.authorize(
            str(self.client_address[0]), self.headers.get("Authorization", ""), method, path)
        if status != 200:
            audit_log.record("api_access_denied", actor="UNKNOWN", details={
                "method": method, "status": status, "path": path,
                "request_id": self.request_id,
            })
            self.send_response(status)
            if status == 401:
                self.send_header("WWW-Authenticate", 'Bearer realm="NEXARIS"')
            self.end_headers()
            return False
        return True

    def send_response(self, code, message=None):
        # Generate server-owned IDs; never reflect untrusted header content.
        self.request_id = getattr(self, "request_id", None) or uuid.uuid4().hex
        if getattr(self, "command", None) == "POST" and not getattr(self, "_outcome_audited", False):
            self._outcome_audited = True
            principal = getattr(self, "principal", None)
            authenticated = bool(principal and principal.get("authenticated"))
            audit_log.record("api_post_outcome", actor=principal["actor"] if authenticated else "UNKNOWN",
                             details={"method": "POST", "status": code,
                                      "request_id": self.request_id,
                                      "authenticated": authenticated,
                                      "path": self.path.split("?", 1)[0]})
        super().send_response(code, message)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Request-ID", getattr(self, "request_id", uuid.uuid4().hex))
        super().end_headers()

    def do_GET(self):
        self.request_id = uuid.uuid4().hex
        if not self._authorize("GET"):
            return
        from urllib.parse import parse_qs, urlsplit
        if len(self.path) > 8192:
            self.send_response(414); self.end_headers(); return
        parts = urlsplit(self.path)
        path = parts.path
        try:
            params = parse_qs(parts.query, max_num_fields=64)
        except ValueError:
            self.send_response(400); self.end_headers(); return
        if path == "/api/v1/packets":
            try:
                data = privacy.sanitize(packet_store.list_packets(
                    limit=int(params.get("limit", [200])[0]),
                    query=params.get("query", [None])[0],
                    protocol=params.get("protocol", [None])[0],
                    ip=params.get("ip", [None])[0],
                    port=params.get("port", [None])[0],
                    direction=params.get("direction", [None])[0],
                    flow_id=params.get("flow_id", [None])[0],
                    flow_key=params.get("flow_key", [None])[0],
                ))
            except Exception as exc:
                data = {"error": str(exc)}
        elif path.startswith("/api/v1/packets/"):
            packet_id = path.rsplit("/", 1)[-1]
            data = privacy.sanitize(packet_store.get(packet_id))
            if data is None:
                self.send_response(404); self.end_headers(); return
        elif path.startswith("/api/v1/cases/"):
            case_id = path.rsplit("/", 1)[-1]
            data = privacy.sanitize(case_manager.get_case(case_id))
            if data is None:
                self.send_response(404); self.end_headers(); return
        elif path == "/api/v1/investigation/context":
            data = privacy.sanitize(investigation_context.context(
                flow_id=params.get("flow_id", [None])[0],
                flow_key=params.get("flow_key", [None])[0],
                src_ip=params.get("src_ip", [None])[0],
                src_port=params.get("src_port", [None])[0],
                dst_ip=params.get("dst_ip", [None])[0],
                dst_port=params.get("dst_port", [None])[0],
                protocol=params.get("protocol", [None])[0],
                event_id=params.get("event_id", [None])[0],
                alert_id=params.get("alert_id", [None])[0],
                incident_id=params.get("incident_id", [None])[0],
                limit=int(params.get("limit", [200])[0]),
            ))
        elif path == "/api/v1/investigation/graph":
            try:
                data = privacy.sanitize(_investigation_graph_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path == "/api/v1/investigation/explanation":
            try:
                data = privacy.sanitize(_investigation_explanation_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path == "/api/v1/investigation/case-bundle":
            try:
                data = privacy.sanitize(_investigation_case_bundle_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path == "/api/v1/investigation/case-report":
            try:
                data = privacy.sanitize(_investigation_case_report_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400); self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
        elif path == "/api/v1/investigation/timeline":
            try:
                data = privacy.sanitize(_investigation_timeline_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path == "/api/v1/investigation/attack-path":
            try:
                data = privacy.sanitize(_investigation_attack_path_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400); self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
        elif path == "/api/v1/investigation/origin-analysis":
            try:
                data = privacy.sanitize(_investigation_origin_analysis_payload(params))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400); self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
        elif path == "/api/v1/investigation/lifecycle":
            try:
                object_type = params.get("object_type", [None])[0]
                object_id = params.get("object_id", [None])[0]
                data = privacy.sanitize(
                    investigation_lifecycle.snapshot(
                        object_type=object_type,
                        object_id=object_id,
                    )
                )
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path in ("/api/v1/reports/case", "/api/v1/reports/incident", "/api/v1/reports/dfir", "/api/v1/reports/response"):
            try:
                report_type = {
                    "/api/v1/reports/case": "CASE_INVESTIGATION",
                    "/api/v1/reports/incident": "INCIDENT",
                    "/api/v1/reports/dfir": "DFIR",
                    "/api/v1/reports/response": "RESPONSE",
                }[path]
                data = privacy.sanitize(report_registry.build_report(
                    report_type,
                    case_id=params.get("case_id", [None])[0],
                    incident_id=params.get("incident_id", [None])[0],
                    depth=int(params.get("depth", [6])[0]),
                    timeline_limit=int(params.get("timeline_limit", [200])[0]),
                    audit_limit=int(params.get("audit_limit", [200])[0]),
                    limit=int(params.get("limit", [200])[0]),
                ))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path.startswith("/api/v1/response/actions/"):
            action_id = path.rsplit("/", 1)[-1]
            data = privacy.sanitize(response_approvals.get(action_id))
            if data is None:
                self.send_response(404); self.end_headers(); return
        elif path == "/api/v1/response/blast-radius":
            try:
                data = privacy.sanitize(response_blast_radius.assess(
                    params.get("target", [None])[0],
                    server_id=params.get("server_id", [None])[0],
                ))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        elif path == "/api/v1/mitre/lookup":
            rule_id = params.get("rule_id", [None])[0]
            if not rule_id:
                body = json.dumps({"error": "rule_id is required"}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
            data = privacy.sanitize(mitre_attack.lookup(rule_id))
        elif path == "/api/v1/response/recovery":
            try:
                data = privacy.sanitize(response_recovery.verify_action(
                    params.get("action_id", [None])[0],
                ))
            except (TypeError, ValueError) as exc:
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
        else:
            data = _payload(path)
        if data is None:
            self.send_response(404)
            self.end_headers()
            return
        if path == "/api/v1/soc":
            body = data["html"].encode("utf-8")
            content_type = "text/html; charset=utf-8"
        else:
            body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.request_id = uuid.uuid4().hex
        self._outcome_audited = False
        path = self.path.split("?", 1)[0]
        self.principal = None
        if not path.startswith("/api/v1/central/") and not self._authorize("POST"):
            return
        if self.principal and self.principal["authenticated"]:
            with audit_log.request_context(self.request_id, self.principal["actor"]):
                return self._do_POST()
        return self._do_POST()

    def _do_POST(self):
            path = self.path.split("?", 1)[0]
            remote = str(self.client_address[0]) not in {"127.0.0.1", "::1"}
            central_cfg = __import__("config_manager").load_config().get("central_soc", {})
            configured_token = str(os.environ.get("NWA_CENTRAL_SOC_TOKEN", central_cfg.get("token", "")))
            supplied_token = str(self.headers.get("X-Sensor-Token", ""))
            if path.startswith("/api/v1/central/"):
                if configured_token and not hmac.compare_digest(supplied_token.encode("utf-8"), configured_token.encode("utf-8")):
                    self.send_response(401); self.end_headers(); return
                if remote and not configured_token:
                    self.send_response(403); self.end_headers(); return
            case_route = path == "/api/v1/cases" or path.startswith("/api/v1/cases/")
            response_route = path == "/api/v1/response/actions" or path.startswith("/api/v1/response/actions/")
            capture_route = path in ("/api/v1/capture/start", "/api/v1/capture/stop", "/api/v1/capture/prepare")
            if path not in ("/api/v1/central/events", "/api/v1/central/flows", "/api/v1/central/heartbeat") and not case_route and not response_route and not capture_route:
                self.send_response(404); self.end_headers(); return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 1024 * 1024:
                    raise ValueError("payload too large")
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if not isinstance(payload, dict):
                    raise ValueError("payload must be a JSON object")
                principal = getattr(self, "principal", None)
                if principal and principal["authenticated"]:
                    # Client-provided identity cannot bypass maker/checker separation.
                    payload["actor"] = principal["actor"]
                    payload["requested_by"] = principal["actor"]
                    payload["author"] = principal["actor"]
                    audit_log.record("api_mutation_requested", actor=principal["actor"],
                                     details={"method": "POST", "role": principal["role"],
                                              "path": path, "request_id": self.request_id})
                if capture_route:
                    result = _start_capture(payload) if path.endswith("/start") else _prepare_capture() if path.endswith("/prepare") else _stop_capture()
                elif case_route:
                    if path == "/api/v1/cases":
                        result = case_manager.create_case(
                            payload.get("title"), incident_id=payload.get("incident_id"),
                            priority=payload.get("priority", "MEDIUM"), assignee=payload.get("assignee", ""),
                            tags=payload.get("tags", []), summary=payload.get("summary", ""),
                            metadata=payload.get("metadata", {}))
                    else:
                        parts = path.strip("/").split("/")
                        if len(parts) < 4:
                            raise ValueError("invalid case endpoint")
                        case_id = parts[3]
                        action = parts[4] if len(parts) > 4 else ""
                        if action == "note":
                            result = case_manager.add_note(case_id, payload.get("text", ""), payload.get("author", "local"))
                        elif action == "evidence":
                            result = case_manager.add_evidence(case_id, payload.get("kind", ""), payload.get("ref_id", ""), payload.get("label", ""), payload.get("metadata", {}))
                        elif action == "update":
                            result = case_manager.update_case(case_id, title=payload.get("title"), status=payload.get("status"), priority=payload.get("priority"), assignee=payload.get("assignee"), tags=payload.get("tags"), summary=payload.get("summary"))
                        else:
                            raise ValueError("unknown case action")
                        if result is None:
                            self.send_response(404); self.end_headers(); return
                elif response_route:
                    result = _response_action_post(path, payload)
                else:
                    sensor_id = payload.pop("sensor_id", None)
                    if not sensor_id:
                        raise ValueError("sensor_id is required")
                    if path.endswith("/events"):
                        result = central_soc.ingest_event(sensor_id, payload)
                    elif path.endswith("/flows"):
                        result = central_soc.ingest_flow(sensor_id, payload)
                    else:
                        result = central_soc.heartbeat(sensor_id, payload.get("name", "unknown"), payload.get("version", "unknown"), payload.get("capabilities", []))
                body = json.dumps(result, ensure_ascii=False, default=str).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                if principal and principal.get("authenticated"):
                    audit_log.record("api_mutation_completed", actor=principal["actor"],
                                     details={"method": "POST", "path": path,
                                              "status": 200, "request_id": self.request_id})
                self.end_headers(); self.wfile.write(body)
            except Exception as exc:
                principal = getattr(self, "principal", None)
                if principal and principal.get("authenticated"):
                    audit_log.record("api_mutation_failed", actor=principal["actor"],
                                     details={"method": "POST", "path": path, "status": 400,
                                              "request_id": self.request_id,
                                              "error_type": type(exc).__name__})
                body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)

    def log_message(self, *_args):
        return


def start(host="127.0.0.1", port=8765):
    global _SERVER, _THREAD
    if _SERVER is not None:
        return False
    import sensor_registry
    import central_soc
    response_approvals.configure_storage(state.database_path)
    sensor_registry.register(sensor_id="local", name="local", version="v43", capabilities=["capture","analysis","api"])
    _SERVER = ThreadingHTTPServer((host, int(port)), _Handler)
    _THREAD = threading.Thread(target=_SERVER.serve_forever, name="nwa-api", daemon=True)
    _THREAD.start()
    audit_log.record("api_started", details={"host": host, "port": int(port)})
    return True


def stop():
    global _SERVER, _THREAD
    if _SERVER is None:
        return False
    try:
        _stop_capture()
    except Exception:
        pass
    _SERVER.shutdown()
    _SERVER.server_close()
    _SERVER = None
    _THREAD = None
    audit_log.record("api_stopped")
    return True


def running():
    return _SERVER is not None
