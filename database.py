"""SQLite history; writes are batched at session end."""
import sqlite3,json,time,threading,queue
from pathlib import Path
import state,flow_engine,alert_manager,incident_manager
import privacy
SCHEMA="""CREATE TABLE IF NOT EXISTS sessions(session_id TEXT PRIMARY KEY,started_at TEXT,mode TEXT,interface TEXT,local_ip TEXT,ended_at TEXT,packet_count INTEGER,total_bytes INTEGER);CREATE TABLE IF NOT EXISTS flows(session_id TEXT,flow_id TEXT,protocol TEXT,src_ip TEXT,src_port INTEGER,dst_ip TEXT,dst_port INTEGER,packets INTEGER,bytes INTEGER,state TEXT,start_time REAL,last_seen REAL,data TEXT,PRIMARY KEY(session_id,flow_id));CREATE TABLE IF NOT EXISTS events(session_id TEXT,event_id INTEGER PRIMARY KEY AUTOINCREMENT,event_type TEXT,severity TEXT,source_ip TEXT,destination_ip TEXT,source_port INTEGER,destination_port INTEGER,data TEXT);CREATE TABLE IF NOT EXISTS alerts(session_id TEXT,alert_id TEXT PRIMARY KEY,severity TEXT,status TEXT,event_type TEXT,data TEXT);CREATE TABLE IF NOT EXISTS incidents(session_id TEXT,incident_id TEXT PRIMARY KEY,severity TEXT,status TEXT,title TEXT,data TEXT);"""
def connect(path=None):
    con=sqlite3.connect(Path(path or state.database_path), timeout=10.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=10000")
    con.executescript(SCHEMA)
    return con

_write_queue = queue.Queue(maxsize=5000)
_writer_thread = None
_writer_stop = threading.Event()

def _writer():
    while not _writer_stop.is_set() or not _write_queue.empty():
        try: fn,args=_write_queue.get(timeout=0.1)
        except queue.Empty: continue
        try: fn(*args)
        except Exception as e: state.analysis_last_errors["database.writer"] = str(e)
        finally: _write_queue.task_done()

def start_writer():
    global _writer_thread
    if _writer_thread and _writer_thread.is_alive(): return
    _writer_stop.clear(); _writer_thread=threading.Thread(target=_writer,name="sqlite-writer",daemon=True); _writer_thread.start()

def stop_writer(timeout=5):
    global _writer_thread
    if not _writer_thread: return
    deadline=time.time()+timeout
    while not _write_queue.empty() and time.time()<deadline: time.sleep(0.05)
    _writer_stop.set(); _writer_thread.join(timeout=max(0.1,timeout)); _writer_thread=None
def start_session():
 if not state.database_enabled:return
 start_writer()
 try:
  with connect() as con:con.execute("INSERT OR REPLACE INTO sessions VALUES(?,?,?,?,?,?,?,?)",(state.session_id,state.capture_started_at,state.capture_mode,state.capture_interface_name,state.local_interface_ip,None,0,0))
 except Exception as e:state.analysis_last_errors["database.start_session"]=str(e)
def _save_session_impl(done=None):
    try:
        if not state.database_enabled: return
        with connect() as con:
            con.execute("UPDATE sessions SET ended_at=?,packet_count=?,total_bytes=? WHERE session_id=?",(time.strftime('%Y-%m-%d %H:%M:%S'),state.packet_count,state.total_bytes,state.session_id))
            for f in flow_engine.snapshot(): con.execute("INSERT OR REPLACE INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(state.session_id,f["flow_id"],f["protocol"],f["src_ip"],f["src_port"],f["dst_ip"],f["dst_port"],f["packets"],f["bytes"],f["state"],f["start_time"],f["last_seen"],json.dumps(privacy.sanitize(f),ensure_ascii=False,default=str)))
            for e in list(state.security_events): con.execute("INSERT INTO events(session_id,event_type,severity,source_ip,destination_ip,source_port,destination_port,data) VALUES(?,?,?,?,?,?,?,?)",(state.session_id,e.event_type,e.severity,e.source_ip,e.destination_ip,e.source_port,e.destination_port,json.dumps(privacy.sanitize(e.__dict__),ensure_ascii=False,default=str)))
            for a in alert_manager.snapshot(): con.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?)",(state.session_id,a["alert_id"],a["severity"],a["status"],a["event_type"],json.dumps(privacy.sanitize(a),ensure_ascii=False,default=str)))
            for i in incident_manager.snapshot(): con.execute("INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?)",(state.session_id,i["incident_id"],i["severity"],i["status"],i["title"],json.dumps(privacy.sanitize(i),ensure_ascii=False,default=str)))
    except Exception as e:
        state.analysis_last_errors["database.save_session"]=str(e)
    finally:
        if done: done.set()

def save_session():
    if not state.database_enabled: return
    start_writer()
    done=threading.Event()
    try:
        _write_queue.put_nowait((_save_session_impl,(done,)))
        done.wait(timeout=10)
    except queue.Full:
        state.analysis_errors["database_queue_full"] += 1
        _save_session_impl()

def history(limit=20):
 if not state.database_enabled:return []
 try:
  con=connect();con.row_factory=sqlite3.Row;rows=[dict(x) for x in con.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?",(int(limit),)).fetchall()];con.close();return rows
 except Exception as e:state.analysis_last_errors["database.history"]=str(e);return []


def get_session(session_id):
    if not session_id or not state.database_enabled:
        return None
    try:
        con=connect(); con.row_factory=sqlite3.Row
        row=con.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        con.close()
        return dict(row) if row else None
    except Exception as e:
        state.analysis_last_errors["database.get_session"]=str(e)
        return None


def enqueue_write(function, *args):
    try:
        _write_queue.put_nowait((function, args))
        return True
    except queue.Full:
        state.analysis_errors["database_queue_full"] += 1
        return False

def writer_snapshot():
    return {"running": bool(_writer_thread and _writer_thread.is_alive()), "queue_depth": _write_queue.qsize(), "queue_maxsize": _write_queue.maxsize}
