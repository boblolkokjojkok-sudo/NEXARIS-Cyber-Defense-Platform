"""Local registry for future multi-sensor deployments. It stores identity/health only."""
from collections import OrderedDict
import time, threading, uuid
_lock=threading.Lock(); _sensors=OrderedDict()
def register(sensor_id=None,name="local",version="unknown",capabilities=None):
    sid=sensor_id or "sensor-"+uuid.uuid4().hex[:12]
    with _lock: _sensors[sid]={"sensor_id":sid,"name":name,"version":version,"capabilities":list(capabilities or []),"last_seen":time.time(),"status":"ONLINE"}
    return dict(_sensors[sid])
def heartbeat(sensor_id):
    with _lock:
        if sensor_id not in _sensors: return None
        _sensors[sensor_id]["last_seen"]=time.time(); _sensors[sensor_id]["status"]="ONLINE"; return dict(_sensors[sensor_id])
def snapshot(timeout=None):
    now=time.time()
    with _lock:
        out=[]
        for s in _sensors.values():
            item=dict(s); item["status"]="STALE" if now-item["last_seen"]>timeout else item["status"]; out.append(item)
        return out
