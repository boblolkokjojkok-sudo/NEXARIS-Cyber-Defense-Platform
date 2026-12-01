"""Explicit server profiles and observed server telemetry."""
from collections import defaultdict,Counter
from dataclasses import dataclass,asdict
import config_manager
@dataclass
class ServerProfile:
 server_id:str; name:str; ips:list; ports:list; protocols:list; direction:str="BOTH"; fqdn:list|None=None; enabled:bool=True
 def __post_init__(self): self.ips=list(self.ips or []); self.ports=[int(x) for x in (self.ports or [])]; self.protocols=[str(x).upper() for x in (self.protocols or [])]; self.fqdn=list(self.fqdn or [])
_profiles={}; _observed=defaultdict(lambda:{"flows":0,"packets":0,"bytes":0,"clients":Counter(),"ports":Counter(),"protocols":Counter(),"destinations":Counter(),"dns":Counter(),"tls":Counter()})
def reset(): _profiles.clear(); _observed.clear(); load_profiles()
def load_profiles(path="config.json"):
 _profiles.clear()
 for item in config_manager.load_config(path).get("server_profiles",[]):
  try: p=ServerProfile(**item); _profiles[p.server_id]=p
  except (TypeError,ValueError): pass
 return list(_profiles.values())
def save_profiles(path="config.json"):
 cfg=config_manager.load_config(path); cfg["server_profiles"]=[asdict(p) for p in _profiles.values()]; return config_manager.save_config(cfg,path)
def add_profile(profile):
 if isinstance(profile,dict): profile=ServerProfile(**profile)
 _profiles[profile.server_id]=profile; return profile
def remove_profile(server_id): return _profiles.pop(server_id,None) is not None
def profiles(): return list(_profiles.values())
def get_profile(server_id): return _profiles.get(server_id)
def _matches(p,f):
 proto=str(f.get("protocol","UNKNOWN")).upper(); src,dst=f.get("src_ip"),f.get("dst_ip"); sp,dp=f.get("src_port"),f.get("dst_port")
 ips=set(p.ips); ports=set(p.ports); protos=set(p.protocols)
 dst_ok=dst in ips and (not ports or dp in ports); src_ok=src in ips and (not ports or sp in ports)
 if protos and proto not in protos: dst_ok=src_ok=False
 return dst_ok if p.direction=="INBOUND" else src_ok if p.direction=="OUTBOUND" else (dst_ok or src_ok)
def match_profiles(f):
 matched=[]
 for p in _profiles.values():
  if p.enabled and _matches(p,f):
   matched.append(p.server_id)
 return matched

def observe_flow(f):
 matched=[]
 for p in _profiles.values():
  if not p.enabled or not _matches(p,f): continue
  o=_observed[p.server_id]; o["flows"]+=1; o["packets"]+=f.get("packets",0); o["bytes"]+=f.get("bytes",0)
  ips=set(p.ips); client=f.get("src_ip") if f.get("dst_ip") in ips else f.get("dst_ip") if f.get("src_ip") in ips else None
  if client:o["clients"][client]+=1
  for x in (f.get("src_port"),f.get("dst_port")):
   if x:o["ports"][int(x)]+=1
  o["protocols"][f.get("protocol","UNKNOWN")]+=1
  if f.get("dst_ip") not in ips and f.get("dst_ip"):o["destinations"][f["dst_ip"]]+=1
  matched.append(p.server_id)
 return matched
def observe_packet_metadata(ids,dns_name=None,tls_name=None):
 for sid in ids:
  if dns_name:_observed[sid]["dns"][dns_name]+=1
  if tls_name:_observed[sid]["tls"][tls_name]+=1
def snapshot():
 out=[]
 for p in _profiles.values():
  o=_observed[p.server_id]; out.append({"profile":asdict(p),"observed":{k:(v.most_common(20) if isinstance(v,Counter) else v) for k,v in o.items()}})
 return out


def compare_profile(server_id):
    """Compare observed telemetry with the configured server profile metadata."""
    p=get_profile(server_id)
    if not p:
        return {"available": False, "reason": "SERVER_PROFILE_NOT_FOUND"}
    o=_observed.get(server_id, {})
    observed_protocols=set(o.get("protocols", {})); configured_protocols=set(p.protocols)
    observed_ports=set(int(x) for x in o.get("ports", {})); configured_ports=set(int(x) for x in p.ports)
    return {
        "available": True, "server_id": server_id,
        "configured": {"server_id": p.server_id, "name": p.name, "ips": list(p.ips), "ports": sorted(configured_ports), "protocols": sorted(configured_protocols), "direction": p.direction, "fqdn": list(p.fqdn), "enabled": p.enabled},
        "observed": {"clients": o.get("clients", Counter()).most_common(20), "ports": o.get("ports", Counter()).most_common(20), "protocols": o.get("protocols", Counter()).most_common(20), "destinations": o.get("destinations", Counter()).most_common(20)},
        "new_ports": sorted(observed_ports-configured_ports) if configured_ports else [],
        "new_protocols": sorted(observed_protocols-configured_protocols) if configured_protocols else [],
    }

def compare_all():
    return [compare_profile(p.server_id) for p in profiles()]


def drift(server_id):
    result=compare_profile(server_id)
    if not result.get("available"): return result
    result["drift"]={"new_ports":result.get("new_ports",[]),"new_protocols":result.get("new_protocols",[]),"has_drift":bool(result.get("new_ports") or result.get("new_protocols"))}
    return result

def drift_all(): return [drift(p.server_id) for p in profiles()]
