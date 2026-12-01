"""Per-server behavioral baseline using observed metadata only."""
from collections import defaultdict,Counter
import time,config_manager,server_monitor
_baselines=defaultdict(lambda:{"flows":0,"clients":Counter(),"ports":Counter(),"protocols":Counter(),"destinations":Counter(),"processes":Counter(),"dns":Counter(),"tls":Counter(),"first_seen":None,"last_seen":None})
def reset():_baselines.clear()
def is_warm(sid):return _baselines[sid]["flows"]>=int(config_manager.load_config().get("baseline",{}).get("warmup_flows",20))
def contains(sid,cat,value):return value in _baselines[sid][cat]
def observe(ids,f,process=None,dns_name=None,tls_name=None):
 now=time.time()
 for sid in ids:
  b=_baselines[sid]; b["flows"]+=1; b["first_seen"]=b["first_seen"] or now; b["last_seen"]=now; p=server_monitor.get_profile(sid); ips=set(p.ips) if p else set(); client=f.get("src_ip") if f.get("dst_ip") in ips else f.get("dst_ip") if f.get("src_ip") in ips else None
  if client:b["clients"][client]+=1
  for x in (f.get("src_port"),f.get("dst_port")):
   if x:b["ports"][int(x)]+=1
  b["protocols"][f.get("protocol","UNKNOWN")]+=1
  if f.get("dst_ip"):b["destinations"][f["dst_ip"]]+=1
  if process:b["processes"][process]+=1
  if dns_name:b["dns"][dns_name]+=1
  if tls_name:b["tls"][tls_name]+=1
def snapshot():
 return {sid:{"flows":b["flows"],"first_seen":b["first_seen"],"last_seen":b["last_seen"],**{k:v.most_common(50) for k,v in b.items() if isinstance(v,Counter)}} for sid,b in _baselines.items()}
