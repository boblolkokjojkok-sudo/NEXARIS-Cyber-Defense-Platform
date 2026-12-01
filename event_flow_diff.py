"""Metadata-only comparison of flows/events."""
def _key(x):
    return (x.get("src_ip"),x.get("src_port"),x.get("dst_ip"),x.get("dst_port"),str(x.get("protocol","UNKNOWN")).upper())
def compare_flows(left,right):
    l={_key(x):x for x in (left or [])}; r={_key(x):x for x in (right or [])}
    common=[]
    for k in sorted(set(l)&set(r), key=str):
        a,b=l[k],r[k]; changes={}
        for f in ("packets","bytes","duration","retransmissions","duplicate_acks","state","application"):
            if a.get(f)!=b.get(f): changes[f]={"left":a.get(f),"right":b.get(f)}
        if changes: common.append({"flow":k,"changes":changes})
    return {"new_flows":[r[k] for k in sorted(set(r)-set(l),key=str)],"missing_flows":[l[k] for k in sorted(set(l)-set(r),key=str)],"changed_flows":common}
def compare_events(left,right):
    def ek(e): return (e.get("event_type"),e.get("source_ip"),e.get("destination_ip"),e.get("destination_port"))
    l={ek(x):x for x in (left or [])}; r={ek(x):x for x in (right or [])}
    return {"new_events":[r[k] for k in sorted(set(r)-set(l),key=str)],"missing_events":[l[k] for k in sorted(set(l)-set(r),key=str)]}
