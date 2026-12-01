"""Observed communication graph; nodes/edges are never invented."""
import flow_engine
import network_topology


def snapshot():
    nodes=set(); edges={}
    for f in flow_engine.snapshot():
        a,b=f.get("src_ip"),f.get("dst_ip")
        if not a or not b: continue
        nodes.update((a,b)); key=(a,b,f.get("protocol")); e=edges.setdefault(key,{"src":a,"dst":b,"protocol":f.get("protocol"),"packets":0,"bytes":0,"flows":0}); e["packets"]+=f.get("packets",0); e["bytes"]+=f.get("bytes",0); e["flows"]+=1
    return {"nodes":sorted(nodes),"edges":list(edges.values()),"topology":network_topology.snapshot(limit=5000)}
