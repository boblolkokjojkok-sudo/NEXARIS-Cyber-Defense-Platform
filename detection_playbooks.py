"""Defensive investigation playbooks. Recommendations only; no active network actions."""
PLAYBOOKS={
 "NEW_EXTERNAL_FLOW":["Review source/destination metadata","Check related flow history","Check process correlation if locally observable","Compare against server profile or baseline"],
 "TCP_RELIABILITY":["Review retransmission and duplicate-ACK timeline","Compare RTT and flow duration with baseline","Inspect corresponding PCAP if available","Do not infer attack from reliability indicators alone"],
 "TLS_PROFILE_CHANGE":["Review observed SNI/ALPN/version/cipher metadata","Compare TLS metadata fingerprint with prior sessions","Check associated destination and process metadata","Keep encrypted payload undisclosed"],
 "SERVER_DRIFT":["Compare observed ports/protocols with server profile","Review new clients/destinations","Check behavioral baseline","Record analyst conclusion in incident notes"],
 "CORRELATED_INDICATORS":["Open correlated incident timeline","Review contributing events and flows","Check process/DNS/TLS context","Attach relevant evidence references"]
}
def recommend(kind): return {"playbook":kind,"steps":list(PLAYBOOKS.get(kind,["Review observed metadata","Correlate with existing events","Document findings"]))}
def all_playbooks(): return {k:list(v) for k,v in PLAYBOOKS.items()}
