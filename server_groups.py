"""Optional grouping of explicit server profile IDs."""
_groups={}
def reset(): _groups.clear()
def add_group(group_id,name,server_ids): _groups[group_id]={"group_id":group_id,"name":name,"server_ids":list(server_ids)};return _groups[group_id]
def remove_group(group_id): return _groups.pop(group_id,None) is not None
def snapshot(): return list(_groups.values())
