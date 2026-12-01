"""Safe CRUD facade for declarative defensive rules."""
import threading, copy
import rule_engine
_lock=threading.Lock()

def validate(rule):
    if not isinstance(rule, dict): return False, "RULE_NOT_OBJECT"
    if not rule.get("id"): return False, "RULE_ID_REQUIRED"
    if not isinstance(rule.get("match", {}), dict): return False, "RULE_MATCH_INVALID"
    return True, None

def list_rules(): return rule_engine.rules()

def add(rule, replace=False):
    ok, reason=validate(rule)
    if not ok: return {"ok":False,"reason":reason}
    with _lock:
        rules=list_rules()
        if any(r.get("id")==rule["id"] for r in rules) and not replace:
            return {"ok":False,"reason":"RULE_EXISTS"}
        rules=[r for r in rules if r.get("id")!=rule["id"]]+[copy.deepcopy(rule)]
        rule_engine.replace_rules(rules)
    return {"ok":True,"rule":rule}

def remove(rule_id):
    with _lock:
        rules=[r for r in list_rules() if r.get("id")!=rule_id]
        rule_engine.replace_rules(rules)
    return {"ok":True,"removed":rule_id}
