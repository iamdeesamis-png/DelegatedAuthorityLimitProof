"""Fail-closed, bounded synthetic delegation chains."""
class DelegationError(ValueError): pass
FIELDS={"actor","actions","max_value","max_depth","expires_at","revoked"}
def evaluate(chain,action,value,now):
    if not isinstance(chain,list) or not chain: raise DelegationError("empty chain")
    if not isinstance(value,(int,float)) or value<0: raise DelegationError("invalid value")
    parent=None
    for i,node in enumerate(chain):
        if not isinstance(node,dict) or set(node)!=FIELDS: raise DelegationError("invalid delegation schema")
        if not node["actor"] or not isinstance(node["actions"],list): raise DelegationError("invalid actor/actions")
        if node["revoked"]: raise DelegationError("revocation cascade")
        if now >= node["expires_at"]: raise DelegationError("delegation expired")
        if i==0:
            if len(chain)>node["max_depth"]: raise DelegationError("depth limit exceeded")
        else:
            if not set(node["actions"]).issubset(set(parent["actions"])): raise DelegationError("action expansion")
            if node["max_value"]>parent["max_value"]: raise DelegationError("value expansion")
            if node["expires_at"]>parent["expires_at"]: raise DelegationError("expiry expansion")
            if node["max_depth"]>parent["max_depth"]: raise DelegationError("depth expansion")
        parent=node
    leaf=chain[-1]
    if action not in leaf["actions"]: raise DelegationError("action not delegated")
    if value>leaf["max_value"]: raise DelegationError("value limit exceeded")
    return {"decision":"ALLOW_SYNTHETIC","depth":len(chain),"actor":leaf["actor"],"value":value,"real_authority":False}
