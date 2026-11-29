"""Lifetime totals for a node. The agent only counts since it last started (in memory), so a restart or an update would make the dashboard's totals fall back to zero.
The backend keeps the running totals: each heartbeat adds what the agent counted since the previous one. A restart is recognised by the uptime going back down (or a
counter falling), in which case the agent's whole current count is new."""

COUNTERS = {                       # name -> where the agent reports it
    "flows": ("stats", "flows"),
    "attacks": ("stats", "attacks"),         # decided by the model
    "detections": ("l7", "detections"),      # found by the log and flow rules
}


def _num(status, path):
    v = (status.get(path[0]) or {}).get(path[1])
    return int(v) if isinstance(v, (int, float)) and v >= 0 else None


def update(old_status, new_status):
    """Returns the new `lifetime` dict: totals plus the last readings (`last`) needed for the next heartbeat. Pure."""
    life = dict((old_status or {}).get("lifetime") or {})
    last = dict(life.get("last") or {})
    uptime = new_status.get("uptime_sec")
    restarted = isinstance(uptime, (int, float)) and isinstance(last.get("uptime"), (int, float)) and uptime < last["uptime"]
    out = {name: int(life.get(name, 0)) for name in COUNTERS}
    for name, path in COUNTERS.items():
        cur = _num(new_status, path)
        if cur is None:
            continue
        prev = last.get(name)
        out[name] += cur if (prev is None or restarted or cur < prev) else cur - prev
        last[name] = cur
    if isinstance(uptime, (int, float)):
        last["uptime"] = uptime
    out["last"] = last
    return out
