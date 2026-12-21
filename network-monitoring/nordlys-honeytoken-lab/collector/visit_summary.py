"""Derive estimated web visits and durations from the persistent activity records."""
import hashlib
import math
from datetime import datetime


def seconds(value):
    try:
        value = float(value)
        return value if math.isfinite(value) and value >= 0 else None
    except (TypeError, ValueError):
        return None


def timestamp(event):
    return datetime.fromisoformat(event["time"].replace("Z", "+00:00")).timestamp()


def assign_web_sessions(rows, timeout):
    """IP + user agent + idle gap are estimates, not authenticated identities."""
    current, windows, requests = {}, {}, {}
    for event in rows:
        if event["source"] != "web":
            continue
        key = (event["src_ip"], event.get("user_agent", ""))
        at = timestamp(event)
        previous = current.get(key)
        if previous is None or at - previous["last"] > timeout:
            digest = hashlib.sha256(repr((key, event["time"])).encode()).hexdigest()[:20]
            previous = {"id": "web-" + digest, "first": at, "last": at}
            current[key] = previous
            windows.setdefault(key, []).append(previous)
        previous["last"] = at
        event["session"] = previous["id"]
        if event.get("request_id"):
            requests[event["request_id"]] = previous["id"]
    # Web alerts can precede their HTTP completion record; old alerts have second precision.
    for event in rows:
        if event["source"] != "alert" or event.get("session") or not event.get("web_event"):
            continue
        if event.get("request_id") in requests:
            event["session"] = requests[event["request_id"]]
            continue
        key = (event["src_ip"], event.get("user_agent", ""))
        at = timestamp(event)
        candidates = [s for s in windows.get(key, []) if s["first"] - 2 <= at <= s["last"] + 2]
        if candidates:
            event["session"] = min(candidates, key=lambda s: abs(s["first"] - at))["id"]


def visible_duration(events):
    """Bound untrusted cumulative counters by server time; union overlapping tabs."""
    pages, intervals = {}, []
    for event in events:
        if event.get("kind") != "page":
            continue
        at, counter = timestamp(event), seconds(event.get("visible_ms"))
        if counter is None:
            continue
        page = event["page_id"]
        previous = pages.get(page)
        if previous and previous[2] and counter >= previous[1]:
            delta = min((counter - previous[1]) / 1000, max(0, at - previous[0]))
            if delta:
                intervals.append((at - delta, at))
        # A reset cannot manufacture additional time; subsequent counters need a fresh baseline.
        pages[page] = (at, counter, event.get("visible", False))
    if not pages:
        return None
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return round(sum(end - start for start, end in merged), 3)


def summarize(session):
    events = session["events"]
    observed = round(max(0, timestamp(events[-1]) - timestamp(events[0])), 3)
    requests = [e for e in events if e["source"] == "web" and e["kind"] == "request"]
    request_span = round(timestamp(requests[-1]) - timestamp(requests[0]), 3) if requests else 0.0
    disconnected = [e for e in events if e["kind"] == "disconnect"]
    connected = any(e["kind"] == "connect" for e in events)
    connection_duration = None
    if disconnected:
        connection_duration = seconds(disconnected[-1].get("duration_seconds"))
        if connection_duration is None and connected:
            connection_duration = max(0, timestamp(disconnected[-1]) - timestamp(events[0]))
    session.update(
        last_activity=events[-1]["time"], observed_span_seconds=observed,
        request_duration_seconds=request_span if session["source"] == "web" else None,
        visible_page_seconds=visible_duration(events) if session["source"] == "web" else None,
        connection_duration_seconds=round(connection_duration, 3) if connection_duration is not None else None,
        request_count=len(requests),
        honeytokens=sorted({e["alert"] for e in events if e.get("alert")}),
        connection_closed=bool(disconnected),
    )
    return session
