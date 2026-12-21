#!/usr/bin/env python3
"""Terminal viewer for the Nordlys activity log.

  docker compose exec collector python logview.py                 # everything so far
  docker compose exec collector python logview.py -f              # live, like tail -f
  docker compose exec collector python logview.py -s ssh          # only SSH (ssh|web|db|alert)
  docker compose exec collector python logview.py --ip 172.30.0.66 --grep aws
  docker compose exec collector python logview.py --sessions      # SSH/DB sessions as transcripts
"""
import argparse
import json
import os
import sys
import time

import activity

COLORS = {"ssh": "\033[34m", "web": "\033[35m", "db": "\033[32m", "tarpit": "\033[33m", "alert": "\033[41;97m", "monitor": "\033[90m"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


def fmt(e, color=True):
    c = COLORS.get(e["source"], "") if color else ""
    r, d, b = (RESET, DIM, BOLD) if color else ("", "", "")
    sess = (e.get("session") or "")[:12]
    return (f"{d}{e['time'][11:23]}{r} {c}{e['source'].upper():5}{r} {e['src_ip']:<15} "
            f"{d}{sess:<12}{r} {b}{e['kind']:<16}{r} {e['detail']}")


def matches(e, a):
    event = activity.normalize_event(e)
    return event is not None and activity.event_matches(event, a.filters)


def main():
    p = argparse.ArgumentParser(description="Show the lab's activity log")
    p.add_argument("-f", "--follow", action="store_true", help="keep printing new events")
    p.add_argument("-s", "--source", choices=["ssh", "web", "db", "tarpit", "alert", "monitor"])
    p.add_argument("--ip")
    p.add_argument("--session")
    p.add_argument("--grep", help="case-insensitive text search")
    p.add_argument("--detail", help="filter command / request / query text")
    p.add_argument("--detail-mode", choices=("contains", "exact", "exclude"), default="contains")
    p.add_argument("--method", help="HTTP method, e.g. GET")
    p.add_argument("--status", help="HTTP status, e.g. 401")
    p.add_argument("--event-type", dest="kind", help="event type, e.g. command or query")
    p.add_argument("--start", help="inclusive ISO date/time in UTC")
    p.add_argument("--end", help="inclusive ISO date/time in UTC")
    p.add_argument("--show-monitor", action="store_true", help="include monitoring (dashboard) requests")
    p.add_argument("--sessions", action="store_true", help="print SSH/DB sessions as transcripts")
    p.add_argument("--no-color", action="store_true")
    a = p.parse_args()
    try:
        a.filters = activity.make_filters(source=a.source, ip=a.ip, session=a.session, q=a.grep,
                                         detail=a.detail, detail_mode=a.detail_mode, method=a.method,
                                         status=a.status, kind=a.kind, start=a.start, end=a.end,
                                         hide_monitor=not a.show_monitor)
    except ValueError as exc:
        p.error(str(exc))
    color = not a.no_color and sys.stdout.isatty()

    if a.sessions:
        for s in reversed(activity.group_sessions()):
            if not any(activity.event_matches(event, a.filters) for event in s["events"]):
                continue
            print(f"\n=== {s['source'].upper()} session {s['id']} from {s['src_ip']} at {s['start'][:19]} "
                  f"({s['n_cmd']} commands, {s['alerts']} alerts)")
            print(f"  last activity: {s['last_activity']}; request span: {s['request_duration_seconds']} s; "
                  f"visible page: {s['visible_page_seconds']} s; connection: {s['connection_duration_seconds']} s")
            for e in s["events"]:
                if e["kind"] in ("command", "query"):
                    print(f"  {s['prompt']} {e['detail']}")
                elif e["source"] == "alert":
                    print(f"     >> ALERT {e['kind']}")
                else:
                    print(f"     # {e['time'][11:19]} {e['kind']}: {e['detail']}")
        return

    for e in activity.load(**a.filters):
        print(fmt(e, color))
    if not a.follow:
        return
    path = activity.ACTIVITY_LOG
    while not os.path.exists(path):
        time.sleep(1)
    with open(path) as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if matches(e, a):
                print(fmt(activity.normalize_event(e), color), flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
