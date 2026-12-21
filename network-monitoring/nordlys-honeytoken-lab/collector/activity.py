"""Full activity log for the Nordlys lab.

Records EVERYTHING the attacker does, not only honeytoken hits:
  ssh  - every connection, login attempt (with password), command, unknown command,
         download/upload, port-forward attempt and disconnect, from Cowrie's JSON log
  web  - every HTTP request to the website, from nginx's JSON access log
  db   - every connection, SQL statement, SQL error and disconnect, from Postgres's JSON log
  alert- every honeytoken alert, so alerts show up inline in the timeline

One event = one line in /data/activity.jsonl:
  {"time", "source", "src_ip", "session", "user", "kind", "detail", "alert", ...extra}

Views: /activity (filterable timeline), /sessions (SSH and DB sessions as transcripts),
/activity.csv and /activity.jsonl (exports). CLI: logview.py.
"""
import csv
import io
import json
import os
import re
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode

from flask import Blueprint, Response, g, jsonify, render_template_string, request, send_from_directory, url_for

import logtail
from private_logs import append_json
from visit_summary import assign_web_sessions, seconds, summarize

ACTIVITY_LOG = os.environ.get("ACTIVITY_LOG", "/data/activity.jsonl")
WEB_LOG = os.environ.get("WEB_LOG", "/weblog/access.json")
PG_LOG = os.environ.get("PG_LOG", "/pgdata/log/postgresql.json")
SECRETS_LOG = os.environ.get("SECRETS_LOG", "")
# Our own monitoring connections to Postgres are not attacker activity.
PG_IGNORE_USERS = set(os.environ.get("PG_IGNORE_USERS", "postgres").split(","))
SSH_PROMPT = os.environ.get("SSH_PROMPT", "deploy@nordlys-jump01:~$")
WEB_SESSION_TIMEOUT = int(os.environ.get("WEB_SESSION_TIMEOUT", "1800"))
if WEB_SESSION_TIMEOUT <= 0:
    raise ValueError("WEB_SESSION_TIMEOUT must be positive")
TRUSTED_WEB_PROXIES = set(os.environ.get("TRUSTED_WEB_PROXIES", "172.30.0.10").split(","))

bp = Blueprint("activity", __name__)


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def norm_time(t):
    """Any of Cowrie/nginx/Postgres timestamp styles -> 2026-11-30T10:12:45.123Z (UTC)."""
    if t in (None, ""):
        return now_iso()
    try:
        if isinstance(t, (int, float)) or str(t).replace(".", "", 1).isdigit():   # epoch, e.g. nginx $msec
            dt = datetime.fromtimestamp(float(t), timezone.utc)
        else:
            dt = datetime.fromisoformat(str(t).replace(" UTC", "+00:00").replace("Z", "+00:00"))
            dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except ValueError:
        return now_iso()


def record(source, kind, src_ip, detail="", session=None, user=None, alert=None, time_=None, **extra):
    """Append one activity event."""
    ev = {
        "time": norm_time(time_),
        "source": source,
        "src_ip": src_ip or "?",
        "session": session or "",
        "user": user or "",
        "kind": kind,
        "detail": detail,
        "alert": alert or "",
        **{k: v for k, v in extra.items() if v not in (None, "")},
    }
    append_json(ACTIVITY_LOG, ev)
    return ev


def follow(path, handler, poll=0.5):
    state_dir = os.path.join(os.path.dirname(ACTIVITY_LOG) or ".", "log-offsets")
    existing_activity = os.path.exists(ACTIVITY_LOG) and os.path.getsize(ACTIVITY_LOG) > 0
    logtail.follow(path, handler, state_dir, poll=poll, skip_existing=existing_activity)


def http_client_ip():
    # Forwarded identity is accepted only from the actual nginx container.
    if request.remote_addr in TRUSTED_WEB_PROXIES:
        return request.headers.get("X-Real-IP", request.remote_addr)
    return request.remote_addr


def install_http_logging(app, public_endpoints=None, service="collector"):
    """Capture direct HTTP and failed monitoring auth without recording credentials."""
    @app.before_request
    def activity_request_start():
        g.activity_started = time.perf_counter()
        g.activity_request_id = uuid.uuid4().hex

    @app.after_request
    def activity_request_end(response):
        public = public_endpoints is None or request.endpoint in public_endpoints
        # JS polls use ?format=json; logging each one floods the activity timeline.
        if request.args.get("format") == "json":
            g.activity_recorded = True
        if not getattr(g, "activity_recorded", False):
            uri = request.path
            if public and request.query_string:
                # Never store submitted authentication secrets in a URL query.
                query = [(key, "[redacted]" if any(word in key.lower() for word in ("pass", "secret", "token", "key", "authorization")) else value)
                         for key, value in parse_qsl(request.query_string.decode(errors="replace"), keep_blank_values=True)]
                uri += "?" + urlencode(query)
            record(
                "web" if public else "monitor", "request", http_client_ip(),
                detail=f"{request.method} {request.host}{uri} -> {response.status_code}",
                method=request.method, path=uri, status=response.status_code,
                hostname=(request.host or "").split(":", 1)[0],
                user_agent=request.headers.get("User-Agent", "")[:2048],
                request_id=g.activity_request_id, service=service,
                request_duration_ms=round(max(0, time.perf_counter() - g.activity_started) * 1000, 3),
            )
        # nginx retains its raw access log but does not import this request twice.
        response.headers["X-Request-Logged"] = "1"
        if public and service == "collector" and response.mimetype == "text/html" and not response.is_streamed:
            response.set_data(response.get_data() + b'<script defer src="/assets/visit.js"></script>')
        return response


@bp.route("/assets/visit.js")
def visit_script():
    return send_from_directory("static", "visit.js")


@bp.route("/_analytics/visit", methods=["POST"])
def visit_event():
    request.max_content_length = 4096
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"error": "invalid timing report"}, 400
    page_id, event, path = (payload.get(key) for key in ("page_id", "event", "path"))
    counter = payload.get("visible_ms")
    if (not isinstance(page_id, str) or not re.fullmatch(r"[a-f0-9]{32}", page_id)
            or not isinstance(event, str) or event not in ("open", "heartbeat", "hidden", "visible", "close")
            or not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or len(path) > 2048
            or isinstance(counter, bool) or not isinstance(counter, (int, float))
            or seconds(counter) is None or counter > 86400000
            or not isinstance(payload.get("visible"), bool)):
        return {"error": "invalid timing report"}, 400
    record("web", "page", http_client_ip(), detail=f"{event} {path.split('?')[0]}",
           page_id=page_id, page_event=event, page_path=path.split("?")[0],
           hostname=(request.host or "").split(":", 1)[0],
           visible_ms=counter, visible=payload["visible"],
           user_agent=request.headers.get("User-Agent", "")[:2048], service="browser")
    g.activity_recorded = True
    return Response(status=204)


# ---------- SSH (Cowrie) ----------
def cowrie_to_activity(ev, alert=None):
    """Translate one Cowrie event into an activity event (None = not interesting)."""
    eid = ev.get("eventid", "")
    base = dict(src_ip=ev.get("src_ip"), session=ev.get("session"), time_=ev.get("timestamp"), alert=alert)
    if eid == "cowrie.session.connect":
        return record("ssh", "connect", detail=f"new connection from port {ev.get('src_port')} to port {ev.get('dst_port')}", **base)
    if eid == "cowrie.client.version":
        return record("ssh", "client", detail=f"client software: {ev.get('version')}", **base)
    if eid == "cowrie.login.failed":
        return record("ssh", "login failed", user=ev.get("username"), detail=f"tried {ev.get('username')} / {ev.get('password')}", **base)
    if eid == "cowrie.login.success":
        return record("ssh", "login ok", user=ev.get("username"), detail=f"logged in as {ev.get('username')} / {ev.get('password')}", **base)
    if eid == "cowrie.command.input":
        return record("ssh", "command", detail=ev.get("input", ""), **base)
    if eid == "cowrie.command.failed":
        return record("ssh", "unknown command", detail=ev.get("input", ""), **base)
    if eid in ("cowrie.session.file_download", "cowrie.session.file_download.failed"):
        ok = "" if eid.endswith("failed") else " (saved)"
        return record("ssh", "download", detail=f"{ev.get('url', '')}{ok}", sha256=ev.get("shasum"), **base)
    if eid == "cowrie.session.file_upload":
        return record("ssh", "upload", detail=ev.get("filename", ""), sha256=ev.get("shasum"), **base)
    if eid == "cowrie.direct-tcpip.request":
        return record("ssh", "port forward", detail=f"tried to tunnel to {ev.get('dst_ip')}:{ev.get('dst_port')}", **base)
    if eid == "cowrie.session.closed":
        ms = ev.get("duration_ms")
        secs = round(ms / 1000, 1) if isinstance(ms, (int, float)) else ev.get("duration")
        return record("ssh", "disconnect", detail=f"session lasted {secs} s", duration_seconds=seconds(secs), **base)
    if eid == "cowrie.log.closed" and ev.get("ttylog"):
        return record("ssh", "recording", detail=f"keystroke recording saved: {ev.get('ttylog')}", ttylog=ev.get("ttylog"), **base)
    return None


# ---------- Web (nginx JSON access log) ----------
def nginx_to_activity(ev):
    if ev.get("collector_logged") == "1":
        return None
    uri = ev.get("uri", "")
    elapsed = seconds(ev.get("request_time"))
    host = (ev.get("host") or "").split(":", 1)[0]
    return record(
        "web", "request", ev.get("remote_addr"),
        detail=f"{ev.get('method', '')} {ev.get('host', '')}{uri} -> {ev.get('status', '')}",
        time_=ev.get("msec"),
        user_agent=ev.get("user_agent"),
        bytes=ev.get("bytes"),
        method=ev.get("method"), path=uri, status=ev.get("status"),
        hostname=host,
        request_id=ev.get("request_id"), service="nginx",
        request_duration_ms=round(elapsed * 1000, 3) if elapsed is not None else None,
    )


# ---------- Database (Postgres jsonlog) ----------
def postgres_to_activity(ev, service="db"):
    user = ev.get("user")
    if not user or (service == "db" and user in PG_IGNORE_USERS):
        return None
    session = ev.get("session_id")
    if session and service != "db":
        session = service + ":" + session
    msg, base = ev.get("message", ""), dict(
        src_ip=ev.get("remote_host"), session=session, user=user, service=service,
        time_=ev.get("timestamp"))
    if msg.startswith("connection authorized"):
        client = ev.get("application_name") or (msg.split("application_name=")[1].split()[0] if "application_name=" in msg else "unknown client")
        return record("db", "connect", detail=f"{user} connected to database {ev.get('dbname')} using {client}", **base)
    if msg.startswith("statement: "):
        sql = msg[len("statement: "):].strip()
        if "pg_catalog" in sql and sql.upper().startswith("SELECT"):
            return record("db", "query", detail="(psql meta-command such as \\dt or \\d: catalog lookup)", sql=sql, **base)
        return record("db", "query", detail=sql, **base)
    if ev.get("error_severity") in ("ERROR", "FATAL"):
        return record("db", "error", detail=f"{msg}" + (f"  <- {ev['statement']}" if ev.get("statement") else ""), **base)
    if msg.startswith("disconnection"):
        duration = re.search(r"session time: (\d+):(\d+):(\d+(?:\.\d+)?)", msg)
        secs = (int(duration[1]) * 3600 + int(duration[2]) * 60 + float(duration[3])) if duration else None
        return record("db", "disconnect", detail=msg.split(" user=")[0].replace("disconnection: ", ""), duration_seconds=secs, **base)
    return None


def start():
    threading.Thread(target=follow, args=(WEB_LOG, nginx_to_activity), daemon=True).start()
    threading.Thread(target=follow, args=(PG_LOG, postgres_to_activity), daemon=True).start()
    if SECRETS_LOG:
        threading.Thread(target=follow, args=(SECRETS_LOG, lambda event: postgres_to_activity(event, service="secrets")), daemon=True).start()


# ---------- reading + filtering ----------
HTTP_METHOD = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$")
HTTP_DETAIL = re.compile(r"^([A-Za-z-]+)\s+.+?\s+(?:->|→)\s+([1-5][0-9]{2})(?:\s|$)")
FILTER_PARAMETERS = {"source", "ip", "session", "q", "detail", "detail_mode", "method", "status", "kind", "start", "end", "alerts", "hide_monitor"}


def _text(value):
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _utc_datetime(value):
    """Read historical timestamps without inventing a time for invalid records."""
    try:
        if isinstance(value, datetime):
            result = value
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            result = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str):
            value = value.strip()
            try:
                result = datetime.fromisoformat(value.replace(" UTC", "+00:00").replace("Z", "+00:00"))
            except ValueError:
                result = datetime.fromtimestamp(float(value), timezone.utc)
        else:
            return None
        return result.astimezone(timezone.utc) if result.tzinfo else result.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def http_fields(event):
    """Prefer structured HTTP fields; older request records only have a detail string."""
    method = _text(event.get("method")).strip().upper()
    method = method if HTTP_METHOD.fullmatch(method) else None
    status_text = _text(event.get("status", event.get("status_code"))).strip()
    status = int(status_text) if re.fullmatch(r"[1-5][0-9]{2}", status_text) else None
    if event.get("source") in ("web", "monitor") and event.get("kind") == "request":
        match = HTTP_DETAIL.match(_text(event.get("detail")))
        if match:
            method = method or match[1].upper()
            status = status if status is not None else int(match[2])
    return method, status


def event_hostname(event):
    """Hostname from a structured field, Host in a request detail, or alert JSON."""
    host = _text(event.get("hostname") or event.get("host")).split(":", 1)[0].strip()
    if host:
        return host
    detail = _text(event.get("detail"))
    match = re.match(r"^[A-Za-z-]+\s+([^/\s]+)", detail)
    if match:
        return match[1].split(":", 1)[0]
    try:
        payload = json.loads(detail)
    except (TypeError, json.JSONDecodeError):
        payload = None
    if isinstance(payload, dict):
        return _text(payload.get("hostname") or payload.get("host")).split(":", 1)[0]
    return ""


def normalize_event(event):
    """Normalize a read-only copy; raw JSONL files are never rewritten by filtering."""
    if not isinstance(event, dict):
        return None
    event = event.copy()
    original_time = event.get("time", event.get("timestamp"))
    at = _utc_datetime(original_time)
    if at is None:
        return None
    # Keep existing canonical UTC strings so derived visit IDs remain stable.
    if not (isinstance(original_time, str) and re.match(r"^\d{4}-\d{2}-\d{2}T", original_time)
            and original_time.endswith(("Z", "+00:00"))):
        original_time = at.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    event["time"] = original_time
    event["source"] = _text(event.get("source") or ("alert" if event.get("token") else "unknown"))
    event["kind"] = _text(event.get("kind") or event.get("event_type") or event.get("eventid") or event.get("token") or "unknown")
    event["src_ip"] = _text(event.get("src_ip") or event.get("source_ip") or "?")
    for key in ("session", "user", "alert", "user_agent"):
        event[key] = _text(event.get(key))
    for key in ("request_id", "page_id"):
        if key in event:
            event[key] = _text(event[key])
    if event["source"] == "alert" and not event["alert"]:
        event["alert"] = _text(event.get("token") or event["kind"])
    event["detail"] = _text(next((event[key] for key in ("detail", "input", "command", "sql", "query", "message")
                                  if event.get(key) not in (None, "")), ""))
    method, status = http_fields(event)
    if method:
        event["method"] = method
    if status is not None:
        event["status"] = status
    event["hostname"] = event_hostname(event) or "—"
    return event


def filter_boolean(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if str(value).lower() in ("1", "true", "yes", "on"):
        return True
    if str(value).lower() in ("0", "false", "no", "off", ""):
        return False
    raise ValueError("Checkbox values must be 0 or 1.")


def _time_bound(value, name, end=False):
    if value in (None, ""):
        return None
    # Filters accept ISO dates/times, never an ambiguous numeric epoch or local timezone.
    if isinstance(value, str) and not re.match(r"^\d{4}-\d{2}-\d{2}(?:$|[T ])", value.strip()):
        raise ValueError(f"{name} must be a valid ISO date/time in UTC.")
    result = _utc_datetime(value)
    if result is None:
        raise ValueError(f"{name} must be a valid ISO date/time in UTC.")
    if end and isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        try:
            result += timedelta(days=1) - timedelta(microseconds=1)
        except OverflowError:
            raise ValueError("End date is outside the supported range.") from None
    return result


def make_filters(source=None, ip=None, session=None, q=None, alerts_only=False, *, detail=None,
                 detail_mode="contains", method=None, status=None, kind=None, start=None, end=None,
                 hide_monitor=True):
    options = dict(source=source or "", ip=ip or "", session=session or "", q=q or "", detail=detail or "",
                   detail_mode=detail_mode or "contains", method=method or "", status=status, kind=kind or "",
                   start=_time_bound(start, "Start"), end=_time_bound(end, "End", end=True),
                   alerts_only=filter_boolean(alerts_only), hide_monitor=filter_boolean(hide_monitor))
    if any(len(str(options[key])) > 4096 for key in ("source", "ip", "session", "q", "detail", "kind")):
        raise ValueError("Filter text must be at most 4096 characters.")
    if options["detail_mode"] not in ("contains", "exact", "exclude"):
        raise ValueError("Text matching must be contains, exact, or exclude.")
    if options["method"]:
        options["method"] = str(options["method"]).upper()
        if not HTTP_METHOD.fullmatch(options["method"]):
            raise ValueError("HTTP method must be a valid method name.")
    if status not in (None, ""):
        if isinstance(status, bool) or not re.fullmatch(r"[1-5][0-9]{2}", str(status)):
            raise ValueError("HTTP status must be a three-digit number from 100 to 599.")
        options["status"] = int(status)
    else:
        options["status"] = None
    if options["start"] and options["end"] and options["start"] > options["end"]:
        raise ValueError("Start must be before or equal to End.")
    return options


def event_matches(event, filters):
    for key in ("source", "session", "kind"):
        if filters[key] and event.get(key) != filters[key]:
            return False
    if filters["ip"] and event.get("src_ip") != filters["ip"]:
        return False
    if filters["alerts_only"] and not (event.get("alert") or event.get("source") == "alert"):
        return False
    if filters["q"] and filters["q"].casefold() not in json.dumps(event, ensure_ascii=False).casefold():
        return False
    if filters["detail"]:
        value, needle = _text(event.get("detail")).casefold(), filters["detail"].casefold()
        mode = filters["detail_mode"]
        if (mode == "contains" and needle not in value
                or mode == "exact" and needle != value
                or mode == "exclude" and needle in value):
            return False
    method, status = http_fields(event)
    if filters["method"] and method != filters["method"] or filters["status"] is not None and status != filters["status"]:
        return False
    if filters["hide_monitor"] and event.get("source") == "monitor":
        return False
    if filters["start"] or filters["end"]:
        at = _utc_datetime(event.get("time"))
        if at is None or filters["start"] and at < filters["start"] or filters["end"] and at > filters["end"]:
            return False
    return True


def filter_rows(rows, filters):
    return [event for event in rows if event_matches(event, filters)]


def load(source=None, ip=None, session=None, q=None, alerts_only=False, limit=None, **extra_filters):
    filters = make_filters(source, ip, session, q, alerts_only, **extra_filters)
    rows = []
    if os.path.exists(ACTIVITY_LOG):
        with open(ACTIVITY_LOG, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                e = normalize_event(e)
                if e is not None:
                    rows.append(e)
    rows.sort(key=lambda e: _utc_datetime(e["time"]))
    assign_web_sessions(rows, WEB_SESSION_TIMEOUT)
    rows = filter_rows(rows, filters)
    return rows[-limit:] if limit else rows


def _query_value(args, key, default=None):
    # Hidden checkbox value comes before its checked value in a submitted form.
    values = args.getlist(key) if hasattr(args, "getlist") else [args[key]] if key in args else []
    return values[-1] if values else default


def _filter_values(args, hide_monitor=True):
    values = {key: _query_value(args, key) for key in
              ("source", "ip", "session", "q", "detail", "detail_mode", "method", "status", "kind", "start", "end")}
    values["alerts_only"] = _query_value(args, "alerts", False)
    values["hide_monitor"] = _query_value(args, "hide_monitor", hide_monitor)
    return values


def request_filters(args):
    return make_filters(**_filter_values(args))


def filter_query(filters, live=None):
    values = {}
    names = {"alerts_only": "alerts"}
    for key, value in filters.items():
        if isinstance(value, bool):
            value = "1" if value else "0"
        elif isinstance(value, datetime):
            value = value.isoformat().replace("+00:00", "Z")
        if value not in (None, ""):
            values[names.get(key, key)] = value
    if live is not None:
        values["live"] = "1" if live else "0"
    return values


def _activity_export_rows():
    scope = _query_value(request.args, "scope")
    if scope is None:
        scope = "filtered" if FILTER_PARAMETERS.intersection(request.args) else "all"
    if scope not in ("all", "filtered"):
        raise ValueError("Export scope must be all or filtered.")
    return (load(hide_monitor=False) if scope == "all" else load(**request_filters(request.args))), scope


def csv_cell(value):
    """Prevent a log value from becoming a formula when CSV is opened in a spreadsheet."""
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


# ---------- web views ----------
STYLE = """<style>
body{font-family:system-ui,sans-serif;margin:20px;color:#1d2b36}
nav a{margin-right:16px;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{padding:4px 8px;border-bottom:1px solid #e3e3e3;text-align:left;vertical-align:top}
th{background:#f4f6f8;position:sticky;top:0}
code,pre{font-family:ui-monospace,Menlo,Consolas,monospace}
.src{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;color:#fff}
.ssh{background:#2a6f97}.web{background:#6a4c93}.db{background:#2d6a4f}.tarpit{background:#7a6a00}.alert{background:#c1121f}.monitor{background:#555}
tr.isalert td{background:#fde8e8}
form input,form select{margin-right:8px}
.activity-filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;padding:18px;background:#f4f6f8;border:1px solid #dce2e7;border-radius:8px}
.activity-filters label{display:flex;flex-direction:column;gap:5px;font-size:13px;font-weight:600}
.activity-filters input:not([type=checkbox]),.activity-filters select{width:100%;box-sizing:border-box;margin:0;padding:7px;border:1px solid #b4bfc8;border-radius:4px;background:white;color:#1d2b36;font:inherit;min-width:0}
.activity-filters .wide{grid-column:span 2}.activity-filters .checks,.activity-filters .actions{grid-column:1/-1;display:flex;gap:18px;align-items:center;flex-wrap:wrap}
.activity-filters .checks label{display:flex;flex-direction:row;align-items:center;font-weight:400}.activity-filters input[type=checkbox]{margin:0 6px 0 0}
.activity-filters button,.filter-reset{border:1px solid #8394a3;border-radius:4px;padding:7px 13px;background:white;color:#1d2b36;text-decoration:none;font:inherit;cursor:pointer}
.activity-filters button{background:#234e70;color:white;border-color:#234e70}.filter-help{font-size:13px;color:#536673}.filter-error{padding:10px;border:1px solid #b33;background:#fff0f0;color:#8c1717}
.activity-exports{display:flex;gap:16px;flex-wrap:wrap;margin:15px 0}
@media(max-width:600px){.activity-filters{grid-template-columns:1fr}.activity-filters .wide{grid-column:auto}}
.term{background:#111;color:#ddd;padding:12px;border-radius:6px;white-space:pre-wrap;font-size:13px}
.term .p{color:#7bd88f}.term .bad{color:#ff8080}.term .note{color:#999}.term .hit{color:#ffd166}
h3{margin:22px 0 6px}
</style>"""

NAV = """<nav><a href="/dashboard">Alerts</a><a href="/activity">Activity log</a><a href="/sessions">Sessions</a>
<a href="/activity.csv">Activity CSV (all)</a><a href="/activity.jsonl">Activity JSONL (all)</a>
<a href="/sessions.csv">Sessions CSV</a><a href="/sessions.jsonl">Sessions JSONL</a></nav>"""

ACTIVITY_PAGE = STYLE + NAV + """
<h2>Activity log <small id="activity-count" style="font-weight:400;color:#666">({{ matching_count }} matching events, newest first{% if matching_count > rows|length %}; showing latest {{ rows|length }}{% endif %})</small></h2>
{% if error %}<p role=alert class=filter-error>{{ error }}</p>{% endif %}
<form method=get action="{{ activity_url }}" class=activity-filters>
 <label>Source<select name=source><option value="">All sources</option>
  {% for s in sources %}<option value="{{ s }}" {{ 'selected' if f.source==s }}>{{ s }}</option>{% endfor %}</select></label>
 <label>Source IP<input name=ip placeholder="e.g. 172.30.0.66" value="{{ f.ip or '' }}"></label>
 <label>Session ID<input name=session value="{{ f.session or '' }}"></label>
 <label>Event type<select name=kind><option value="">All event types</option>
  {% for kind in kinds %}<option value="{{ kind }}" {{ 'selected' if f.kind==kind }}>{{ kind }}</option>{% endfor %}</select></label>
 <label class=wide>Command / request / query<input name=detail placeholder="e.g. /admin, cat, SELECT" value="{{ f.detail or '' }}"></label>
 <label>Text matching<select name=detail_mode>
  <option value=contains {{ 'selected' if f.detail_mode=='contains' }}>Contains (ignore case)</option>
  <option value=exact {{ 'selected' if f.detail_mode=='exact' }}>Exact (ignore case)</option>
  <option value=exclude {{ 'selected' if f.detail_mode=='exclude' }}>Exclude substring (ignore case)</option></select></label>
 <label>Search all fields<input name=q placeholder="Any event metadata" value="{{ f.q or '' }}"></label>
 <label>HTTP method<select name=method><option value="">All methods</option>
  {% for method in methods %}<option value="{{ method }}" {{ 'selected' if f.method==method }}>{{ method }}</option>{% endfor %}</select></label>
 <label>HTTP status<input name=status type=number min=100 max=599 step=1 placeholder="e.g. 401" value="{{ f.status if f.status is not none else '' }}"></label>
 <label>Start (UTC, inclusive)<input name=start type=datetime-local step=any value="{{ f.start or '' }}"></label>
 <label>End (UTC, inclusive)<input name=end type=datetime-local step=any value="{{ f.end or '' }}"></label>
 <div class=checks>
  <label><input type=checkbox name=alerts value=1 {{ 'checked' if f.alerts_only }}>Only alert-related</label>
  <input type=hidden name=hide_monitor value="{{ '1' if f.hide_monitor else '0' }}">
  <input type=hidden name=live value=0>
  <label><input type=checkbox name=live value=1 id="activity-live" {{ 'checked' if live }}>Live poll</label>
 </div>
 <div class=actions>
  <button type=submit>Apply filters</button>
  <a class=filter-reset role=button href="{{ monitor_toggle_url }}">{{ 'Show monitor logs' if f.hide_monitor else 'Hide monitor logs' }}</a>
  <a class=filter-reset role=button href="{{ activity_url }}">Reset filters</a>
 </div>
</form>
<p class=filter-help>Filters combine with AND and search the complete log. Monitor requests (dashboard/activity views) are hidden by default. All date/time inputs use UTC. Live poll updates the table without reloading the page.</p>
<div class=activity-exports>
 {% if not error %}
 <a href="{{ filtered_csv_url }}">Export matching CSV</a><a href="{{ filtered_jsonl_url }}">Export matching JSONL</a>
 {% endif %}
 <a href="{{ all_csv_url }}">Export all CSV</a><a href="{{ all_jsonl_url }}">Export all JSONL</a>
</div>
<table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Source IP</th><th>Hostname</th><th>Session</th><th>User</th><th>Event</th><th>Command / request / query</th></tr></thead>
<tbody id="activity-rows">
{% for r in rows %}<tr class="{{ 'isalert' if r.source=='alert' }}">
<td>{{ r.time[11:23] }}<br><small style=color:#888>{{ r.time[:10] }}</small></td>
<td><span class="src {{ r.source }}">{{ r.source|upper }}</span></td>
<td><a href="{{ r.ip_url }}">{{ r.src_ip }}</a></td>
<td>{{ r.hostname }}</td>
<td>{% if r.session %}<a href="{{ r.session_url }}">{{ r.session[:12] }}</a>{% endif %}</td>
<td>{{ r.user }}</td><td><b>{{ r.kind }}</b></td>
<td><code>{{ r.detail }}</code>{% if r.user_agent %}<br><small style=color:#888>{{ r.user_agent }}</small>{% endif %}</td></tr>
{% else %}<tr><td colspan=8>No matching events.</td></tr>{% endfor %}</tbody></table>
<script>
(function () {
  const live = document.getElementById("activity-live");
  const body = document.getElementById("activity-rows");
  const count = document.getElementById("activity-count");
  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
  }
  function rowHtml(r) {
    const t = r.time || "";
    const sess = r.session
      ? `<a href="${esc(r.session_url || ("?session=" + encodeURIComponent(r.session)))}">${esc(r.session.slice(0, 12))}</a>`
      : "";
    const ua = r.user_agent ? `<br><small style=color:#888>${esc(r.user_agent)}</small>` : "";
    const ipHref = esc(r.ip_url || ("?ip=" + encodeURIComponent(r.src_ip || "")));
    return `<tr class="${r.source === "alert" ? "isalert" : ""}">
      <td>${esc(t.slice(11, 23))}<br><small style=color:#888>${esc(t.slice(0, 10))}</small></td>
      <td><span class="src ${esc(r.source)}">${esc((r.source || "").toUpperCase())}</span></td>
      <td><a href="${ipHref}">${esc(r.src_ip)}</a></td>
      <td>${esc(r.hostname || "—")}</td>
      <td>${sess}</td>
      <td>${esc(r.user)}</td><td><b>${esc(r.kind)}</b></td>
      <td><code>${esc(r.detail)}</code>${ua}</td></tr>`;
  }
  async function poll() {
    if (!live || !live.checked) return;
    const url = new URL(window.location.href);
    url.searchParams.set("format", "json");
    url.searchParams.set("live", "1");
    try {
      const data = await (await fetch(url, {credentials: "same-origin"})).json();
      const rows = data.rows || [];
      body.innerHTML = rows.length ? rows.map(rowHtml).join("") : `<tr><td colspan=8>No matching events.</td></tr>`;
      const matching = data.matching_count != null ? data.matching_count : rows.length;
      let label = `(${matching} matching events, newest first`;
      if (matching > rows.length) label += `; showing latest ${rows.length}`;
      count.textContent = label + ")";
    } catch (e) {}
  }
  setInterval(poll, 5000);
})();
</script>"""

SESSION_OVERVIEW = """
<h2>Activity sessions and time spent</h2>
<p>Web visits are estimates grouped by IP and user agent, with a new visit after {{ timeout_minutes }} minutes idle.
Request span measures first to last HTTP request; one request has a 0-second span.
Visible-page time is a separate, optional browser estimate bounded by server timestamps.
SSH/DB connection time requires a recorded disconnect; a dash means unavailable.</p>
<table><tr><th>Service / session</th><th>Source IP</th><th>Start (UTC)</th><th>Last activity (UTC)</th>
<th>Requests / commands</th><th>Request span / connection (s)</th><th>Visible page (s)</th><th>Honeytokens</th></tr>
{% for s in sessions %}<tr><td><a href="/activity?session={{ s.id }}">{{ s.source }} / {{ s.id[:16] }}</a></td>
<td>{{ s.src_ip }}</td><td>{{ s.start[:23] }}</td><td>{{ s.last_activity[:23] }}</td>
<td>{{ s.request_count if s.source=='web' else s.n_cmd }}</td>
<td>{{ s.request_duration_seconds if s.source=='web' else (s.connection_duration_seconds if s.connection_duration_seconds is not none else '—') }}</td>
<td>{{ s.visible_page_seconds if s.visible_page_seconds is not none else '—' }}</td>
<td>{{ s.honeytokens|join(', ') }}</td></tr>{% else %}<tr><td colspan=8>No sessions yet.</td></tr>{% endfor %}</table>"""

SESSIONS_PAGE = STYLE + NAV + SESSION_OVERVIEW + """
{% for s in sessions %}
<h3><span class="src {{ s.source }}">{{ s.source|upper }}</span> {{ s.src_ip }} &middot; session <code>{{ s.id }}</code>
 &middot; {{ s.start[:19].replace('T',' ') }} UTC &middot; {{ s.n_cmd }} actions{% if s.alerts %} &middot; <span style=color:#c1121f>{{ s.alerts }} alerts</span>{% endif %}
 &middot; <a href="/activity?session={{ s.id }}">table view</a></h3>
<div class="term">{% for e in s.events %}{% if e.kind in ('command','query','request') %}<span class="p">{{ s.prompt }}</span> {{ e.detail }}
{% elif e.kind in ('unknown command','error') %}<span class="bad">  ! {{ e.kind }}: {{ e.detail }}</span>
{% elif e.source == 'alert' %}<span class="hit">  >> ALERT {{ e.kind }} {{ e.detail }}</span>
{% else %}<span class="note"># {{ e.time[11:19] }} {{ e.kind }}: {{ e.detail }}</span>
{% endif %}{% endfor %}</div>
{% else %}<p>No sessions yet.</p>{% endfor %}"""


@bp.route("/activity")
def activity_page():
    # Load everything, then apply UI filters (including hide_monitor) so "Show monitor" works.
    all_rows = load(hide_monitor=False)
    error, status = None, 200
    try:
        filters = request_filters(request.args)
        live = filter_boolean(_query_value(request.args, "live", True))
        matching = filter_rows(all_rows, filters)
    except ValueError as exc:
        error, status, matching = str(exc), 400, []
        filters, live = make_filters(hide_monitor=True), False
    form = {**filters}
    for key in ("start", "end"):
        form[key] = filters[key].replace(tzinfo=None).isoformat() if filters[key] else ""
    if error:
        form.update({key: _query_value(request.args, key, form.get(key))
                     for key in ("source", "ip", "session", "q", "detail", "detail_mode", "method", "status", "kind", "start", "end")})
    query = filter_query(filters, live)
    rows = list(reversed(matching[-1000:]))
    for row in rows:
        row["ip_url"] = url_for("activity.activity_page", **{**query, "ip": row["src_ip"]})
        row["session_url"] = url_for("activity.activity_page", **{**query, "session": row["session"]})
    if request.args.get("format") == "json":
        payload_rows = [{k: row.get(k, "") for k in
                         ("time", "source", "src_ip", "hostname", "session", "user", "kind", "detail", "user_agent", "ip_url", "session_url")}
                        for row in rows]
        return jsonify(rows=payload_rows, matching_count=len(matching), error=error), status
    sources = sorted(({"ssh", "web", "db", "tarpit", "alert", "monitor"} | {e["source"] for e in all_rows} | {form["source"] or ""}) - {""})
    kinds = sorted(({e["kind"] for e in all_rows} | {form["kind"] or ""}) - {""})
    methods = sorted(({method for e in all_rows if (method := http_fields(e)[0])} | {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} | {form["method"] or ""}) - {""})
    monitor_toggle = {**query, "hide_monitor": "0" if filters["hide_monitor"] else "1"}
    return render_template_string(
        ACTIVITY_PAGE, rows=rows, f=form, live=live, matching_count=len(matching), error=error,
        sources=sources, kinds=kinds, methods=methods, activity_url=url_for("activity.activity_page"),
        monitor_toggle_url=url_for("activity.activity_page", **monitor_toggle),
        filtered_csv_url=url_for("activity.export_csv", **{**query, "scope": "filtered"}),
        filtered_jsonl_url=url_for("activity.export_jsonl", **{**query, "scope": "filtered"}),
        all_csv_url=url_for("activity.export_csv", scope="all"),
        all_jsonl_url=url_for("activity.export_jsonl", scope="all")), status


def group_sessions():
    sessions = OrderedDict()
    rows = load()
    for e in rows:
        if e["source"] not in ("web", "ssh", "db") or not e["session"]:
            continue
        sid = e["session"]
        if sid not in sessions:
            sessions[sid] = dict(id=sid, source=e["source"], src_ip=e["src_ip"], start=e["time"], events=[],
                                 prompt=SSH_PROMPT if e["source"] == "ssh" else "HTTP>" if e["source"] == "web" else (e["user"] or "db") + "=>")
    for e in rows:
        if e["session"] in sessions:
            sessions[e["session"]]["events"].append(e)
    out = []
    for s in sessions.values():
        s["n_cmd"] = sum(e["kind"] in ("command", "query", "request") for e in s["events"])
        s["alerts"] = sum(e["source"] == "alert" for e in s["events"])
        out.append(summarize(s))
    return list(reversed(out))


@bp.route("/sessions")
def sessions_page():
    return render_template_string(SESSIONS_PAGE, sessions=group_sessions(), timeout_minutes=WEB_SESSION_TIMEOUT / 60)


def session_summaries():
    return [{k: v for k, v in session.items() if k not in ("events", "prompt")}
            for session in group_sessions()]


@bp.route("/sessions.jsonl")
def export_sessions_jsonl():
    return Response("".join(json.dumps(s) + "\n" for s in session_summaries()), mimetype="application/x-ndjson",
                    headers={"Content-Disposition": "attachment; filename=nordlys-sessions.jsonl"})


@bp.route("/sessions.csv")
def export_sessions_csv():
    buf = io.StringIO()
    fields = ["id", "source", "src_ip", "start", "last_activity", "request_count", "request_duration_seconds",
              "visible_page_seconds", "connection_duration_seconds", "observed_span_seconds", "connection_closed", "n_cmd", "alerts", "honeytokens"]
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    for session in session_summaries():
        session["honeytokens"] = json.dumps(session["honeytokens"])
        writer.writerow({key: csv_cell(value) for key, value in session.items()})
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nordlys-sessions.csv"})


@bp.route("/activity.jsonl")
def export_jsonl():
    try:
        rows, scope = _activity_export_rows()
    except ValueError as exc:
        return {"error": str(exc)}, 400
    body = "".join(json.dumps(e) + "\n" for e in rows)
    name = "nordlys-activity-filtered.jsonl" if scope == "filtered" else "nordlys-activity.jsonl"
    return Response(body, mimetype="application/x-ndjson",
                    headers={"Content-Disposition": "attachment; filename=" + name})


@bp.route("/activity.csv")
def export_csv():
    try:
        rows, scope = _activity_export_rows()
    except ValueError as exc:
        return {"error": str(exc)}, 400
    buf = io.StringIO()
    cols = ["time", "source", "src_ip", "hostname", "session", "user", "kind", "detail", "alert", "user_agent", "sql", "sha256", "ttylog",
            "method", "path", "status", "request_id", "service", "request_duration_ms", "duration_seconds",
            "page_id", "page_event", "page_path", "visible_ms", "visible"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for e in rows:
        w.writerow({key: csv_cell(value) for key, value in e.items()})
    name = "nordlys-activity-filtered.csv" if scope == "filtered" else "nordlys-activity.csv"
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=" + name})
