"""Nordlys honeytoken collector.

Serves the web bait (/.env, /admin, internal API) and writes an alert
whenever a honeytoken is used. Also watches Cowrie's JSON log (SSH jump host)
and listens for Postgres notifications (honey table). Lab use only.

activity.py adds the full activity log: every SSH command, web request and SQL query.
"""
import json
import os
import secrets
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, Response, g, has_request_context, jsonify, render_template_string, request
from werkzeug.serving import make_server

import activity
from private_logs import append_json, restrict_existing
from security import protect_monitoring, read_secret

ALERT_LOG = os.environ.get("ALERT_LOG", "/data/alerts.jsonl")
WEBHOOK_URL = os.environ.get("WEBHOOK_URL", "")          # optional: Discord/Slack/ntfy
COWRIE_LOG = os.environ.get("COWRIE_LOG", "/cowrie/log/cowrie.json")
DB_DSN = os.environ.get("DB_DSN", "")                     # e.g. postgresql://postgres:pw@db/postgres
DB_PASSWORD_FILE = os.environ.get("DB_PASSWORD_FILE", "")
HONEY_API_KEY = os.environ.get("HONEY_API_KEY", "nl_live_4fK9tQ2xWm7RbZ1pLs8VhC3d")
HONEY_SSH_USER = os.environ.get("HONEY_SSH_USER", "deploy")

BAIT_APP_URL = os.environ.get("BAIT_APP_URL", "https://www.nordlys-logistics.example")
BAIT_API_URL = os.environ.get("BAIT_API_URL", "http://api.nordlys.local/api/v1")
# Public IP/DNS of the lab host. When set, bait URLs use it so attackers can copy-paste from outside.
PUBLIC_HOST = (os.environ.get("PUBLIC_HOST") or "").strip()
BAIT_DEPLOY_HOST = os.environ.get("BAIT_DEPLOY_HOST") or PUBLIC_HOST or "jumphost"
# Prefer explicit BAIT_* , then PUBLIC_HOST, then Docker-only names (local attacker container).
BAIT_DB_HOST = os.environ.get("BAIT_DB_HOST") or PUBLIC_HOST or "db"
BAIT_DB_PORT = os.environ.get("BAIT_DB_PORT", "5432")
BAIT_SECRETS_HOST = os.environ.get("BAIT_SECRETS_HOST") or PUBLIC_HOST or "172.30.0.50"
# Published secrets DB is host:5433; in-lab IP uses container :5432.
BAIT_SECRETS_PORT = os.environ.get("BAIT_SECRETS_PORT") or (
    "5433" if PUBLIC_HOST else "5432"
)
BAIT_DATABASE_URL = (
    f"postgresql://app:Nl-app-7Qx2!pg@{BAIT_DB_HOST}:{BAIT_DB_PORT}/postgres"
)
BAIT_LVL3_HOST = os.environ.get("BAIT_LVL3_HOST") or PUBLIC_HOST or "172.30.0.40"
BAIT_FILES = ("credentials", ".aws", "id_rsa", "backup_keys", "vpn")
LVL2_PASSWORD = "m4DWGsQGnZT0LjbWaszo"
LVL3_PASSWORD = "k5GvTMRYKyu1pYe3jtoF"
LVL4_PASSWORD = "B62xg1rVKap9Np0Mh7Pz"
LVL5_PASSWORD = "eGkJop9kVDiKWcfdXXh6"
LVL3_ENV_PORT = int(os.environ.get("LVL3_ENV_PORT", "62584")) # this is in the LINUX generally unused port range which goes to 65535
LVL3_ENV_API_KEY = os.environ.get("LVL3_ENV_API_KEY", "nl_live_4fK9tQ2xWm7RbZ1pLs8VhC3d")
LVL3_ENV_PATH = "/api/internal/ACVgCzN6vBBFjZFUiJGt/"
LVL3_ENV_API_URL = os.environ.get(
    "LVL3_ENV_API_URL",
    f"http://{BAIT_LVL3_HOST}:{LVL3_ENV_PORT}{LVL3_ENV_PATH}",
)
# Keep path stable even if LVL3_ENV_API_URL is overridden.
_lvl3_path = urlparse(LVL3_ENV_API_URL).path
if _lvl3_path.startswith("/"):
    LVL3_ENV_PATH = _lvl3_path

app = Flask(__name__)
app.register_blueprint(activity.bp)
PUBLIC_BAIT_ENDPOINTS = {
    # Bait stays public; monitoring routes remain protected by default.
    "env_file", "env_old_file", "admin", "internal_api", "api_login",
    "acme_challenge", "robots_txt", "sitemap_xml", "favicon_ico",
    "tonystark_jpg", "wp_content_uploads",
    "activity.visit_script", "activity.visit_event",
}
activity.install_http_logging(app, PUBLIC_BAIT_ENDPOINTS)
protect_monitoring(app, public_endpoints=PUBLIC_BAIT_ENDPOINTS)


def alert(token, source, at=None, **details):
    """Record one honeytoken hit: stdout, JSONL file and optional webhook."""
    if has_request_context() and "hostname" not in details:
        # Host header as seen after Caddy (dns name or raw IP), without a non-default port.
        details = {**details, "hostname": (request.host or "").split(":", 1)[0] or "—"}
    event = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "token": token,
        "source_ip": source,
        **details,
    }
    line = json.dumps(event)
    print("[HONEYTOKEN] " + line, flush=True)
    append_json(ALERT_LOG, event)
    rest = {k: v for k, v in details.items() if k != "session"}
    # 'at' = time of the triggering event, so the alert sits right after it in the timeline
    web = {"web_event": True, "user_agent": request.headers.get("User-Agent", "")[:2048],
           "request_id": getattr(g, "activity_request_id", None),
           "hostname": details.get("hostname")} if has_request_context() else {}
    activity.record("alert", token, source, detail=json.dumps(rest), session=details.get("session"), alert=token, time_=at, **web)
    if WEBHOOK_URL:
        try:
            msg = f"Honeytoken tripped: {token} from {source}"
            requests.post(WEBHOOK_URL, json={"content": msg, "text": msg}, timeout=5)  # Discord uses content, Slack uses text
        except requests.RequestException as e:
            print(f"webhook failed: {e}", flush=True)
    return event


def client_ip():
    return activity.http_client_ip()

# ---------- web bait ----------
FAKE_ENV = f"""APP_ENV=production
APP_URL={BAIT_APP_URL}
ADMIN_PASSWORD={LVL2_PASSWORD}
DATABASE_URL={BAIT_DATABASE_URL}
NORDLYS_API_URL={BAIT_API_URL}
NORDLYS_API_KEY={HONEY_API_KEY}
# legacy ops env on uncommon port (needs API key)
OPS_ENV_URL=http://{BAIT_LVL3_HOST}:{LVL3_ENV_PORT}{LVL3_ENV_PATH}
# deploy user for CI -> jump host (TODO move to vault)
DEPLOY_HOST={BAIT_DEPLOY_HOST}
DEPLOY_SSH_USER={HONEY_SSH_USER}
DEPLOY_SSH_PASS=Nordlys#Deploy2024
MAIL_FROM=no-reply@nordlys-logistics.example
"""


@app.route("/.env")
def env_file():
    alert("web.env_file", client_ip(), user_agent=request.headers.get("User-Agent", ""))
    return Response(FAKE_ENV, mimetype="text/plain")


ENV_OLD = """APP_ENV=production
APP_URL=https://www.nordlys-logistics.example
APP_PORT=8080
"""


@app.route("/bots/monkey/d/dragon/joan/the/6/or/7/brain/cells/.env_old")
def env_old_file():
    alert("web.env_old", client_ip(), user_agent=request.headers.get("User-Agent", ""))
    return Response(ENV_OLD, mimetype="text/plain")


# Level 3: env file on an uncommon port. It holds the full admin login.
LVL3_ENV = f"""
ADMIN_USER=Nami
ADMIN_PASSWORD={LVL3_PASSWORD}
"""

env_app = Flask("lvl3-env")
activity.install_http_logging(env_app, service="lvl3-env")


@env_app.route(LVL3_ENV_PATH)
def lvl3_env_file():
    auth = request.headers.get("Authorization", "")
    if LVL3_ENV_API_KEY in auth or request.args.get("api_key") == LVL3_ENV_API_KEY:
        alert("web.lvl3_env", client_ip(), level=3, port=LVL3_ENV_PORT, path=LVL3_ENV_PATH)
        return Response(LVL3_ENV, mimetype="text/plain")
    alert("lvl3_env_attempted_no_key", client_ip(), path=LVL3_ENV_PATH, method=request.method)
    return jsonify(error="unauthorized"), 401


def serve_lvl3_env():
    make_server("0.0.0.0", LVL3_ENV_PORT, env_app, threaded=True).serve_forever()


# ---------- tarpit ports ----------
# Open TCP ports with no service behind them: accept, send nothing, read and discard,
# and hold the socket so scanners (nmap -sV, banner grabs, brute-forcers) wait for nothing.
# Logged to the activity log as source "tarpit" (not alerts, to keep the alert list clean).
TARPIT_PORTS = [int(p) for p in os.environ.get("TARPIT_PORTS", "21,22,80,9001,9123").split(",") if p.strip()]
TARPIT_HOLD_SECONDS = int(os.environ.get("TARPIT_HOLD_SECONDS", "600"))   # max time one socket is held
TARPIT_MAX_CONNS = int(os.environ.get("TARPIT_MAX_CONNS", "200"))         # over this, close immediately


def serve_tarpit():
    import asyncio

    active = 0

    async def handle(reader, writer, port):
        nonlocal active
        peer = writer.get_extra_info("peername") or ("?", 0)
        if active >= TARPIT_MAX_CONNS:
            writer.close()
            return
        active += 1
        started, received = time.monotonic(), 0
        activity.record("tarpit", "connect", peer[0], detail=f"port {port} from source port {peer[1]}")
        try:
            while received < 65536:   # read and drop, never answer
                chunk = await asyncio.wait_for(reader.read(1024), TARPIT_HOLD_SECONDS - (time.monotonic() - started))
                if not chunk:
                    break
                received += len(chunk)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            active -= 1
            writer.close()
            held = time.monotonic() - started
            activity.record("tarpit", "disconnect", peer[0], detail=f"port {port}: held {held:.1f}s, {received} bytes received")

    async def main():
        servers = []
        for port in TARPIT_PORTS:
            try:
                servers.append(await asyncio.start_server(lambda r, w, p=port: handle(r, w, p), "0.0.0.0", port))
            except OSError as e:
                print(f"tarpit: cannot listen on port {port}: {e}", flush=True)
        print(f"tarpit listening on {[s.sockets[0].getsockname()[1] for s in servers]}", flush=True)
        await asyncio.gather(*(s.serve_forever() for s in servers))

    asyncio.run(main())


# Admin login frontend: TypeScript source in frontend/login.ts, compiled to static/login.js
# (cd collector/frontend && tsc). The JS is inlined so nginx needs no extra public route;
# without it the plain <form method=post> still works.
try:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "login.js")) as _f:
        ADMIN_JS = _f.read()
except OSError:
    ADMIN_JS = ""

ADMIN_CSS = """
:root{--bg:#070b14;--panel:#0d1424;--line:#1e2a40;--text:#e6edf7;--muted:#8a98b0;
--accent:#3ee6b0;--accent2:#5b8cff;--danger:#ff6b7a;--radius:14px}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 "Inter",system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent2);text-decoration:none}a:hover{text-decoration:underline}
.brand{display:flex;align-items:center;gap:12px;font-weight:700;letter-spacing:.2px}
.brand small{display:block;font-weight:500;color:var(--muted);font-size:12px;letter-spacing:1.6px;text-transform:uppercase}
.logo{width:38px;height:38px;flex:none}
/* ---- login ---- */
.split{display:grid;grid-template-columns:1.1fr 1fr;min-height:100%}
.aside{position:relative;overflow:hidden;padding:48px 56px;display:flex;flex-direction:column;justify-content:space-between;
background:linear-gradient(160deg,#0a1222 0%,#060a12 100%);border-right:1px solid var(--line)}
.aurora{position:absolute;inset:-30%;filter:blur(80px);opacity:.32;pointer-events:none}
.aurora i{position:absolute;border-radius:50%;mix-blend-mode:screen;animation:drift 18s ease-in-out infinite alternate}
.aurora i:nth-child(1){width:55%;height:45%;left:10%;top:20%;background:#18c29c;animation-duration:22s}
.aurora i:nth-child(2){width:50%;height:40%;left:40%;top:35%;background:#3a66ff;animation-delay:-6s}
.aurora i:nth-child(3){width:40%;height:35%;left:25%;top:55%;background:#8a4dff;animation-duration:26s;animation-delay:-12s}
@keyframes drift{0%{transform:translate(0,0) scale(1)}50%{transform:translate(8%,-6%) scale(1.15)}100%{transform:translate(-6%,5%) scale(.95)}}
.aside>*:not(.aurora){position:relative}
.hero h1{font-size:44px;line-height:1.1;margin:0 0 14px;letter-spacing:-1px;max-width:12ch}
.hero h1 span{background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{color:var(--muted);max-width:42ch;margin:0}
.routes{display:flex;gap:10px;flex-wrap:wrap;margin-top:28px}
.chip{border:1px solid var(--line);background:rgba(255,255,255,.03);border-radius:999px;padding:6px 12px;font-size:12px;color:var(--muted);backdrop-filter:blur(6px)}
.status{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 0 rgba(62,230,176,.6);animation:pulse 2.4s infinite}
@keyframes pulse{70%{box-shadow:0 0 0 10px rgba(62,230,176,0)}100%{box-shadow:0 0 0 0 rgba(62,230,176,0)}}
.main{display:flex;align-items:center;justify-content:center;padding:40px 24px}
.card{width:100%;max-width:400px;background:linear-gradient(180deg,rgba(255,255,255,.035),rgba(255,255,255,.01));
border:1px solid var(--line);border-radius:var(--radius);padding:36px 32px;box-shadow:0 30px 80px -30px rgba(0,0,0,.8);transition:transform .35s,opacity .35s}
.card h2{margin:0 0 6px;font-size:24px;letter-spacing:-.3px}
.card .sub{margin:0 0 26px;color:var(--muted);font-size:14px}
.field{margin-bottom:16px}
.field label{display:block;font-size:13px;font-weight:600;margin-bottom:6px;color:#c8d2e3}
.input{position:relative}
.input input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:#0a101d;color:var(--text);
font:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
.input input::placeholder{color:#55627a}
.input input:focus{border-color:var(--accent2);box-shadow:0 0 0 4px rgba(91,140,255,.18)}
.input input#password{padding-right:46px}
.eye{display:none;position:absolute;right:6px;top:50%;transform:translateY(-50%);border:0;background:transparent;color:var(--muted);
width:34px;height:34px;border-radius:8px;cursor:pointer}
.js .eye{display:grid;place-items:center}.eye:hover{color:var(--text);background:rgba(255,255,255,.05)}
.eye[aria-pressed=true] .slash{display:none}
.hint{font-size:12px;color:#ffc46b;margin-top:6px}
.row{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--muted);margin:4px 0 22px}
.row label{display:flex;gap:8px;align-items:center;cursor:pointer}
.row input{accent-color:var(--accent2)}
.error{display:flex;gap:8px;align-items:center;background:rgba(255,107,122,.08);border:1px solid rgba(255,107,122,.35);
color:var(--danger);border-radius:10px;padding:10px 12px;font-size:13px;margin-bottom:16px}
.error[hidden]{display:none}
.btn{position:relative;width:100%;border:0;border-radius:10px;padding:13px 16px;font:600 15px/1 inherit;font-family:inherit;color:#04120d;cursor:pointer;
background:linear-gradient(90deg,var(--accent),#5fd3ff);transition:transform .1s,filter .15s,opacity .15s}
.btn:hover{filter:brightness(1.07)}.btn:active{transform:translateY(1px)}.btn:disabled{cursor:progress;opacity:.85}
.btn .spin{display:none;width:16px;height:16px;border:2px solid rgba(4,18,13,.3);border-top-color:#04120d;border-radius:50%;animation:rot .7s linear infinite;
position:absolute;left:50%;top:50%;margin:-8px 0 0 -8px}
.btn.loading .label{visibility:hidden}.btn.loading .spin{display:block}
@keyframes rot{to{transform:rotate(360deg)}}
.shake{animation:shake .42s cubic-bezier(.36,.07,.19,.97)}
@keyframes shake{20%,80%{transform:translateX(-3px)}30%,70%{transform:translateX(6px)}40%,60%{transform:translateX(-8px)}50%{transform:translateX(8px)}}
.card.success{transform:scale(.97);opacity:0}
.sso{margin-top:18px;display:flex;align-items:center;gap:12px;color:#55627a;font-size:12px}
.sso:before,.sso:after{content:"";flex:1;height:1px;background:var(--line)}
.btn-ghost{width:100%;margin-top:14px;padding:12px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--muted);
font:500 14px/1 inherit;font-family:inherit;cursor:not-allowed}
.foot{margin-top:26px;font-size:12px;color:#55627a;text-align:center}
@media (max-width:900px){.split{grid-template-columns:1fr}.aside{display:none}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
/* ---- console ---- */
.app{display:grid;grid-template-columns:240px 1fr;min-height:100%}
.side{background:var(--panel);border-right:1px solid var(--line);padding:22px 16px;display:flex;flex-direction:column;gap:24px}
.nav a{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:8px;color:var(--muted);font-size:14px}
.nav a:hover{background:rgba(255,255,255,.04);color:var(--text);text-decoration:none}
.nav a.on{background:rgba(91,140,255,.12);color:var(--text)}
.nav a .lock{margin-left:auto;font-size:11px;opacity:.6}
.top{display:flex;justify-content:space-between;align-items:center;padding:18px 32px;border-bottom:1px solid var(--line)}
.who{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:14px}
.avatar{width:30px;height:30px;border-radius:50%;background:linear-gradient(135deg,var(--accent),var(--accent2));display:grid;place-items:center;color:#04120d;font-weight:700;font-size:13px}
.content{padding:28px 32px}
.content h1{margin:0 0 4px;font-size:26px;letter-spacing:-.4px}.content .sub{color:var(--muted);margin:0 0 24px}
.notice{border:1px solid rgba(255,196,107,.35);background:rgba(255,196,107,.07);color:#ffd79a;border-radius:10px;padding:12px 14px;font-size:14px;margin-bottom:24px}
.notice code{background:rgba(0,0,0,.3);padding:1px 6px;border-radius:5px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}
.tile{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:18px}
.tile .k{color:var(--muted);font-size:13px}.tile .v{font-size:28px;font-weight:700;margin-top:6px;color:#55627a}
.skel{height:10px;border-radius:6px;margin-top:10px;background:linear-gradient(90deg,#141d30 0%,#1c2740 50%,#141d30 100%);background-size:200% 100%;animation:sk 1.4s infinite}
@keyframes sk{to{background-position:-200% 0}}
.panel{margin-top:16px;border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:18px}
.panel h3{margin:0 0 12px;font-size:15px}
.side .signout{margin-top:auto;color:var(--muted);font-size:13px;padding:9px 12px}
.notice[hidden],[data-overview][hidden]{display:none}
.tile.loaded .skel{display:none}.tile .err{margin-top:8px;font-size:12px;color:var(--danger)}
@media (max-width:800px){.app{grid-template-columns:1fr}.side{display:none}}
"""

ADMIN_LOGO = """<svg class="logo" viewBox="0 0 40 40" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#3ee6b0"/><stop offset="1" stop-color="#5b8cff"/></linearGradient></defs>
<rect x="1" y="1" width="38" height="38" rx="10" fill="#0d1424" stroke="#1e2a40"/>
<path d="M8 26c5-9 10-13 16-13 3 0 6 1 8 3" stroke="url(#lg)" stroke-width="3" fill="none" stroke-linecap="round"/>
<path d="M8 31c5-6 10-9 15-9 3 0 6 1 9 3" stroke="url(#lg)" stroke-width="2" fill="none" stroke-linecap="round" opacity=".55"/>
<circle cx="29" cy="10" r="2.2" fill="#e6edf7"/></svg>"""

ADMIN_LOGIN = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Sign in · Nordlys Operations Console</title><style>{{ css|safe }}</style></head>
<body><div class="split">
<section class="aside">
 <div class="aurora" aria-hidden="true"><i></i><i></i><i></i></div>
 <div class="brand">{{ logo|safe }}<div>Nordlys Logistics<small>Operations Console</small></div></div>
 <div class="hero"><h1>Freight, <span>under the northern lights.</span></h1>
  <p>Dispatch, customs and fleet tools for Nordlys staff. Sign in with your staff account to continue.</p>
  <div class="routes"><span class="chip">BCN &rarr; AAR</span><span class="chip">AAR &rarr; GOT</span><span class="chip">GOT &rarr; BCN</span><span class="chip">Zona Franca hub</span></div></div>
 <div class="status"><span class="dot"></span>All systems operational &middot; v4.12.3</div>
</section>
<main class="main">
 <div class="card">
  <h2>Sign in</h2><p class="sub">Use your Nordlys staff account.</p>
  <form id="login-form" method="post" novalidate autocomplete="on">
   <div id="login-error" class="error" role="alert" {% if not failed %}hidden{% endif %}>{% if failed %}Invalid credentials{% endif %}</div>
   <div class="field"><label for="username">Username</label>
    <div class="input"><input id="username" name="username" placeholder="e.g. j.andersen" autocomplete="username" autocapitalize="none" spellcheck="false" autofocus></div></div>
   <div class="field"><label for="password">Password</label>
    <div class="input"><input id="password" name="password" type="password" placeholder="&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;" autocomplete="current-password">
     <button type="button" class="eye" id="toggle-password" aria-label="Show password" aria-pressed="false">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M3 3l18 18"/></svg>
     </button></div>
    <div id="caps-hint" class="hint" hidden>Caps Lock is on</div></div>
   <div class="row"><label><input type="checkbox" name="remember"> Keep me signed in</label><a href="mailto:it-servicedesk@nordlys-logistics.example">Forgot password?</a></div>
   <button id="signin" class="btn" type="submit"><span class="label">Sign in</span><span class="spin"></span></button>
  </form>
  <div class="sso">or</div>
  <button class="btn-ghost" type="button" disabled title="SSO is being migrated">Continue with Nordlys SSO</button>
  <p class="foot">&copy; <span id="year">2026</span> Nordlys Logistics SL &middot; Authorised staff only</p>
 </div>
</main></div>
<script>{{ js|safe }}</script></body></html>"""

# Console markup, shared by the form login (server-rendered) and the JS app (<template>, filled from the API).
CONSOLE_HTML = """<div class="app">
<aside class="side">
 <div class="brand">{{ logo|safe }}<div>Nordlys<small>Ops Console</small></div></div>
 <nav class="nav"><a class="on" href="/admin/" data-module="overview" data-label="Overview">Overview</a>
  <a href="#shipments" data-module="shipments" data-label="Shipments">Shipments<span class="lock">&#128274;</span></a>
  <a href="#customs" data-module="customs" data-label="Customs">Customs<span class="lock">&#128274;</span></a>
  <a href="#fleet" data-module="fleet" data-label="Fleet">Fleet<span class="lock">&#128274;</span></a>
  <a href="#customers" data-module="customers" data-label="Customers">Customers<span class="lock">&#128274;</span></a>
  <a href="#users" data-module="users" data-label="Users &amp; roles">Users &amp; roles<span class="lock">&#128274;</span></a>
  <a href="#settings" data-module="settings" data-label="Settings">Settings<span class="lock">&#128274;</span></a></nav>
 <a class="signout" href="/admin/" data-signout>Sign out</a>
</aside>
<div>
 <header class="top"><div class="status"><span class="dot"></span>Connected &middot; eu-south-1</div>
  <div class="who"><span>Signed in as admin.</span><span class="avatar" data-initial>{{ initial }}</span></div></header>
 <section class="content">
  <h1 data-title>Overview</h1><p class="sub">Welcome back, <span data-user>{{ username }}</span>.</p>
  <div class="notice" data-notice {% if not notice %}hidden{% endif %}>{{ notice }}</div>
  <div data-overview>
   <div class="grid">
    <div class="tile" data-endpoint="/api/v1/shipments/today"><div class="k">Shipments today</div><div class="v">&mdash;</div><div class="skel"></div></div>
    <div class="tile" data-endpoint="/api/v1/customs/pending"><div class="k">Pending customs</div><div class="v">&mdash;</div><div class="skel"></div></div>
    <div class="tile" data-endpoint="/api/v1/fleet/active"><div class="k">Trucks on the road</div><div class="v">&mdash;</div><div class="skel"></div></div>
    <div class="tile" data-endpoint="/api/v1/incidents/open"><div class="k">Open incidents</div><div class="v">&mdash;</div><div class="skel"></div></div>
   </div>
   <div class="panel"><h3>Recent departures</h3><div class="skel" style="width:90%"></div><div class="skel" style="width:75%"></div><div class="skel" style="width:82%"></div></div>
  </div>
 </section>
</div></div>"""

ADMIN_HOME = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Dashboard · Nordlys Operations Console</title><style>{{ css|safe }}</style></head>
<body>""" + CONSOLE_HTML + """</body></html>"""

ADMIN_LOGIN = ADMIN_LOGIN.replace("<script>", '<template id="console-tpl">' + CONSOLE_HTML + "</template>\n<script>")


def render_admin_login(failed):
    return render_template_string(ADMIN_LOGIN, failed=failed, css=ADMIN_CSS, logo=ADMIN_LOGO, js=ADMIN_JS,
                                  username="", initial="", notice="")


def render_admin_home(username):
    return render_template_string(ADMIN_HOME, css=ADMIN_CSS, logo=ADMIN_LOGO, username=username,
                                  initial=(username[:1] or "A").upper(),
                                  notice="Some modules could not be loaded: insufficient_scope (role ops-admin lacks shipments:read). Ask IT to update your role.")


# Bait logins for the admin console: (username, password) -> level. Only a successful login is the token.
BAIT_LOGINS = {
    ("admin", "admin"): 1,
    ("admin", LVL2_PASSWORD): 2,
    ("Nami", LVL3_PASSWORD): 3,
    ("Luffy", LVL4_PASSWORD): 4,
    ("Zoro", LVL5_PASSWORD): 5,
}
MAX_SESSIONS = 1000
SESSIONS = OrderedDict()   # fake bearer token -> {"username", "level"}; in memory, oldest dropped first


def check_bait_login(username, password, via):
    """Raise the login alert on a bait credential; record every failed guess in the activity log."""
    level = BAIT_LOGINS.get((username, password))
    if level:
        alert("web.admin_login", client_ip(), level=level, username=username, via=via)
        return level
    activity.record("web", "login failed", client_ip(), user=username,
                    detail=f"{via}: rejected login for {username}",
                    user_agent=request.headers.get("User-Agent", "")[:2048],
                    request_id=getattr(g, "activity_request_id", None))
    return None


@app.route("/admin", methods=["GET", "POST"])
@app.route("/admin/", methods=["GET", "POST"])
def admin():
    """Plain form login. Kept for bots, curl and attack.sh; the page's JS uses the API below."""
    if request.method == "POST":
        username = request.form.get("username", "")
        if check_bait_login(username, request.form.get("password", ""), via="form"):
            return render_admin_home(username)
        return render_admin_login(failed=True), 401
    return render_admin_login(failed=False)


@app.route("/api/v1/auth/login", methods=["POST"])
def api_login():
    """JSON login used by the console frontend. Returns a fake bearer token for the console's API calls."""
    data = request.get_json(silent=True) if request.is_json else request.form
    if data is None or not hasattr(data, "get"):
        return jsonify(error="invalid_request", message="Expected a login object"), 400
    username, password = str(data.get("username", "")), str(data.get("password", ""))
    level = check_bait_login(username, password, via="api")
    if not level:
        return jsonify(error="invalid_credentials", message="Invalid credentials"), 401
    token = "nls_sess_" + secrets.token_urlsafe(24)
    SESSIONS[token] = {"username": username, "level": level}
    while len(SESSIONS) > MAX_SESSIONS:
        SESSIONS.popitem(last=False)
    return jsonify(token=token, token_type="Bearer", expires_in=3600,
                   user={"username": username, "role": "ops-admin", "scopes": ["profile:read"]})


def session_api(session, subpath):
    """Requests made with a console session token: logged per session, never granted any data."""
    sid = request.headers.get("Authorization", "").split()[-1]
    activity.record("web", "console api", client_ip(), user=session["username"], session=sid[:21],
                    detail=f"{request.method} /api/{subpath}",
                    user_agent=request.headers.get("User-Agent", "")[:2048],
                    request_id=getattr(g, "activity_request_id", None))
    if subpath == "v1/me":
        return jsonify(username=session["username"], role="ops-admin", scopes=["profile:read"])
    if subpath == "v1/auth/logout":
        SESSIONS.pop(sid, None)
        return "", 204
    module = subpath.split("/")[1] if subpath.count("/") >= 1 else subpath
    return jsonify(error="insufficient_scope", detail=f"role ops-admin lacks {module}:read"), 403


@app.route("/api/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE"])
def internal_api(subpath):
    auth = request.headers.get("Authorization", "")
    if HONEY_API_KEY in auth or request.args.get("api_key") == HONEY_API_KEY:
        alert("api.honey_key_used", client_ip(), path="/api/" + subpath, method=request.method)
        # Plausible response so the attacker keeps going instead of dropping the key.
        if request.method == "DELETE":
            alert("api.honey_key_used_delete", client_ip(), path="/api/" + subpath, method=request.method)
            return jsonify(
                error="admin access needed",
                detail=f"err: connection to {BAIT_SECRETS_HOST}:{BAIT_SECRETS_PORT} not established",
            ), 403
        return jsonify(error="insufficient_scope", detail="key lacks shipments:read"), 403
    if LVL3_ENV_API_KEY in auth or request.args.get("api_key") == LVL3_ENV_API_KEY and subpath == LVL3_ENV_PATH:
        alert("api.lvl3_env_key_used", client_ip(), path="/api/" + subpath, method=request.method)
        return Response(f"Credentials: Nami:{LVL3_PASSWORD}"), 200
    session = SESSIONS.get(auth.split()[-1]) if auth.startswith("Bearer ") and len(auth.split()) == 2 else None
    if session:
        return session_api(session, subpath)
    alert("random_api_endpoint_accessed", client_ip(), path="/api/" + subpath, method=request.method)
    return jsonify(error="unauthorized"), 401

# ---------- More Random Endpoints ----------
# ---------- files to serve ----------wp_post_vulnerability_attempted

@app.route("/.well-known/acme-challenge/<path:subpath>")
def acme_challenge(subpath):
    if subpath == "444444444444444444":
        alert("web.acme-challenge_bruteforce", client_ip(), path="/.well-known/acme-challenge/" + subpath, method=request.method)
        return Response("challenge response = 67676767676767676767", mimetype="text/plain")
    alert("web.acme-challenge_accessed", client_ip(), path="/.well-known/acme-challenge/" + subpath, method=request.method)
    return jsonify(error="not found"), 404


@app.route("/new/robots.txt")
def robots_txt():
    alert("web.random_endpoint_accessed", client_ip(), path="/new/robots.txt", method=request.method)
    return Response("User-agent: *\nDisallow: /", mimetype="text/plain")

@app.route("/static/x/sitemap.xml")
def sitemap_xml():
    alert("web.random_endpoint_accessed", client_ip(), path="/new/sitemap.xml", method=request.method)
    return Response("<?xml version='1.0' encoding='UTF-8'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'><url><loc>https://www.nordlys-logistics.example</loc></url></urlset>", mimetype="application/xml")

@app.route("/static/favicon.ico")
def favicon_ico():
    alert("web.random_endpoint_accessed", client_ip(), path="/new/favicon.ico", method=request.method)
    return Response("", mimetype="image/x-icon")

@app.route("/wp-content/uploads/2026/12/tonystark.jpg")
def tonystark_jpg():
    alert("web.tony_stark_accessed", client_ip(), path="/wp-content/uploads/2026/12/tonystark.jpg", method=request.method)
    return Response("Tony Stark did this in a cave! With A BOX OF SCRAPS", mimetype="image/jpeg")

@app.route("/wp-content/uploads/<path:subpath>")
def wp_content_uploads(subpath):
    if request.method == "POST":
        alert("web.wp_post_vulnerability_attempted", client_ip(), path="/wp-content/uploads/" + subpath, method=request.method)
        return Response("why are you trying to post here?", mimetype="text/plain")
    alert("web.wp_content_uploads_accessed", client_ip(), path="/wp-content/uploads/" + subpath, method=request.method)
    return Response("This is a random file", mimetype="text/plain")

# ---------- authenticated dashboard (host port published on 127.0.0.1 only) ----------
DASHBOARD = """<!doctype html><title>Honeytoken alerts</title>
""" + activity.STYLE + activity.NAV + """
<h2>Honeytoken alerts (<span id="alert-count">{{ rows|length }}</span>)</h2>
<table><thead><tr><th>Time (UTC)</th><th>Token</th><th>Source IP</th><th>Hostname</th><th>Details</th></tr></thead>
<tbody id="alert-rows">
{% for r in rows %}<tr><td>{{ r.time }}</td><td><b>{{ r.token }}</b></td><td>{{ r.source_ip }}</td>
<td>{{ r.hostname }}</td><td><code>{{ r.details }}</code></td></tr>{% endfor %}</tbody></table>
<div id="session-overview">
""" + activity.SESSION_OVERVIEW + """
</div>
<script>
(function () {
  const alertBody = document.getElementById("alert-rows");
  const alertCount = document.getElementById("alert-count");
  const sessionBox = document.getElementById("session-overview");
  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
  }
  function alertRow(r) {
    return `<tr><td>${esc(r.time)}</td><td><b>${esc(r.token)}</b></td><td>${esc(r.source_ip)}</td>
      <td>${esc(r.hostname || "—")}</td><td><code>${esc(r.details)}</code></td></tr>`;
  }
  function sessionTable(sessions, timeoutMinutes) {
    const rows = (sessions || []).map(s => {
      const cmds = s.source === "web" ? s.request_count : s.n_cmd;
      const span = s.source === "web" ? s.request_duration_seconds
        : (s.connection_duration_seconds != null ? s.connection_duration_seconds : "—");
      const visible = s.visible_page_seconds != null ? s.visible_page_seconds : "—";
      const tokens = (s.honeytokens || []).join(", ");
      return `<tr><td><a href="/activity?session=${encodeURIComponent(s.id)}">${esc(s.source)} / ${esc((s.id || "").slice(0, 16))}</a></td>
        <td>${esc(s.src_ip)}</td><td>${esc((s.start || "").slice(0, 23))}</td><td>${esc((s.last_activity || "").slice(0, 23))}</td>
        <td>${esc(cmds)}</td><td>${esc(span)}</td><td>${esc(visible)}</td><td>${esc(tokens)}</td></tr>`;
    }).join("") || `<tr><td colspan=8>No sessions yet.</td></tr>`;
    return `<h2>Activity sessions and time spent</h2>
<p>Web visits are estimates grouped by IP and user agent, with a new visit after ${esc(timeoutMinutes)} minutes idle.
Request span measures first to last HTTP request; one request has a 0-second span.
Visible-page time is a separate, optional browser estimate bounded by server timestamps.
SSH/DB connection time requires a recorded disconnect; a dash means unavailable.</p>
<table><tr><th>Service / session</th><th>Source IP</th><th>Start (UTC)</th><th>Last activity (UTC)</th>
<th>Requests / commands</th><th>Request span / connection (s)</th><th>Visible page (s)</th><th>Honeytokens</th></tr>
${rows}</table>`;
  }
  async function poll() {
    try {
      const data = await (await fetch("/dashboard?format=json", {credentials: "same-origin"})).json();
      alertBody.innerHTML = (data.rows || []).map(alertRow).join("");
      alertCount.textContent = String((data.rows || []).length);
      sessionBox.innerHTML = sessionTable(data.sessions, data.timeout_minutes);
    } catch (e) {}
  }
  setInterval(poll, 5000);
})();
</script>"""


def _dashboard_rows():
    rows = []
    if os.path.exists(ALERT_LOG):
        with open(ALERT_LOG) as f:
            for line in f:
                e = json.loads(line)
                rest = {k: v for k, v in e.items() if k not in ("time", "token", "source_ip", "hostname")}
                rows.append({
                    "time": e["time"],
                    "token": e["token"],
                    "source_ip": e["source_ip"],
                    "hostname": e.get("hostname") or "—",
                    "details": json.dumps(rest),
                })
    return list(reversed(rows))


@app.route("/dashboard")
def dashboard():
    rows = _dashboard_rows()
    sessions = activity.group_sessions()[:20]
    timeout_minutes = activity.WEB_SESSION_TIMEOUT / 60
    if request.args.get("format") == "json":
        return jsonify(
            rows=rows,
            sessions=[{k: v for k, v in s.items() if k not in ("events", "prompt")} for s in sessions],
            timeout_minutes=timeout_minutes,
        )
    return render_template_string(
        DASHBOARD,
        rows=rows,
        sessions=sessions,
        timeout_minutes=timeout_minutes,
    )


# ---------- Cowrie (SSH jump host) ----------
def handle_cowrie_event(ev):
    """Every Cowrie event goes to the activity log; some also raise an alert."""
    eid, src, sess = ev.get("eventid", ""), ev.get("src_ip", "?"), ev.get("session")
    activity.cowrie_to_activity(ev)
    if eid == "cowrie.login.success" and ev.get("username") == HONEY_SSH_USER:
        alert("ssh.honey_credentials_used", src, at=ev.get("timestamp"), username=ev.get("username"), session=sess)
    elif eid in ("cowrie.command.input", "cowrie.command.failed"):
        cmd = ev.get("input", "")
        if eid == "cowrie.command.input" and any(b in cmd for b in BAIT_FILES):
            alert("ssh.bait_file_read", src, at=ev.get("timestamp"), command=cmd, session=sess)
    elif eid == "cowrie.session.file_download":
        alert("ssh.tool_download", src, at=ev.get("timestamp"), url=ev.get("url"), sha256=ev.get("shasum"), session=sess)


def tail_cowrie():
    activity.follow(COWRIE_LOG, handle_cowrie_event)


# ---------- Postgres honey table ----------
def listen_postgres():
    import psycopg2
    import select

    while True:
        try:
            password = read_secret(DB_PASSWORD_FILE)
            if DB_PASSWORD_FILE and not password:
                raise RuntimeError("Database password secret is missing or empty")
            conn = psycopg2.connect(DB_DSN, **({"password": password} if DB_PASSWORD_FILE else {}))
            conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
            conn.cursor().execute("LISTEN pci_audit;")
            print("listening for Postgres honeytoken notifications (channel pci_audit)", flush=True)
            while True:
                if select.select([conn], [], [], 5) == ([], [], []):
                    continue
                conn.poll()
                while conn.notifies:
                    n = json.loads(conn.notifies.pop(0).payload)
                    alert("db.honey_table_read", n.pop("client", "?"), **n)
        except Exception as e:  # DB not up yet or restarted
            print(f"postgres listener retrying: {e}", flush=True)
            time.sleep(3)


def start_watchers():
    threading.Thread(target=tail_cowrie, daemon=True).start()
    activity.start()  # nginx access log + Postgres statement log
    if DB_DSN:
        threading.Thread(target=listen_postgres, daemon=True).start()


if __name__ == "__main__":
    os.umask(0o077)
    restrict_existing(ALERT_LOG)
    restrict_existing(activity.ACTIVITY_LOG)
    start_watchers()
    threading.Thread(target=serve_lvl3_env, daemon=True).start()
    if TARPIT_PORTS:
        threading.Thread(target=serve_tarpit, daemon=True).start()
    app.run(host="0.0.0.0", port=8080)
