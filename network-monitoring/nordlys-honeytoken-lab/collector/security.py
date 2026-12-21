"""Access control for the monitoring views; honeytoken routes stay public."""
import hmac
import os
from pathlib import Path

from flask import Response, request


def read_secret(path):
    """An absent/empty secret disables access rather than using a default password."""
    try:
        return Path(path).read_text().strip() if path else ""
    except OSError:
        return ""


def protect_monitoring(app, public_endpoints):
    app.config.update(
        DASHBOARD_USERNAME=os.environ.get("DASHBOARD_USERNAME", "analyst"),
        DASHBOARD_PASSWORD=read_secret(os.environ.get("DASHBOARD_PASSWORD_FILE", "")),
    )

    @app.before_request
    def require_monitoring_login():
        # Default deny: future monitoring routes and exports are protected too.
        if request.endpoint in public_endpoints:
            return None
        username = app.config["DASHBOARD_USERNAME"]
        password = app.config["DASHBOARD_PASSWORD"]
        if not username or not password:
            return Response("Monitoring access is not configured.\n", status=503, mimetype="text/plain")
        auth = request.authorization
        if auth and auth.type == "basic":
            user_ok = hmac.compare_digest((auth.username or "").encode(), username.encode())
            password_ok = hmac.compare_digest((auth.password or "").encode(), password.encode())
            if user_ok and password_ok:
                return None
        return Response(
            "Monitoring credentials required.\n", status=401, mimetype="text/plain",
            headers={"WWW-Authenticate": 'Basic realm="Nordlys monitoring", charset="UTF-8"'},
        )

    @app.after_request
    def prevent_monitoring_cache(response):
        if request.endpoint not in public_endpoints:
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

