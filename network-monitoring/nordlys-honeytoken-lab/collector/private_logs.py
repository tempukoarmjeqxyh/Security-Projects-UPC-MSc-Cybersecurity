"""Append JSON records with owner-only permissions, including existing log files."""
import json
import os
import threading

_lock = threading.Lock()


def append_json(path, event):
    with _lock:
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(event) + "\n")


def restrict_existing(path):
    """Tighten logs from an earlier version before serving monitoring requests."""
    try:
        os.chmod(path, 0o600)
    except FileNotFoundError:
        pass

