"""JSONL following with private, durable offsets in the collector's data volume."""
import hashlib
import json
import os
from pathlib import Path
import threading


def follow(path, handler, state_dir, poll=0.5, stop=None, skip_existing=False):
    stop = stop or threading.Event()
    state_dir = Path(state_dir)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_file = state_dir / (hashlib.sha256(str(path).encode()).hexdigest() + ".json")
    existed = os.path.exists(path)
    stream = None

    def save(inode, offset):
        temporary = state_file.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump({"inode": inode, "offset": offset}, output)
        os.replace(temporary, state_file)

    try:
        while not stop.is_set():
            if stream is None:
                try:
                    stream = open(path, "rb")
                except FileNotFoundError:
                    stop.wait(poll)
                    continue
                stat = os.fstat(stream.fileno())
                inode = stat.st_ino
                try:
                    state = json.loads(state_file.read_text())
                except (OSError, ValueError):
                    state = {}
                offset = state.get("offset", 0)
                if state.get("inode") == inode and isinstance(offset, int) and 0 <= offset <= stat.st_size:
                    stream.seek(offset)
                elif not state and existed and skip_existing:
                    # First upgrade: earlier records already exist in activity.jsonl.
                    stream.seek(0, os.SEEK_END)
                save(inode, stream.tell())
                skip_existing = False
            position = stream.tell()
            line = stream.readline()
            if line.endswith(b"\n"):
                try:
                    event = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    pass  # A complete invalid line must not block all later activity.
                else:
                    handler(event)
                save(inode, stream.tell())
                continue
            stream.seek(position)  # Keep a partial JSON line until the writer finishes it.
            stop.wait(poll)
            try:
                stat = os.stat(path)
                if stat.st_ino != inode or stat.st_size < position:
                    stream.close()
                    stream = None
            except FileNotFoundError:
                pass
    finally:
        if stream is not None:
            stream.close()
