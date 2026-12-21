#!/usr/bin/env python3
"""Generate private monitoring/DB passwords. Re-running preserves existing values."""
import argparse
import os
from pathlib import Path
import secrets


def setup(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    for name in ("dashboard_password", "postgres_password"):
        path = directory / name
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or not path.read_text().strip():
                raise ValueError(f"Expected a non-empty regular secret file: {path}")
            path.chmod(0o600)
        else:
            with os.fdopen(fd, "w") as stream:
                stream.write(secrets.token_hex(32) + "\n")
        print(f"Ready: {path} (password not printed)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parents[1] / ".secrets")
    setup(parser.parse_args().directory)
