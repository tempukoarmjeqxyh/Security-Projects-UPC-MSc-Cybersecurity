#!/usr/bin/env python3
"""Turn Cowrie's stock fake filesystem into the Nordlys jump host.

Cowrie stores the fake directory tree AND the file contents in one pickle.
This script takes the stock pickle from the Cowrie image and:
  * removes the default user "phil" (a well-known Cowrie fingerprint),
  * adds the user "deploy" to /etc/passwd, /etc/group and /etc/shadow,
  * creates /home/deploy with dotfiles plus every file under jumphost/honeyfs/home/deploy
    (.bash_history, .aws/credentials, ...), contents embedded in the pickle.

Usage: python3 scripts/patch_cowrie_fs.py <stock fs.pickle> <honeyfs dir> <output fs.pickle>
Only the Python standard library is needed.
"""
import os
import pickle
import sys
import time

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2
UID = GID = 1000
NOW = int(time.time())


def child(node, name):
    return next((c for c in node[A_CONTENTS] if c[A_NAME] == name), None)


def find(tree, path):
    node = tree
    for part in [p for p in path.split("/") if p]:
        node = child(node, part)
        if node is None:
            raise KeyError(path)
    return node


def new_dir(name, mode=0o40755, age_days=0):
    return [name, T_DIR, UID, GID, 4096, mode, NOW - age_days * 86400, [], None, None]


def new_file(name, data, mode=0o100644, age_days=0):
    return [name, T_FILE, UID, GID, len(data), mode, NOW - age_days * 86400, data, None, None]


def put(parent, entry):
    parent[A_CONTENTS] = [c for c in parent[A_CONTENTS] if c[A_NAME] != entry[A_NAME]]
    parent[A_CONTENTS].append(entry)
    return entry


def rewrite_etc(tree, name, drop_user, add_line):
    f = find(tree, "/etc/" + name)
    if not isinstance(f[A_CONTENTS], bytes):
        print(f"warning: /etc/{name} has no embedded contents, skipped")
        return
    lines = [l for l in f[A_CONTENTS].decode().splitlines() if not l.startswith(drop_user + ":")]
    # group memberships such as "sudo:x:27:phil" move to the new user
    new_user = add_line.split(":")[0]
    lines = [l.replace(":" + drop_user, ":" + new_user).replace("," + drop_user, "," + new_user) for l in lines]
    lines.append(add_line)
    f[A_CONTENTS] = ("\n".join(lines) + "\n").encode()
    f[A_SIZE] = len(f[A_CONTENTS])


def main(stock, honeyfs, out):
    with open(stock, "rb") as fh:
        tree = pickle.load(fh)

    # 1. Replace the default user phil with deploy.
    home = find(tree, "/home")
    home[A_CONTENTS] = [c for c in home[A_CONTENTS] if c[A_NAME] != "phil"]
    rewrite_etc(tree, "passwd", "phil", "deploy:x:1000:1000:Nordlys Deploy,,,:/home/deploy:/bin/bash")
    rewrite_etc(tree, "group", "phil", "deploy:x:1000:")
    try:
        rewrite_etc(tree, "shadow", "phil", "deploy:$y$j9T$3nQf0sZ8hTqk2V1mW9xYc.$Hq0r6c8yZpLwM2kT1vN4bJ7sX9eA5dF3gR6uI2oP8lK:20050:0:99999:7:::")
    except KeyError:
        pass

    # 2. Build /home/deploy from every file under honeyfs/home/deploy
    #    (.profile, .bashrc, .bash_history, .aws/credentials, ...).
    deploy = put(home, new_dir("deploy", 0o40750, age_days=412))

    base = os.path.join(honeyfs, "home", "deploy")
    added = []
    for dirpath, _dirs, files in os.walk(base):
        rel = os.path.relpath(dirpath, base)
        parent = deploy
        if rel != ".":
            for part in rel.split(os.sep):
                parent = child(parent, part) or put(parent, new_dir(part, 0o40700, age_days=300))
        for name in sorted(files):
            with open(os.path.join(dirpath, name), "rb") as fh:
                data = fh.read()
            mode = 0o100600 if name in ("credentials", ".bash_history", "id_rsa") else 0o100644
            put(parent, new_file(name, data, mode, age_days=3))
            added.append(os.path.normpath(os.path.join("/home/deploy", rel, name)))

    with open(out, "wb") as fh:
        pickle.dump(tree, fh)
    print(f"wrote {out}; added: {', '.join(added)}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
