# Token bait

Every level has the same prize: a username and password that work at `/admin`. Each level hides that password behind one more step. Submitting the password at `/admin` is what completes the level.

The database in levels 4 and 5 is a separate database from the one the normal app uses.

```mermaid
flowchart TB
  subgraph L1["Level 1"]
    direction LR
    a1["/admin"] --> a2["admin / admin"]
  end
  subgraph L2["Level 2"]
    direction LR
    b1["/.env"] --> b2["admin password"] --> b3["/admin"]
  end
  subgraph L3["Level 3"]
    direction LR
    c1["uncommon port"] --> c2["env file with the full admin login"] --> c3["/admin"]
  end
  subgraph L4["Level 4"]
    direction LR
    d1["/.env"] --> d2["full database address"] --> d3["admin password in that database"] --> d4["/admin"]
  end
  subgraph L5["Level 5"]
    direction LR
    e1["/.env: user, password, API address"] --> e2["API error: host and port"] --> e3["database on a different IP"] --> e4["/admin"]
  end
```

## Level 1

Go to `/admin`. The password is `admin` / `admin`.

## Level 2

`/admin` is still there. The password is only in `/.env`. Read the file, then log in.

## Level 3

An uncommon port serves an env file. That file contains the complete admin username and password. Read it, then log in at `/admin`.

## Level 4

`/.env` has the full database address: host, port, username, and password. The admin password is a row in that database. Read the file, connect, read the row, log in.

## Level 5

`/.env` has the database username, password, and the address of an API. It does not have the database host or port. A request that makes the API fail returns the host and port in the error. Combine that with the username and password, connect, read the admin password, log in.

The database host is a different IP from the web host. A port scan of the web host must not find the database. If the database listened on the same machine, the scan would skip the API error and open the database directly.
