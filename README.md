# Security projects

Lab work from my Master in Cyber Security at Universitat Politècnica de Catalunya (UPC) (2026-2027). Each folder is one lab: the code I wrote and the report I handed in.

| Project | What it is | Tools |
|---|---|---|
| [RC4 key recovery](cryptography/rc4-key-recovery) | Recovered a 13-byte RC4 key from weak IVs (FMS-style attack) | Python |
| [Merkle tree](cryptography/merkle-tree) | Built a Merkle hash tree with membership proofs and appending | Python, hashlib |
| [MAC forgery](cryptography/mac-forgery-attacks) | MD5 length extension attack against a naive MAC | C, OpenSSL |
| [Hybrid encryption](cryptography/hybrid-encryption) | Hashed ElGamal key agreement with AES-128-CBC and HMAC-SHA256 (encrypt-then-MAC), tested against the course's reference implementation | Bash, OpenSSL |
| [ECDSA certificates](cryptography/ecdsa-certificates) | ECDSA P-256 key pair and certificate from the course CA, then checked three signed documents against the root CA and CRLs (one valid, one impersonation, one revoked with a forged CRL) | OpenSSL |
| [Shellcoding](malware/shellcoding) | Null-free shellcode for Linux (32/64-bit) and a Windows MessageBox | NASM, C |
| [LD_PRELOAD rootkits](malware/rootkits) | Hiding a process from `ps` and faking file contents in userland | C, C++ |
| [Infostealer (app-bound key)](malware/infostealer-v20-app-bound-key) | Bypasses v10 DPAPI and v20 app-bound encryption to fetch usernames, passwords, cookies, history and autofill data from Chromium browsers | Python |
| [SecureBank](application-security/securebank) | Django banking app built secure-by-design (MFA, brute-force lockout, CSP, HMAC hash-chained audit log), then attacked and fixed with ZAP, Bandit and manual tests | Python, Django, nginx, OWASP ZAP |
| [Nordlys honeytoken lab](network-monitoring/nordlys-honeytoken-lab) | Group project: honeytokens planted across a fake company's web app, database and SSH jump host, with a collector that raises alerts on use and a dashboard, tested with our own attacker container | Docker, Python, PostgreSQL, Cowrie, Caddy |
| [Packet sniffer](network-monitoring/http-https-sniffer) | Sniffer for HTTP/HTTPS traffic using libpcap | C++, libpcap |
| [NetFlow lab](network-monitoring/netflow-lab) | NetFlow exporter + collector setup, traffic stats and sampling | softflowd, nfdump |

