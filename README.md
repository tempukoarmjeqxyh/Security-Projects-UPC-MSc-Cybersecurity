# Security projects

Lab work from my Master in Cyber Security at UPC (2026). Each folder is one lab: the code I wrote and the report I handed in.

| Project | What it is | Tools |
|---|---|---|
| [RC4 key recovery](cryptography/rc4-key-recovery) | Recovered a 13-byte RC4 key from weak IVs (FMS-style attack) | Python |
| [Merkle tree](cryptography/merkle-tree) | Built a Merkle hash tree with membership proofs and appending | Python, hashlib |
| [MAC forgery](cryptography/mac-forgery-attacks) | MD5 length extension attack against a naive MAC | C, OpenSSL |
| [Shellcoding](malware/shellcoding) | Null-free shellcode for Linux (32/64-bit) and a Windows MessageBox | NASM, C |
| [LD_PRELOAD rootkits](malware/rootkits) | Hiding a process from `ps` and faking file contents in userland | C, C++ |
| [Packet sniffer](network-monitoring/http-https-sniffer) | Sniffer for HTTP/HTTPS traffic using libpcap | C++, libpcap |
| [NetFlow lab](network-monitoring/netflow-lab) | NetFlow exporter + collector setup, traffic stats and sampling | softflowd, nfdump |

The malware code is for lab use only. It was written and tested in VMs as part of the course.
