# HTTP/HTTPS packet sniffer

Course: Network Monitoring and Analysis

A small packet sniffer in C++ using libpcap. It captures outgoing traffic to ports 80 and 443 using a BPF filter, parses the Ethernet and IP headers itself, and prints a timestamp, source, destination and packet length for each packet.

```
g++ sniffer.cpp -o sniffer -lpcap
sudo ./sniffer
curl -4 https://example.com    # in another terminal, to generate traffic
```
