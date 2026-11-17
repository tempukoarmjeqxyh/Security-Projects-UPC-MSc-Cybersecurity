# NetFlow lab

Course: Network Monitoring and Analysis

**Task:** Set up a NetFlow exporter and collector on Linux and look at the collected traffic.

**What I did:** Exported flows from my network interface with `softflowd`, collected them with `nfcapd`, then used `nfdump` to list the flows and find the top 20 IPs by traffic volume. Afterwards I switched both sides to 1-in-10 packet sampling and checked that the collector reported it correctly.

This one is just the report, since the lab was setup and analysis rather than code.

[Full report (PDF)](report.pdf)
