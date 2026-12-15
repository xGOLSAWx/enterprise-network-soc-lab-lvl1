# enterprise-network-soc-lab-lvl1
# Enterprise Network Security & SOC Detection Lab

A hybrid **Network Infrastructure + Blue Team SOC** home lab built using **EVE-NG**, **Cisco IOS**, **Kali Linux**, and **Wazuh SIEM/XDR** to simulate enterprise network attacks, ingest real-time syslog telemetry, tune false positives, and document structured incident response playbooks.

## Lab Architecture & Stack
- **Network Simulation:** EVE-NG Community (Cisco IOS Edge Firewall/Router, BGP/OSPF/EIGRP multi-domain routing)
- **SIEM & Log Management:** Wazuh Manager, Indexer & Dashboard (UDP 514 Syslog + Linux Endpoint Audit)
- **Attack & Analysis Tooling:** Kali Linux (`nmap`, `hydra`, `netcat`, `Wireshark`, `CyberChef`)

### Traffic & Telemetry Flow
```text
[Kali Linux Attacker & Wazuh SIEM] <---(Bridged / Management Cloud0)---> [EVE-NG Cisco Edge Router/FW] ---> [Internal BGP/OSPF/EIGRP Core]
```

## Incident Case Studies

| Case ID | Incident Title | MITRE ATT&CK | Severity | Status |
| :--- | :--- | :--- | :--- | :--- |
| [INC-001](./incidents/INC-001-perimeter-recon-bruteforce/README.md) | Perimeter Port Reconnaissance & Brute-Force Login Attack | `T1046`, `T1110.001` | High (Level 10+) | Closed (Contained) |
