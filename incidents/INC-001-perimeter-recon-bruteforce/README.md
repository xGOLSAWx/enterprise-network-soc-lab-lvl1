
# SOC Incident Report [INC-001]: Perimeter Reconnaissance & Brute-Force Attack Analysis

## 1. Case Metadata
- **Incident ID:** INC-001
- **Date & Time Window:** December 15, 2026 (`08:33:16` – `08:50:41`)
- **Severity:** High (Wazuh Rule Level `10` — Brute Force Correlation)
- **Verdict:** True Positive
- **Status:** Closed — Contained & Remediated
- **Target Assets:**
  - `R1` (`172.20.13.65/16` — Cisco IOS Perimeter Router in EVE-NG)
  - `kali` (`127.0.0.1` / `172.20.x.x` — Linux Host & Wazuh SIEM Manager)
- **MITRE ATT&CK Techniques & Tactics:**
  - `TA0006` — **Credential Access** (`T1110.001` Brute Force: Password Guessing)
  - `TA0008` — **Lateral Movement** (`T1021.004` Remote Services: SSH)
  - `TA0007` — **Discovery** (`T1046` Network Service Discovery)

---

## 2. Executive Summary
During active SIEM monitoring in **Wazuh (`v4.14`)**, a surge of **104 authentication failure alerts** and **23 authentication success events** (out of **402 total alerts**) was detected across the lab environment. Correlation in the **Threat Hunting** and **MITRE ATT&CK** modules identified automated password-guessing attacks (`hydra`) targeting both the EVE-NG Cisco IOS perimeter router (`172.20.13.65`, port `23/tcp`) and the Linux SSH daemon (`22/tcp`). Wazuh escalated the rapid authentication failures to **Severity Level 10** under Rules **`5763`** (*sshd: brute force trying to get access to the system*) and **`2502`** (*syslog: User missed the password more than one time*).

---

## 3. Lab Topology & Telemetry Pipeline

### Network Topology (EVE-NG)
- Perimeter router `R1` (`e0/0`) is assigned `172.20.13.65/16` via DHCP and bridged to the local LAN through `Management(Cloud0)` (`Net`).
- Remote syslog is forwarded over **UDP port `514`** to `wazuh-remoted` on the Kali SIEM host.

![EVE-NG Topology](./screenshots/01-eveng-topology.png)

### Infrastructure & SIEM Configuration Commands
```ios
! Cisco IOS Perimeter Router (R1)
enable
configure terminal
hostname EDGE-FW-R1
interface Ethernet0/0
 ip address dhcp
 no shutdown
!
login block-for 60 attempts 3 within 30
login on-failure log
login on-success log
!
logging source-interface Ethernet0/0
logging trap informational
logging host <172.20.xx.x KALI_WAZUH_IP>
end
write memory
```

```xml
<!-- /var/ossec/etc/ossec.conf on Kali Linux -->
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>172.20.0.0/16</allowed-ips>
</remote>
```

---

## 4. Attack Simulation & Timeline

1. **`08:33:16` – `08:33:47` (Telnet Credential Attack against `R1`):**
   Executed Hydra against `telnet://172.20.13.65:23` using a custom wordlist (`~/mini-pass.txt`).
   ```bash
   hydra -l cisco -P ~/mini-pass.txt -t 2 telnet://172.20.13.65
   ```
   ![Hydra Telnet Attack](./screenshots/02-hydra-telnet-attack.png)

2. **`08:43:47` – `08:43:58` (SSH Brute Force against Linux Endpoint):**
   Started the local `sshd` service (`sudo systemctl start ssh`) and launched a 4-thread Hydra brute-force attack against `ssh://127.0.0.1:22`.
   ```bash
   sudo systemctl start ssh
   printf "123456\npassword\nadmin\nletmein\nqwerty\n111111\nwelcome\nmonkey\ndragon\nmaster\n" > /tmp/mini-pass.txt
   hydra -l root -P /tmp/mini-pass.txt -t 4 ssh://127.0.0.1
   ```
   ![Hydra SSH Attack](./screenshots/03-hydra-ssh-bruteforce.png)

---

## 5. SIEM Detection & Forensic Log Analysis

### A. Threat Hunting Overview
The Wazuh Threat Hunting dashboard recorded **402 total alerts**, **104 authentication failures**, and **23 authentication successes**, highlighting spikes in **Password Guessing**, **SSH**, and **Brute Force** activity.

![Wazuh Threat Hunting Overview](./screenshots/04-wazuh-threat-hunting-overview.png)

### B. Alert Correlation & Key Rule IDs Observed
Inspecting the event stream between `08:45:00` and `08:48:30` confirmed multi-stage detection across host and network telemetry:

| Timestamp | Rule ID | Severity Level | Description |
| :--- | :--- | :--- | :--- |
| `08:46:25.666` | **`5763`** | **Level 10 (High)** | `sshd: brute force trying to get access to the system. Authentication failed.` |
| `08:46:29.887` | **`2502`** | **Level 10 (High)** | `syslog: User missed the password more than one time` |
| `08:47:07.646` | **`533`** | **Level 7 (Medium)** | `Listened ports status (netstat) changed (new port opened or closed).` |
| `08:46:29.667` | **`5760`** | **Level 5 (Low)** | `sshd: authentication failed.` |
| `08:46:27.666` | **`5557`** | **Level 5 (Low)** | `unix_chkpwd: Password check failed.` |

![Wazuh Events Table](./screenshots/05-wazuh-events-rule-5763.png)

### C. Deep-Dive Document Inspection (Rule `533` — Port Exposure)
Expanding the `Document Details` for Rule `533` verified that `tcp 0.0.0.0:22` (`sshd`) was newly exposed alongside `udp 0.0.0.0:514` (`wazuh-remoted`), confirming how Wazuh tracks unauthorized or newly opened listening sockets in real time.

![Wazuh Document Details](./screenshots/06-wazuh-document-details.png)

### D. MITRE ATT&CK Framework Mapping
The Wazuh MITRE ATT&CK module automatically categorized the attack chain under **Credential Access** and **Lateral Movement**, isolating **Password Guessing**, **SSH**, and **Brute Force** as the top active techniques.

![Wazuh MITRE ATT&CK Dashboard](./screenshots/07-wazuh-mitre-dashboard.png)

https://github.com/xGOLSAWx/enterprise-network-soc-lab-lvl1/blob/main/incidents/INC-001-perimeter-recon-bruteforce/screenshots/08-wazuh-mitre-dashboard.png
---


## 6. Containment & Remediation Recommendations
1. **Decommission Telnet (`23/tcp`) on Network Devices:** Disable cleartext Telnet on `R1` (`transport input ssh` on `line vty 0 4`) and enforce strong cryptographic credentials (`enable secret`).
2. **Harden SSH Daemon Configuration:** Set `PermitRootLogin no`, disable password authentication in favor of SSH key pairs (`PasswordAuthentication no`), and deploy `Fail2Ban` or Wazuh Active Response to automatically block offending source IPs.
3. **Restrict Management Plane Access:** Apply an ingress management ACL (`access-class MGMT-ONLY in`) on router VTY lines and perimeter interfaces so administrative ports (`22/tcp`) are reachable only from authorized SOC/admin jump hosts.
4. **Tune False-Positive Telnet Banners:** Note that unauthenticated Telnet banner prompts on Cisco IOS can trigger false-positive matches in automated tools like Hydra when login authentication is not bound to VTY lines—always verify `login local` or AAA authentication on VTY lines.
