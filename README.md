# Network Security Gateway (NSG)

### 1. What Is This?
Network Security Gateway (NSG) is a network security and live traffic monitoring system built in Python on Ubuntu WSL.

As networks grow busier, computers face constant threats from port scans, suspicious probes, and sudden traffic spikes before a real attack happens. NSG protects the system by watching live network traffic, blocking unauthorized connections, spotting unusual scan activity in real time, and automatically banning malicious IP addresses—while showing everything live on a web dashboard.

---

### 2. How Is It Built?

System Overview

NSG splits its work into three main parts:

1. Live Packet Sniffer (`packet_capture.py`)
   - Watches live network traffic in real time using Scapy.
   - Ignores the dashboard's own local traffic (port `5000`) so it doesn't count the same requests over and over in a loop.
   - Pulls out key details (source IP, destination IP, ports, and protocol) and sends them to the backend for checking.

2. Three-Layer Security Engine (`main.py`)
   - Layer 1 — Firewall: Checks every packet against basic rules and immediately blocks traffic from unauthorized networks or restricted ports.
   - Layer 2 — Intrusion Detection System (IDS): Watches traffic speed and connection patterns to spot port scans and sudden traffic spikes.
   - Layer 3 — Intrusion Prevention System (IPS): Automatically blocks malicious IP addresses at the system level using Linux `iptables` when an attack is detected.

3. Live Monitoring Dashboard
   - Built with HTML5, Tailwind CSS, JavaScript, and Chart.js.
   - Refreshes every 2 seconds via `/api/metrics` so the screen stays completely in sync with the backend:
     - Live stat cards (total packets checked, allowed traffic, IDS alerts, and blocked IPs).
     - Live Chart.js graph showing IDS alerts and IPS blocks over time.
     - Searchable security event logs with timestamps, IP addresses, protocols, and actions taken.
     - Blocked IPs list showing every IP currently banned by `iptables`.

Tech Stack

| Part | Tools Used |
| :--- | :--- |
| Packet Capture | Python 3, Scapy |
| Backend & Security Rules | Python 3, Flask (REST API) |
| System-Level IP Blocking | Linux `iptables` (Ubuntu WSL) |
| Web Dashboard | HTML5, Tailwind CSS, JavaScript, Chart.js |
| Attack Testing | Nmap (`nmap -sS`) |

Project Files

```text
Network-Security-Gateway/
├── main.py                # Flask backend, 3-layer security engine, and API
├── packet_capture.py      # Scapy live packet sniffer and loop filter
├── templates/             # Dashboard HTML pages
├── static/                # Dashboard JavaScript, Chart.js, and styles
├── requirements.txt       # Required Python libraries
└── README.md              # Project overview and setup guide
```

---

### 3. What Does It Look Like in Action?

> Live Video Demo: [Watch the full system walkthrough and live Firewall, IDS & IPS defense demo on LinkedIn](https://lnkd.in/p/dkgswVg6)

What you will see in the demo:
- Starting the Flask security engine and Scapy packet sniffer on Ubuntu WSL.
- Watching normal live network traffic appear on the dashboard in real time.
- Running a TCP SYN port scan (`nmap -sS`) against the system.
- Seeing the IDS raise an alert, the IPS automatically ban the attacker's IP with `iptables`, and the dashboard update its numbers, graph, logs, and Blocked IPs list immediately.

---

### 4. How Do I Run It?

What You Need First
- A Linux machine or Windows with Ubuntu WSL (WSL 2 recommended)
- Python 3.8+ and `pip`
- Admin/root access (`sudo`), which is needed to capture live packets and update `iptables` firewall rules
- Nmap installed (`sudo apt install nmap`) to run test scans

Step 1: Download the Project
```bash
git clone [https://github.com/Jai1216790/Network-Security-Gateway.git](https://github.com/Jai1216790/Network-Security-Gateway.git)
cd Network-Security-Gateway
```

Step 2: Install Python Libraries
```bash
pip install -r requirements.txt
```

Step 3: Start the Security Engine and Dashboard
```bash
sudo python3 main.py
```
Once it starts, open your browser and go to:
```text
[http://127.0.0.1:5000](http://127.0.0.1:5000)
```

Step 4: Start the Live Packet Sniffer

Open a second Ubuntu WSL terminal in the same folder and run:
```bash
sudo python3 packet_capture.py
```
*(Note: If your code listens on a specific network interface like `eth0` or `ens33`, make sure the interface name in `packet_capture.py` matches what shows up when you run `ip a`.)*

Step 5: Test It with a Simulated Attack

From another terminal or device, run an Nmap SYN scan against your target IP to test the detection and blocking:
```bash
nmap -sS <target-ip>
```
Within 2 seconds, the dashboard will show the alert, log the event, and add the IP to the Blocked IPs list.

---

### Disclaimer
This project was built for learning and defensive security practice. Only run packet capture and Nmap scans on networks and devices you own or have permission to test.
