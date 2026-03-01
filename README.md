# 🛡 NetSentinel – Lightweight Network Threat Assessment Scanner

## 📌 Overview

NetSentinel is a Python-based command-line network security tool built using Scapy.  
It performs host discovery, TCP SYN port scanning, risk analysis, weak service detection, geo-location lookup, and scan history tracking.

Unlike traditional port scanners that only list open ports, NetSentinel provides basic security intelligence by analyzing exposed services and classifying overall risk levels.

---

## 🚀 Features

- 🔍 ICMP Host Discovery (Ping)
- 📡 TCP SYN Port Scanning (Half-Open Scan)
- 🖧 ARP Local Network Scanning
- 📊 Risk Score Calculation (Low / Medium / High)
- ⚠ Weak Service Detection (FTP, Telnet, SMB, RDP)
- 🌍 Geo Location Lookup for Public IP Addresses
- 📁 Scan History Tracking using JSON

---

## 🧠 Technical Concepts Used

- TCP 3-Way Handshake
- SYN / ACK / RST Flags
- ICMP Protocol
- ARP Protocol (Layer 2)
- Private vs Public IP Addressing
- JSON File Handling
- REST API Integration
- Basic Risk Modeling

---

## 🏗 Project Architecture
User Input
↓
ICMP Host Check
↓
TCP SYN Port Scan
↓
Risk Score Calculation
↓
Weak Service Detection
↓
Geo Location Lookup (Public IP Only)
↓
Save Scan History
↓
Generate Final Report

---

## 🛠 Installation

### 1️⃣ Clone Repository
https://github.com/Rahulajith090/NetSentinel.git
cd NetSentinel

### 2️⃣ Install Dependencies
pip install -r requirements.txt

---

## 📦 Requirements

- Python 3.x
- Scapy
- Requests

---

## ▶ Usage

### 🔹 ICMP Scan
sudo python3 main.py 8.8.8.8 -t icmp


### 🔹 TCP Port Scan


sudo python3 main.py 8.8.8.8 -t tcp


### 🔹 ARP Network Scan (Local Network Only)


sudo python3 main.py 192.168.1.0/24 -t arp

---

## 📊 Example Output
NETWORK SCAN REPORT

Target: 8.8.8.8
Status: UP

----- Open Ports -----
22 → OPEN
80 → OPEN

----- Risk Analysis -----
Risk Score: 12
Risk Level: MEDIUM

----- Weak Service Warning -----
⚠ Telnet is insecure. Use SSH instead.

----- Geo Location -----
Country: United States
ISP: Google LLC


---

## 📁 Scan History

Scan results are stored in:
scan_history.json

This allows monitoring changes in network exposure over time.

---

## 🔐 Security Note

- TCP scanning is performed using SYN scan (half-open scan).
- ARP scanning works only within the local network.
- Geo location lookup works only for public IP addresses.

---

## ⚠ Disclaimer

This tool is developed for educational and authorized security testing purposes only.  
Do not use it on networks without proper permission.

---

## 🚀 Future Improvements

- Multithreading for faster scanning
- CVE vulnerability database integration
- Web-based dashboard interface
- Real-time monitoring mode
- Email alert system

---

## 👨‍💻 Author

Rahul Ajith  
B.Tech Computer Science  
Cybersecurity Enthusiast