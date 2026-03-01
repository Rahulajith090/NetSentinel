from scapy.all import IP, ICMP, TCP, ARP, Ether, sr1, srp, send
import json
from datetime import datetime
import os
import requests
import ipaddress


class Scanner:

    def __init__(self, timeout=2):
        self.timeout = timeout

    # ---------------- ICMP ----------------
    def ping(self, target):
        packet = IP(dst=target) / ICMP()
        response = sr1(packet, timeout=self.timeout, verbose=0)
        return response is not None

    # ---------------- TCP ----------------
    def scan_port(self, target, port):
        packet = IP(dst=target) / TCP(dport=port, flags="S")
        response = sr1(packet, timeout=self.timeout, verbose=0)

        if response and response.haslayer(TCP):
            if response[TCP].flags == 0x12:  # SYN-ACK
                send(IP(dst=target)/TCP(dport=port, flags="R"), verbose=0)
                return "OPEN"
            elif response[TCP].flags == 0x14:  # RST-ACK
                return "CLOSED"

        return "FILTERED"

    # ---------------- ARP ----------------
    def arp_scan(self, network):
        arp = ARP(pdst=network)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp

        result = srp(packet, timeout=self.timeout, verbose=0)[0]

        devices = []
        for sent, received in result:
            devices.append({
                "ip": received.psrc,
                "mac": received.hwsrc
            })

        return devices

    # ---------------- Risk Score ----------------
    def calculate_risk(self, open_ports):
        danger_ports = {
            21: 10,
            23: 10,
            445: 15,
            3389: 12,
            22: 5
        }

        risk_score = 0

        for port in open_ports:
            if port in danger_ports:
                risk_score += danger_ports[port]
            else:
                risk_score += 2

        return risk_score

    # ---------------- Weak Service Check ----------------
    def check_weak_services(self, open_ports):
        weak_services = {
            21: "FTP is insecure. Use SFTP instead.",
            23: "Telnet is insecure. Use SSH instead.",
            445: "SMB can be vulnerable to ransomware.",
            3389: "RDP can be brute-forced. Secure it properly."
        }

        warnings = []

        for port in open_ports:
            if port in weak_services:
                warnings.append(weak_services[port])

        return warnings

    # ---------------- Save Scan History ----------------
    def save_scan_history(self, target, open_ports, risk_score):
        scan_data = {
            "target": target,
            "open_ports": open_ports,
            "risk_score": risk_score,
            "time": str(datetime.now())
        }

        filename = "scan_history.json"

        if os.path.exists(filename):
            with open(filename, "r") as file:
                try:
                    history = json.load(file)
                except:
                    history = []
        else:
            history = []

        history.append(scan_data)

        with open(filename, "w") as file:
            json.dump(history, file, indent=4)

        print("Scan saved successfully.")

    # ---------------- Geo Location ----------------
    def get_geo_location(self, target):

        try:
            ip = ipaddress.ip_address(target)

            if ip.is_private:
                print("Private IP detected. Geo location not available.")
                return None

            url = f"http://ip-api.com/json/{target}"
            response = requests.get(url, timeout=5)
            data = response.json()

            if data["status"] == "success":
                return {
                    "country": data["country"],
                    "isp": data["isp"],
                    "org": data["org"]
                }
            else:
                print("Geo lookup failed.")
                return None

        except Exception as e:
            print("Error getting geo location:", e)
            return None