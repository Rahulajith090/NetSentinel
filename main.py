import argparse
from scanner import Scanner


def main():
    parser = argparse.ArgumentParser(description="Simple Network Scanner")

    parser.add_argument("target", help="Target IP or Network")
    parser.add_argument("-t", "--type", choices=["icmp", "tcp", "arp"], required=True)
    parser.add_argument("-p", "--port", type=int)

    args = parser.parse_args()
    scanner = Scanner()

    # ---------------- ICMP ----------------
    if args.type == "icmp":

        print("\n" + "="*40)
        print("        NETWORK SCAN REPORT")
        print("="*40)

        print(f"\nTarget: {args.target}")

        if scanner.ping(args.target):
            print("Status: UP")
        else:
            print("Status: DOWN")
            return

        geo = scanner.get_geo_location(args.target)
        if geo:
            print("\n----- Geo Location -----")
            print("Country:", geo["country"])
            print("ISP:", geo["isp"])
            print("Organization:", geo["org"])

        print("\n✔ Scan completed")

    # ---------------- TCP ----------------
    elif args.type == "tcp":

        open_ports = []

        # Scan single port
        if args.port:
            result = scanner.scan_port(args.target, args.port)
            if result == "OPEN":
                open_ports.append(args.port)

        # Scan default ports
        else:
            ports = [21, 22, 80, 443]
            for port in ports:
                result = scanner.scan_port(args.target, port)
                if result == "OPEN":
                    open_ports.append(port)

        # Check if host is alive
        if not scanner.ping(args.target):
            print("Target is DOWN. Scan aborted.")
            return

        risk = scanner.calculate_risk(open_ports)

        # ---------------- REPORT ----------------
        print("\n" + "="*40)
        print("        NETWORK SCAN REPORT")
        print("="*40)

        print(f"\nTarget: {args.target}")
        print("Status: UP")

        print("\n----- Open Ports -----")
        if open_ports:
            for port in open_ports:
                print(f"{port} → OPEN")
        else:
            print("No open ports found.")

        print("\n----- Risk Analysis -----")
        print("Risk Score:", risk)

        if risk > 20:
            print("Risk Level: HIGH")
        elif risk > 10:
            print("Risk Level: MEDIUM")
        else:
            print("Risk Level: LOW")

        warnings = scanner.check_weak_services(open_ports)
        if warnings:
            print("\n----- Weak Service Warning -----")
            for w in warnings:
                print("⚠", w)

        geo = scanner.get_geo_location(args.target)
        if geo:
            print("\n----- Geo Location -----")
            print("Country:", geo["country"])
            print("ISP:", geo["isp"])
            print("Organization:", geo["org"])

        scanner.save_scan_history(args.target, open_ports, risk)

        print("\n✔ Scan stored successfully")

    # ---------------- ARP ----------------
    elif args.type == "arp":

        devices = scanner.arp_scan(args.target)

        print("\n" + "="*40)
        print("        NETWORK SCAN REPORT")
        print("="*40)

        print(f"\nNetwork: {args.target}")
        print("\n----- Active Devices -----")
        print("IP Address\t\tMAC Address")
        print("---------------------------------------")

        for device in devices:
            print(f"{device['ip']}\t\t{device['mac']}")

        print("\n✔ ARP scan completed")


if __name__ == "__main__":
    main()