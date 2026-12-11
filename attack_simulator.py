"""
SENTRY Live Attack Simulator (2-Laptop Demo Ready)

Runs realistic attack traffic from Laptop B (Attacker) toward Laptop A (SENTRY Defender)
to trigger SENTRY's Rule-Based, Signature-Based, Flow-Tracking, and ML/Traffic telemetry.

Usage from Laptop B:
    python attack_simulator.py <LAPTOP_A_IP>
    python attack_simulator.py <LAPTOP_A_IP> --mode socket
    python attack_simulator.py <LAPTOP_A_IP> --pause
    python attack_simulator.py <LAPTOP_A_IP> --only scan,telnet,smb,rdp,flood
    python attack_simulator.py --list
"""
import argparse
import socket
import sys
import time


def tcp_connect_probe(target_ip, port, timeout=0.35):
    """Send a real TCP SYN connection probe using standard OS sockets."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect_ex((target_ip, port))
    except OSError:
        pass
    finally:
        sock.close()


def udp_send_probe(target_ip, port, payload):
    """Send a UDP datagram using standard OS sockets."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(payload, (target_ip, port))
    except OSError:
        pass
    finally:
        sock.close()


def scapy_send(packet):
    """Send a crafted Scapy packet safely without crashing on NIC MTU limits."""
    from scapy.all import send

    send(packet, verbose=False)


def attack_port_scan(target_ip, use_scapy):
    """Trigger Rule Engine: Possible Port Scan (>= 10 unique ports in 10s)."""
    ports = range(8000, 8025)
    if use_scapy:
        from scapy.all import IP, TCP

        for port in ports:
            scapy_send(IP(dst=target_ip) / TCP(dport=port, flags="S"))
    else:
        for port in ports:
            tcp_connect_probe(target_ip, port, timeout=0.12)
    return "Sent 25 probes across ports 8000-8024 (triggers HIGH Possible Port Scan)."


def attack_c2_beacon(target_ip, use_scapy):
    """Trigger Rule Engine: Suspicious Port (4444)."""
    if use_scapy:
        from scapy.all import IP, TCP

        scapy_send(IP(dst=target_ip) / TCP(dport=4444, flags="S"))
    else:
        tcp_connect_probe(target_ip, 4444)
    return "Probed TCP port 4444 (triggers Rule: Suspicious Port)."


def attack_telnet(target_ip, use_scapy):
    """Trigger Signature Engine: Telnet Traffic (Insecure Remote Access, Port 23)."""
    if use_scapy:
        from scapy.all import IP, TCP

        scapy_send(IP(dst=target_ip) / TCP(dport=23, flags="S"))
    else:
        tcp_connect_probe(target_ip, 23)
    return "Probed TCP port 23 (triggers Signature: Insecure Remote Access)."


def attack_smb(target_ip, use_scapy):
    """Trigger Signature Engine: SMB Traffic (SMB Activity, Port 445)."""
    if use_scapy:
        from scapy.all import IP, TCP

        scapy_send(IP(dst=target_ip) / TCP(dport=445, flags="S"))
    else:
        tcp_connect_probe(target_ip, 445)
    return "Probed TCP port 445 (triggers Signature: SMB Activity)."


def attack_rdp(target_ip, use_scapy):
    """Trigger Signature Engine: RDP Brute-Force / Remote Desktop Activity (Port 3389)."""
    for _ in range(5):
        if use_scapy:
            from scapy.all import IP, TCP

            scapy_send(IP(dst=target_ip) / TCP(dport=3389, flags="S"))
        else:
            tcp_connect_probe(target_ip, 3389, timeout=0.2)
        time.sleep(0.1)
    return "Sent 5 rapid probes to TCP port 3389 (triggers Signature: Remote Desktop Activity)."


def attack_ftp(target_ip, use_scapy):
    """Trigger Signature Engine: FTP Brute-Force / FTP Activity (Port 21)."""
    for _ in range(5):
        if use_scapy:
            from scapy.all import IP, TCP

            scapy_send(IP(dst=target_ip) / TCP(dport=21, flags="S"))
        else:
            tcp_connect_probe(target_ip, 21, timeout=0.2)
        time.sleep(0.1)
    return "Sent 5 rapid probes to TCP port 21 (triggers Signature: FTP Activity)."


def attack_smtp(target_ip, use_scapy):
    """Trigger Rule Engine: Suspicious Port SMTP Relay Probe (Port 25)."""
    if use_scapy:
        from scapy.all import IP, TCP

        scapy_send(IP(dst=target_ip) / TCP(dport=25, flags="S"))
    else:
        tcp_connect_probe(target_ip, 25)
    return "Probed TCP port 25 (triggers Rule: Suspicious Port - SMTP)."


def attack_vnc(target_ip, use_scapy):
    """Trigger Signature Engine: VNC Unauthorized Access Probe (Port 5900)."""
    if use_scapy:
        from scapy.all import IP, TCP

        scapy_send(IP(dst=target_ip) / TCP(dport=5900, flags="S"))
    else:
        tcp_connect_probe(target_ip, 5900)
    return "Probed TCP port 5900 (triggers Signature: Remote Desktop Activity - VNC)."


def attack_syn_flood(target_ip, use_scapy):
    """Simulate a DoS-like high-rate TCP burst to spike PPS & flow thresholds."""
    burst_count = 120
    if use_scapy:
        from scapy.all import IP, TCP

        for i in range(burst_count):
            scapy_send(IP(dst=target_ip) / TCP(sport=40000 + (i % 50), dport=80, flags="S"))
    else:
        for _ in range(burst_count):
            tcp_connect_probe(target_ip, 80, timeout=0.03)
    return f"Sent {burst_count} rapid TCP SYN/connection bursts to port 80 (spikes PPS & ML flow stats)."


def attack_udp_flood(target_ip, use_scapy):
    """Simulate a high-volume UDP DNS flood / oversized payload burst."""
    payload = b"SENTRY_UDP_FLOOD_" * 80  # ~1360 bytes (stays within standard Ethernet MTU)
    burst_count = 60
    if use_scapy:
        from scapy.all import IP, Raw, UDP

        for i in range(burst_count):
            scapy_send(IP(dst=target_ip) / UDP(sport=50000 + i, dport=53) / Raw(load=payload))
    else:
        for _ in range(burst_count):
            udp_send_probe(target_ip, 53, payload)
    return f"Sent {burst_count} large UDP datagrams to port 53 (spikes bandwidth & UDP analytics)."


def attack_syn_fin(target_ip, use_scapy):
    """Trigger Rule Engine: Suspicious TCP Flags (SYN+FIN set simultaneously)."""
    if not use_scapy:
        return "Skipped (requires --mode scapy for custom TCP SYN+FIN flags)."
    from scapy.all import IP, TCP

    scapy_send(IP(dst=target_ip) / TCP(dport=80, flags="SF"))
    return "Sent crafted TCP SYN+FIN packet to port 80 (triggers Rule: Suspicious TCP Flags)."


def attack_xmas_scan(target_ip, use_scapy):
    """Send an XMAS Tree TCP scan (FIN+PSH+URG flags) across common service ports."""
    if not use_scapy:
        return "Skipped (requires --mode scapy for custom TCP FIN+PSH+URG flags)."
    from scapy.all import IP, TCP

    for port in (22, 80, 443, 8080, 3306):
        scapy_send(IP(dst=target_ip) / TCP(dport=port, flags="FPU"))
    return "Sent XMAS scan packets (FLAGS=FPU) to ports 22, 80, 443, 8080, 3306."


def attack_jumbo_packet(target_ip, use_scapy):
    """Trigger Rule Engine: Oversized Packet (> 9000 bytes) or fragmented UDP burst."""
    jumbo_payload = b"X" * 9500
    if use_scapy:
        from scapy.all import IP, Raw, UDP

        try:
            scapy_send(IP(dst=target_ip) / UDP(dport=53) / Raw(load=jumbo_payload))
            return "Sent 9500-byte raw UDP packet (triggers Rule: Oversized Packet)."
        except Exception as exc:
            # Wi-Fi drivers often reject unfragmented raw frames > 1500B MTU; fall back to socket fragmentation
            udp_send_probe(target_ip, 53, jumbo_payload)
            return f"NIC rejected unfragmented >MTU frame ({exc}); sent fragmented 9500B UDP datagram."
    udp_send_probe(target_ip, 53, jumbo_payload)
    return "Sent 9500-byte fragmented UDP datagram to port 53 (elevates bandwidth & packet logs)."


ATTACK_REGISTRY = [
    ("scan", "Rapid TCP Port Scan (ports 8000-8024)", "Rule Engine (HIGH)", attack_port_scan),
    ("c2", "Malware C2 Beacon (TCP port 4444)", "Rule Engine (MEDIUM)", attack_c2_beacon),
    ("telnet", "Telnet Intrusion Probe (TCP port 23)", "Signature Engine (MEDIUM)", attack_telnet),
    ("smb", "SMB / Lateral Movement Probe (TCP port 445)", "Signature Engine (MEDIUM)", attack_smb),
    ("rdp", "RDP Brute-Force Probe (TCP port 3389)", "Signature Engine (MEDIUM)", attack_rdp),
    ("ftp", "FTP Brute-Force Probe (TCP port 21)", "Signature Engine (LOW)", attack_ftp),
    ("smtp", "SMTP Open-Relay Probe (TCP port 25)", "Rule Engine (MEDIUM)", attack_smtp),
    ("syn_fin", "SYN-FIN Malformed TCP Flag Scan", "Rule Engine (MEDIUM, Scapy)", attack_syn_fin),
    ("xmas", "XMAS Tree TCP Scan (FIN+PSH+URG)", "Live Telemetry (Scapy)", attack_xmas_scan),
    ("syn_flood", "HTTP SYN/Connection Flood Burst (120 pkts)", "Traffic Spike / ML Flow", attack_syn_flood),
    ("udp_flood", "UDP DNS Amplification Burst (60 large pkts)", "Traffic Spike / UDP Stats", attack_udp_flood),
    ("jumbo", "Oversized Jumbo UDP Packet (9500 bytes)", "Rule Engine / Bandwidth", attack_jumbo_packet),
    ("vnc", "VNC Unauthorized Access Probe (TCP port 5900)", "Signature Engine (MEDIUM)", attack_vnc),
]


def can_use_scapy():
    """Return True if Scapy is installed and usable on this machine."""
    try:
        from scapy.all import conf  # noqa: F401
        return True
    except Exception:
        return False


def resolve_mode(requested_mode):
    if requested_mode == "socket":
        return False
    if requested_mode == "scapy":
        return True
    return can_use_scapy()


def print_attack_list():
    print("Available SENTRY Attack Scenarios:")
    for key, title, layer, _ in ATTACK_REGISTRY:
        print(f"  {key:<10} | {title:<45} | {layer}")


def select_attacks(only_arg):
    if not only_arg:
        return ATTACK_REGISTRY
    wanted = {item.strip().lower() for item in only_arg.split(",") if item.strip()}
    selected = [entry for entry in ATTACK_REGISTRY if entry[0] in wanted]
    unknown = wanted - {entry[0] for entry in ATTACK_REGISTRY}
    if unknown:
        print(f"[!] Unknown attack key(s): {', '.join(sorted(unknown))}")
        print("    Run with --list to see valid attack keys.")
        sys.exit(1)
    return selected


def main():
    parser = argparse.ArgumentParser(
        description="SENTRY Live Attack Simulator for 2-Laptop Demonstration"
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target IP address (Laptop A running SENTRY). Example: 192.168.137.1",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "socket", "scapy"],
        default="auto",
        help="Packet mode: 'socket' (no Npcap needed), 'scapy' (raw packets), or 'auto'.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=2.0,
        help="Seconds to wait between attacks when not using --pause (default: 2.0).",
    )
    parser.add_argument(
        "--pause",
        action="store_true",
        help="Wait for ENTER before launching each attack (great for live demo narration).",
    )
    parser.add_argument(
        "--only",
        help="Comma-separated list of attack keys to run (e.g., scan,telnet,smb,syn_flood).",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all available attack scenarios and exit.",
    )
    args = parser.parse_args()

    if args.list:
        print_attack_list()
        return 0

    selected_attacks = select_attacks(args.only)

    target_ip = args.target
    if not target_ip:
        target_ip = input("Enter SENTRY Defender Laptop IP (e.g. 192.168.137.1): ").strip()
    if not target_ip:
        print("[!] Target IP is required.")
        return 1

    use_scapy = resolve_mode(args.mode)
    mode_label = "SCAPY (Raw Packets + Sockets)" if use_scapy else "SOCKET (Pure Python, No Npcap)"

    print("===========================================================")
    print("   SENTRY LIVE ATTACK SIMULATOR (MULTI-VECTOR SUITE)")
    print("===========================================================")
    print(f" Target IP : {target_ip}")
    print(f" Mode      : {mode_label}")
    print(f" Attacks   : {len(selected_attacks)} scenario(s)")
    print("===========================================================")

    for index, (key, title, layer, runner) in enumerate(selected_attacks, start=1):
        if args.pause:
            input(f"\n[PRESS ENTER] Next ({index}/{len(selected_attacks)}): {title} [{layer}] ...")
        elif index > 1:
            time.sleep(args.delay)

        print(f"\n[{index}/{len(selected_attacks)}] Launching [{key}]: {title}...")
        try:
            summary = runner(target_ip, use_scapy)
        except Exception as exc:
            if use_scapy:
                print(f"    [!] Scapy error ({exc}), retrying with socket mode...")
                summary = runner(target_ip, False)
            else:
                summary = f"Failed: {exc}"
        print(f"    -> {summary}")

    print("\n[SUCCESS] All selected attack simulations completed!")
    print("Check Laptop A SENTRY Dashboard -> Alerts, Live Packet Logs & Traffic Charts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
