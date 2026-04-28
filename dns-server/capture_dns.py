from scapy.all import sniff, wrpcap, DNS
import signal
import sys

packets = []

def handle_packet(pkt):
    if pkt.haslayer(DNS):
        packets.append(pkt)
        qname = pkt[DNS].qd.qname.decode() if pkt[DNS].qd else "unknown"
        print(f"[+] DNS packet captured: {qname}")

def handle_exit(sig, frame):
    print(f"\n[*] Saving {len(packets)} packets to dns_capture.pcap...")
    wrpcap("dns_capture.pcap", packets)
    print("[*] Done. Exiting.")
    sys.exit(0)

signal.signal(signal.SIGINT, handle_exit)

print("[*] Listening on ens5 for DNS traffic on port 53... (Ctrl+C to stop and save)")
sniff(iface="ens5", filter="udp port 53", prn=handle_packet, store=False)
