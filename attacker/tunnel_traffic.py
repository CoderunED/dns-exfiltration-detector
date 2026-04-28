from scapy.all import IP, UDP, DNS, DNSQR, send
import random
import string
import time

DNS_SERVER = "10.0.1.114"

def random_encoded_label(length):
    """Simulates base32-encoded data chunks like Iodine uses"""
    chars = string.ascii_lowercase + string.digits
    return ''.join(random.choices(chars, k=length))

def send_tunnel_query():
    # Iodine-style: long encoded subdomains under a tunnel domain
    chunk1 = random_encoded_label(random.randint(20, 40))
    chunk2 = random_encoded_label(random.randint(10, 20))
    qname = f"{chunk1}.{chunk2}.tunnel.lab"

    pkt = IP(dst=DNS_SERVER) / UDP(dport=53) / DNS(
        rd=1,
        qd=DNSQR(qname=qname, qtype="TXT")  # Iodine uses TXT/NULL records
    )
    send(pkt, verbose=False)
    print(f"[+] Tunnel query: {qname}")

print("[*] Sending tunnel-like DNS queries...")
for i in range(200):
    send_tunnel_query()
    time.sleep(0.1)  # High frequency — another tunnel fingerprint

print("[*] Tunnel traffic done.")
