import math
import csv
from scapy.all import rdpcap, DNS, DNSQR, DNSRR

def shannon_entropy(s):
    """Higher entropy = more random = more likely encoded/tunneled data"""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f/len(s)) * math.log2(f/len(s)) for f in freq.values())

def extract_features(pkt):
    if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR)):
        return None

    dns = pkt[DNS]
    qname = pkt[DNSQR].qname.decode(errors='ignore').rstrip('.')
    labels = qname.split('.')

    # --- Subdomain features ---
    subdomain = '.'.join(labels[:-2]) if len(labels) > 2 else ''
    subdomain_length = len(subdomain)
    label_count = len(labels)
    longest_label = max(len(l) for l in labels)
    entropy = shannon_entropy(subdomain)

    # --- Query type ---
    qtype = pkt[DNSQR].qtype  # 1=A, 16=TXT, 28=AAAA, etc.

    # --- Response features ---
    answer_count = dns.ancount
    is_tunnel = 1 if b'tunnel.lab' in pkt[DNSQR].qname else 0

    return {
        'qname': qname,
        'subdomain_length': subdomain_length,
        'label_count': label_count,
        'longest_label': longest_label,
        'entropy': round(entropy, 4),
        'qtype': qtype,
        'answer_count': answer_count,
        'label': is_tunnel
    }

# --- Load PCAP and extract ---
print("[*] Loading dns_capture.pcap...")
pkts = rdpcap('dns_capture.pcap')

rows = []
for pkt in pkts:
    features = extract_features(pkt)
    if features:
        rows.append(features)

# --- Save to CSV ---
fieldnames = ['qname','subdomain_length','label_count','longest_label','entropy','qtype','answer_count','label']
with open('dns_features.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print(f"[*] Extracted {len(rows)} records")
print(f"[*] Saved to dns_features.csv")

# --- Quick preview ---
print("\n--- Sample tunnel record ---")
tunnel = next(r for r in rows if r['label'] == 1)
for k,v in tunnel.items():
    print(f"  {k}: {v}")

print("\n--- Sample normal record ---")
normal = next(r for r in rows if r['label'] == 0)
for k,v in normal.items():
    print(f"  {k}: {v}")
