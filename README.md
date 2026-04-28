# DNS Exfiltration Detector
An AI-enhanced DNS tunneling detection system built as a Network Security course project for the MS in Cybersecurity program at CCNY Grove School of Engineering.

## Project Overview
This tool monitors DNS traffic, detects DNS tunneling and exfiltration attempts using statistical analysis and machine learning, and uses the Claude API (Anthropic) to generate plain-English alert explanations for security analysts.

## Lab Environment
Three AWS EC2 instances on a private VPC (no public IPs):
| Machine | IP | Role |
|---|---|---|
| dns-server | 10.0.1.114 | BIND9 + Scapy capture |
| attacker | 10.0.1.252 | Iodine + tunnel traffic generation |
| victim | 10.0.1.247 | Normal DNS traffic generation |

## Tech Stack
- **Packet Capture:** Scapy, BIND9
- **ML Models:** Random Forest (supervised), Isolation Forest (anomaly detection)
- **AI Alerts:** Claude API (Anthropic) — claude-sonnet-4-6
- **Dashboard:** Streamlit
- **Lab:** AWS EC2 Private VPC

## Project Structure
dns-project/
├── dns-server/
│   ├── capture_dns.py        # Scapy DNS traffic capture → PCAP
│   ├── extract_features.py   # Feature extraction from PCAP → CSV
│   ├── train_models.py       # ML model training (RF + Isolation Forest)
│   ├── LLM_alert.py          # Claude API alert generation
│   └── dashboard.py          # Streamlit dashboard
├── attacker/
│   └── tunnel_traffic.py     # Iodine-style tunnel query generator
└── victim/
└── normal_traffic.sh     # Normal DNS traffic generat

 ## Features Extracted
| Feature | Description |
|---|---|
| `entropy` | Shannon entropy of subdomain — high = encoded data |
| `subdomain_length` | Total subdomain character length |
| `longest_label` | Length of single longest label |
| `label_count` | Number of dot-separated segments |
| `qtype` | DNS record type (A=1, TXT=16) |
| `answer_count` | Number of answers in response |

## ML Results
| Model | Type | Accuracy |
|---|---|---|
| Random Forest | Supervised | 100% |
| Isolation Forest | Unsupervised (anomaly) | 29% (expected) |

## Setup & Usage

### 1. Install dependencies
```bash
sudo pip3 install scapy pandas scikit-learn anthropic streamlit --break-system-packages
```

### 2. Capture DNS traffic
```bash
sudo python3 capture_dns.py
```

### 3. Extract features
```bash
python3 extract_features.py
```

### 4. Train models
```bash
python3 train_models.py
```

### 5. Set your API key
```bash
export ANTHROPIC_API_KEY="your-key-here"
```

### 6. Run dashboard
```bash
streamlit run dashboard.py --server.port 8501 --server.address 0.0.0.0
```

## Dataset
- 700 labeled DNS packets (298 normal, 402 tunnel)
- Captured from live traffic in isolated AWS VPC
- Normal traffic: 20 real domains × 5 rounds
- Tunnel traffic: 200 Iodine-style encoded queries

## Author
**Ervin Dsouza**
MS Cybersecurity | Grove School of Engineering, CCNY
