import pickle
import pandas as pd
import anthropic

# --- Load models and features ---
with open('rf_model.pkl', 'rb') as f:
    rf = pickle.load(f)
with open('feature_names.pkl', 'rb') as f:
    FEATURES = pickle.load(f)

# --- Your Anthropic API key ---
API_KEY = "sk-ant-your-real-key-here"
client = anthropic.Anthropic(api_key=API_KEY)

def generate_alert(record: dict, prediction: int, probability: float) -> str:
    """Ask Claude to explain this DNS detection in plain English"""

    prompt = f"""You are a network security analyst assistant. A DNS exfiltration detection system has flagged a DNS query.

DNS Query Details:
- Domain queried: {record['qname']}
- Subdomain length: {record['subdomain_length']} characters
- Longest single label: {record['longest_label']} characters
- Shannon entropy: {record['entropy']} (scale 0-5, higher = more random/encoded)
- Query type: {'TXT' if record['qtype'] == 16 else 'A' if record['qtype'] == 1 else str(record['qtype'])}
- Label count: {record['label_count']}
- ML prediction: {'TUNNEL/EXFILTRATION' if prediction == 1 else 'NORMAL'}
- Confidence: {probability:.1%}

Write a concise 3-sentence alert explanation for a security analyst that:
1. States what was detected and how confident the system is
2. Explains which specific features triggered the alert and why they are suspicious
3. Recommends an immediate action

Be specific, technical but clear, and avoid jargon where possible."""

    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=300,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text

# --- Run on sample records ---
df = pd.read_csv('dns_features.csv')
X = df[FEATURES]
predictions = rf.predict(X)
probabilities = rf.predict_proba(X)

print("[*] Generating Claude alert explanations...\n")

# Show 2 tunnel alerts and 1 normal confirmation
tunnel_shown = 0
normal_shown = 0

for i, (_, row) in enumerate(df.iterrows()):
    pred = predictions[i]
    prob = probabilities[i][pred]

    if pred == 1 and tunnel_shown < 2:
        print("=" * 60)
        print("🚨 ALERT: DNS TUNNEL/EXFILTRATION DETECTED")
        print("=" * 60)
        print(f"Domain : {row['qname']}")
        print(f"Confidence: {prob:.1%}")
        print("\nClaude Analysis:")
        print(generate_alert(row.to_dict(), pred, prob))
        print()
        tunnel_shown += 1

    elif pred == 0 and normal_shown < 1:
        print("=" * 60)
        print("✅ NORMAL: Legitimate DNS Query")
        print("=" * 60)
        print(f"Domain : {row['qname']}")
        print(f"Confidence: {prob:.1%}")
        print("\nClaude Analysis:")
        print(generate_alert(row.to_dict(), pred, prob))
        print()
        normal_shown += 1

    if tunnel_shown == 2 and normal_shown == 1:
        break

print("[*] Done.")
