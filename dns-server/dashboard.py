import streamlit as st
import pandas as pd
import pickle
import anthropic
import math

st.set_page_config(page_title="DNS Exfiltration Detector", page_icon="", layout="wide")

@st.cache_resource
def load_models():
    with open('rf_model.pkl', 'rb') as f:
        rf = pickle.load(f)
    with open('feature_names.pkl', 'rb') as f:
        features = pickle.load(f)
    return rf, features

rf, FEATURES = load_models()

API_KEY = "sk-ant-your-real-key-here"
client = anthropic.Anthropic(api_key=API_KEY)

def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f/len(s)) * math.log2(f/len(s)) for f in freq.values())

def extract_features_from_domain(domain):
    domain = domain.rstrip('.')
    labels = domain.split('.')
    subdomain = '.'.join(labels[:-2]) if len(labels) > 2 else ''
    return {
        'subdomain_length': len(subdomain),
        'label_count': len(labels),
        'longest_label': max(len(l) for l in labels),
        'entropy': round(shannon_entropy(subdomain), 4),
        'qtype': 1,
        'answer_count': 0
    }

def generate_alert(record, prediction, probability):
    prompt = f"""You are a network security analyst assistant. A DNS exfiltration detection system has flagged a DNS query.

DNS Query Details:
- Domain queried: {record.get('qname', record.get('domain', 'unknown'))}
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

Be specific, technical but clear."""

    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=300,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text

st.sidebar.title("🔍 DNS Exfiltration Detector")
st.sidebar.markdown("---")
mode = st.sidebar.radio("Mode", [" Dataset Analysis", " Live Query Check"])

if mode == " Dataset Analysis":
    st.title(" DNS Traffic Analysis")
    df = pd.read_csv('dns_features.csv')
    X = df[FEATURES]
    df['prediction'] = rf.predict(X)
    df['confidence'] = rf.predict_proba(X).max(axis=1)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Packets", len(df))
    col2.metric("Tunnel Detected", int(df['prediction'].sum()))
    col3.metric("Normal Traffic", int((df['prediction'] == 0).sum()))
    col4.metric("Avg Confidence", f"{df['confidence'].mean():.1%}")

    st.markdown("---")
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Traffic Distribution")
        counts = df['prediction'].value_counts().rename({0: 'Normal', 1: 'Tunnel'})
        st.bar_chart(counts)
    with col2:
        st.subheader("Entropy vs Subdomain Length")
        st.scatter_chart(df, x='entropy', y='subdomain_length', color='prediction')

    st.markdown("---")
    st.subheader(" Detected Tunnel Queries")
    tunnels = df[df['prediction'] == 1][['qname','entropy','subdomain_length','longest_label','label_count','qtype','confidence']].drop_duplicates('qname').head(20)
    st.dataframe(tunnels, use_container_width=True)

    st.markdown("---")
    st.subheader(" Claude AI Alert Explanation")
    if st.button("Generate Alert for Top Detection"):
        top = tunnels.iloc[0].to_dict()
        with st.spinner("Asking Claude..."):
            explanation = generate_alert(top, 1, top['confidence'])
        st.error(f"** ALERT**: {explanation}")

elif mode == "🔎 Live Query Check":
    st.title("🔎 Live DNS Query Analyzer")
    st.markdown("Enter any domain name to check if it looks like DNS tunneling.")
    domain = st.text_input("Enter domain to analyze:", placeholder="e.g. abc123xyz.tunnel.lab or google.com")

    if st.button("Analyze") and domain:
        features = extract_features_from_domain(domain)
        X_input = pd.DataFrame([features])[FEATURES]
        pred = rf.predict(X_input)[0]
        prob = rf.predict_proba(X_input)[0][pred]

        col1, col2, col3 = st.columns(3)
        col1.metric("Entropy", features['entropy'])
        col2.metric("Subdomain Length", features['subdomain_length'])
        col3.metric("Longest Label", features['longest_label'])
        st.markdown("---")

        if pred == 1:
            st.error(f"🚨 **TUNNEL DETECTED** — Confidence: {prob:.1%}")
        else:
            st.success(f"✅ **NORMAL TRAFFIC** — Confidence: {prob:.1%}")

        with st.spinner("Generating Claude explanation..."):
            features['qname'] = domain
            explanation = generate_alert(features, pred, prob)

        st.markdown("###  Claude Analysis")
        if pred == 1:
            st.error(explanation)
        else:
            st.info(explanation)
