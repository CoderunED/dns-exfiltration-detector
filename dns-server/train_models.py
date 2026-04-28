import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import pickle

# --- Load features ---
print("[*] Loading dns_features.csv...")
df = pd.read_csv('dns_features.csv')
print(f"[*] Dataset shape: {df.shape}")
print(f"[*] Label distribution:\n{df['label'].value_counts()}\n")

FEATURES = ['subdomain_length', 'label_count', 'longest_label', 'entropy', 'qtype', 'answer_count']
X = df[FEATURES]
y = df['label']

# --- Train/test split ---
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"[*] Train size: {len(X_train)} | Test size: {len(X_test)}\n")

# -------------------------------------------------------
# MODEL 1: Random Forest Classifier
# Supervised — learns from labeled normal/tunnel examples
# -------------------------------------------------------
print("=" * 50)
print("MODEL 1: Random Forest Classifier")
print("=" * 50)
rf = RandomForestClassifier(n_estimators=100, random_state=42)
rf.fit(X_train, y_train)
y_pred = rf.predict(X_test)

print(classification_report(y_test, y_pred, target_names=['Normal', 'Tunnel']))
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nFeature Importances:")
for feat, imp in sorted(zip(FEATURES, rf.feature_importances_), key=lambda x: -x[1]):
    print(f"  {feat:<20} {imp:.4f}")

# -------------------------------------------------------
# MODEL 2: Isolation Forest
# Unsupervised — detects anomalies without labels
# Useful for catching novel tunnel tools we haven't seen
# -------------------------------------------------------
print("\n" + "=" * 50)
print("MODEL 2: Isolation Forest (Anomaly Detection)")
print("=" * 50)
iso = IsolationForest(contamination=0.4, random_state=42)
iso.fit(X_train)
iso_pred = iso.predict(X_test)
# Isolation Forest returns -1 (anomaly) or 1 (normal)
# Convert to 1 (tunnel) or 0 (normal) to match our labels
iso_pred_converted = [1 if p == -1 else 0 for p in iso_pred]

print(classification_report(y_test, iso_pred_converted, target_names=['Normal', 'Tunnel']))
print("Confusion Matrix:")
print(confusion_matrix(y_test, iso_pred_converted))

# --- Save models ---
print("\n[*] Saving models...")
with open('rf_model.pkl', 'wb') as f:
    pickle.dump(rf, f)
with open('iso_model.pkl', 'wb') as f:
    pickle.dump(iso, f)
with open('feature_names.pkl', 'wb') as f:
    pickle.dump(FEATURES, f)

print("[*] Saved: rf_model.pkl, iso_model.pkl, feature_names.pkl")
print("\n[*] Training complete.")
