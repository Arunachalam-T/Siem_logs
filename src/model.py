import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import json
import os
import warnings
warnings.filterwarnings("ignore")

print("=" * 60)
print("  SIEM THREAT DETECTION - ML PIPELINE")
print("=" * 60)

# ── 1. LOAD DATASET ──────────────────────────────────────────
df = pd.read_csv("dataset/siem_logs.csv")
print(f"\n[1] Dataset loaded: {len(df)} records")

# ── 2. FEATURE ENGINEERING ───────────────────────────────────
le = LabelEncoder()
df["event_type_enc"]  = le.fit_transform(df["event_type"])
df["severity_enc"]    = le.fit_transform(df["severity"])
df["protocol_enc"]    = le.fit_transform(df["protocol"])
df["department_enc"]  = le.fit_transform(df["department"])

# IP reputation: flag suspicious external IPs
SUSPICIOUS_IPS = [
    "45.33.32.156", "185.220.101.45", "198.51.100.23",
    "203.0.113.99", "91.108.4.10", "62.102.148.68",
    "194.165.16.11", "77.247.181.163", "192.42.116.16",
    "171.25.193.9"
]
df["suspicious_ip"] = df["source_ip"].isin(SUSPICIOUS_IPS).astype(int)
df["is_odd_hour"]   = df["hour_of_day"].apply(lambda h: 1 if h < 5 or h > 21 else 0)
df["is_weekend"]    = df["day_of_week"].apply(lambda d: 1 if d >= 5 else 0)

FEATURES = [
    "event_type_enc", "severity_enc", "protocol_enc",
    "department_enc", "port", "bytes_transferred",
    "failed_attempts", "hour_of_day", "day_of_week",
    "suspicious_ip", "is_odd_hour", "is_weekend"
]

X = df[FEATURES]
y = df["is_anomaly"]

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

print(f"[2] Features engineered: {len(FEATURES)} features")

# ── 3. ISOLATION FOREST (Unsupervised Anomaly Detection) ─────
print("\n[3] Training Isolation Forest...")
iso = IsolationForest(n_estimators=200, contamination=0.15, random_state=42)
iso_preds = iso.fit_predict(X_scaled)
df["iso_anomaly"] = (iso_preds == -1).astype(int)
df["iso_score"]   = -iso.score_samples(X_scaled)  # higher = more anomalous

iso_acc = accuracy_score(y, df["iso_anomaly"])
print(f"    Isolation Forest Accuracy : {iso_acc:.2%}")

# ── 4. LOGISTIC REGRESSION (Supervised) ──────────────────────
print("\n[4] Training Logistic Regression...")
X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.2, random_state=42, stratify=y
)
lr = LogisticRegression(max_iter=1000, random_state=42)
lr.fit(X_train, y_train)
lr_preds = lr.predict(X_test)
lr_proba = lr.predict_proba(X_test)[:, 1]

lr_acc = accuracy_score(y_test, lr_preds)
print(f"    Logistic Regression Accuracy : {lr_acc:.2%}")
print(f"\n    Classification Report:\n")
print(classification_report(y_test, lr_preds, target_names=["Normal", "Anomaly"]))

# Predict on full dataset
df["lr_anomaly"] = lr.predict(X_scaled)
df["lr_score"]   = lr.predict_proba(X_scaled)[:, 1]

# ── 5. COMBINED RISK SCORE ────────────────────────────────────
df["risk_score"] = (df["iso_score"] * 0.5 + df["lr_score"] * 0.5) * 100
df["risk_score"] = df["risk_score"].clip(0, 100).round(2)

def assign_risk(score):
    if score >= 75: return "Critical"
    elif score >= 50: return "High"
    elif score >= 25: return "Medium"
    else: return "Low"

df["risk_level"] = df["risk_score"].apply(assign_risk)

print(f"\n[5] Risk Scoring Complete")
print(f"    Critical : {len(df[df['risk_level']=='Critical'])}")
print(f"    High     : {len(df[df['risk_level']=='High'])}")
print(f"    Medium   : {len(df[df['risk_level']=='Medium'])}")
print(f"    Low      : {len(df[df['risk_level']=='Low'])}")

# ── 6. EXPORT RESULTS ────────────────────────────────────────
os.makedirs("results", exist_ok=True)

# Full results
df.to_csv("results/results.csv", index=False)

# Top threats (for dashboard alerts)
threats = df[df["risk_level"].isin(["Critical", "High"])].copy()
threats = threats.sort_values("risk_score", ascending=False).head(100)
threats.to_csv("results/top_threats.csv", index=False)

# Summary stats for dashboard
severity_counts = df["severity"].value_counts().to_dict()
event_counts    = df["event_type"].value_counts().head(10).to_dict()
risk_counts     = df["risk_level"].value_counts().to_dict()
hourly_events   = df.groupby("hour_of_day").size().to_dict()
top_ips         = df[df["suspicious_ip"]==1]["source_ip"].value_counts().head(10).to_dict()
daily_events    = df.groupby(df["timestamp"].str[:10]).size().reset_index()
daily_events.columns = ["date", "count"]

summary = {
    "total_events"    : len(df),
    "total_anomalies" : int(df["lr_anomaly"].sum()),
    "critical_threats": int(len(df[df["risk_level"]=="Critical"])),
    "suspicious_ips"  : int(df["suspicious_ip"].sum()),
    "iso_accuracy"    : round(iso_acc * 100, 2),
    "lr_accuracy"     : round(lr_acc * 100, 2),
    "severity_counts" : severity_counts,
    "event_counts"    : event_counts,
    "risk_counts"     : risk_counts,
    "hourly_events"   : {str(k): int(v) for k, v in hourly_events.items()},
    "top_suspicious_ips": top_ips,
    "daily_events"    : daily_events.to_dict(orient="records")
}

with open("results/summary.json", "w") as f:
    json.dump(summary, f, indent=2)

print(f"\n[6] Results exported:")
print(f"    results/results.csv     — full predictions")
print(f"    results/top_threats.csv — top 100 threats")
print(f"    results/summary.json    — dashboard summary")
print("\n✅ ML Pipeline complete! Hand results/ folder to Person 2.")
print("=" * 60)
