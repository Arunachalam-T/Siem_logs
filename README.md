# 🛡️ SIEM Threat Detection System

A Machine Learning–powered **Security Information and Event Management (SIEM)** system that detects anomalous network events and security threats using an ensemble of supervised and unsupervised ML models, served via a real-time interactive Flask dashboard.

---

## 📁 Project Structure

```
SIEM-Threat-Detection/
├── src/
│   ├── generate_dataset.py   # Synthetic SIEM log generator (50,000 records)
│   ├── model.py              # ML pipeline (Isolation Forest + Logistic Regression)
│   └── app.py                # Flask API serving the dashboard
├── templates/
│   └── dashboard.html        # Interactive threat monitoring dashboard
├── requirements.txt          # Python dependencies
└── README.md
```

---

## ⚙️ How It Works

### Step 1 — Generate Dataset
```bash
python src/generate_dataset.py
```
Creates `dataset/siem_logs.csv` with **50,000** synthetic SIEM log records:
- **85% normal** events (logins, file access, etc.)
- **15% anomalous** events (brute force, data exfiltration, malware, etc.)
- Features: timestamp, event type, severity, source IP, protocol, bytes transferred, failed attempts, hour/day

### Step 2 — Run ML Pipeline
```bash
python src/model.py
```
Trains two models and outputs results to `results/`:
| Model | Type | Purpose |
|---|---|---|
| Isolation Forest | Unsupervised | Anomaly detection without labels |
| Logistic Regression | Supervised | Classification using labeled data |

Combined risk scoring assigns each event a level: **Critical / High / Medium / Low**

### Step 3 — Launch Dashboard
```bash
python src/app.py
```
Visit `http://localhost:5000` to view the live threat dashboard.

---

## 📊 API Endpoints

| Route | Description |
|---|---|
| `GET /` | Serves the dashboard HTML |
| `GET /api/summary` | Returns aggregated stats (accuracy, risk counts, top IPs, etc.) |
| `GET /api/threats` | Returns top 50 critical/high threat records |

---

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Generate data
python src/generate_dataset.py

# 3. Train models
python src/model.py

# 4. Launch dashboard
python src/app.py
```

---

## 🔧 Requirements

- Python 3.8+
- flask
- pandas
- numpy
- scikit-learn

---

## 📌 Notes

- The `dataset/` and `results/` folders are **not tracked by git** (they are auto-generated).
- Re-run `generate_dataset.py` and `model.py` to regenerate them locally.
