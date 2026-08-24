import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta
import os

random.seed(42)
np.random.seed(42)

# Config
NUM_RECORDS = 50000
START_DATE = datetime(2024, 1, 1)

EVENT_TYPES = [
    "User Login", "User Logout", "Failed Login", "File Access",
    "Firewall Block", "Port Scan Detected", "Privilege Escalation",
    "Data Exfiltration", "Malware Detected", "Brute Force Attempt",
    "SQL Injection Attempt", "XSS Attempt", "Unauthorized Access",
    "System Reboot", "Config Change"
]

SEVERITY_MAP = {
    "User Login": "Low", "User Logout": "Low", "File Access": "Low",
    "System Reboot": "Low", "Config Change": "Medium",
    "Failed Login": "Medium", "Firewall Block": "Medium",
    "Privilege Escalation": "High", "Port Scan Detected": "High",
    "Data Exfiltration": "Critical", "Malware Detected": "Critical",
    "Brute Force Attempt": "Critical", "SQL Injection Attempt": "Critical",
    "XSS Attempt": "High", "Unauthorized Access": "High"
}

PROTOCOLS = ["TCP", "UDP", "HTTP", "HTTPS", "FTP", "SSH", "DNS", "SMTP"]
USERNAMES = [f"user_{i}" for i in range(1, 51)] + ["admin", "root", "guest", "sysadmin"]
DEPARTMENTS = ["Finance", "HR", "IT", "Engineering", "Marketing", "Sales", "Legal"]

# Normal IPs (internal)
INTERNAL_IPS = [f"192.168.{random.randint(0,5)}.{random.randint(1,254)}" for _ in range(30)]

# Suspicious IPs (external/anomalous)
SUSPICIOUS_IPS = [
    "45.33.32.156", "185.220.101.45", "198.51.100.23",
    "203.0.113.99", "91.108.4.10", "62.102.148.68",
    "194.165.16.11", "77.247.181.163", "192.42.116.16",
    "171.25.193.9"
]

def random_ip(is_suspicious=False):
    if is_suspicious:
        return random.choice(SUSPICIOUS_IPS)
    return random.choice(INTERNAL_IPS)

def random_port(event_type):
    common_ports = [22, 80, 443, 3306, 5432, 8080, 21, 25, 53, 3389]
    scan_ports = list(range(1, 1024))
    if "Port Scan" in event_type:
        return random.choice(scan_ports)
    return random.choice(common_ports)

records = []

for i in range(NUM_RECORDS):
    # 85% normal, 15% anomalous
    is_anomaly = random.random() < 0.15
    # Add 5% label noise to make it realistic
    if random.random() < 0.05:
        is_anomaly = not is_anomaly
    event_type = random.choice(EVENT_TYPES)
    if is_anomaly:
        event_type = random.choice([
            "Brute Force Attempt", "Data Exfiltration", "Malware Detected",
            "SQL Injection Attempt", "Port Scan Detected", "Privilege Escalation",
            "Unauthorized Access", "XSS Attempt"
        ])

    severity = SEVERITY_MAP[event_type]
    timestamp = START_DATE + timedelta(
        days=random.randint(0, 180),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59)
    )

    # Anomalies happen more at odd hours
    if is_anomaly and random.random() < 0.6:
        timestamp = timestamp.replace(hour=random.choice([0, 1, 2, 3, 4, 22, 23]))

    source_ip = random_ip(is_suspicious=is_anomaly)
    dest_ip = random_ip(is_suspicious=False)

    failed_attempts = 0
    if "Brute Force" in event_type or "Failed Login" in event_type:
        failed_attempts = random.randint(5, 50) if is_anomaly else random.randint(1, 3)

    bytes_transferred = 0
    if "Data Exfiltration" in event_type:
        bytes_transferred = random.randint(500000, 50000000)
    elif "File Access" in event_type:
        bytes_transferred = random.randint(100, 10000)
    else:
        bytes_transferred = random.randint(0, 5000)

    records.append({
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "event_type": event_type,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": dest_ip,
        "username": random.choice(USERNAMES),
        "department": random.choice(DEPARTMENTS),
        "protocol": random.choice(PROTOCOLS),
        "port": random_port(event_type),
        "bytes_transferred": bytes_transferred,
        "failed_attempts": failed_attempts,
        "hour_of_day": timestamp.hour,
        "day_of_week": timestamp.weekday(),
        "is_anomaly": int(is_anomaly)  # 1 = anomaly, 0 = normal (label for ML)
    })

df = pd.DataFrame(records)
df = df.sort_values("timestamp").reset_index(drop=True)

os.makedirs("dataset", exist_ok=True)
df.to_csv("dataset/siem_logs.csv", index=False)

print(f"✅ Dataset generated: {len(df)} records")
print(f"   Normal events : {len(df[df['is_anomaly']==0])}")
print(f"   Anomalies     : {len(df[df['is_anomaly']==1])}")
print(f"   Saved to      : dataset/siem_logs.csv")
print(f"\nColumns: {list(df.columns)}")
