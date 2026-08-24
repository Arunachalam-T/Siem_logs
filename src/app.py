from flask import Flask, render_template, jsonify
import pandas as pd
import json
import os

app = Flask(__name__)

def load_data():
    summary = json.load(open("results/summary.json"))
    threats = pd.read_csv("results/top_threats.csv")
    threats = threats[["timestamp","event_type","severity","source_ip",
                        "username","department","risk_level","risk_score"]].head(50)
    return summary, threats.to_dict(orient="records")

@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/api/summary")
def api_summary():
    summary, _ = load_data()
    return jsonify(summary)

@app.route("/api/threats")
def api_threats():
    _, threats = load_data()
    return jsonify(threats)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
