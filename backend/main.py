from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Any
import joblib
import numpy as np
import pandas as pd
import shap
from datetime import datetime, timezone

app = FastAPI(title="AI-Powered NIDS Inference API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

model = joblib.load("model_artifacts/nids_xgb_model.pkl")
scaler = joblib.load("model_artifacts/scaler.pkl")
label_encoder = joblib.load("model_artifacts/label_encoder.pkl")
FEATURES = joblib.load("model_artifacts/features.pkl")

explainer = shap.TreeExplainer(model)

recent_alerts: List[Dict[str, Any]] = []
total_analyzed_count: int = 0


class NetworkFlow(BaseModel):
    src_ip: str = "192.168.1.10"
    dst_ip: str = "10.0.0.5"
    features: Dict[str, float]


@app.get("/")
def health_check():
    return {
        "status": "online",
        "model": "XGBoost-NIDS",
        "classes": list(label_encoder.classes_)
    }


@app.post("/predict-flow")
def predict_single_flow(flow: NetworkFlow):
    global total_analyzed_count
    total_analyzed_count += 1

    row = [flow.features.get(feat, 0.0) for feat in FEATURES]
    X_df = pd.DataFrame([row], columns=FEATURES)
    X_scaled = scaler.transform(X_df)

    pred_idx = int(model.predict(X_scaled)[0])
    probs = model.predict_proba(X_scaled)[0]
    confidence = float(np.max(probs))
    label = str(label_encoder.inverse_transform([pred_idx])[0])

    shap_values = explainer.shap_values(X_scaled)
    if isinstance(shap_values, list):
        class_shap = shap_values[pred_idx][0]
    else:
        class_shap = shap_values[0, :, pred_idx] if shap_values.ndim == 3 else shap_values[0]

    top_indices = np.argsort(np.abs(class_shap))[::-1][:2]
    reasons = [f"{FEATURES[i]} ({row[i]:.2f})" for i in top_indices]

    alert_record = {
        "id": total_analyzed_count,
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "dst_port": int(flow.features.get("Destination Port", 0)),
        "prediction": label,
        "confidence": round(confidence * 100, 2),
        "severity": "HIGH" if label != "BENIGN" and confidence > 0.85 else ("MEDIUM" if label != "BENIGN" else "LOW"),
        "xai_reasons": reasons
    }

    recent_alerts.insert(0, alert_record)
    if len(recent_alerts) > 100:
        recent_alerts.pop()

    return alert_record


@app.get("/live-feed")
def get_live_feed():
    return {"alerts": recent_alerts, "total_count": total_analyzed_count}


@app.post("/clear-feed")
def clear_live_feed():
    global total_analyzed_count
    recent_alerts.clear()
    total_analyzed_count = 0
    return {"status": "cleared"}


@app.post("/analyze-csv")
async def analyze_batch_csv(file: UploadFile = File(...)):
    df = pd.read_csv(file.file, low_memory=False)
    df.columns = df.columns.str.strip()
    df = df.loc[:, ~df.columns.duplicated()]

    matched_cols = [c for c in FEATURES if c in df.columns]
    warning_msg = None

    if len(matched_cols) < 10:
        warning_msg = f"Untrained Schema Detected: Only {len(matched_cols)}/15 CIC-IDS2017 feature columns found. Predictions may not reflect unseen attack types."

    for col in FEATURES:
        if col not in df.columns:
            df[col] = 0.0
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df = df.dropna(subset=["Destination Port", "Flow Duration"]).copy()
    if len(df) == 0:
        return {
            "total_flows": 0,
            "summary": {"Untrained / Incompatible Format": 1},
            "warning": "This CSV does not contain CIC-IDS2017 numeric flow features.",
            "sample_results": []
        }

    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    X_scaled = scaler.transform(df[FEATURES])
    preds = model.predict(X_scaled)
    probs = np.max(model.predict_proba(X_scaled), axis=1)
    labels = label_encoder.inverse_transform(preds)

    final_labels = [
        "Unknown / Untrained Threat" if probs[i] < 0.85 else str(labels[i])
        for i in range(len(labels))
    ]

    if not warning_msg and "Unknown / Untrained Threat" in final_labels:
        warning_msg = "Low-confidence flows detected (<85% probability) — likely unseen attack types outside BENIGN, DDoS, and PortScan."

    summary = pd.Series(final_labels).value_counts().to_dict()
    results = []
    for i in range(min(len(df), 50)):
        results.append({
            "row": i + 1,
            "dst_port": int(df.iloc[i]["Destination Port"]),
            "prediction": final_labels[i],
            "confidence": round(float(probs[i]) * 100, 2)
        })

    return {"total_flows": len(df), "summary": summary, "warning": warning_msg, "sample_results": results}
