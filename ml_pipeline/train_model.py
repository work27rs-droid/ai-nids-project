import os
import glob
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from xgboost import XGBClassifier

csv_files = glob.glob("data/*.csv")
if not csv_files:
    raise FileNotFoundError("No CSV files found in ml_pipeline/data/. Please add your dataset CSV first!")

df = pd.concat([pd.read_csv(f) for f in csv_files], ignore_index=True)
df.columns = df.columns.str.strip()

SELECTED_FEATURES = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets',
    'Total Backward Packets', 'Total Length of Fwd Packets',
    'Total Length of Bwd Packets', 'Fwd Packet Length Max',
    'Fwd Packet Length Mean', 'Bwd Packet Length Max',
    'Flow Bytes/s', 'Flow Packets/s', 'SYN Flag Count',
    'ACK Flag Count', 'Packet Length Mean', 'Average Packet Size'
]

df = df[SELECTED_FEATURES + ['Label']].copy()
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)
df['Label'] = df['Label'].str.strip()

print("Class Distribution:\n", df['Label'].value_counts())

X = df[SELECTED_FEATURES]
y = df['Label']

label_encoder = LabelEncoder()
y_encoded = label_encoder.fit_transform(y)

X_train, X_test, y_train, y_test = train_test_split(
    X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

model = XGBClassifier(
    n_estimators=150, max_depth=6, learning_rate=0.1,
    subsample=0.8, colsample_bytree=0.8, random_state=42, n_jobs=-1
)

print("\nTraining XGBoost Model...")
model.fit(X_train_scaled, y_train)

y_pred = model.predict(X_test_scaled)
print(f"\nAccuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%")
print("\nClassification Report:\n", classification_report(y_test, y_pred, target_names=label_encoder.classes_))
print("\nConfusion Matrix:\n", confusion_matrix(y_test, y_pred))

joblib.dump(model, "../backend/model_artifacts/nids_xgb_model.pkl")
joblib.dump(scaler, "../backend/model_artifacts/scaler.pkl")
joblib.dump(label_encoder, "../backend/model_artifacts/label_encoder.pkl")
joblib.dump(SELECTED_FEATURES, "../backend/model_artifacts/features.pkl")

print("\n✅ Done! Model saved to backend/model_artifacts/")
