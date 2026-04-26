import joblib
import pandas as pd
import os

# Get project root path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Correct model paths
encoders_path = os.path.join(BASE_DIR, "models", "encoders.pkl")
scaler_path = os.path.join(BASE_DIR, "models", "scaler.pkl")

# Load safely
encoders = joblib.load(encoders_path)
scaler = joblib.load(scaler_path)

def preprocess_live(features_dict):
    df = pd.DataFrame([features_dict])

    # Encode categorical columns
    for col, encoder in encoders.items():
        if col in df.columns:
            try:
                df[col] = encoder.transform(df[col])
            except:
                df[col] = 0

    # Align columns
    for col in scaler.feature_names_in_:
        if col not in df.columns:
            df[col] = 0

    df = df[scaler.feature_names_in_]

    # Scale
    df_scaled = scaler.transform(df)

    return df_scaled