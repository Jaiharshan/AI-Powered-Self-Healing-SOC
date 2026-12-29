import math
import os
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from joblib import dump, load

from .config import DATA_PATH, MODEL_PATH

_MODEL_CACHE = {
    "mtime": None,
    "model": None,
    "features": None,
}


def load_cicids_data(path: str = DATA_PATH):
    print(f"[+] Loading data from: {path}")
    df = pd.read_csv(path)

    df.columns = df.columns.str.strip()

    label_col = "Label"

    if label_col not in df.columns:
        raise ValueError(f"Expected '{label_col}' in CSV. Found: {list(df.columns)}")

    df["binary_label"] = df[label_col].apply(
        lambda x: 0 if "BENIGN" in str(x).upper() else 1
    )

    feature_cols = [c for c in df.columns if c not in [label_col, "binary_label"]]

    X = (
        df[feature_cols]
        .apply(pd.to_numeric, errors="coerce")
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0)
    )

    y = df["binary_label"].astype(int)

    print(f"[+] Loaded {len(df)} rows, {X.shape[1]} features")
    return X, y, feature_cols


def train_ndr_model():
    X, y, feature_cols = load_cicids_data()

    max_rows = 200_000
    if len(X) > max_rows:
        print(f"[+] Downsampling to {max_rows} rows for faster training")
        X = X.sample(max_rows, random_state=42)
        y = y.loc[X.index]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    print("[+] Training RandomForest model...")
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        n_jobs=-1,
        random_state=42,
    )
    clf.fit(X_train, y_train)

    print("[+] Evaluating model...")
    y_pred = clf.predict(X_test)
    print(classification_report(y_test, y_pred))

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    dump({"model": clf, "features": feature_cols}, MODEL_PATH)
    print(f"[+] Model saved to: {MODEL_PATH}")


def load_ndr_model():
    global _MODEL_CACHE

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"Missing model file: {MODEL_PATH}. Train it via: python train_ndr.py"
        )

    mtime = os.path.getmtime(MODEL_PATH)
    if _MODEL_CACHE["model"] is None or _MODEL_CACHE["mtime"] != mtime:
        data = load(MODEL_PATH)
        _MODEL_CACHE = {
            "mtime": mtime,
            "model": data["model"],
            "features": data["features"],
        }

    return _MODEL_CACHE["model"], _MODEL_CACHE["features"]


def _feature(name: str, value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        number = math.nan
    if not math.isfinite(number):
        raise ValueError(f"feature '{name}' must be a finite number")
    return number


def predict_flow(flow_dict: dict):
    model, feature_cols = load_ndr_model()

    row = {col: _feature(col, flow_dict.get(col, 0.0)) for col in feature_cols}
    X = pd.DataFrame([row], columns=feature_cols)

    proba = float(model.predict_proba(X)[0][1])
    is_attack = proba >= 0.5

    return {"is_attack": bool(is_attack), "probability": proba}
