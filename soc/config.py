import os

BASE_DIR = os.path.dirname(os.path.dirname(__file__))

DATA_PATH = os.path.join(BASE_DIR, "data", "CICIDS2017.csv")
MODEL_PATH = os.path.join(BASE_DIR, "models", "ndr_model.pkl")
DB_URL = os.environ.get("SOC_DB_URL") or f"sqlite:///{os.path.join(BASE_DIR, 'soc.db')}"
