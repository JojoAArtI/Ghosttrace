import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest

class AnomalyModel:
    def __init__(self, model_path: str):
        self.model_path = Path(model_path).expanduser()
        self.model = None

    def train(self, features_list: list):
        # features_list is a list of lists
        if not features_list:
            return
        
        self.model = IsolationForest(contamination=0.1, random_state=42)
        self.model.fit(features_list)

    def save_model(self):
        if self.model:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self.model, self.model_path)

    def load_model(self) -> bool:
        if self.model_path.exists():
            try:
                self.model = joblib.load(self.model_path)
                return True
            except Exception:
                return False
        return False

    def score(self, features: list) -> float:
        if not self.model:
            raise ValueError("Model is not loaded or trained.")
        
        # Isolation forest returns anomaly score between -1 and 1
        # lower values are more anomalous
        # decision_function gives positive for normal, negative for anomaly
        decision_score = self.model.decision_function([features])[0]
        
        # Convert to 0-100 where 100 is most anomalous
        # decision_score is roughly between -0.5 and 0.5
        normalized = (0.5 - decision_score) * 100
        return max(0, min(100, normalized))
