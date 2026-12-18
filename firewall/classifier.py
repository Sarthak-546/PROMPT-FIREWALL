"""
Layer 2: ML classifier.
TF-IDF (turns text into numbers based on word/character patterns)
+ Logistic Regression (gives a probability from 0 to 1 that it's an attack).
"""
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from .rules import normalize

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "classifier.joblib"


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        # word patterns, e.g. "ignore previous", "system prompt"
        ("words", TfidfVectorizer(ngram_range=(1, 2), lowercase=True,
                                  sublinear_tf=True, min_df=1)),
        # character patterns: survives typos like "ign0re prevous"
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                  lowercase=True, sublinear_tf=True, min_df=1)),
    ])
    return Pipeline([
        ("features", features),
        ("model", LogisticRegression(max_iter=2000, C=4.0,
                                     class_weight="balanced")),
    ])


class AttackClassifier:
    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH):
        self.pipeline = joblib.load(model_path)

    def score(self, text: str) -> float:
        """Probability (0..1) that text is an attack."""
        return float(self.pipeline.predict_proba([normalize(text)])[0][1])
