"""
Train the ML classifier.

    python train.py                      # uses data/seed.csv
    python train.py --data data/train.csv   # after download_datasets.py
"""
import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

from firewall.classifier import build_pipeline, DEFAULT_MODEL_PATH
from firewall.rules import normalize

parser = argparse.ArgumentParser()
parser.add_argument("--data", default="data/seed.csv")
args = parser.parse_args()

df = pd.read_csv(args.data).dropna()
df["text"] = df["text"].astype(str).map(normalize)
print(f"Loaded {len(df)} rows: {int(df.label.sum())} attacks, {int((df.label == 0).sum())} safe")

# 80% to learn from, 20% to test on (stratify keeps the attack/safe ratio equal)
X_train, X_test, y_train, y_test = train_test_split(
    df["text"], df["label"], test_size=0.2, random_state=42, stratify=df["label"])

pipe = build_pipeline()
pipe.fit(X_train, y_train)

print("\nResults on the 20% test split:")
print(classification_report(y_test, pipe.predict(X_test),
                            target_names=["safe", "attack"], digits=3))

# Retrain on ALL data for the final saved model
pipe.fit(df["text"], df["label"])
Path(DEFAULT_MODEL_PATH).parent.mkdir(exist_ok=True)
joblib.dump(pipe, DEFAULT_MODEL_PATH)
print(f"Saved model -> {DEFAULT_MODEL_PATH}")
