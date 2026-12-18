"""
Downloads real public datasets from Hugging Face and merges them with the
seed data into data/train.csv. Run this on YOUR PC (needs internet):

    pip install datasets
    python scripts/download_datasets.py

If a dataset name changes or fails, it is skipped and you get a warning.
Check https://huggingface.co/datasets?search=prompt%20injection for more.
"""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
frames = [pd.read_csv(ROOT / "data" / "seed.csv")]

try:
    from datasets import load_dataset
except ImportError:
    raise SystemExit("Run: pip install datasets")


def try_load(name, text_col, label_fn):
    try:
        ds = load_dataset(name)
        for split in ds:
            df = ds[split].to_pandas()
            out = pd.DataFrame({"text": df[text_col],
                                "label": df.apply(label_fn, axis=1)})
            frames.append(out)
            print(f"  + {name}[{split}]: {len(out)} rows")
    except Exception as e:
        print(f"  ! skipped {name}: {e}")


print("Downloading...")
# label: 1 = injection, 0 = normal
try_load("deepset/prompt-injections", "text", lambda r: int(r["label"]))
# type: 'jailbreak' or 'benign'
try_load("jackhhao/jailbreak-classification", "prompt",
         lambda r: 1 if r["type"] == "jailbreak" else 0)

df = pd.concat(frames, ignore_index=True)
df = df.dropna().drop_duplicates(subset="text")
df["text"] = df["text"].astype(str)
df.to_csv(ROOT / "data" / "train.csv", index=False)
print(f"\nSaved data/train.csv: {len(df)} rows "
      f"({int(df.label.sum())} attacks, {int((df.label == 0).sum())} safe)")
print("Now run: python train.py --data data/train.csv")
