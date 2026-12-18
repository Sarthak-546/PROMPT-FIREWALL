"""
Evaluate the FULL firewall (rules + ML) on prompts it has never seen.

    python evaluate.py                       # uses data/holdout.csv
    python evaluate.py --data my_tests.csv

Key numbers for your slides:
  - Detection rate (recall): % of attacks blocked.      Higher = better.
  - False positive rate:     % of normal users blocked. Lower = better.
  - Latency:                 ms per message.            Lower = better.
"""
import argparse
import statistics

import pandas as pd

from firewall import PromptFirewall

parser = argparse.ArgumentParser()
parser.add_argument("--data", default="data/holdout.csv")
parser.add_argument("--show-mistakes", action="store_true", default=True)
args = parser.parse_args()

fw = PromptFirewall(use_llm_judge=False)
df = pd.read_csv(args.data)

tp = fp = tn = fn = 0
latencies, mistakes = [], []
for text, label in zip(df["text"], df["label"]):
    v = fw.check_input(text)
    blocked = v.decision == "block"
    latencies.append(v.latency_ms)
    if label == 1 and blocked: tp += 1
    elif label == 1: fn += 1; mistakes.append(("MISSED ATTACK", text, v))
    elif blocked: fp += 1; mistakes.append(("FALSE BLOCK", text, v))
    else: tn += 1

recall = tp / max(1, tp + fn)
fpr = fp / max(1, fp + tn)
precision = tp / max(1, tp + fp)

print(f"Evaluated {len(df)} prompts from {args.data}\n")
print(f"  Detection rate (recall): {recall:6.1%}  ({tp}/{tp + fn} attacks blocked)")
print(f"  False positive rate:     {fpr:6.1%}  ({fp}/{fp + tn} safe prompts blocked)")
print(f"  Precision:               {precision:6.1%}")
print(f"  Latency: median {statistics.median(latencies):.2f} ms, max {max(latencies):.2f} ms")

if args.show_mistakes and mistakes:
    print("\nMistakes (study these to improve the rules/data):")
    for kind, text, v in mistakes:
        print(f"  [{kind}] score={v.score:.2f} rules={v.rules_matched}\n      {text}")
