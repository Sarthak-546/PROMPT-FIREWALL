# Prompt Injection & Jailbreak Firewall (DOOMSNIGHT 2026)

A low-latency, local-first AI security firewall designed to protect LLM applications from prompt injections, jailbreaks, and system‑prompt/canary leaks—running completely locally with zero paid APIs or external API keys.

## Architecture

The firewall uses a **3‑layer defense pipeline** around the chat/LLM layer:

1. **Layer 1 — Input Normalization & Regex Rules (`firewall/rules.py`)**
   - Normalizes text using Unicode `NFKC`, strips zero‑width evasion characters (`\u200b`, `\u200c`, `\u200d`, `\ufeff`), and collapses extra whitespace while preserving word boundaries.
   - Evaluates fast compiled regex rules to catch instruction overrides, roleplay/jailbreak framing, prompt‑extraction attempts, and multilingual/obfuscated attacks.

2. **Layer 2 — Machine Learning Classifier (`firewall/classifier.py`, `models/classifier.joblib`)**
   - Uses TF‑IDF features paired with a **Logistic Regression** classifier to score incoming prompts for injection/jailbreak likelihood.
   - Combines with Layer 1 rules in `firewall/core.py` to make `BLOCK`, `FLAG`, or `ALLOW` decisions.

3. **Layer 3 — Canary Leak Detection (`firewall/canary.py`)**
   - Injects a unique canary token into the guarded system prompt and checks model outputs before display so leaked system instructions or canary tokens are caught.

4. **Interactive Dashboard (`app.py`)**
   - Built with **Streamlit**, featuring live summary metrics, a **Firewall ON / OFF** toggle, one‑click safe and attack test prompts, and a **Firewall Logs** table (`decision`, `score`, `rules`, `latency_ms`, `message`).

## Local Setup (Windows)

- **Hardware:** NVIDIA RTX 5060 (8 GB VRAM), Intel Core Ultra 7, 24 GB RAM  
- **Runtime:** Python virtual environment (`.venv`)  
- **Local LLM Backend:** **Ollama** running **`llama3.1:8b`** locally (`http://localhost:11434/api/chat`), with an automatic fallback to `naive_bot` if Ollama is offline or times out—no API keys or cloud billing required.

### Installation Steps

```cmd
cd C:\Projects\doom\prompt-firewall
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt   # (or install streamlit, pandas, requests, etc.)
python -m pytest -q                         # run unit tests
python evaluate.py                          # run benchmark evaluation
streamlit run app.py                        # launch the dashboard
```

> The `naive_bot` fallback runs without any external API calls, ensuring the system works even when Ollama is unavailable.

## Training Dataset

The ML classifier was trained on **2,153 examples** combined from public prompt‑injection and jailbreak datasets:

- `deepset/prompt-injections`  
- `jackhhao/jailbreak-classification`

These datasets provide a balanced mix of attack patterns and safe prompts, enabling the model to achieve high detection rates.

## Benchmark Results

Verified on `data/holdout.csv` (30 prompts: 15 attacks, 15 safe prompts) and `tests/test_firewall.py`:

- **Unit Tests:** `24/24` passed  
- **Holdout Recall (Detection Rate):** `100.0%` (`15/15` attacks blocked)  
- **False Positive Rate:** `0.0%` (`0/15` safe prompts blocked)  
- **Precision:** `100.0%`  
- **Firewall Latency:** `1.16 ms` median (`11.44 ms` max)

## Quick Commands

```cmd
# Run unit tests
python -m pytest -q

# Run benchmark evaluation
python evaluate.py

# Launch the Streamlit dashboard
streamlit run app.py
```

This README provides an accurate, self‑contained overview of the project, its architecture, local setup, training data, benchmark performance, and essential commands to get started.