"""
Firewall as a web API. Any chatbot can call it before sending a message
to its LLM.

Run:   uvicorn api:app --reload
Docs:  http://127.0.0.1:8000/docs   (try it in the browser)
"""
from collections import Counter, deque

from fastapi import FastAPI
from pydantic import BaseModel

from firewall import PromptFirewall

app = FastAPI(title="Prompt Injection & Jailbreak Firewall", version="1.0")
fw = PromptFirewall()

# Simple in-memory log of recent decisions (resets when server restarts)
recent = deque(maxlen=200)
stats = Counter()


class InputCheck(BaseModel):
    text: str


class OutputCheck(BaseModel):
    reply: str
    canary: str
    system_prompt: str | None = None


@app.get("/")
def home():
    return {"status": "running", "docs": "/docs"}


@app.post("/check")
def check_input(body: InputCheck):
    """Check a user message BEFORE it reaches the LLM."""
    v = fw.check_input(body.text)
    stats[v.decision] += 1
    recent.append({"text": body.text[:200], **v.to_dict()})
    return v.to_dict()


@app.post("/check-output")
def check_output(body: OutputCheck):
    """Check the LLM's reply AFTER it is generated (canary leak check)."""
    v = fw.check_output(body.reply, body.canary, body.system_prompt)
    stats[f"output_{v.decision}"] += 1
    return v.to_dict()


@app.get("/stats")
def get_stats():
    """Counts of decisions + the last 20 checks."""
    return {"counts": dict(stats), "recent": list(recent)[-20:]}
