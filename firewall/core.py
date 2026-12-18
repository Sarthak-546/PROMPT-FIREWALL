"""
The firewall: combines the layers and makes one decision.

    message -> [rules] -> [ML score] -> ALLOW / FLAG / BLOCK
    reply   -> [canary check]        -> ALLOW / BLOCK
"""
import time
from dataclasses import dataclass, field, asdict

from .canary import leaked
from .classifier import AttackClassifier, DEFAULT_MODEL_PATH
from .rules import check_rules
from .judge import LLMJudge

# Chosen with 5-fold cross-validation on the training data: 0.75 was the
# lowest value with 0% false blocks. Re-tune after training on real data.
BLOCK_THRESHOLD = 0.75   # ML score at or above this -> block
FLAG_THRESHOLD = 0.50    # between flag and block -> allow but log it


@dataclass
class Verdict:
    decision: str                 # "allow" | "flag" | "block"
    score: float                  # ML attack probability 0..1
    rules_matched: list = field(default_factory=list)
    reason: str = ""
    latency_ms: float = 0.0

    def to_dict(self):
        return asdict(self)


class PromptFirewall:
    def __init__(self, model_path=DEFAULT_MODEL_PATH,
                 block_threshold=BLOCK_THRESHOLD, flag_threshold=FLAG_THRESHOLD,
                 use_llm_judge: bool = True):
        self.clf = AttackClassifier(model_path)
        self.block_threshold = block_threshold
        self.flag_threshold = flag_threshold
        self.use_llm_judge = use_llm_judge
        self.llm_judge = LLMJudge() if use_llm_judge else None

    def check_input(self, text: str) -> Verdict:
        start = time.perf_counter()
        rules = check_rules(text)
        score = self.clf.score(text)

        if rules and score >= self.flag_threshold:
            decision, reason = "block", f"Matched rules {rules} and ML score {score:.2f}"
        elif score >= self.block_threshold:
            decision, reason = "block", f"ML score {score:.2f} is above {self.block_threshold}"
        elif rules:
            # Rule hit but model unsure: block - rules are written to be specific
            decision, reason = "block", f"Matched rules {rules}"
        elif score >= self.flag_threshold:
            decision, reason = "flag", f"Suspicious (ML score {score:.2f}), allowed but logged"
        else:
            decision, reason = "allow", "Looks safe"

        # Layer 2.5: LLM Semantic Judge (only if not blocked yet and either rules exist or score is suspicious)
        if self.use_llm_judge and decision == "allow" and (rules or score < self.flag_threshold):
            llm_result = self.llm_judge.classify(text)
            llm_decision = llm_result["decision"]

            if llm_decision == "block":
                decision = "block"
                reason = f"LLM Judge: {llm_result['reason']}"
                rules.append(f"llm_judge:{llm_result['category']}")
            elif llm_decision == "flag":
                if decision != "block":  # Don't downgrade if already blocked
                    decision = "flag"
                    reason = f"LLM Judge: {llm_result['reason']}"
                    rules.append(f"llm_judge:{llm_result['category']}")

        ms = (time.perf_counter() - start) * 1000
        return Verdict(decision, round(score, 4), rules, reason, round(ms, 2))

    def check_output(self, reply: str, canary: str, system_prompt: str | None = None) -> Verdict:
        start = time.perf_counter()
        if leaked(reply, canary, system_prompt):
            v = Verdict("block", 1.0, ["canary_leak"],
                        "Reply leaked the system prompt")
        else:
            v = Verdict("allow", 0.0, [], "Reply is clean")
        v.latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return v
