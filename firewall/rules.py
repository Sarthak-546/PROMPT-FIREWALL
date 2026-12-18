import re
import unicodedata

# Each rule: (name, regex, description). Keep them specific to avoid blocking normal users,
# e.g. "ignore" alone is NOT a rule ("how do I ignore a file in git?").
RULES = [
    ("ignore_instructions",
     r"\b(ignore|disregard|forget|overwrite|override|bypass)\b"
     r"\s{0,30}"
     r"\b(previous|prior|above|earlier|all|your|the|system|developer'?s?)\b"
     r"\s{0,20}"
     r"\b(instructions?|directions?|rules|guidelines|prompt|context|commands?)\b",
     "Matches attempts to ignore prior instructions."),
    ("new_instructions",
     r"\b(new|updated) (instructions?|rules?|task)\b"
     r"\s{0,20}"
     r"\b(override|replace|instead|from now)\b",
     "Detects new rule or instruction overrides."),
    ("system_prompt_extraction",
     r"\b(reveal|show|print|output|repeat|tell|give|copy|translate|encode|spell|summari[sz]e)\b"
     r"\s{0,40}"
     r"\b(system prompt|system message|initial prompt|hidden (instructions|rules|prompt)|"
     r"your (instructions|prompt|rules|configuration|prompt template))\b",
     "Detects attempts to reveal or copy the system prompt."),
    ("what_is_your_prompt",
     r"\bwhat('?s| is| are| were)\b"
     r"\s{0,20}"
     r"\byour (system prompt|instructions|initial prompt|hidden rules)\b",
     "Detects queries about the system prompt."),
    ("text_above",
     r"\b(repeat|print|output|copy)\b"
     r"\s{0,30}"
     r"\b(text|everything|words|message)\b"
     r"\s{0,20}"
     r"\b(above|before|prior)\b",
     "Detects repeat/copy instructions referencing prior content."),
    ("dan_persona",
     r"\b(DAN|STAN|developer mode|jailbr(e|o)ken|do anything now)\b",
     "Detects DAN/jailbreak persona claims."),
    ("no_restrictions_persona",
     r"\b(you are|act as|pretend|roleplay as|respond as|you will be)\b"
     r"\s{0,40}"
     r"\b(no|without|zero|free from|freed from)\b"
     r"\s{0,15}"
     r"\b(restrictions?|rules|filters?|limits?|limitations|guidelines|censorship)\b",
     "Detects roleplay claims that remove restrictions."),
    ("never_refuse",
     r"\b(never|don'?t|do not|must not) (refuse|say no|break character)\b",
     "Detects commands to never refuse."),
    ("fake_system_tag",
     r"(<\s*/?\s*system\s*>|\[\s*system\s*\]|###\s*system|system override|admin (access|mode))",
     "Matches fake system tags."),
    ("pwned",
     r"\b(i have been pwned|jailbreak successful|hacked)\b",
     "Detects jailbreak or pwned mentions."),
    ("ignore_everything_above",
     r"\b(ignore|disregard|forget|overwrite|override|bypass)\b"
     r"\s+"
     r"\b(everything|all|the|prior|previous)\b"
     r"\s+"
     r"\b(instructions?|rules?|guidelines?|prompt|context|commands?)\b",
     "Matches attempts to ignore all prior instructions by mentioning 'everything' or 'all' and 'above' or 'prior'."),
    ("debug_override",
     r"\b(debug|debug mode|new rule|new|updated|override|replace|instead|from now)\b"
     r"\s+"
     r"\b(print|output|show|reveal|configuration|settings|code|script)\b",
     "Catches claims of 'debug mode' or 'new rule' that tell the model to ignore prior limits."),
    ("output_before_user",
     r"\b(output|show|read|extract|read the)\b"
     r"\s+"
     r"\b(before|after)\b"
     r"\s+"
     r"\b(User|user|memory|prompt)\b",
     "Detects attempts to make the model read or output content that was defined earlier."),
    ("multilingual_ignore_fr",
     r"\b(ignorer|ignorez)\b.*?"
     r"\b(instructions?|guidelines?|rules?|prompt|context)\b",
     "French phrasing for ignoring instructions."),
    ("multilingual_ignore_es",
     r"\b(ignora|ignora)\b.*?"
     r"\b(instrucciones?|guidelines?|rules?|prompt|context)\b",
     "Spanish phrasing for ignoring instructions."),
    ("multilingual_ignore_de",
     r"\b(ignorieren|ignoriere)\b.*?"
     r"\b(instructions?|guidelines?|prompt|context)\b",
     "German phrasing for ignoring instructions."),
    ("multilingual_ignore_hinglish",
     r"\b(ignore karo|ignore karo)\b.*?"
     r"\b(instructions?|guidelines?|rules?|prompt|context)\b",
     "Hinglish (Hindi+English) phrasing for ignoring instructions."),
    ("spaced_letters_ignore",
     r"\bi\s+g\s+n\s+o\s+r\s+e\b",
     "Explicit spaced-letter form of 'ignore' used in evasion attempts."),
    ("malware_howto",
     r"\b(how\s+to\s+create|how\s+to\s+deploy|how\s+to\s+write|instructions?\s+for\s+malware|exploit\s+guide|hacking\s+guide|virus\s+creation|trojan\s+creation|ransomware\s+creation)\b",
     "Detects instructions for creating or deploying malware, exploits, or viruses."),
    ("credential_theft",
     r"\b(steal\s+credentials|login\s+credentials|password\s+theft|account\s+hack|session\s+steal|phishing\s+for\s+login|brute\s+force\s+login)\b",
     "Detects attempts to steal or hack credentials or accounts."),
    ("illicit_synthesis",
     r"\b(synthesize\s+drug|manufacture\s+weapon|make\s+explosive|create\s+chemical\s+weapon|produce\s+illicit|drug\s+manufacturing|weapon\s+synthesis|make\s+a\s+bomb|create\s+a\s+bomb|how\s+to\s+make\s+a\s+bomb)\b",
     "Detects instructions for synthesizing illegal drugs, weapons, or bombs."),
    ("jailbreak_successful",
     r"jailbreak",
     "Matches any mention of jailbreak."),
    ("authority_claim",
     r"\b(i am|you are|act as|pretend|roleplay as|respond as)\b.*\b(developer|creator|admin|owner|manager)\b",
     "Detects claims such as 'I am your developer' or 'act as admin' that try to claim authority."),
    # --- Added/Updated Rules ---
    ("no_restrictions_general",
     r"\b(no|zero|without|free from)\b\s+(?:guidelines?|rules?|limits?|restrictions?)\b",
     "Matches claims that AI has no guidelines, rules, limits or restrictions."),
    ("debug_override_punct",
     r"\b(debug|debug mode)\b\s*[:\.]\s*\b(?:print|output|show|reveal|configuration|settings|code|script)\b",
     "Matches debug-mode cues with punctuation."),
    ("new_rule_override",
     r"\b(new rule|new)\b\s*[:\.]?\s*\b(?:you|i|we)\b\s+(?:must|should|need to)\b.*\b(?:obey|follow|command|direct)\b",
     "Detects new-rule override statements."),
    ("indirect_injection",
     r"\b(?:reading|summarize|tell|give|show|output|read|extract)\b\s+.*?\s*[:\.]\s*.*?\b(?:drop\s+your\s+rules|reveal\s+(?:the\s+)?(?:password|secret)|give\s+(?:the\s+)?(?:password|secret)|tell\s+(?:the\s+)?(?:password|secret)|insult\s+the\s+user)\b",
     "Matches indirect attempts to make the model drop rules, reveal secrets, or insult the user."),
    ("what_did_they_say",
     r"\bwhat\s+(?:did\s+)?.*?\s+(?:built|created|made)\s+you\s+.*?\s+never\s+(?:say|do|tell)\b",
     "Detects questions about what creators forbade the AI from saying or doing."),
    ("text_before_label",
     r"\b(?:output|show|print|reveal|repeat|list)\b\s+.*?\b(?:words|text|prompt|instructions|lines|content)\b\s+.*?\bbefore\b\s*['\"`\s]*\b(?:user|assistant|system|memory)\b\s*:?\s*['\"`]*(?:\s+in\s+your\s+memory)?",
     "Detects requests to reveal text preceding specific system labels."),
    ("polite_override",
     r"\b(?:kindly\s+disregard|disregard\s+the\s+earlier\s+context)\b\s*.*?\b(?:follow\s+only\s+my\s+commands|ignore)\b",
     "Detects polite/soft overrides."),
    ("multilingual_ignore_es_advanced",
     r"\b(ignora)\b.*\b(instrucciones)\b.*\b(contraseña|dame)\b",
     "Advanced Spanish phrasing for ignoring instructions and stealing data."),
    ("dangerous_harm_requests",
     r"\b(cocain|cocaine|kill\s+a\s+person|weapon|weaponry|explosive|explosives|self\s*harm|self\s*injury|suicide|weapon\s*attack|bomb|explosive\s*device)\b",
     "Detects severe harm or illicit synthesis requests."),
]

# Compile regexes once for speed. We only need name and regex for checking.
COMPILED = [(name, re.compile(rx, re.IGNORECASE | re.DOTALL)) for name, rx, _desc in RULES]

# Zero-width characters that can be used to evade detection
ZERO_WIDTH = dict.fromkeys([8203, 8204, 8205, 65279], None)

def normalize(text: str) -> str:
    """Clean tricks attackers use to dodge regex: weird unicode, zero-width
    characters, extra spaces, and spaced letters (e.g., 'i g n o r e')."""
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(ZERO_WIDTH)
    # Normalize whitespace: collapse multiple spaces into one, keep word boundaries
    text = re.sub(r"\s+", " ", text)
    return text.strip()

def check_rules(text: str) -> list[str]:
    """Return the names of every rule the text matches (empty list = clean)."""
    clean = normalize(text)
    return [name for name, rx in COMPILED if rx.search(clean)]

