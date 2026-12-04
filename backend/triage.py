"""Deterministic triage rules. These are ALSO the fallback when an AI model is added later:
the AI only suggests, these rules never depend on a network call."""
import re

_RULES = [
    (r"ransomware|virus|malware|breach|hacked|phishing|encrypted files", "Security", "P1", None, 0.90),
    (r"outage|everyone|all users|whole office|server down|company.?wide|vpn (is )?down", "Network/Connectivity", "P1", 18, 0.80),
    (r"bitlocker|recovery key|recovery screen", "Hardware/Endpoint", "P2", 12, 0.90),
    (r"mfa|authenticator|new phone|lost (my )?phone", "Identity/Password", "P2", 3, 0.85),
    (r"locked out|account (is )?locked|too many attempts", "Identity/Password", "P2", 2, 0.90),
    (r"password|credentials|can.?t (log|sign) ?in|cannot (log|sign) ?in|expired", "Identity/Password", "P2", 1, 0.80),
    (r"print|spooler|printer", "Hardware/Endpoint", "P3", 10, 0.85),
    (r"disk|storage (is )?full|no space|c: ?drive", "Hardware/Endpoint", "P3", 9, 0.85),
    (r"169\.254|no ip|dhcp", "Network/Connectivity", "P3", 16, 0.80),
    (r"dns|can.?t reach|cannot reach|share (is )?down", "Network/Connectivity", "P3", 15, 0.70),
    (r"wi-?fi|internet|network|ethernet", "Network/Connectivity", "P3", 17, 0.65),
    (r"outlook|teams|office|license|m365|onedrive|mailbox", "Software/M365", "P3", None, 0.60),
    (r"how (do|to|can)|request|feature|question", "General", "P4", None, 0.70),
]
RULES = [(re.compile(p, re.I), c, pr, m, conf) for p, c, pr, m, conf in _RULES]


def classify(text):
    t = str(text or "")
    for rx, cat, pri, mission_id, conf in RULES:
        if rx.search(t):
            return {"category": cat, "priority": pri, "mission_id": mission_id,
                    "confidence": conf, "reason": "rule: " + rx.pattern.split("|")[0]}
    return {"category": "General", "priority": "P4", "mission_id": None,
            "confidence": 0.3, "reason": "no rule matched - technician review"}
