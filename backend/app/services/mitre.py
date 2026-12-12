"""Map detected attack categories to MITRE ATT&CK techniques and tactics.

Categories follow the UNSW-NB15 and CICIDS2017 label sets. The mapping is a
presentation aid for analysts, not a claim that the technique was observed.
"""
from __future__ import annotations

MITRE_MAP: dict[str, tuple[str, str]] = {
    "DoS": ("T1498", "Impact"),
    "DDoS": ("T1498", "Impact"),
    "Exploits": ("T1190", "Initial Access"),
    "Fuzzers": ("T1595", "Reconnaissance"),
    "Reconnaissance": ("T1595", "Reconnaissance"),
    "PortScan": ("T1046", "Discovery"),
    "Backdoor": ("T1071", "Command and Control"),
    "Bot": ("T1071", "Command and Control"),
    "Generic": ("T1105", "Command and Control"),
    "Brute Force": ("T1110", "Credential Access"),
    "Web Attack": ("T1190", "Initial Access"),
    "Infiltration": ("T1078", "Initial Access"),
    "Worms": ("T1210", "Lateral Movement"),
    "Shellcode": ("T1055", "Privilege Escalation"),
    "Analysis": ("T1595", "Reconnaissance"),
}

UNSEEN_CATEGORY = "Unseen / unusual behaviour"


def mitre_for(category: str) -> tuple[str, str]:
    """Return (technique, tactic) for an attack category."""
    return MITRE_MAP.get(category, ("", "Unusual behaviour" if category == UNSEEN_CATEGORY else ""))
