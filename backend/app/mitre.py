"""MITRE ATT&CK lookup per attack category (formats.md section 3).

The ML Engineer will edit this mapping in the app later (UC-ML mapping stories). Until then
this table is the single place that holds it, so nothing else needs to change.
"""

from app.schemas import Mitre

# Keys are the CIC-IDS2017 labels used by the Random Forest.
MITRE_BY_CATEGORY: dict[str, Mitre] = {
    "Bot": Mitre(tactic="Command and Control", technique="T1071 Application Layer Protocol"),
    "DDoS": Mitre(tactic="Impact", technique="T1498 Network Denial of Service"),
    "DoS Hulk": Mitre(tactic="Impact", technique="T1499 Endpoint Denial of Service"),
    "DoS GoldenEye": Mitre(tactic="Impact", technique="T1499 Endpoint Denial of Service"),
    "DoS slowloris": Mitre(tactic="Impact", technique="T1499 Endpoint Denial of Service"),
    "DoS Slowhttptest": Mitre(tactic="Impact", technique="T1499 Endpoint Denial of Service"),
    "FTP-Patator": Mitre(tactic="Credential Access", technique="T1110 Brute Force"),
    "SSH-Patator": Mitre(tactic="Credential Access", technique="T1110 Brute Force"),
    "Heartbleed": Mitre(tactic="Credential Access", technique="T1212 Exploitation for Credential Access"),
    "Infiltration": Mitre(tactic="Initial Access", technique="T1190 Exploit Public-Facing Application"),
    "PortScan": Mitre(tactic="Discovery", technique="T1046 Network Service Discovery"),
    "Web Attack Brute Force": Mitre(tactic="Credential Access", technique="T1110 Brute Force"),
    "Web Attack Sql Injection": Mitre(
        tactic="Initial Access", technique="T1190 Exploit Public-Facing Application"
    ),
    "Web Attack XSS": Mitre(tactic="Initial Access", technique="T1189 Drive-by Compromise"),
}


def _key(label: str) -> str:
    return "".join(ch for ch in label.lower() if ch.isalnum())


_LOOKUP = {_key(name): mitre for name, mitre in MITRE_BY_CATEGORY.items()}


def mitre_for(category: str | None) -> Mitre | None:
    """MITRE tactic and technique for a category, or None (anomalies and unknown categories)."""
    if category is None:
        return None
    return _LOOKUP.get(_key(category))
