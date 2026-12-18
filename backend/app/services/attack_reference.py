"""Candidate techniques for investigation. A flow label alone cannot establish a technique."""
TECHNIQUES = {
    "BENIGN": None,
    "Normal": None,
    "Other": None,
    "DDoS": ("T1498", "Network Denial of Service"),
    "DoS": ("T1498", "Network Denial of Service"),
    "ICMP Flood": ("T1498.001", "Direct Network Flood"),
    "UDP Flood": ("T1498.001", "Direct Network Flood"),
    "SYN burst": ("T1498.001", "Direct Network Flood"),
    "Port Scan": ("T1046", "Network Service Discovery"),
    "Brute Force": ("T1110", "Brute Force"),
    "Web Attack": ("T1190", "Exploit Public-Facing Application"),
    "Botnet": ("T1071", "Application Layer Protocol"),
    "Infiltration": ("T1133", "External Remote Services"),
}


def attack_reference(label):
    candidate = TECHNIQUES.get(label)
    if candidate is None:
        return None
    code, name = candidate
    return {"id": code, "name": name, "url": "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/"}
