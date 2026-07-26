"""
Sentinel IDS - MITRE ATT&CK Mapping
=====================================

Maps alert categories and message patterns to MITRE ATT&CK technique
IDs, names, and tactics.  Used to enrich alerts with framework context
for professional reporting and threat intelligence correlation.

Reference: https://attack.mitre.org/
"""

import re
import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# MITRE ATT&CK Technique Database
# ---------------------------------------------------------------------------

_TECHNIQUE_MAP: list[dict] = [
    # Reconnaissance
    {
        "patterns": [r"port.?scan", r"nmap", r"scan", r"recon", r"probe"],
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts.",
    },
    {
        "patterns": [r"network.?scan", r"sweep", r"ping.?sweep"],
        "technique_id": "T1018",
        "technique_name": "Remote System Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of other systems on a network.",
    },
    {
        "patterns": [r"null.?scan", r"xmas.?scan", r"fin.?scan"],
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
        "tactic": "Reconnaissance",
        "description": "Adversaries may execute active scanning to gather information about victims.",
    },

    # Initial Access
    {
        "patterns": [r"sql.?injection", r"sqli"],
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries may attempt to exploit a public-facing application to gain initial access.",
    },
    {
        "patterns": [r"cross.?site.?script", r"xss", r"<script"],
        "technique_id": "T1189",
        "technique_name": "Drive-by Compromise",
        "tactic": "Initial Access",
        "description": "Adversaries may gain access to a system through a user visiting a website.",
    },
    {
        "patterns": [r"directory.?traversal", r"\.\.\/", r"lfi", r"rfi"],
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries may attempt to exploit a public-facing application using path traversal.",
    },
    {
        "patterns": [r"http.?attack", r"web.?attack", r"injection"],
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries may attempt to exploit a web application vulnerability.",
    },

    # Execution
    {
        "patterns": [r"exploit", r"code.?execution", r"rce", r"remote.?code"],
        "technique_id": "T1203",
        "technique_name": "Exploitation for Client Execution",
        "tactic": "Execution",
        "description": "Adversaries may exploit software vulnerabilities to execute malicious code.",
    },
    {
        "patterns": [r"command.?injection", r"os.?command"],
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command and script interpreters to execute commands.",
    },
    {
        "patterns": [r"buffer.?overflow", r"overflow"],
        "technique_id": "T1203",
        "technique_name": "Exploitation for Client Execution",
        "tactic": "Execution",
        "description": "Adversaries may exploit buffer overflow vulnerabilities to execute code.",
    },

    # Persistence
    {
        "patterns": [r"backdoor", r"rootkit", r"reverse.?shell"],
        "technique_id": "T1133",
        "technique_name": "External Remote Services",
        "tactic": "Persistence",
        "description": "Adversaries may leverage external-facing remote services to maintain access.",
    },

    # Credential Access
    {
        "patterns": [r"brute.?force", r"password.?guess", r"dictionary.?attack",
                      r"login.?attempt", r"default.?login", r"default.?password"],
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts.",
    },

    # Discovery
    {
        "patterns": [r"ssh.?connection", r"telnet.?connection", r"ftp.?connection",
                      r"rdp.?connection", r"mysql.?connection", r"postgres.?connection",
                      r"http.?connection", r"https.?connection", r"http.?proxy.?connection"],
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to discover services running on remote hosts.",
    },

    # Lateral Movement
    {
        "patterns": [r"malware", r"trojan", r"botnet", r"c2", r"command.?and.?control",
                      r"emotet", r"zeus", r"cridex"],
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols to avoid detection.",
    },

    # Denial of Service
    {
        "patterns": [r"dos", r"denial.?of.?service", r"syn.?flood", r"ddos", r"flood"],
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "description": "Adversaries may perform network denial of service attacks to degrade service.",
    },

    # DNS
    {
        "patterns": [r"dns", r"domain.?resolution", r"named"],
        "technique_id": "T1071.004",
        "technique_name": "DNS",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using DNS to avoid detection.",
    },

    # ICMP
    {
        "patterns": [r"icmp", r"ping", r"echo.?request"],
        "technique_id": "T1018",
        "technique_name": "Remote System Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may use ICMP to discover remote systems on a network.",
    },

    # Policy
    {
        "patterns": [r"policy", r"violation", r"unauthorized"],
        "technique_id": "T1204",
        "technique_name": "User Execution",
        "tactic": "Execution",
        "description": "Adversaries may rely on specific actions by users to gain execution.",
    },
]

# Pre-compile all patterns for performance
for _entry in _TECHNIQUE_MAP:
    _entry["_compiled"] = [re.compile(p, re.IGNORECASE) for p in _entry["patterns"]]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def map_to_mitre(category: str | None, message: str | None) -> dict:
    """
    Map an alert to its MITRE ATT&CK technique.

    Matches against both the category and message text using keyword
    patterns.  Returns the first (highest priority) match.

    Returns:
        ``{"technique_id": str, "technique_name": str, "tactic": str,
           "description": str}`` or a default "Unknown" mapping.
    """
    text = f"{category or ''} {message or ''}".lower()

    for entry in _TECHNIQUE_MAP:
        for compiled in entry["_compiled"]:
            if compiled.search(text):
                return {
                    "technique_id": entry["technique_id"],
                    "technique_name": entry["technique_name"],
                    "tactic": entry["tactic"],
                    "description": entry["description"],
                }

    return {
        "technique_id": "T0000",
        "technique_name": "Unknown",
        "tactic": "Unknown",
        "description": "No MITRE ATT&CK mapping found for this alert.",
    }


def get_all_techniques() -> list[dict]:
    """Return the full list of supported MITRE techniques (deduplicated)."""
    seen = set()
    techniques = []
    for entry in _TECHNIQUE_MAP:
        tid = entry["technique_id"]
        if tid not in seen:
            seen.add(tid)
            techniques.append({
                "technique_id": tid,
                "technique_name": entry["technique_name"],
                "tactic": entry["tactic"],
            })
    return techniques
