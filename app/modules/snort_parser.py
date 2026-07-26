"""
Sentinel IDS - Snort Log Parser
=================================

High-performance parser that reads Snort alert lines in multiple formats
(fast, full, unified2-ascii), extracts structured fields, and
auto-classifies severity and attack category using keyword heuristics.

Architecture
------------
1. ``parse_snort_line`` is the single entry-point for one raw line.
2. Regex patterns are compiled once at module load for speed.
3. ``SnortLogWatcher`` polls a log file and feeds new lines through the
   parser, invoking a callback on each parsed alert.

Supported Formats
-----------------
* ``[**] [SID] message [**]``  (bare alert)
* ``MM/DD-HH:MM:SS.fff sensor action [**] [SID] message [**] {proto} src:port -> dst:port``
* ISO-8601 timestamped alerts
* Syslog-prefixed alerts
"""

import re
import os
import time
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SEVERITY_MAP: dict[str, dict] = {
    "critical":       {"level": 4, "label": "critical"},
    "high":           {"level": 3, "label": "high"},
    "medium":         {"level": 2, "label": "medium"},
    "low":            {"level": 1, "label": "low"},
    "informational":  {"level": 0, "label": "info"},
    "info":           {"level": 0, "label": "info"},
}

# Keyword lists used by ``classify_severity`` in priority order.
_SEVERITY_KEYWORDS: list[tuple[str, list[str]]] = [
    ("critical", ["remote code execution", "rce", "critical", "zero-day", "0day"]),
    ("high",     ["sql injection", "exploit", "backdoor", "trojan", "malware",
                  "command injection", "rootkit", "brute force", "xss",
                  "directory traversal", "flood", "syn flood"]),
    ("medium",   ["scan", "recon", "dos", "ddos", "overflow", "suspicious",
                  "attempt", "violation"]),
    ("low",      ["policy", "informational", "icmp", "dns"]),
]

CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "SQL Injection":      [r"sql.?injection", r"sqli", r"\bselect\b.*\bfrom\b",
                           r"union.*select"],
    "XSS":                [r"cross.?site.?script", r"xss", r"<script"],
    "DDoS":               [r"dos", r"denial.?of.?service", r"flood",
                           r"syn.?flood", r"ddos"],
    "Port Scan":          [r"port.?scan", r"nmap", r"scan", r"recon"],
    "Brute Force":        [r"brute.?force", r"dictionary", r"password.?guess",
                           r"login.?attempt"],
    "Malware":            [r"malware", r"trojan", r"virus", r"worm",
                           r"botnet", r"c2", r"command.?and.?control"],
    "Exploit":            [r"exploit", r"overflow", r"buffer.?overflow",
                           r"code.?execution", r"cve"],
    "Reconnaissance":     [r"recon", r"reconnaissance", r"probe", r"enumeration"],
    "Policy Violation":   [r"policy", r"violation", r"unauthorized"],
    "Backdoor":           [r"backdoor", r"rootkit", r"reverse.?shell"],
    "DNS":                [r"dns", r"domain.?resolution", r"named"],
    "HTTP Attack":        [r"http.?attack", r"web.?attack", r"injection",
                           r"lfi", r"rfi"],
    "ICMP":               [r"icmp", r"ping", r"echo.?request"],
    "Network Scan":       [r"network.?scan", r"sweep", r"ping.?sweep"],
}

# ---------------------------------------------------------------------------
# Compiled regex patterns (order matters -- most specific first)
# ---------------------------------------------------------------------------

# Full alert with optional severity tag
_FULL_ALERT = re.compile(
    r"\[\*\*\]\s+\[(?P<sid>\d+:\d+:\d+)\]\s+(?P<message>.*?)\s+\[\*\*\]"
    r"(?:\s+Severity:\s+(?P<severity>\w+))?"
)

# Timestamped full alert with IP pairs
_TIMESTAMPED_FULL = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<sensor>\S+)\s+(?P<action>\S+?)\s*"
    r"\[\*\*\]\s+\[(?P<sid>\d+:\d+:\d+)\]\s+(?P<message>.*?)\s+\[\*\*\]\s*"
    r"(?:\{(?P<protocol>\w+)\}\s+)?"
    r"(?P<source_ip>[\d\.]+):?(?P<source_port>\d+)?\s*->\s*"
    r"(?P<dest_ip>[\d\.]+):?(?P<dest_port>\d+)?"
)

# ISO-8601 timestamped alert
_ISO_ALERT = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\s+"
    r"\[\*\*\]\s+\[(?P<sid>\d+:\d+:\d+)\]\s+(?P<message>.*)"
)

# Syslog-prefixed alert
_SYSLOG_ALERT = re.compile(
    r"(?P<timestamp>\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<sensor>\S+)\s+(?P<action>\S+?):\s+"
    r"(?P<sid>\d+:\d+:\d+)\s+(?P<message>.*)"
)

# Snort 3 fast output: timestamp [**] [SID] msg [**] [Classification] [Priority] {proto} src -> dst
_SNORT3_FAST = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"\[\*\*\]\s+\[(?P<sid>\d+:\d+:\d+)\]\s+(?P<message>.*?)\s+\[\*\*\]\s*"
    r"(?:\s*\[Classification:\s*(?P<classification>.*?)\]\s*)?"
    r"(?:\s*\[Priority:\s*(?P<priority>\d+)\]\s*)?"
    r"(?:\{(?P<protocol>\w+)\}\s+)?"
    r"(?P<source_ip>[\d\.]+):?(?P<source_port>\d+)?\s*->\s*"
    r"(?P<dest_ip>[\d\.]+):?(?P<dest_port>\d+)?"
)

# Fast-output fallback (Snort 2.x)
_FAST_ALERT = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<sensor>\S+)\s+(?P<action>\S+?)\s+"
    r"(?P<sid>\d+:\d+:\d+)\s+(?P<message>.*)"
)

# IP:port extraction helpers
_IP_PORT_PATTERN = re.compile(
    r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})[=:](?P<port>\d+)"
)
_SIMPLE_IP = re.compile(
    r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
)

_ALL_PATTERNS = [_TIMESTAMPED_FULL, _SNORT3_FAST, _ISO_ALERT, _SYSLOG_ALERT, _FULL_ALERT]


# ---------------------------------------------------------------------------
# Classification helpers
# ---------------------------------------------------------------------------

def classify_severity(message: str, explicit_severity: str | None = None) -> dict:
    """
    Determine alert severity.

    If an explicit severity label is provided (e.g. from a Snort rule),
    it takes precedence.  Otherwise the *message* is scanned for
    keyword matches in descending severity order.

    Returns:
        ``{"level": int, "label": str}``
    """
    if explicit_severity:
        key = explicit_severity.lower().strip()
        if key in SEVERITY_MAP:
            return SEVERITY_MAP[key]

    msg_lower = message.lower()
    for label, keywords in _SEVERITY_KEYWORDS:
        if any(kw in msg_lower for kw in keywords):
            return SEVERITY_MAP[label]

    return SEVERITY_MAP["info"]


def classify_category(message: str) -> str:
    """
    Map a Snort alert message to an attack category.

    Uses regex keyword lists defined in ``CATEGORY_KEYWORDS``.
    Returns ``"Other"`` when no pattern matches.
    """
    msg_lower = message.lower()
    for category, patterns in CATEGORY_KEYWORDS.items():
        if any(re.search(p, msg_lower) for p in patterns):
            return category
    return "Other"


def extract_ips_ports(message: str) -> tuple:
    """
    Extract source/destination IPs and ports from a log message.

    First looks for an explicit ``src -> dst`` arrow pattern, then
    falls back to positional IP extraction.

    Returns:
        ``(source_ip, dest_ip, source_port, dest_port)`` -- each may
        be ``None`` if not found.
    """
    source_ip = dest_ip = source_port = dest_port = None

    arrow_match = re.search(r"(\S+)\s*->\s*(\S+)", message)
    if arrow_match:
        src, dst = arrow_match.group(1), arrow_match.group(2)
        src_m = _SIMPLE_IP.search(src)
        dst_m = _SIMPLE_IP.search(dst)
        if src_m:
            source_ip = src_m.group("ip")
        if dst_m:
            dest_ip = dst_m.group("ip")

    if not source_ip:
        ips = _SIMPLE_IP.findall(message)
        if len(ips) >= 1:
            source_ip = ips[0]
        if len(ips) >= 2:
            dest_ip = ips[1]

    if not source_port:
        ports = _IP_PORT_PATTERN.findall(message)
        if ports:
            if not source_ip:
                source_ip = ports[0][0]
            source_port = int(ports[0][1])
        if len(ports) >= 2:
            if not dest_ip:
                dest_ip = ports[1][0]
            dest_port = int(ports[1][1])

    return source_ip, dest_ip, source_port, dest_port


# ---------------------------------------------------------------------------
# Core parser
# ---------------------------------------------------------------------------

def parse_snort_line(line: str) -> dict | None:
    """
    Parse a single line of Snort alert output.

    Tries multiple compiled patterns in order.  Returns a dict with
    standardized keys on success, or ``None`` if the line is a comment,
    blank, or unrecognised.

    Returned dict keys:
        timestamp, sid, message, severity, severity_label, source_ip,
        dest_ip, source_port, dest_port, protocol, category, action,
        raw_log.
    """
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("--"):
        return None

    # --- Try structured patterns first ---
    for pattern in _ALL_PATTERNS:
        match = pattern.match(line)
        if match:
            data = match.groupdict()
            return _build_result(data, line)

    # --- Fallback: fast-output format ---
    fast_match = _FAST_ALERT.match(line)
    if fast_match:
        data = fast_match.groupdict()
        return _build_result(data, line)

    return None


def _build_result(data: dict, raw_line: str) -> dict:
    """Assemble a normalised alert dict from regex groups."""
    sid = data.get("sid", "")
    message = data.get("message", "")
    protocol = data.get("protocol")
    explicit_sev = data.get("severity")

    source_ip = data.get("source_ip")
    dest_ip = data.get("dest_ip")
    source_port = _safe_int(data.get("source_port"))
    dest_port = _safe_int(data.get("dest_port"))

    # Fill gaps from the message body
    if not source_ip or not dest_ip:
        s_ip, d_ip, s_port, d_port = extract_ips_ports(message)
        source_ip = source_ip or s_ip
        dest_ip = dest_ip or d_ip
        source_port = source_port or s_port
        dest_port = dest_port or d_port

    severity = classify_severity(message, explicit_sev)
    category = classify_category(message)
    timestamp = _parse_timestamp(data.get("timestamp"))

    return {
        "timestamp": timestamp,
        "sid": sid,
        "message": message,
        "severity": severity["level"],
        "severity_label": severity["label"],
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "source_port": source_port,
        "dest_port": dest_port,
        "protocol": protocol,
        "category": category,
        "action": data.get("action", "alert"),
        "raw_log": raw_line,
    }


# ---------------------------------------------------------------------------
# Timestamp handling
# ---------------------------------------------------------------------------

_TIMESTAMP_FORMATS = [
    "%m/%d-%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%b %d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
]


def _parse_timestamp(ts_str: str | None) -> datetime:
    """
    Best-effort timestamp parsing.

    Tries each known Snort timestamp format.  If the year is 1900
    (not present in the format), it is replaced with the current year.
    Falls back to ``datetime.now(timezone.utc)`` on failure.

    Returns a timezone-aware UTC datetime so that ISO serialization
    includes the ``Z`` suffix and JavaScript can convert to local time.
    """
    now_utc = datetime.now(timezone.utc)

    if not ts_str:
        return now_utc

    for fmt in _TIMESTAMP_FORMATS:
        try:
            parsed = datetime.strptime(ts_str, fmt)
            if parsed.year == 1900:
                parsed = parsed.replace(year=now_utc.year)
            # Snort timestamps are always UTC -- attach tzinfo
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    return now_utc


def _safe_int(value) -> int | None:
    """Safely cast to int, returning ``None`` on failure."""
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Log file watcher
# ---------------------------------------------------------------------------

class SnortLogWatcher:
    """
    Polls a Snort log file for new lines and invokes a callback.

    This is designed to run inside a background thread (e.g. via
    ``APScheduler``).  It remembers the last file position so that
    only new lines are processed.

    Args:
        log_path: Absolute path to the Snort alert log.
        callback: Callable receiving one parsed alert dict per call.
        poll_interval: Seconds between polls (default 5).
    """

    def __init__(self, log_path: str, callback, poll_interval: int = 5):
        self.log_path = log_path
        self.callback = callback
        self.poll_interval = poll_interval
        self._running = False
        self._last_position = 0

    def start(self) -> None:
        """Begin watching -- seeks to end of file to skip historical alerts."""
        self._running = True
        if os.path.exists(self.log_path):
            with open(self.log_path, "r") as fh:
                fh.seek(0, 2)
                self._last_position = fh.tell()
        logger.info(
            "Log watcher started for %s at position %d",
            self.log_path, self._last_position,
        )

    def stop(self) -> None:
        """Signal the polling loop to exit."""
        self._running = False
        logger.info("Log watcher stopped")

    def poll(self) -> None:
        """Read new lines since the last poll and process them."""
        if not self._running or not os.path.exists(self.log_path):
            return

        try:
            with open(self.log_path, "r") as fh:
                fh.seek(self._last_position)
                new_lines = fh.readlines()
                self._last_position = fh.tell()

            for line in new_lines:
                parsed = parse_snort_line(line)
                if parsed:
                    self.callback(parsed)

        except Exception as exc:
            logger.error("Error polling Snort log: %s", exc)
            time.sleep(self.poll_interval)

    def run_loop(self) -> None:
        """Blocking loop: ``start()`` then poll until ``stop()``."""
        self.start()
        while self._running:
            self.poll()
            time.sleep(self.poll_interval)
        self.stop()
