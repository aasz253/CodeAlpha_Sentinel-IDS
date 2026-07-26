"""
Sentinel IDS - PCAP Capture Module
====================================

Captures network packets using tcpdump for forensic analysis.
Saves PCAP files that can be downloaded from the dashboard.

Uses ``tcpdump`` (available on all platforms) rather than scapy
to avoid additional dependencies and root Python requirements.
"""

import os
import subprocess
import logging
import threading
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# Directory to store PCAP files
PCAP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "data", "pcaps")


def ensure_pcap_dir() -> str:
    """Create and return the PCAP storage directory."""
    os.makedirs(PCAP_DIR, exist_ok=True)
    return PCAP_DIR


def capture_pcap(
    interface: str = "wlan0",
    duration: int = 30,
    bpf_filter: str | None = None,
    filename: str | None = None,
) -> dict:
    """
    Start a packet capture for forensic analysis.

    Args:
        interface: Network interface to capture on.
        duration: Capture duration in seconds (default 30).
        bpf_filter: Optional BPF filter (e.g. "host 1.2.3.4").
        filename: Custom filename (auto-generated if None).

    Returns:
        ``{"success": bool, "file": str, "message": str}``
    """
    ensure_pcap_dir()

    if not filename:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"capture_{ts}.pcap"

    filepath = os.path.join(PCAP_DIR, filename)

    cmd = ["sudo", "tcpdump", "-i", interface, "-w", filepath, "-G", str(duration), "-W", "1"]
    if bpf_filter:
        cmd.extend(bpf_filter.split())

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=duration + 10,
        )
        if os.path.exists(filepath) and os.path.getsize(filepath) > 0:
            size_kb = os.path.getsize(filepath) / 1024
            logger.info("PCAP captured: %s (%.1f KB)", filepath, size_kb)
            return {
                "success": True,
                "file": filename,
                "path": filepath,
                "size_kb": round(size_kb, 1),
                "message": f"Captured {size_kb:.1f} KB",
            }
        else:
            return {"success": False, "file": filename, "message": "Capture produced empty file"}
    except FileNotFoundError:
        return {"success": False, "message": "tcpdump not found (install with: sudo apt install tcpdump)"}
    except subprocess.TimeoutExpired:
        if os.path.exists(filepath) and os.path.getsize(filepath) > 0:
            size_kb = os.path.getsize(filepath) / 1024
            return {
                "success": True,
                "file": filename,
                "path": filepath,
                "size_kb": round(size_kb, 1),
                "message": f"Captured {size_kb:.1f} KB",
            }
        return {"success": False, "message": "Capture timed out"}
    except Exception as exc:
        logger.error("PCAP capture error: %s", exc)
        return {"success": False, "message": str(exc)}


def capture_for_ip(
    ip: str,
    interface: str = "wlan0",
    duration: int = 30,
) -> dict:
    """Capture packets to/from a specific IP address."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_ip = ip.replace(".", "_")
    filename = f"capture_{safe_ip}_{ts}.pcap"
    return capture_pcap(
        interface=interface,
        duration=duration,
        bpf_filter=f"host {ip}",
        filename=filename,
    )


def list_captures() -> list[dict]:
    """Return a list of all saved PCAP files."""
    ensure_pcap_dir()
    captures = []
    for f in sorted(os.listdir(PCAP_DIR), reverse=True):
        if f.endswith(".pcap"):
            path = os.path.join(PCAP_DIR, f)
            size = os.path.getsize(path)
            mtime = os.path.getmtime(path)
            captures.append({
                "filename": f,
                "size_kb": round(size / 1024, 1),
                "created": datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
            })
    return captures


def delete_capture(filename: str) -> bool:
    """Delete a PCAP file."""
    filepath = os.path.join(PCAP_DIR, filename)
    if os.path.exists(filepath) and filename.endswith(".pcap"):
        os.remove(filepath)
        return True
    return False
