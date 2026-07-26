"""
Sentinel IDS - Firewall / Auto-Block Module
=============================================

Provides iptables-based IP blocking for incident response.
Blocks and unblocks IPs via ``sudo iptables`` commands.

Tracks blocked IPs in the database for persistence across restarts.
"""

import subprocess
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def block_ip(ip: str) -> dict:
    """
    Block an IP address using iptables.

    Returns:
        ``{"success": bool, "message": str}``
    """
    if not ip:
        return {"success": False, "message": "No IP address provided"}

    try:
        result = subprocess.run(
            ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            logger.info("Blocked IP: %s", ip)
            return {"success": True, "message": f"IP {ip} has been blocked"}
        else:
            err = result.stderr.strip()
            logger.error("Failed to block %s: %s", ip, err)
            return {"success": False, "message": f"iptables error: {err}"}
    except FileNotFoundError:
        return {"success": False, "message": "iptables not found (requires Linux)"}
    except subprocess.TimeoutExpired:
        return {"success": False, "message": "iptables command timed out"}
    except Exception as exc:
        logger.error("Block error for %s: %s", ip, exc)
        return {"success": False, "message": str(exc)}


def unblock_ip(ip: str) -> dict:
    """
    Remove an iptables block rule for an IP.

    Returns:
        ``{"success": bool, "message": str}``
    """
    if not ip:
        return {"success": False, "message": "No IP address provided"}

    try:
        result = subprocess.run(
            ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            logger.info("Unblocked IP: %s", ip)
            return {"success": True, "message": f"IP {ip} has been unblocked"}
        else:
            err = result.stderr.strip()
            logger.error("Failed to unblock %s: %s", ip, err)
            return {"success": False, "message": f"iptables error: {err}"}
    except FileNotFoundError:
        return {"success": False, "message": "iptables not found (requires Linux)"}
    except subprocess.TimeoutExpired:
        return {"success": False, "message": "iptables command timed out"}
    except Exception as exc:
        logger.error("Unblock error for %s: %s", ip, exc)
        return {"success": False, "message": str(exc)}


def get_blocked_ips() -> list[str]:
    """Return a list of currently blocked IPs from iptables."""
    try:
        result = subprocess.run(
            ["sudo", "iptables", "-L", "INPUT", "-n", "--line-numbers"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            blocked = []
            for line in result.stdout.splitlines():
                if "DROP" in line and "spt:" not in line:
                    parts = line.split()
                    for part in parts:
                        if part.count(".") == 3:
                            blocked.append(part)
                            break
            return blocked
    except Exception as exc:
        logger.error("Failed to list blocked IPs: %s", exc)
    return []


def check_blocked(ip: str) -> bool:
    """Check if a specific IP is currently blocked."""
    return ip in get_blocked_ips()
