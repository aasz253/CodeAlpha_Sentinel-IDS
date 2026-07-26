"""
Sentinel IDS - GeoIP Location Module
======================================

Resolves IP addresses to geographic locations using the free
ip-api.com service (non-commercial use).  Results are cached in
memory to minimize external API calls.

For production, swap to MaxMind GeoLite2-City with the ``geoip2`` library.
"""

import time
import logging
import requests

logger = logging.getLogger(__name__)

# In-memory cache: ip -> (result_dict, timestamp)
_cache: dict[str, tuple[dict, float]] = {}
_CACHE_TTL = 3600  # 1 hour

# Private / reserved IPs return local info
_PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                     "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                     "172.30.", "172.31.", "192.168.", "127.", "0.")


def _is_private(ip: str) -> bool:
    """Return True if the IP is a private/reserved address."""
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


def lookup_ip(ip: str) -> dict:
    """
    Resolve an IP address to geographic information.

    Returns:
        ``{"country": str, "country_code": str, "city": str,
           "latitude": float, "longitude": float, "isp": str,
           "org": str, "as": str, "is_private": bool}``
    """
    if not ip:
        return _empty_result()

    if _is_private(ip):
        return {
            "country": "Local Network",
            "country_code": "LAN",
            "city": "Private",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "Local",
            "org": "Private Network",
            "as": "Private",
            "is_private": True,
        }

    # Check cache
    if ip in _cache:
        result, ts = _cache[ip]
        if time.time() - ts < _CACHE_TTL:
            return result

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as",
            timeout=5,
        )
        data = resp.json()

        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "country_code": data.get("countryCode", "XX"),
                "city": data.get("city", "Unknown"),
                "latitude": data.get("lat", 0.0),
                "longitude": data.get("lon", 0.0),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "as": data.get("as", "Unknown"),
                "is_private": False,
            }
            _cache[ip] = (result, time.time())
            return result

    except Exception as exc:
        logger.warning("GeoIP lookup failed for %s: %s", ip, exc)

    return _empty_result()


def lookup_ips_batch(ips: list[str]) -> dict[str, dict]:
    """Resolve multiple IPs in a single call using batch API."""
    unique_ips = [ip for ip in set(ips) if ip and not _is_private(ip) and ip not in _cache]
    results = {}

    if not unique_ips:
        return {ip: _cache.get(ip, (_empty_result(), 0))[0] for ip in ips if ip}

    # ip-api.com batch limit is 100
    for i in range(0, len(unique_ips), 100):
        batch = unique_ips[i:i + 100]
        try:
            resp = requests.post(
                "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,isp,org,as",
                json=[{"query": ip} for ip in batch],
                timeout=10,
            )
            for item in resp.json():
                if item.get("status") == "success":
                    result = {
                        "country": item.get("country", "Unknown"),
                        "country_code": item.get("countryCode", "XX"),
                        "city": item.get("city", "Unknown"),
                        "latitude": item.get("lat", 0.0),
                        "longitude": item.get("lon", 0.0),
                        "isp": item.get("isp", "Unknown"),
                        "org": item.get("org", "Unknown"),
                        "as": item.get("as", "Unknown"),
                        "is_private": False,
                    }
                    ip = item.get("query", "")
                    _cache[ip] = (result, time.time())
                    results[ip] = result
        except Exception as exc:
            logger.warning("GeoIP batch lookup failed: %s", exc)

    # Fill in cached and private results
    for ip in ips:
        if ip in results:
            continue
        if _is_private(ip):
            results[ip] = {
                "country": "Local Network",
                "country_code": "LAN",
                "city": "Private",
                "latitude": 0.0,
                "longitude": 0.0,
                "isp": "Local",
                "org": "Private Network",
                "as": "Private",
                "is_private": True,
            }
        elif ip in _cache:
            results[ip] = _cache[ip][0]
        else:
            results[ip] = _empty_result()

    return results


def _empty_result() -> dict:
    return {
        "country": "Unknown",
        "country_code": "XX",
        "city": "Unknown",
        "latitude": 0.0,
        "longitude": 0.0,
        "isp": "Unknown",
        "org": "Unknown",
        "as": "Unknown",
        "is_private": False,
    }
