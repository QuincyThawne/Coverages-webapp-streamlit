"""AbuseIPDB enrichment, as a row generator.

Extracted from final_abuseip.py. Caches are per-call (not module level) so
concurrent users on a shared server never read each other's results.
"""

import ipaddress
import socket
import time

import requests

from .ioc import extract_host, ioc_type
from .ratelimit import RateLimiter

ABUSE_COLUMNS = [
    "IOC", "Type", "Extracted Host", "Resolved IP", "ISP", "Usage Type",
    "Domain", "Country", "Abuse Score", "Total Reports (90d)", "Last Reported",
    "Status",
]


def _resolve_ip(host, dns_cache):
    """Return the IP for a host, passing IP literals straight through."""
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host in dns_cache:
        return dns_cache[host]
    try:
        ip = socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError, OSError):
        ip = None
    dns_cache[host] = ip
    return ip


def _check(session, api_key, ip, limiter, cache):
    """AbuseIPDB 'data' dict for an IP, or an error string."""
    if ip in cache:
        return cache[ip]

    result = None
    for attempt in range(2):
        limiter.wait()
        try:
            response = session.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Accept": "application/json", "Key": api_key},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                timeout=30,
            )
        except requests.RequestException as e:
            result = f"Error: {type(e).__name__}"
            break
        if response.status_code == 429 and attempt == 0:
            time.sleep(60)
            continue
        if response.status_code == 401:
            result = "Error: invalid AbuseIPDB key"
            break
        if response.status_code != 200:
            result = f"Error: HTTP {response.status_code}"
            break
        try:
            result = response.json()["data"]
        except (ValueError, KeyError):
            result = "Error: unexpected response"
        break

    cache[ip] = result
    return result


def abuseip_lookup(iocs, keys, options):
    """ISP / abuse score / geo for each IOC, resolving domains and URLs to IPs."""
    limiter = RateLimiter(options.get("abuse_rate_per_minute", 0))
    # Many IOCs share a host or IP; cache so duplicates don't burn quota.
    dns_cache, abuse_cache = {}, {}

    with requests.Session() as session:
        for ioc in iocs:
            kind = ioc_type(ioc)
            row = {c: "" for c in ABUSE_COLUMNS}
            row["IOC"], row["Type"] = ioc, kind

            if kind == "hash":
                row["Status"] = "Not applicable (hash)"
                yield row
                continue

            host = extract_host(ioc, kind)
            row["Extracted Host"] = host or ""
            if host is None:
                row["Status"] = "Could not extract host"
                yield row
                continue

            ip = _resolve_ip(host, dns_cache)
            row["Resolved IP"] = ip or ""
            if ip is None:
                row["Status"] = "DNS resolution failed"
                yield row
                continue

            data = _check(session, keys["abuseip"], ip, limiter, abuse_cache)
            if isinstance(data, str):
                row["Status"] = data
                yield row
                continue

            row.update({
                "ISP": data.get("isp") or "Unknown",
                "Usage Type": data.get("usageType") or "",
                "Domain": data.get("domain") or "",
                "Country": data.get("countryCode") or "",
                "Abuse Score": data.get("abuseConfidenceScore", ""),
                "Total Reports (90d)": data.get("totalReports", ""),
                "Last Reported": data.get("lastReportedAt") or "",
                "Status": "OK",
            })
            yield row
