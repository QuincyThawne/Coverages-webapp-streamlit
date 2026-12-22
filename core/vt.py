"""VirusTotal lookups, as row generators.

Each public function is a generator that yields one dict per IOC in input
order, so a frontend can render results and progress as they arrive instead
of waiting for the whole batch. Extracted from md5_to_sha256.py, av_vt.py
and final_vt_filehash.py.

API keys are passed in per call and are never stored, cached or logged.
"""

import time

import vt
from vt.utils import make_sync

from .ioc import hash_algo, ioc_type, severity
from .ratelimit import RateLimiter

# Endpoint security vendors as VirusTotal names them. The first three match
# final_vt_filehash.py; the rest are the engines SOC teams usually ask about.
VENDORS = [
    "Microsoft",
    "Symantec",
    "TrendMicro",
    "CrowdStrike",
    "SentinelOne",
    "Sophos",
    "McAfee",
    "Kaspersky",
    "ESET-NOD32",
    "Fortinet",
    "Palo Alto Networks",
    "Cylance",
    "Elastic",
    "Google",
]

DEFAULT_VENDORS = ["Microsoft", "Symantec", "TrendMicro"]

# VT reports these when an engine did not actually scan the sample.
NO_VERDICT = {"failure", "timeout", "confirmed-timeout", "type-unsupported"}


def safe_error(exc):
    """Short, key-free description of a failure, safe to show and to log."""
    if isinstance(exc, vt.error.APIError):
        return f"Error: {exc.code}"
    return f"Error: {type(exc).__name__}"


def _object_path(ioc, kind):
    return {
        "ip": f"/ip_addresses/{ioc}",
        "hash": f"/files/{ioc}",
        "domain": f"/domains/{ioc}",
        "url": f"/urls/{vt.url_id(ioc)}",
    }[kind]


def _fetch(client, limiter, ioc, kind):
    """Fetch a VT object, retrying once past a quota wall. Returns (obj, error)."""
    for attempt in range(2):
        limiter.wait()
        try:
            return client.get_object(_object_path(ioc, kind)), None
        except vt.error.APIError as e:
            if e.code in ("QuotaExceededError", "TooManyRequestsError") and attempt == 0:
                time.sleep(60)
                continue
            if e.code == "NotFoundError":
                return None, "No Match Found"
            return None, safe_error(e)
        except Exception as e:  # network, TLS, malformed response
            return None, safe_error(e)
    return None, "Error: QuotaExceededError"


# --- Service 1: hash conversion ------------------------------------------

HASH_COLUMNS = ["Input", "Input Type", "MD5", "SHA1", "SHA256", "Status"]


def resolve_hashes(iocs, keys, options):
    """MD5 <-> SHA1 <-> SHA256 via the VT file record.

    Direction does not matter: VT returns all three digests whichever one you
    look up, so this covers MD5->SHA256 and SHA256->MD5 in one pass.
    """
    limiter = RateLimiter(options.get("rate_per_minute", 4))
    with vt.Client(keys["vt"]) as client:
        for ioc in iocs:
            algo = hash_algo(ioc)
            if not algo:
                yield {
                    "Input": ioc, "Input Type": ioc_type(ioc),
                    "MD5": "", "SHA1": "", "SHA256": "",
                    "Status": "Not a hash",
                }
                continue

            obj, error = _fetch(client, limiter, ioc, "hash")
            if error:
                yield {
                    "Input": ioc, "Input Type": algo,
                    "MD5": "", "SHA1": "", "SHA256": "",
                    "Status": error,
                }
                continue

            yield {
                "Input": ioc,
                "Input Type": algo,
                "MD5": obj.get("md5", ""),
                "SHA1": obj.get("sha1", ""),
                "SHA256": obj.get("sha256", ""),
                "Status": "OK",
            }


# --- Service 2: detection counts -----------------------------------------

DETECTION_COLUMNS = [
    "IOC", "Type", "Detection (malicious/total)", "Malicious", "Total",
    "Severity", "Reputation", "Status",
]


def detection_counts(iocs, keys, options):
    """VT malicious/total for any IOC type (hash, IP, domain, URL)."""
    limiter = RateLimiter(options.get("rate_per_minute", 4))
    with vt.Client(keys["vt"]) as client:
        for ioc in iocs:
            kind = ioc_type(ioc)
            obj, error = _fetch(client, limiter, ioc, kind)
            if error:
                yield {
                    "IOC": ioc, "Type": kind,
                    "Detection (malicious/total)": "", "Malicious": "", "Total": "",
                    "Severity": "", "Reputation": "", "Status": error,
                }
                continue

            stats = obj.get("last_analysis_stats") or {}
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            yield {
                "IOC": ioc,
                "Type": kind,
                # Leading apostrophe stops Excel reading 3/70 as a date.
                "Detection (malicious/total)": f"'{malicious}/{total}",
                "Malicious": malicious,
                "Total": total,
                "Severity": severity(malicious),
                "Reputation": obj.get("reputation", ""),
                "Status": "OK",
            }


# --- Service 2a: reanalyse low-detection IOCs -----------------------------
#
# A 1/N verdict is often a stale or lone-engine result. VT's /analyse endpoints
# queue a fresh scan of an IOC it already knows; we then poll the resulting
# analysis until it completes and report the new malicious/total.

REANALYSE_THRESHOLD = 1          # rows with exactly this many detections qualify
REANALYSE_POLL_SECONDS = 15      # gap between /analyses/{id} polls
REANALYSE_MAX_POLLS = 8          # ~2 minutes per IOC before giving up


def _post_analyse(client, limiter, ioc, kind):
    """POST /{collection}/{id}/analyse. Returns (analysis_id, error)."""
    for attempt in range(2):
        limiter.wait()
        try:
            response = client.post(f"{_object_path(ioc, kind)}/analyse")
            api_error = make_sync(client.get_error_async(response))
            if api_error:
                raise api_error
            return response.json()["data"]["id"], None
        except vt.error.APIError as e:
            if e.code in ("QuotaExceededError", "TooManyRequestsError") and attempt == 0:
                time.sleep(60)
                continue
            if e.code == "NotFoundError":
                return None, "No Match Found"
            return None, safe_error(e)
        except Exception as e:  # network, TLS, malformed response
            return None, safe_error(e)
    return None, "Error: QuotaExceededError"


def _wait_for_analysis(client, limiter, analysis_id):
    """Poll /analyses/{id} until completed. Returns (stats, error)."""
    for _ in range(REANALYSE_MAX_POLLS):
        time.sleep(REANALYSE_POLL_SECONDS)
        limiter.wait()
        try:
            analysis = client.get_object(f"/analyses/{analysis_id}")
        except vt.error.APIError as e:
            if e.code in ("QuotaExceededError", "TooManyRequestsError"):
                time.sleep(60)
                continue
            return None, safe_error(e)
        except Exception as e:  # noqa: BLE001
            return None, safe_error(e)
        if analysis.get("status") == "completed":
            return analysis.get("stats") or {}, None
    return None, "Reanalysis queued, not finished -- rerun lookup later"


def reanalyse(rows, keys, options):
    """Rescan each row's IOC via VT /analyse and yield an updated row.

    Takes detection_counts() rows (not bare IOCs) so the previous verdict can
    be kept in the Status column for comparison.
    """
    limiter = RateLimiter(options.get("rate_per_minute", 4))
    with vt.Client(keys["vt"]) as client:
        for row in rows:
            ioc, kind = row["IOC"], row["Type"]
            previous = str(row.get("Detection (malicious/total)", "")).lstrip("'")

            analysis_id, error = _post_analyse(client, limiter, ioc, kind)
            stats = None
            if not error:
                stats, error = _wait_for_analysis(client, limiter, analysis_id)
            if error:
                yield {**row, "Status": f"{error} (was {previous})"}
                continue

            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            yield {
                **row,
                "Detection (malicious/total)": f"'{malicious}/{total}",
                "Malicious": malicious,
                "Total": total,
                "Severity": severity(malicious),
                "Status": f"Reanalysed (was {previous})",
            }


# --- Service 3: per-vendor endpoint coverage ------------------------------


def vendor_columns(vendors):
    cols = ["Hash", "Type", "Detection (malicious/total)", "Severity"]
    for v in vendors:
        cols += [f"{v} Category", f"{v} Detection"]
    return cols + ["Status"]


def vendor_coverage(iocs, keys, options):
    """Per-vendor verdict and signature name for each hash."""
    vendors = options.get("vendors") or DEFAULT_VENDORS
    limiter = RateLimiter(options.get("rate_per_minute", 4))

    with vt.Client(keys["vt"]) as client:
        for ioc in iocs:
            kind = ioc_type(ioc)
            base = {"Hash": ioc, "Type": hash_algo(ioc) or kind}
            blanks = {}
            for v in vendors:
                blanks[f"{v} Category"] = ""
                blanks[f"{v} Detection"] = ""

            if kind != "hash":
                yield {**base, "Detection (malicious/total)": "", "Severity": "",
                       **blanks, "Status": "Not a hash"}
                continue

            obj, error = _fetch(client, limiter, ioc, "hash")
            if error:
                yield {**base, "Detection (malicious/total)": "", "Severity": "",
                       **blanks, "Status": error}
                continue

            stats = obj.get("last_analysis_stats") or {}
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            results = obj.get("last_analysis_results") or {}

            row = {
                **base,
                "Detection (malicious/total)": f"'{malicious}/{total}",
                "Severity": severity(malicious),
            }
            for v in vendors:
                detection = results.get(v)
                if not detection:
                    row[f"{v} Category"] = "No result"
                    row[f"{v} Detection"] = "Undetected"
                    continue
                category = detection.get("category", "")
                row[f"{v} Category"] = category
                if category in NO_VERDICT:
                    row[f"{v} Detection"] = "No Match Found"
                elif category == "undetected":
                    row[f"{v} Detection"] = "Undetected"
                else:
                    row[f"{v} Detection"] = detection.get("result") or category
            row["Status"] = "OK"
            yield row
