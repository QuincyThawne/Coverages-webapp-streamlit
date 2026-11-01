"""Service registry shared by both frontends.

A service is: a label, the API keys it needs, the CSV columns it produces, and
a generator that yields one row dict per IOC. Adding a lookup means adding an
entry here -- neither UI needs to change.
"""

import csv
import io
import os

from .abuseip import ABUSE_COLUMNS, abuseip_lookup
from .vt import (
    DEFAULT_VENDORS,
    DETECTION_COLUMNS,
    HASH_COLUMNS,
    VENDORS,
    detection_counts,
    resolve_hashes,
    vendor_columns,
    vendor_coverage,
)

# Public deploys cap batch size: at the VT free tier's 4 lookups/min, 100 IOCs
# is already ~25 minutes of waiting with a browser tab open.
MAX_IOCS = int(os.environ.get("MAX_IOCS", "100"))


class Service:
    def __init__(self, key, label, description, needs, run, columns, accepts="any"):
        self.key = key
        self.label = label
        self.description = description
        self.needs = needs
        self.run = run
        self._columns = columns
        self.accepts = accepts

    def columns(self, options=None):
        if callable(self._columns):
            return self._columns(options or {})
        return self._columns


SERVICES = {
    "hash_convert": Service(
        key="hash_convert",
        label="Hash conversion (MD5 <-> SHA256)",
        description=(
            "Look up each hash in VirusTotal and return all three digests. "
            "Works in either direction -- paste MD5, SHA1 or SHA256."
        ),
        needs=("vt",),
        run=resolve_hashes,
        columns=HASH_COLUMNS,
        accepts="hashes",
    ),
    "detection": Service(
        key="detection",
        label="VT detection count (any IOC)",
        description=(
            "Malicious/total engine count plus a triage severity for hashes, "
            "IPs, domains and URLs."
        ),
        needs=("vt",),
        run=detection_counts,
        columns=DETECTION_COLUMNS,
    ),
    "vendor_coverage": Service(
        key="vendor_coverage",
        label="Endpoint vendor coverage (per-hash)",
        description=(
            "Per-vendor verdict and signature name, for checking whether your "
            "EDR stack already covers a hash."
        ),
        needs=("vt",),
        run=vendor_coverage,
        columns=lambda o: vendor_columns(o.get("vendors") or DEFAULT_VENDORS),
        accepts="hashes",
    ),
    "abuseip": Service(
        key="abuseip",
        label="AbuseIPDB enrichment (IP / domain / URL)",
        description=(
            "Resolve each IOC to an IP, then return ISP, usage type, country "
            "and abuse confidence score."
        ),
        needs=("abuseip",),
        run=abuseip_lookup,
        columns=ABUSE_COLUMNS,
        accepts="network",
    ),
}

KEY_LABELS = {"vt": "VirusTotal", "abuseip": "AbuseIPDB"}


def validate(service_key, iocs, keys):
    """Return a list of human-readable problems with a request, empty if fine."""
    problems = []
    service = SERVICES.get(service_key)
    if service is None:
        return [f"Unknown service: {service_key}"]
    if not iocs:
        problems.append("No IOCs supplied.")
    if len(iocs) > MAX_IOCS:
        problems.append(
            f"{len(iocs)} IOCs exceeds the {MAX_IOCS} limit for one run."
        )
    for need in service.needs:
        if not (keys.get(need) or "").strip():
            problems.append(f"A {KEY_LABELS[need]} API key is required.")
    return problems


def build_csv(columns, rows):
    """Rows (list of dicts) -> CSV text. Safe to call on a partial result set."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def csv_filename(service_key):
    return f"{service_key}_results.csv"
