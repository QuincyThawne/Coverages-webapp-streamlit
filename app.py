"""IOC Enrichment Toolkit -- Streamlit frontend.

Bring-your-own-key: the VirusTotal / AbuseIPDB keys a visitor types are held
in memory for their session only. They are never written to disk, never
logged, and never used as part of a cache key.
"""

import pandas as pd
import streamlit as st

from core.ioc import parse_iocs
from core.services import (
    KEY_LABELS,
    MAX_IOCS,
    SERVICES,
    build_csv,
    csv_filename,
    validate,
)
from core import vt as vt_mod
from core.vt import DEFAULT_VENDORS, REANALYSE_THRESHOLD, VENDORS, reanalyse

st.set_page_config(page_title="IOC Enrichment Toolkit", page_icon="🛡️", layout="wide")

PRIVACY = (
    "API keys are kept in memory for this browser session only. They are never "
    "written to disk, stored in a database, or recorded in server logs."
)

SEVERITY_ORDER = ["Clean", "Medium", "High", "Critical"]

HINTS = {
    "hashes": "MD5, SHA1 or SHA256 hashes, one per line.",
    "network": "IPs, domains or URLs, one per line. Defanged input is fine.",
    "any": "Any mix of hashes, IPs, domains and URLs, one per line.",
}


def sidebar():
    """Service picker, keys and run options. Returns (service, keys, options)."""
    with st.sidebar:
        st.header("Settings")

        service_key = st.radio(
            "Service",
            list(SERVICES),
            format_func=lambda k: SERVICES[k].label,
        )
        service = SERVICES[service_key]
        st.caption(service.description)

        st.divider()
        st.subheader("API keys")
        st.caption(PRIVACY)

        keys = {}
        # for need in service.needs:
        #     keys[need] = st.text_input(
        #         f"{KEY_LABELS[need]} API key",
        #         type="password",
        #         key=f"key_{need}",
        #         help="Your own key. Each lookup counts against your quota.",
        #     )

        keys["vt"] = st.text_input(
            "VirusTotal API key",
            type="password",
            key="key_vt",
            help="Optional: only needed for VirusTotal lookups.",
        )
        keys["abuseip"] = st.text_input(
            "AbuseIPDB API key",
            type="password",
            key="key_abuseip",
            help="Optional: only needed for AbuseIPDB lookups.",
        )
        
        st.divider()
        st.subheader("Options")

        paid = st.checkbox(
            "I have a paid VirusTotal key",
            help="Removes the 4 lookups/minute pacing used for free keys.",
        )
        options = {"rate_per_minute": 0 if paid else 4}

        if service_key == "vendor_coverage":
            options["vendors"] = st.multiselect(
                "Vendors", VENDORS, default=DEFAULT_VENDORS,
            ) or DEFAULT_VENDORS

        return service, keys, options


def ioc_input(service):
    """Paste box plus file upload. Returns the parsed IOC list."""
    hint = HINTS[service.accepts]

    col_paste, col_file = st.columns([2, 1])
    with col_paste:
        pasted = st.text_area("Paste IOCs", height=220, placeholder=hint)
    with col_file:
        uploaded = st.file_uploader("...or upload a .txt / .csv", type=["txt", "csv"])
        st.caption(hint)
        st.caption(f"Up to {MAX_IOCS} IOCs per run.")

    text = pasted or ""
    if uploaded is not None:
        # Read from memory; nothing is written to the container's filesystem.
        text += "\n" + uploaded.getvalue().decode("utf-8", errors="replace")
    return parse_iocs(text)


def run_lookups(service, iocs, keys, options):
    """Stream rows into a live table. Returns (columns, rows, error)."""
    columns = service.columns(options)
    rows, error = [], None

    progress = st.progress(0.0, text=f"0 / {len(iocs)}")
    table = st.empty()

    try:
        for i, row in enumerate(service.run(iocs, keys, options), start=1):
            rows.append(row)
            progress.progress(i / len(iocs), text=f"{i} / {len(iocs)}")
            table.dataframe(
                pd.DataFrame(rows, columns=columns),
                width="stretch",
                hide_index=True,
            )
    except Exception as e:  # noqa: BLE001
        # Type name only -- never str(e), which could echo request detail.
        error = (
            f"Run stopped after {len(rows)} of {len(iocs)} IOCs: {type(e).__name__}. "
            "Partial results below are still downloadable."
        )

    progress.empty()
    table.empty()  # re-rendered from session state below, outside the run block
    return columns, rows, error


def reanalyse_panel(result, keys, options):
    """Detection-count sub-service: rescan IOCs that came back 1/N.

    Pressing "reanalyse" asks VirusTotal for a fresh scan of each qualifying
    IOC and patches the stored rows in place with the new verdict.
    """
    targets = [
        i for i, r in enumerate(result["rows"])
        if r.get("Status") == "OK" and r.get("Malicious") == REANALYSE_THRESHOLD
    ]
    if not targets:
        return

    st.markdown(
        f"**{len(targets)} IOC(s) have a detection count of {REANALYSE_THRESHOLD}.** "
        "A lone detection is often stale -- request a fresh VirusTotal scan."
    )
    no_key = not (keys.get("vt") or "").strip()
    if no_key:
        st.caption("Enter your VirusTotal API key in the sidebar to reanalyse.")
    if not st.button("reanalyse", disabled=no_key):
        return

    per_ioc = 1 + vt_mod.REANALYSE_MAX_POLLS
    st.caption(
        f"Each IOC is rescanned and polled for up to "
        f"~{vt_mod.REANALYSE_MAX_POLLS * vt_mod.REANALYSE_POLL_SECONDS // 60} min "
        f"(up to {per_ioc} API calls each). Keep this tab open."
    )
    progress = st.progress(0.0, text=f"Reanalysing 0 / {len(targets)}")
    rows = result["rows"]
    try:
        stale = [rows[i] for i in targets]
        for n, (i, new_row) in enumerate(
            zip(targets, reanalyse(stale, keys, options)), start=1
        ):
            rows[i] = new_row
            progress.progress(n / len(targets), text=f"Reanalysing {n} / {len(targets)}")
    except Exception as e:  # noqa: BLE001
        # Stored, not st.error'd, so it survives the rerun below.
        result["error"] = (
            f"Reanalysis stopped: {type(e).__name__}. Completed rows are kept."
        )
    progress.empty()
    st.rerun()


def show_results(keys, options):
    """Render the stored result set, its severity filter and the download button.

    Results live in session state so that clicking Download -- which triggers a
    Streamlit rerun -- does not wipe the table.
    """
    result = st.session_state.get("result")
    if not result:
        return

    service = SERVICES[result["service"]]
    rows, columns = result["rows"], result["columns"]

    st.subheader("Results")
    if result.get("error"):
        st.error(result["error"])
    else:
        st.success(f"{len(rows)} IOCs processed.")

    keep = rows
    if any("Severity" in r for r in rows):
        floor = st.selectbox(
            "Only show results at or above",
            SEVERITY_ORDER,
            help="'Clean' keeps everything, including 0-detection IOCs.",
        )
        if floor != "Clean":
            threshold = SEVERITY_ORDER.index(floor)
            keep = [
                r for r in rows
                if r.get("Severity") in SEVERITY_ORDER
                and SEVERITY_ORDER.index(r["Severity"]) >= threshold
            ]
            st.caption(f"{len(keep)} of {len(rows)} rows at {floor} or above.")

    st.dataframe(
        pd.DataFrame(keep, columns=columns), width="stretch", hide_index=True,
    )
    st.download_button(
        "Download CSV",
        data=build_csv(columns, keep),
        file_name=csv_filename(service.key),
        mime="text/csv",
        type="primary",
    )

    if result["service"] == "detection":
        reanalyse_panel(result, keys, options)


def main():
    st.title("🛡️ IOC Enrichment Toolkit")
    st.caption(
        "VirusTotal and AbuseIPDB lookups for a batch of IOCs, returned as CSV. "
        "Bring your own API keys."
    )

    service, keys, options = sidebar()
    iocs = ioc_input(service)

    if iocs:
        st.info(f"{len(iocs)} unique IOCs parsed.")

    problems = validate(service.key, iocs, keys) if iocs else []
    for problem in problems:
        st.warning(problem)

    if st.button("Run lookups", type="primary", disabled=bool(problems) or not iocs):
        if options["rate_per_minute"]:
            mins = max(1, round(len(iocs) / options["rate_per_minute"]))
            st.caption(
                f"Free-tier pacing at {options['rate_per_minute']} lookups/min "
                f"-- roughly {mins} min. Keep this tab open."
            )
        else:
            st.caption("Paid-key mode: no client-side pacing.")

        columns, rows, error = run_lookups(service, iocs, keys, options)
        st.session_state["result"] = {
            "service": service.key,
            "columns": columns,
            "rows": rows,
            "error": error,
        }

    show_results(keys, options)

    with st.expander("How this handles your API keys"):
        st.markdown(
            f"- {PRIVACY}\n"
            "- Keys are sent only to `virustotal.com` and `abuseipdb.com`, over HTTPS.\n"
            "- Results are held per-session; nothing is shared between visitors.\n"
            "- Closing the tab discards the session, keys included.\n"
            "- Every lookup counts against **your** quota, not a shared one."
        )


if __name__ == "__main__":
    main()
