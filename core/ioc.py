"""IOC parsing, defanging and classification.

Lifted from final_abuseip.py / av_vt.py so both the Streamlit and FastAPI
frontends share one definition of "what is this string".
"""

import ipaddress
import re

HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")

HASH_ALGOS = {32: "MD5", 40: "SHA1", 64: "SHA256"}


def is_ipv6(text):
    try:
        return isinstance(ipaddress.ip_address(text), ipaddress.IPv6Address)
    except ValueError:
        return False


def refang(ioc):
    """Undo defanging: 1[.]2[.]3[.]4 -> 1.2.3.4, hxxp:// -> http://"""
    ioc = ioc.strip().replace("[.]", ".").replace("[:]", ":")
    # Stray brackets are defanging and get dropped -- unless they wrap an IPv6
    # literal, where they are real URL syntax separating address from ":port".
    m = re.search(r"\[([0-9A-Fa-f:]+)\]", ioc)
    if not (m and is_ipv6(m.group(1))):
        ioc = ioc.replace("[", "").replace("]", "")
    return re.sub(r"^hxxp", "http", ioc, flags=re.IGNORECASE)


def ioc_type(ioc):
    """Classify an IOC as ip | hash | url | domain."""
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if HASH_RE.match(ioc):
        return "hash"
    if "://" in ioc or "/" in ioc:
        return "url"
    return "domain"


def hash_algo(value):
    """MD5 / SHA1 / SHA256 for a hash string, else None."""
    return HASH_ALGOS.get(len(value.strip())) if HASH_RE.match(value.strip()) else None


def extract_host(ioc, kind):
    """Slice the bare domain/IP out of an IOC, dropping scheme, creds, port, path.

    Walks a URL left to right: http://user:pw@host:8080/path?q=1#frag -> host
    """
    if kind == "ip":
        return ioc
    if kind == "hash":
        return None

    host = ioc.strip()

    # 1. Scheme: everything before and including "://" (http, https, ftp, ...).
    scheme_end = host.find("://")
    if scheme_end != -1:
        host = host[scheme_end + 3:]

    # 2. Path / query / fragment: cut at whichever delimiter appears first.
    for delim in ("/", "?", "#"):
        cut = host.find(delim)
        if cut != -1:
            host = host[:cut]

    # 3. Credentials: "user:pw@host" -> keep what follows the last "@", since a
    #    password may itself contain "@".
    at = host.rfind("@")
    if at != -1:
        host = host[at + 1:]

    # 4. Port. A bracketed IPv6 literal keeps its colons; anything after the "]"
    #    is the port. Otherwise a single colon means a ":port" suffix.
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            host = host[1:end]
    elif host.count(":") == 1:
        host = host[:host.find(":")]

    # 5. A trailing root dot is legal in DNS but socket/AbuseIPDB don't want it.
    host = host.strip(".").lower()
    return host or None


def parse_iocs(text, dedupe=True):
    """Split pasted/uploaded text into a clean, refanged IOC list.

    Accepts newline, comma or whitespace separated input and ignores blank
    lines and '#' comments.
    """
    if not text:
        return []
    out, seen = [], set()
    for line in text.replace(",", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for token in line.split():
            ioc = refang(token)
            if not ioc:
                continue
            if dedupe:
                if ioc.lower() in seen:
                    continue
                seen.add(ioc.lower())
            out.append(ioc)
    return out


def severity(malicious):
    """VT detection count -> triage severity (thresholds from av_vt.py)."""
    if malicious >= 12:
        return "Critical"
    if malicious >= 5:
        return "High"
    if malicious >= 1:
        return "Medium"
    return "Clean"
