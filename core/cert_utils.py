"""Certificate attribute helpers shared by the threat engine, risk profile, and SSL views."""
import re

import pandas as pd

from core.helpers import is_ip_address, optional_bool, safe_bool
from core.intel_data import CHROME_P256_CUTOFF, DISTRUSTED_CAS, KNOWN_C2_SUBJECTS, P256_CA_ISSUERS, P256_CA_NAME

# Issuer name fragments (CN / O / DN, lowercase) of publicly trusted CAs and their intermediates
PUBLIC_CA_MARKERS = (
    "let's encrypt", "letsencrypt", "isrg", "digicert", "geotrust", "thawte", "rapidssl", "sectigo", "comodo", "usertrust",
    "globalsign", "godaddy", "go daddy", "starfield", "entrust", "amazon", "google trust services", "gts ca", "zerossl",
    "buypass", "certum", "identrust", "ssl.com", "actalis", "harica", "quovadis", "swisssign", "telia", "trustasia",
    "certainly", "microsoft azure", "microsoft rsa tls", "apple public", "network solutions", "cloudflare inc ecc ca",
    "trustwave", "secom", "gandi", "cpanel", "encryption everywhere",
)
# Bare intermediate common names used without an organization in some sources (Let's Encrypt, Google Trust Services)
PUBLIC_CA_CN_PATTERN = re.compile(r"^(?:r\d{1,2}|e\d{1,2}|w[er]\d|wr\d|we\d|gts ca \w+)$")
CABF_POLICY_PREFIX = "2.23.140.1."
# CA families named in the risk breakdown and the DIF: (key, label, issuer-text markers, bare intermediate CN pattern).
# The one classifier both use, so a certificate never reads "Let's Encrypt" in one and "unknown CA" in the other.
CA_FAMILIES = (
    ("letsencrypt", "Let's Encrypt (Automated ACME)", ("let's encrypt", "letsencrypt", "isrg"), re.compile(r"^[re]\d{1,2}$")),
    ("zerossl", "ZeroSSL (Automated ACME)", ("zerossl",), None),
    ("google", "Google Trust Services", ("pki.goog", "google trust services", "gts ca"), re.compile(r"^w[er]\d$")),
    ("digicert", "DigiCert Inc", ("digicert", "thawte", "geotrust", "rapidssl"), None),
    ("sectigo", "Sectigo / Comodo", ("sectigo", "comodo", "usertrust"), None),
    ("amazon", "Amazon Trust Services", ("amazon", "awstrust"), None),
)

# CA/Browser Forum maximum validity of a publicly trusted TLS certificate by issuance date (ballot SC-081 from 2026),
# newest first: 398 days from 2020-09-01, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15
CABF_VALIDITY_CUTOFF = pd.Timestamp("2020-09-01")
CABF_VALIDITY_LIMITS = (
    (pd.Timestamp("2029-03-15"), 47),
    (pd.Timestamp("2027-03-15"), 100),
    (pd.Timestamp("2026-03-15"), 200),
    (CABF_VALIDITY_CUTOFF, 398),
)


def cabf_max_validity(issued):
    """Maximum validity in days for a publicly trusted certificate issued at `issued` (the current rule when it is
    unknown; None before 2020-09-01)."""
    if issued is None or pd.isna(issued):
        return CABF_VALIDITY_LIMITS[-1][1]
    issued = pd.Timestamp(issued)
    issued = issued.tz_convert(None) if issued.tzinfo else issued
    return next((days for start, days in CABF_VALIDITY_LIMITS if issued >= start), None)


def cabf_limit_text(issued):
    """"200-day limit for certificates issued from 2026-03-15" (the rule that applied when it was issued)."""
    days = cabf_max_validity(issued)
    if days is None:
        return ""
    start = next(start for start, limit in CABF_VALIDITY_LIMITS if limit == days)
    return f"{days}-day limit for publicly trusted certificates issued from {start:%Y-%m-%d}"


def cabf_schedule_text():
    """The whole schedule in one line, oldest first."""
    return ", ".join(f"{days} days from {start:%Y-%m-%d}" for start, days in reversed(CABF_VALIDITY_LIMITS))


MIN_RSA_BITS = 2048
MIN_EC_BITS = 224


def is_weak_public_key(bits, algorithm=""):
    """RSA/DSA keys < 2048 bits or EC keys < 224 bits are weak. Unknown sizes are not flagged."""
    bits_num = pd.to_numeric(bits, errors="coerce")
    if pd.isna(bits_num) or bits_num <= 0:
        return False
    algo = str(algorithm or "").upper()
    if "EC" in algo or "ED25519" in algo or "ED448" in algo:
        return bits_num < MIN_EC_BITS
    return bits_num < MIN_RSA_BITS


def weak_key_mask(df):
    """Vectorized weak-key mask for a certificate DataFrame."""
    if df.empty or "Public Key Bits" not in df.columns:
        return pd.Series(False, index=df.index)
    algos = df["Public Key Algo"] if "Public Key Algo" in df.columns else pd.Series("", index=df.index)
    return pd.Series([is_weak_public_key(b, a) for b, a in zip(df["Public Key Bits"], algos)], index=df.index)


def cert_duration_days(cert):
    """Validity in days from the API's duration field, falling back to Not After - Not Before."""
    duration = pd.to_numeric(cert.get("Duration"), errors="coerce")
    if pd.notna(duration):
        return float(duration)
    not_before = pd.to_datetime(cert.get("Not Before Date"), errors="coerce")
    not_after = pd.to_datetime(cert.get("Not After Date"), errors="coerce")
    if pd.notna(not_before) and pd.notna(not_after):
        return float((not_after - not_before).days)
    return None


_PUPY_UNIT = re.compile(r"(?:^|[,/]\s*)OU\s*=\s*CONTROL\s*(?:,|/|$)")
_PUPY_ORG = re.compile(r"(?:^|[,/]\s*)O\s*=\s*([A-Za-z]{10})\s*(?:,|/|$)")


def known_c2_subject(cert):
    """(tool, field, value) when the certificate carries a C2 framework's default subject (KNOWN_C2_SUBJECTS on the
    common name or issuer; PupyRAT: subject unit CONTROL with a random 10-letter organization), else None."""
    for field in ("Common Name", "Issuer"):
        value = str(cert.get(field) or "").strip()
        tool = KNOWN_C2_SUBJECTS.get(value.lower())
        if tool:
            return tool, field, value
    dn = str(cert.get("Subject DN") or "")
    org = _PUPY_ORG.search(dn)
    if _PUPY_UNIT.search(dn) and org:
        return "PupyRAT (default certificate)", "Subject DN", dn
    return None


def chrome_p256_ca(cert, cutoff=CHROME_P256_CUTOFF):
    """
    (field, finding, sure) when the certificate is still valid on Chrome's P-256 CA cutoff and its issuing CA has, or
    very likely has, an ECDSA P-256 key; else None. sure: the issuer is known by name (P256_CA_ISSUERS, an "ECDSA 256"
    name); otherwise the ECDSA SHA-256 signature is the hint. Self-signed certificates are left out (no CA to distrust),
    and so are chains through a P-256 root or cross-certificate, which a certificate's own fields don't show.
    """
    if cert_is_self_signed(cert):
        return None
    end = pd.to_datetime(next((cert.get(k) for k in ("Not After", "Not After Date") if not pd.isna(cert.get(k))
                               and cert.get(k) != ""), None), errors="coerce", utc=True)
    if pd.isna(end) or end < pd.Timestamp(cutoff, tz="UTC"):
        return None
    issuer = str(cert.get("Issuer") or "").strip()
    owner = P256_CA_ISSUERS.get(issuer.lower())
    if owner or re.search(P256_CA_NAME, issuer, flags=re.IGNORECASE):
        by = f"{issuer} ({owner})" if owner else issuer
        return ("Issuer", f"Chrome won't trust it from {cutoff}: issued by {by}, a CA with an ECDSA P-256 key, and "
                          f"valid until {end:%Y-%m-%d}. Replace it with one from a CA without a P-256 key.", True)
    signature = re.sub(r"[^a-z0-9]", "", str(cert.get("Signature Algo") or "").lower())
    if "ecdsa" in signature and "sha256" in signature:
        return ("Signature Algo", f"Chrome likely won't trust it from {cutoff}: signed with ECDSA SHA-256, so the "
                                  f"issuing CA very likely has a P-256 key, and valid until {end:%Y-%m-%d}. Check the "
                                  "chain's CA keys.", False)
    return None


def _when(value):
    stamp = pd.to_datetime(value, errors="coerce", utc=True)
    return pd.NaT if pd.isna(stamp) else stamp


def _first_date(cert, *keys):
    return next((d for d in (_when(cert.get(k)) for k in keys if not _empty_value(cert.get(k))) if pd.notna(d)), pd.NaT)


def _empty_value(value):
    if isinstance(value, (list, tuple, dict)):
        return not value
    return value is None or (not isinstance(value, str) and pd.isna(value)) or str(value).strip() == ""


def earliest_sct(cert):
    """The earliest Signed Certificate Timestamp (UTC), from the certificate's SCT list; NaT without one."""
    scts = cert.get("Signed Certificate Timestamps")
    if isinstance(scts, dict):
        scts = [scts]
    if not isinstance(scts, (list, tuple)) or not scts:
        return pd.NaT
    stamps = [_when(s.get("timestamp") if isinstance(s, dict) else s) for s in scts]
    stamps = [s for s in stamps if pd.notna(s)]
    return min(stamps) if stamps else pd.NaT


def distrusted_ca_entry(cert):
    """The DISTRUSTED_CAS entry whose CA issued the certificate (by issuer CN / O / DN), else None."""
    if cert_is_self_signed(cert):
        return None
    text = " ".join(str(cert.get(k) or "").lower() for k in ("Issuer", "Issuer Org", "Issuer DN"))
    for entry in DISTRUSTED_CAS:
        if not any(marker in text for marker in entry["markers"]):
            continue
        signature = str(cert.get("Signature Algo") or "").lower()
        # an ECDSA-signed leaf comes from an ECC intermediate, under an ECC root: CA names don't always say "ECC"
        is_ecc = bool(re.search(r"\becc\b|ecdsa", text)) or "ecdsa" in signature
        if entry["ecc"] is None or entry["ecc"] == is_ecc:
            return entry
    return None


def distrusted_ca(cert, now=None):
    """
    (entry, finding, sure) when a browser does not trust the certificate, or will stop trusting it while it is still
    valid, because of its issuing CA (DISTRUSTED_CAS); else None. A certificate that was never publicly trusted (the
    source reports no embedded SCTs and nothing marks a public CA) is left out. sure: False when the issue date comes from Not Before
    rather than an SCT, or the entry notes the chain needs checking.
    """
    entry = distrusted_ca_entry(cert)
    if not entry or publicly_trusted(cert) is False:   # never publicly trusted (no SCTs): a browser can't drop it
        return None
    now = pd.Timestamp.now(tz="UTC") if now is None else pd.Timestamp(now)
    now = now.tz_localize("UTC") if now.tzinfo is None else now.tz_convert("UTC")
    end =_first_date(cert, "Not After", "Not After Date")
    cutoff = pd.Timestamp(entry["date"], tz="UTC") + pd.Timedelta(hours=23, minutes=59, seconds=59)
    if pd.isna(end) or end < now:
        return None
    when = "since" if cutoff <= now else "from"
    if entry["kind"] == "removed":
        if end <= cutoff:
            return None
        finding = (f"{entry['browser']} removed the root of {entry['ca']} on {entry['date']} ({entry['why']}): this "
                   f"certificate, valid until {end:%Y-%m-%d}, is not trusted {when} then. Replace it from another CA.")
        return entry, finding, False
    sct = earliest_sct(cert)
    issued = sct if pd.notna(sct) else _first_date(cert, "Not Before", "Not Before Date")
    if pd.isna(issued) or issued <= cutoff:
        return None
    basis = "its earliest SCT" if pd.notna(sct) else "its Not Before date (no SCT)"
    finding = (f"{entry['browser']} does not trust {entry['ca']} certificates logged after {entry['date']} "
               f"({entry['why']}): this one, by {basis} {issued:%Y-%m-%d}, is not trusted, though valid until "
               f"{end:%Y-%m-%d}. Replace it from another CA." + (f" {entry['note']}" if entry["note"] else ""))
    return entry, finding, pd.notna(sct) and "check the chain" not in entry["note"].lower()


def distrust_calendar(now=None):
    """The browser distrust actions as a table, by date: Date, CA, Browser, Action, Status, Why, Note, Source (the
    P-256 CA cutoff included)."""
    now = pd.Timestamp.now() if now is None else pd.Timestamp(now)
    now = now.tz_convert(None) if now.tzinfo else now
    rows =[{"Date": e["date"], "CA": e["ca"], "Browser": e["browser"],
             "Action": "Root removed: every certificate breaks" if e["kind"] == "removed"
             else "Certificates logged after this date are not trusted",
             "Why": e["why"], "Note": e["note"], "Source": e["source"]} for e in DISTRUSTED_CAS]
    rows.append({"Date": CHROME_P256_CUTOFF, "CA": "Any CA with an ECDSA P-256 key", "Browser": "Chrome",
                 "Action": "CA keys using ECDSA P-256 are not trusted", "Why": "Chrome's new CA key requirements",
                 "Note": "Google Trust Services WE1 is one such CA.", "Source": ""})
    frame = pd.DataFrame(rows).sort_values("Date", kind="stable").reset_index(drop=True)
    frame.insert(2, "Status", ["In effect" if pd.Timestamp(d) <= now else "Upcoming" for d in frame["Date"]])
    return frame


def ca_key(cert):
    """(key, label) naming the certificate's CA: its family (Let's Encrypt, DigiCert, ...) or its issuer organization."""
    key, label = issuer_family(cert)
    if key != "other":
        return key, label
    org = str(cert.get("Issuer Org") or "").strip() or str(cert.get("Issuer") or "").strip()
    return "other:" + org.lower(), org or label


def new_ca_certificates(certs, now=None, baseline_certs=3, baseline_days=90, recent_days=180,
                        parallel_days=1):
    """
    The first certificate from each CA a domain never used before, among `certs` (records of one domain's
    certificates), when the domain already had a settled set of CAs: at least `baseline_certs` earlier certificates
    (issued more than `parallel` before it) over at least `baseline_days` days, and the new one issued in the last
    `recent_days`. Newest first: [{cert, issued, key, label, usual (CA labels), before (count), since (first date)}].
    Self-signed certificates are left out.
    """
    now = pd.Timestamp.now() if now is None else pd.Timestamp(now)
    now = now.tz_convert(None) if now.tzinfo else now
    rows = []
    for cert in certs:
        issued = _first_date(cert, "Not Before Date", "Not Before")
        if pd.notna(issued) and not cert_is_self_signed(cert):
            rows.append((issued.tz_convert(None), *ca_key(cert), cert))
    rows.sort(key=lambda row: row[0])
    seen, found = set(), []
    for issued, key, label, cert in rows:
        if key in seen:
            continue
        seen.add(key)
        before = [row for row in rows if row[0] < issued - pd.Timedelta(days=parallel_days)]
        if len(before) < baseline_certs or (before[-1][0] - before[0][0]).days < baseline_days:
            continue
        if issued < now - pd.Timedelta(days=recent_days):
            continue
        found.append({"cert": cert, "issued": issued, "key": key, "label": label,
                      "usual": sorted({row[2] for row in before}), "before": len(before), "since": before[0][0]})
    return sorted(found, key=lambda item: item["issued"], reverse=True)


def key_usage_without_signature(cert):
    """True when a certificate that is not a CA lists key usages but not digital signature: TLS with ephemeral keys
    (every TLS 1.3 handshake) needs the server to sign, and public CAs always set it; tool-made certificates may not."""
    usages = cert.get("Key Usage")
    usages = [str(u).lower().replace("_", " ") for u in usages] if isinstance(usages, (list, tuple)) else \
        [u.strip().lower().replace("_", " ") for u in str(usages or "").strip("[]").replace("'", "").split(",")]
    usages = [u for u in usages if u and u not in ("nan", "none")]
    raw = cert.get("Basic Constraints")
    is_ca = raw.get("is_ca") if isinstance(raw, dict) else "ca:true" in str(raw or "").lower().replace(" ", "")
    return bool(usages) and not is_ca and not any("digital signature" in u for u in usages)


def cert_is_self_signed(cert):
    """Explicit self-signed flag, falling back to Subject CN == Issuer CN."""
    if safe_bool(cert.get("Is Self Signed")):
        return True
    cn = str(cert.get("Common Name") or "").strip().lower()
    issuer = str(cert.get("Issuer") or "").strip().lower()
    return bool(cn) and cn == issuer


def cert_flag(cert, key):
    """Tri-state flag lookup (True/False/None when the source does not provide the field)."""
    return optional_bool(cert.get(key))


def cert_alt_names(cert):
    sans = cert.get("Alt Names List")
    return [str(s).strip() for s in sans if str(s).strip()] if isinstance(sans, list) else []


def cert_ip_names(cert):
    """IP addresses present in a certificate CN or SANs."""
    names = [str(cert.get("Common Name") or "").strip()] + cert_alt_names(cert)
    found = []
    for name in names:
        if is_ip_address(name) and name not in found:
            found.append(name)
    return found


def publicly_trusted(cert):
    """
    Whether a certificate looks publicly trusted (CAA only binds public CAs):
    True  - embedded SCTs, a CA/B Forum policy OID, a DV/OV/EV validation level, or a recognized public CA issuer;
    False - self-signed, or the source explicitly reports no embedded SCTs and nothing indicates a public CA;
    None  - not enough information (e.g. Domain History / Iris snapshots with an unrecognized issuer).
    """
    if cert_is_self_signed(cert):
        return False
    if cert_flag(cert, "Has Embedded SCTs") is True:
        return True
    policies = cert.get("Certificate Policy")
    if isinstance(policies, list) and any(
        str((p.get("policy_oid") if isinstance(p, dict) else p) or "").startswith(CABF_POLICY_PREFIX) for p in policies
    ):
        return True
    if str(cert.get("Validation Level") or "").strip().lower() in ("dv", "ov", "ev"):
        return True
    issuer_cn = str(cert.get("Issuer") or "").strip().lower()
    issuer_text = " ".join(str(cert.get(k) or "").lower() for k in ("Issuer", "Issuer Org", "Issuer DN"))
    if any(marker in issuer_text for marker in PUBLIC_CA_MARKERS) or PUBLIC_CA_CN_PATTERN.match(issuer_cn):
        return True
    if cert_flag(cert, "Has Embedded SCTs") is False:
        return False
    return None



def issuer_family(cert, self_signed=None):
    """
    (key, label) of the certificate's CA family from its issuer CN / organization / DN: ("self_signed", "Self-Signed")
    first, then CA_FAMILIES, else ("other", the issuer name or "Third-Party Public CA").
    """
    if self_signed if self_signed is not None else cert_is_self_signed(cert):
        return "self_signed", "Self-Signed"
    issuer_cn = str(cert.get("Issuer") or "").strip()
    text = " ".join(str(cert.get(k) or "").lower() for k in ("Issuer", "Issuer Org", "Issuer DN"))
    for key, label, markers, cn_pattern in CA_FAMILIES:
        if any(marker in text for marker in markers) or (cn_pattern and cn_pattern.match(issuer_cn.lower())):
            return key, label
    return "other", issuer_cn[:28] or "Third-Party Public CA"
