"""
Certificate Search hits as certificate rows (the columns of integrations.certificates.parse_domaintools_certs, without
tying a row to an analyzed target), one row per certificate, for certificates that come from a CertsQL search or a
SHA-256 lookup rather than a run; and the hosts seen serving a certificate (the Certificate Events API by SHA-256):
served_frame, served_status (served now / earlier / not served) and served_overview.

Pure: no API call, no Streamlit.
"""
import pandas as pd

from core import cert_profile as cp
from core.helpers import registrable_domain

SOURCE = "DomainTools Cert API"


def _list(value):
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def row(hit, domain=""):
    """One hit as a certificate row. `domain`: a domain the rows are about (Domain is it when the certificate names it)."""
    san_dns, san_v4, san_v6 = _list(hit.get("san_dns")), _list(hit.get("san_ip_v4")), _list(hit.get("san_ip_v6"))
    subject_dn, issuer_dn = str(hit.get("subject_dn") or "").strip().lower(), str(hit.get("issuer_dn") or "").strip().lower()
    cn, issuer = str(hit.get("subject_common_name") or "").strip().lower(), str(hit.get("issuer_common_name") or "").strip().lower()
    names = [n.lower().lstrip("*.") for n in [cn, *san_dns] if n and "." in n]   # host names only (not "Major Cobalt Strike")
    focus = str(domain or "").lower().strip(".")
    named = focus if focus and any(n == focus or n.endswith("." + focus) for n in names) else ""
    return {
        "Domain": named or (registrable_domain(names[0]) if names else ""),
        "Source": SOURCE,
        "Hash": hit.get("sha256", ""), "SHA1": hit.get("sha1", ""), "MD5": hit.get("md5", ""),
        "Serial Number": hit.get("serial_number", ""),
        "Common Name": hit.get("subject_common_name", ""), "Subject DN": hit.get("subject_dn", ""),
        "Subject Org": hit.get("subject_organization", ""),
        "Subject State/Province": hit.get("subject_state_or_province", ""),
        "Subject Country": hit.get("subject_country", ""), "Subject Key ID": hit.get("subject_key_id", ""),
        "Issuer": hit.get("issuer_common_name", ""), "Issuer DN": hit.get("issuer_dn", ""),
        "Issuer Org": hit.get("issuer_organization", ""), "Issuer OU": hit.get("issuer_organizational_unit", []),
        "Issuer Country": hit.get("issuer_country", ""), "Authority Key ID": hit.get("authority_key_id", ""),
        "Timestamp": hit.get("validity_not_before", ""),
        "Not Before": hit.get("validity_not_before", ""), "Not After": hit.get("validity_not_after", ""),
        "Duration": hit.get("validity_duration_days"),
        "Has Embedded SCTs": hit.get("has_embedded_scts"),
        "Signed Certificate Timestamps": hit.get("signed_certificate_timestamp", []),
        "Public Key Algo": hit.get("public_key_algorithm", ""), "Public Key Bits": hit.get("public_key_bits"),
        "Public Key SHA256": hit.get("public_key_sha256", ""), "JA4X": hit.get("ja4x") or "",
        "Signature Algo": hit.get("signature_algorithm", ""),
        "Key Usage": hit.get("key_usage", []), "Extended Key Usage": hit.get("extended_key_usage", []),
        "Extended Key Usage OIDs": hit.get("extended_key_usage_oids", []),
        "Extension OIDs": hit.get("extension_oids", []), "Basic Constraints": hit.get("basic_constraints", {}),
        "Certificate Policy": hit.get("certificate_policy", []),
        "Alt Names List": san_dns + san_v4 + san_v6, "SAN DNS": san_dns, "SAN IPv4": san_v4, "SAN IPv6": san_v6,
        "SAN Count": hit.get("san_count", len(san_dns) + len(san_v4) + len(san_v6)),
        "Has Wildcard SAN": hit.get("has_wildcard_san", False),
        "Validation Level": hit.get("validation_level", "unknown"),
        "Is Self Signed": bool(hit.get("is_self_signed")) or (bool(subject_dn) and subject_dn == issuer_dn)
                          or (bool(cn) and cn == issuer),
        "Is Precertificate": hit.get("is_precertificate", False),
    }


def frame(hits, domain=""):
    """One row per certificate, newest first, with Domains, Status, Role, Covers and Worst (the main app's ranking)."""
    rows = [row(hit, domain) for hit in hits or [] if hit.get("sha256")]
    if not rows:
        return pd.DataFrame()
    certs = cp.certificates(pd.DataFrame(rows))
    return cp.ranked(certs, domain or None, cp.ORDERS[1])


def served_frame(events):
    """The hosts seen serving a certificate: Hostname, Domain, IP, Seen (newest first), one row per host and IP."""
    columns = ["Hostname", "Domain", "IP", "Seen"]
    rows = [{"Hostname": e.get("hostname") or "", "Domain": e.get("domain") or "", "IP": e.get("ip") or "",
             "Seen": pd.to_datetime(e.get("event_timestamp"), errors="coerce", utc=True)} for e in events or []]
    if not rows:
        return pd.DataFrame(columns=columns)
    table = pd.DataFrame(rows, columns=columns).sort_values("Seen", ascending=False, na_position="last")
    table["Seen"] = table["Seen"].dt.tz_localize(None)
    return table.drop_duplicates(["Hostname", "IP"]).reset_index(drop=True)


LIVE_DAYS = 14    # a host seen serving the certificate this close to data collection counts as serving it now


def _collected(collected):
    stamp = pd.to_datetime(collected, errors="coerce", utc=True)
    return stamp.tz_localize(None) if pd.notna(stamp) else pd.Timestamp.now(tz="UTC").tz_localize(None)


def served_status(served, collected):
    """
    Whether a certificate is served now, from served_frame (`served`) and when the data was collected:
    {"state": "live" (a host seen within LIVE_DAYS before collection), "earlier" (seen, but longer ago), "none" (no
    host seen in the last year) or "unknown" (not looked up), "ips", "hosts", "first", "last", "days" (from the last
    sighting to collection), "latest" (the newest row: Hostname, Domain, IP, Seen), "collected"}.
    """
    when = _collected(collected)
    out = {"state": "unknown", "ips": [], "hosts": [], "first": None, "last": None, "days": None, "latest": None,
           "collected": when}
    if served is None:
        return out
    if served.empty:
        return {**out, "state": "none"}
    seen = served.dropna(subset=["Seen"])
    last = seen["Seen"].max() if not seen.empty else None
    days = max(0, (when - last).days) if last is not None else None
    return {**out, "state": "live" if days is not None and days <= LIVE_DAYS else "earlier",
            "ips": sorted({ip for ip in served["IP"] if ip}), "hosts": sorted({h for h in served["Hostname"] if h}),
            "first": seen["Seen"].min() if not seen.empty else None, "last": last, "days": days,
            "latest": served.iloc[0].to_dict(), "collected": when}


def served_overview(served_by_hash, collected):
    """Across a use case: {"looked_up", "live", "earlier", "ips"} of the certificates whose serving hosts were
    collected (served_by_hash: {hash: events})."""
    states = {h: served_status(served_frame(events), collected) for h, events in (served_by_hash or {}).items()}
    live = [s for s in states.values() if s["state"] == "live"]
    return {"looked_up": len(states), "live": len(live),
            "earlier": sum(s["state"] == "earlier" for s in states.values()),
            "ips": sorted({ip for s in live for ip in s["ips"]})}


def served_ips(served_by_hash, hashes=None):
    """{IP: [certificate hashes]} of the public IPs seen serving the certificates (`hashes`: only these), most
    certificates first. served_by_hash: {hash: events}."""
    from core.network_intel import is_public_ip
    found = {}
    for digest, events in (served_by_hash or {}).items():
        if hashes is not None and digest not in hashes:
            continue
        for event in events or []:
            ip = str(event.get("ip") or "").strip()
            if ip and is_public_ip(ip) and digest not in found.setdefault(ip, []):
                found[ip].append(digest)
    return dict(sorted(found.items(), key=lambda item: (-len(item[1]), item[0])))

