"""
The infrastructure behind one alert, for the Alerts page's triage console: each address the alert names (or, when it
names none, the domain's current Iris hosting IPs) with its announced prefix, usual origin network and its RPKI / IRR
status, and VPNDB's verdict on it. Read from the loaded run only (no lookup).
"""
import re

import pandas as pd

from core import bgp
from core.helpers import extract_ip_addresses
from integrations.enrichment import extract_iris_profile

PATH_COLUMNS = ["IP", "Seen As", "Prefix", "Origin", "AS Name", "Status", "Other Origins", "VPNDB"]
_CIDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\b")


def _frame(ds, name):
    value = getattr(ds, name, None)
    return value if isinstance(value, pd.DataFrame) else pd.DataFrame()


def named_ips(alert):
    """The IP addresses in the alert's own text (its IOCs, logic and evidence records), in order; a prefix's own
    network address (156.234.43.0 of 156.234.43.0/24) is a prefix, not a host, and is left out."""
    text = " ".join(str(v) for v in dict(alert).values())
    bases = {base for base, bits in _CIDR_RE.findall(text) if int(bits) < 32}
    return [ip for ip in dict.fromkeys(extract_ip_addresses(text)) if ip not in bases]


def _other_origins(origins, ip, usual):
    """The other networks that announced the IP (unauthorized ones first): "AS52468 (Unauthorized)", ..."""
    if origins.empty:
        return ""
    rows = origins[(origins["IP"].astype(str) == ip) & (origins["Origin"].astype(str) != usual)]
    rows = rows.assign(_bad=rows["Status"] != bgp.UNAUTHORIZED).sort_values(["_bad", "Updates"],
                                                                            ascending=[True, False])
    return ", ".join(dict.fromkeys(f"{o} ({st})" for o, st in zip(rows["Origin"], rows["Status"])))


def hosting_ips(ds, domain):
    """The domain's current hosting IPs (Iris Investigate)."""
    profile = extract_iris_profile((getattr(ds, "enrichment", None) or {}).get(domain))
    return list(dict.fromkeys(entry["ip"] for entry in profile.get("ips", []) if entry.get("ip")))


def infra_path(ds, alert, limit=5):
    """
    PATH_COLUMNS, one row per address behind the alert: the ones it names first ("Named by the alert"), else the
    domain's current hosting IPs ("Hosting now"), up to `limit`; with the routing and VPNDB facts the run has.
    """
    ips = [(ip, "Named by the alert") for ip in named_ips(alert)]
    if not ips:
        ips = [(ip, "Hosting now") for ip in hosting_ips(ds, str(alert.get("Domain", "")))]
    if not ips:
        return pd.DataFrame(columns=PATH_COLUMNS)
    every = _frame(ds, "bgp_origins")
    origins = bgp.main_origins(every)
    usual = origins.sort_values("Updates", ascending=False).drop_duplicates("IP").set_index("IP") \
        if not origins.empty else pd.DataFrame()
    vpn = _frame(ds, "anonymizers")
    vpn = vpn.assign(IP=vpn["IP"].astype(str)).drop_duplicates("IP").set_index("IP") if "IP" in vpn else pd.DataFrame()
    rows = []
    for ip, seen in ips[:limit]:
        route = usual.loc[ip] if ip in usual.index else None
        verdict = vpn.loc[ip] if ip in vpn.index else None
        rows.append({"IP": ip, "Seen As": seen,
                     "Prefix": "" if route is None else str(route.get("Prefix", "")),
                     "Origin": "" if route is None else str(route.get("Origin", "")),
                     "AS Name": "" if route is None else str(route.get("AS Name", "") or ""),
                     "Status": "" if route is None else str(route.get("Status", "")),
                     "Other Origins": _other_origins(every, ip, "" if route is None else str(route.get("Origin", ""))),
                     "VPNDB": "" if verdict is None else " · ".join(
                         str(v) for v in (verdict.get("Category"), verdict.get("Provider"))
                         if v is not None and str(v) not in ("", "nan"))})
    return pd.DataFrame(rows, columns=PATH_COLUMNS)
