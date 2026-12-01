"""
IP profile: one IP address or CIDR range of the run, the way the Domain and Certificate profiles show a domain or a
certificate. Everything comes from the loaded data (no request): which addresses there are (the IP and CIDR targets,
the domains' hosting IPs, the addresses the DNS resolution reached), and for one of them its hosting, BGP routing,
VPNDB verdict, the names and domains seen on it, the certificates naming it or served on it, and the alerts naming it.
"""
import ipaddress

import pandas as pd

from core.address_targets import address_targets, names_on
from core.helpers import extract_ip_addresses, is_cidr, is_ip_address, registrable_domain
from core.network_intel import cdn_for_ip, explode_ip_events, is_public_ip, record_types

KINDS = ("IP target", "Range target", "Current hosting", "Hosting", "Name server", "Mail server", "Resolved",
         "Past hosting", "Certificate", "Lookup context")
KIND_HELP = {
    "IP target": "Entered as a target",
    "Range target": "Entered as a target",
    "Current hosting": "A current IP of one of the run's domains (Iris Investigate)",
    "Hosting": "One of the run's domains (or a name under it) resolved to it inside the analysis window (passive DNS)",
    "Name server": "The address of one of the run's domains' current name servers (Iris Investigate)",
    "Mail server": "The address of one of the run's domains' current mail servers (Iris Investigate)",
    "Resolved": "Reached when the run resolved the domains' records (CNAME, NS, MX ...)",
    "Past hosting": "One of the run's domains resolved to it only before the analysis window (passive DNS history)",
    "Certificate": "A certificate of the run was served on it or names it",
    "Lookup context": "Only in the VPNDB or BGP lookups' context (a neighbour or the range around a hosting IP)",
}
CANDIDATE_COLUMNS = ["Address", "Kind", "From", "Last Seen", "Domains", "Alerts", "Routing", "VPNDB", "Notes"]
CONNECTION_COLUMNS = ["From", "Relation", "Via", "Source", "First Seen", "Last Seen", "When"]
PAST_IP_COLUMNS = ["IP", "When", "Record", "Names", "Source", "First Seen", "Last Seen"]
USE_COLUMNS = ["Domain", "Analyzed", "Names", "Records", "First Seen", "Last Seen"]
SERVED_COLUMNS = ["SHA-256", "Hostname", "Common Name", "Issuer", "JA4X", "First Seen", "Last Seen"]
NAMED_COLUMNS = ["SHA-256", "Common Name", "Issuer", "Not Before", "Not After", "JA4X", "SANs"]
RANGE_COLUMNS = ["Address", "Names", "Domains", "VPNDB", "Alerts"]
EXIT_CATEGORIES = ("VPN", "Residential proxy", "Tor", "Proxy")


def _frame(ds, name):
    frame = getattr(ds, name, None)
    return frame if frame is not None and not frame.empty else pd.DataFrame()


def kind_of(address, targets=()):
    if is_cidr(address):
        return "Range target"
    return "IP target" if address in set(targets or ()) else "Hosting"


def alert_ips(alerts):
    """[(alert index, {IPs it names})]: the addresses in each alert's text, read once for every candidate."""
    if alerts is None or alerts.empty:
        return []
    return [(i, set(extract_ip_addresses(" ".join(str(v) for v in row.values()))))
            for i, row in zip(alerts.index, alerts.to_dict("records"))]


def alerts_naming(alerts, address, named=None):
    """The alerts whose text names the address (or an address in the range)."""
    if alerts is None or alerts.empty:
        return pd.DataFrame()
    named = named if named is not None else alert_ips(alerts)
    if is_cidr(address):
        network = ipaddress.ip_network(address, strict=False)
        hits = [i for i, ips in named if any(_in(ip, network) for ip in ips)]
    else:
        hits = [i for i, ips in named if address in ips]
    if "Domain" in alerts:   # an alert raised on the target itself
        hits += list(alerts.index[alerts["Domain"].astype(str) == address])
    return alerts.loc[list(dict.fromkeys(hits))]


def _in(ip, network):
    try:
        return ipaddress.ip_address(ip) in network
    except ValueError:
        return False


def _memo(ds, key, compute):
    """`compute()` once per dataset and key: a dataset is rebuilt when the run or a filter changes, so its derived
    tables can be kept on it (the IP profile asks for the same address's tables several times per page)."""
    try:
        store = ds.__dict__.setdefault("_ip_profile_memo", {})
    except AttributeError:   # not a plain object (a test double): no memo
        return compute()
    if key not in store:
        store[key] = compute()
    return store[key]


def _ip_uses(ds):
    """explode_ip_events of the full history (every A / AAAA record, the IP and CIDR targets' reverse lookups too)."""
    return _memo(ds, "ip_uses", lambda: _explode_uses(ds))


def _explode_uses(ds):
    events = _frame(ds, "events_all_utc")
    if events.empty:
        events = _frame(ds, "pdns")
    return explode_ip_events(events) if not events.empty else pd.DataFrame(columns=["Domain", "RRName", "IP"])


def routing_status(ds):
    """{IP: status of its usual origin} from the BGPDB origins."""
    origins = _frame(ds, "bgp_origins")
    if origins.empty:
        return {}
    ranked = origins.sort_values("Updates", ascending=False).drop_duplicates("IP")
    return dict(zip(ranked["IP"].astype(str), ranked["Status"]))


def vpndb_label(ds, ip):
    table = _frame(ds, "anonymizers")
    if table.empty:
        return ""
    row = table[table["IP"].astype(str) == ip]
    if row.empty:
        return ""
    row = row.iloc[0]
    return " · ".join(str(v) for v in (row.get("Category"), row.get("Provider")) if v and str(v) != "nan")


def _window_start(ds):
    window = getattr(ds, "window", None)
    return getattr(window, "start", None)


def _when(last, start, current=False):
    """"Now" (Iris has it today), "In window", "Past" (seen only before the analysis window) or "" (no date)."""
    if current:
        return "Now"
    if pd.isna(last):
        return ""
    return "In window" if start is None or last >= start else "Past"


def _matches(address):
    """A test for one IP: equal to the address, or inside it when it is a range."""
    if is_cidr(address):
        network = ipaddress.ip_network(address, strict=False)
        return lambda ip: _in(str(ip), network)
    return lambda ip: str(ip) == address


def _value(entry):
    return entry.get("value") if isinstance(entry, dict) else entry


def iris_server_ips(ds):
    """[(domain, "Name server" | "Mail server", host, ip)]: the current NS and MX addresses Iris lists per domain."""
    rows = []
    for domain, raw in (getattr(ds, "enrichment", None) or {}).items():
        if not isinstance(raw, dict):
            continue
        for field, relation in (("name_server", "Name server"), ("mx", "Mail server")):
            for entry in raw.get(field) or []:
                if not isinstance(entry, dict):
                    continue
                host = str(_value(entry.get("host")) or _value(entry.get("domain")) or "").rstrip(".").lower()
                for ip in entry.get("ip") or []:
                    if _value(ip):
                        rows.append((domain, relation, host, str(_value(ip))))
    return rows


def current_ips(ds, domain):
    """The domain's current IPs in Iris Investigate."""
    from integrations.enrichment import extract_iris_profile
    raw = (getattr(ds, "enrichment", None) or {}).get(domain)
    ips = [e["ip"] for e in extract_iris_profile(raw).get("ips", [])] if raw else []
    if not ips:   # no profile kept: the reverse view of ip_intel
        ips = [ip for ip, intel in (getattr(ds, "ip_intel", None) or {}).items()
               if domain in ((intel or {}).get("domains") or ())]
    return list(dict.fromkeys(ips))


def _dated(uses):
    """explode_ip_events rows with _first / _last (dates), _kind (A record type), _name (the name) and _source."""
    first = pd.to_datetime(uses.get("First Seen", uses.get("Date")), errors="coerce") \
        .fillna(pd.to_datetime(uses.get("Date"), errors="coerce"))
    last = pd.to_datetime(uses["Last Seen"], errors="coerce").fillna(first) if "Last Seen" in uses else first
    return uses.assign(_first=first, _last=last, _kind=record_types(uses),
                       _name=uses["RRName"].fillna("").astype(str).str.rstrip("."),
                       _source=uses["Source"].fillna("").astype(str) if "Source" in uses else "")


def past_ips(ds, domain):
    """
    PAST_IP_COLUMNS: the addresses the domain or a name under it resolved to in the run's full history (passive DNS,
    Domain History) that Iris Investigate does not list as a current IP: the ones seen in the analysis window first,
    then the ones before it, the most recently seen first. Names: the names that resolved to it.
    """
    uses = _ip_uses(ds)
    if uses.empty or "Domain" not in uses:
        return pd.DataFrame(columns=PAST_IP_COLUMNS)
    now = set(current_ips(ds, domain))
    uses = uses[(uses["Domain"].astype(str) == domain) & ~uses["IP"].astype(str).isin(now)]
    if uses.empty:
        return pd.DataFrame(columns=PAST_IP_COLUMNS)
    start, rows = _window_start(ds), []
    for ip, group in _dated(uses).groupby(uses["IP"].astype(str), sort=False):
        last = group["_last"].max()
        names = sorted({n or domain for n in group["_name"]}, key=lambda n: (n != domain, n))
        rows.append({"IP": ip, "When": _when(last, start), "Record": ", ".join(sorted(set(group["_kind"]))),
                     "Names": ", ".join(names), "Source": ", ".join(sorted({s for s in group["_source"] if s}))
                     or "Passive DNS", "First Seen": group["_first"].min(), "Last Seen": last})
    table = pd.DataFrame(rows, columns=PAST_IP_COLUMNS)
    order = table["When"].map({"In window": 0, "": 1, "Past": 2})
    return table.assign(_o=order).sort_values(["_o", "Last Seen"], ascending=[True, False], na_position="last") \
        .drop(columns="_o").reset_index(drop=True)


def connections(ds, address, targets=()):
    """
    CONNECTION_COLUMNS: how the address (or range) is tied to what was analyzed, one row per tie, the live ones first:
    entered as a target; a current IP, name server or mail server of a domain (Iris); a record of a domain or a name
    under it that resolved to it (passive DNS / Domain History, with its first and last sighting); reached by the
    DNS resolution; a certificate served on it or naming it; or only looked up as VPNDB / BGP context. When = Now,
    In window, or Past (before the analysis window).
    """
    hit, start = _matches(address), _window_start(ds)
    analyzed = [d for d in (getattr(ds, "selected_domains", None) or []) if not (is_ip_address(d) or is_cidr(d))]
    rows = []

    def add(origin, relation, via="", source="", first=pd.NaT, last=pd.NaT, when=""):
        rows.append({"From": origin, "Relation": relation, "Via": via, "Source": source,
                     "First Seen": pd.to_datetime(first, errors="coerce"),
                     "Last Seen": pd.to_datetime(last, errors="coerce"), "When": when})

    for target in address_targets(list(targets or [])):
        if target == address:
            add(target, "Range target" if is_cidr(target) else "IP target", source="Targets", when="Now")
        elif is_cidr(target) and is_ip_address(address) and _in(address, ipaddress.ip_network(target, strict=False)):
            add(target, "Inside range target", source="Targets", when="Now")
    for domain in analyzed:
        for ip in current_ips(ds, domain):
            if hit(ip):
                add(domain, "Current IP", ip if is_cidr(address) else "", "Iris Investigate", when="Now")
    for domain, relation, host, ip in iris_server_ips(ds):
        if domain in analyzed and hit(ip):
            add(domain, relation, host + (f" ({ip})" if is_cidr(address) else ""), "Iris Investigate", when="Now")
    uses = _ip_uses(ds)
    if not uses.empty:
        uses = uses[uses["IP"].astype(str).map(hit)]
        uses = uses[uses["Domain"].astype(str).isin(analyzed)] if "Domain" in uses else uses.iloc[0:0]
    if not uses.empty:
        seen = _dated(uses)
        for (domain, name, kind), group in seen.groupby(["Domain", "_name", "_kind"], sort=False):
            via = (name or domain) + (f" → {', '.join(sorted(set(group['IP'].astype(str))))}" if is_cidr(address) else "")
            last_seen = group["_last"].max()
            add(domain, f"{kind} record", via, ", ".join(sorted({s for s in group["_source"] if s})) or "Passive DNS",
                group["_first"].min(), last_seen, _when(last_seen, start))
    resolved = _frame(ds, "resolution_routing")
    if "Reached By" in resolved:
        for ip, reached in zip(resolved["IP"].astype(str), resolved["Reached By"].astype(str)):
            if hit(ip):
                names = [r.split(" ")[0].rstrip(".") for r in reached.split(", ")]
                origin = next((d for n in names for d in analyzed if n == d or n.endswith("." + d)), names[0])
                add(origin, "DNS resolution", reached, "DNS resolution", when="Now")
    if is_ip_address(address) or is_cidr(address):
        for row in certificates_served(ds, address).to_dict("records"):
            host = str(row.get("Hostname") or "")
            origin = next((d for d in analyzed if host == d or host.endswith("." + d)), host)
            last = pd.to_datetime(row.get("Last Seen"), errors="coerce")
            add(origin, "Certificate served on it", f"{row.get('Common Name') or host} ({str(row['SHA-256'])[:12]})",
                "Certificate events", row.get("First Seen"), last, _when(last, start))
        ssl = _frame(ds, "ssl")
        owner = dict(zip(ssl["Hash"].astype(str), ssl["Domain"].astype(str))) if {"Hash", "Domain"} <= set(ssl) else {}
        for row in certificates_naming(ds, address).to_dict("records"):
            digest = str(row["SHA-256"])
            domain = owner.get(digest, "")
            named = hit_any(row.get("SANs"), hit)
            name = str(row.get("Common Name") or "").strip()
            add(domain or name or "certificate",
                "Certificate names it (SAN IP)" if named else "Certificate found for it",
                f"{name} ({digest[:12]})" if name and name != "nan" else digest[:12], "Certificates",
                row.get("Not Before"), row.get("Not After"))
    if not rows:   # nothing else: only the VPNDB or BGP lookups asked about it
        for name, source in (("anonymizers", "VPNDB"), ("bgp_origins", "BGPDB")):
            frame = _frame(ds, name)
            if "IP" in frame and "Domains" in frame:
                for value in frame.loc[frame["IP"].astype(str).map(hit), "Domains"].astype(str):
                    for origin in [d.strip() for d in value.split(",") if d.strip()]:
                        add(origin, "Looked up as context", "", source)
    table = pd.DataFrame(rows, columns=CONNECTION_COLUMNS).drop_duplicates(["From", "Relation", "Via"])
    order = table["When"].map({"Now": 0, "In window": 1, "": 2, "Past": 3})
    return table.assign(_o=order).sort_values(["_o", "Last Seen"], ascending=[True, False], na_position="last") \
        .drop(columns="_o").reset_index(drop=True)


def fold_connections(table):
    """One row per (From, Relation): several certificates or records of one kind become "3 × ..." with the dates
    spanning them and the liveliest When."""
    if table is None or table.empty:
        return table
    rows = []
    for _key, group in table.groupby(["From", "Relation"], sort=False):
        row = group.iloc[0].to_dict()
        if len(group) > 1:
            row["Via"] = f"{len(group)} × ({group['Via'].iloc[0]}, …)"
            row["First Seen"], row["Last Seen"] = group["First Seen"].min(), group["Last Seen"].max()
        rows.append(row)
    return pd.DataFrame(rows, columns=CONNECTION_COLUMNS)


def hit_any(text, hit):
    return any(hit(ip) for ip in extract_ip_addresses(str(text or "")))


def _date(ts):
    return f"{ts:%Y-%m-%d}" if pd.notna(ts) else ""


def connection_summary(table):
    """One sentence on the strongest tie, e.g. "ignorelist.com resolved to it (A record) on 2019-11-05, before the
    analysis window: a past IP, not a current one." (or '')."""
    if table is None or table.empty:
        return ""
    row = table.iloc[0]
    others = table["From"].nunique() - 1
    more = f" (and {others} more)" if others > 0 else ""
    origin, relation, via = row["From"], row["Relation"], row["Via"]
    first, last = _date(row["First Seen"]), _date(row["Last Seen"])
    span = (f" on {last}" if first in ("", last) else f" from {first} to {last}") if last else ""
    past = ", before the analysis window: a past IP, not a current one" if row["When"] == "Past" else ""
    if relation in ("IP target", "Range target"):
        return "Entered as a target."
    if relation == "Inside range target":
        return f"Inside the range target {origin}."
    if relation == "Current IP":
        return f"A current IP of {origin}{more} (Iris Investigate)."
    if relation in ("Name server", "Mail server"):
        return f"The {relation.lower()} {via} of {origin}{more} (Iris Investigate)."
    if relation.endswith("record"):
        name = via.split(" → ")[0]
        subject = origin if name in ("", origin) else f"{name}, a name under {origin},"
        return f"{subject}{more} resolved to it ({relation}){span}{past}."
    if relation == "DNS resolution":
        return f"Reached by resolving {via}."
    if relation == "Certificate served on it":
        return f"A certificate of {origin}{more} was served on it{span}{past}."
    if relation.startswith("Certificate names"):
        return f"A certificate of {origin}{more} names it among its IPs."
    if relation == "Certificate found for it":
        return f"Certificates were found for it ({via}){more}."
    return f"Only looked up as {row['Source']} context for {origin}{more}."

def short_list(text, limit=2):
    """"a.com, b.com +3" from "a.com, b.com, c.com, d.com, e.com"."""
    items = [i for i in str(text or "").split(", ") if i]
    return ", ".join(items[:limit]) + (f" +{len(items) - limit}" if len(items) > limit else "")


def _origins(ds, domain_uses):
    """{ip: (kind, [domains it came from], last seen)} for every address tied to an analyzed domain, the strongest
    tie deciding the kind (KINDS order)."""
    start = _window_start(ds)
    analyzed = [d for d in (getattr(ds, "selected_domains", None) or []) if not (is_ip_address(d) or is_cidr(d))]
    ties = {}

    def tie(ip, kind, domain, last=pd.NaT):
        kinds, domains, seen = ties.setdefault(str(ip), (set(), [], [pd.NaT]))
        kinds.add(kind)
        domains.append(domain)
        seen.append(last)

    for domain in analyzed:
        for ip in current_ips(ds, domain):
            tie(ip, "Current hosting", domain)
    for domain, relation, _host, ip in iris_server_ips(ds):
        if domain in analyzed:
            tie(ip, relation, domain)
    if not domain_uses.empty:
        last = pd.to_datetime(domain_uses["Last Seen"], errors="coerce").fillna(
            pd.to_datetime(domain_uses.get("Date"), errors="coerce"))
        for ip, domain, seen in zip(domain_uses["IP"].astype(str), domain_uses["Domain"].astype(str), last):
            tie(ip, "Hosting" if _when(seen, start) != "Past" else "Past hosting", domain, seen)
    resolved = _frame(ds, "resolution_routing")
    if "Reached By" in resolved:
        for ip, reached in zip(resolved["IP"].astype(str), resolved["Reached By"].astype(str)):
            names = [r.split(" ")[0].rstrip(".") for r in reached.split(", ")]
            tie(ip, "Resolved", next((d for n in names for d in analyzed if n == d or n.endswith("." + d)), names[0]))
    for name, ip_col, host_col in (("cert_hostnames", "IP", "Domain"), ("ssl", "SAN IPv4", "Domain")):
        frame = _frame(ds, name)
        if ip_col in frame and host_col in frame:
            for value, domain in zip(frame[ip_col].astype(str), frame[host_col].astype(str)):
                for ip in extract_ip_addresses(value):
                    tie(ip, "Certificate", domain)
    out = {}
    for ip, (kinds, domains, seen) in ties.items():
        kind = min(kinds, key=KINDS.index)
        out[ip] = (kind, domains, pd.Series(seen, dtype="datetime64[ns]").max())
    return out


def addresses_from(table, domain):
    """The candidate addresses tied to the analyzed domain (its From lists it)."""
    if table is None or table.empty:
        return []
    return list(table.loc[table["From"].astype(str).map(lambda v: domain in v.split(", ")), "Address"])

def candidates(ds, targets, alerts=None):
    """
    CANDIDATE_COLUMNS: every address the profile can show, the targets first, then the hosting and resolved addresses
    by what there is to see (alerts, an unauthorized route, an anonymizer exit, how many domains use it). Kind says
    how it ties to the analyzed domains (KINDS, KIND_HELP) and From which of them; Last Seen is its latest record.
    """
    targets = list(targets or [])
    found = {}

    def add(address, kind):
        if address and address not in found:
            found[address] = kind

    for target in address_targets(targets):
        add(target, kind_of(target, targets))
    uses = _ip_uses(ds)
    domain_uses = uses[~uses["Domain"].astype(str).map(lambda d: is_ip_address(d) or is_cidr(d))] \
        if not uses.empty else uses
    for ip in domain_uses["IP"].astype(str) if not domain_uses.empty else []:
        add(ip, "Hosting")
    for ip in (getattr(ds, "ip_intel", None) or {}):
        add(str(ip), "Hosting")
    for name in ("bgp_origins", "anonymizers"):
        frame = _frame(ds, name)
        if "Domains" in frame:   # not the address a CIDR target is looked up by: that is the range's own row
            frame = frame[~frame["Domains"].astype(str).map(
                lambda v: all(is_cidr(d.strip()) for d in v.split(",") if d.strip()) and bool(v.strip()))]
        for ip in frame["IP"].astype(str) if "IP" in frame else []:
            add(ip, "Hosting")
    routing = _frame(ds, "resolution_routing")
    for ip in routing["IP"].astype(str) if "IP" in routing else []:
        add(ip, "Resolved")
    found = {a: k for a, k in found.items() if is_cidr(a) or is_ip_address(a)}
    named = alert_ips(alerts)
    counts = domain_uses.groupby(domain_uses["IP"].astype(str))["Domain"].nunique().to_dict() \
        if not domain_uses.empty else {}
    origin = _origins(ds, domain_uses)
    status = routing_status(ds)
    rows = []
    for address, kind in found.items():
        hits = alerts_naming(alerts, address, named) if named else pd.DataFrame()
        iris = (getattr(ds, "ip_intel", None) or {}).get(address) or {}
        domains = counts.get(address, 0) or len(iris.get("domains") or ())
        if kind not in ("IP target", "Range target"):
            kind, sources, last = origin.get(address, ("Lookup context", [], pd.NaT))
        else:
            sources, last = [], pd.NaT
        notes = []
        if is_ip_address(address):
            if not is_public_ip(address):
                notes.append("private / reserved")
            elif cdn_for_ip(address):
                notes.append(f"CDN: {cdn_for_ip(address)}")
        rows.append({"Address": address, "Kind": kind, "From": ", ".join(dict.fromkeys(sources)), "Last Seen": last,
                     "Domains": int(domains), "Alerts": len(hits),
                     "Routing": status.get(address, ""), "VPNDB": vpndb_label(ds, address), "Notes": ", ".join(notes)})
    table = pd.DataFrame(rows, columns=CANDIDATE_COLUMNS)
    if table.empty:
        return table
    interest = (table["Alerts"] * 10 + (table["Routing"] == "Unauthorized") * 8
                + table["VPNDB"].str.contains("|".join(EXIT_CATEGORIES), case=False) * 6 + table["Domains"].clip(upper=20))
    order = table["Kind"].map({k: i for i, k in enumerate(KINDS)})
    return table.assign(_o=order, _i=interest).sort_values(["_o", "_i"], ascending=[True, False]) \
        .drop(columns=["_o", "_i"]).reset_index(drop=True)


def domains_using(ds, address):
    """
    USE_COLUMNS: the domains whose names resolved to the address (or into the range), from the run's passive DNS and
    Domain History and the targets' reverse lookups, plus the run's domains Iris has on it now. Analyzed = one of the
    run's own domains. Kept per dataset and address (callers get a copy).
    """
    return _memo(ds, ("domains_using", address), lambda: _domains_using(ds, address)).copy()


def _domains_using(ds, address):
    uses = _ip_uses(ds)
    analyzed = set(getattr(ds, "selected_domains", None) or [])
    if not uses.empty:
        if is_cidr(address):
            network = ipaddress.ip_network(address, strict=False)
            uses = uses[uses["IP"].astype(str).map(lambda ip: _in(ip, network))]
        else:
            uses = uses[uses["IP"].astype(str) == address]
    rows = []
    if not uses.empty:
        names = uses["RRName"].fillna("").astype(str).str.rstrip(".")   # pandas keeps NaN through astype(str)
        owner = uses["Domain"].fillna("").astype(str)
        domain = [o if o in analyzed and not (is_ip_address(o) or is_cidr(o)) else (registrable_domain(n) or n or o)
                  for o, n in zip(owner, names)]   # a row without a record name keeps its domain
        seen = uses.assign(_domain=domain, _name=names,
                           _last=pd.to_datetime(uses["Last Seen"], errors="coerce").fillna(
                               pd.to_datetime(uses.get("Date"), errors="coerce")))
        for name, group in seen.groupby("_domain"):
            rows.append({"Domain": name, "Analyzed": name in analyzed, "Names": ", ".join(sorted({n for n in group["_name"] if n})[:5]),
                         "Records": len(group), "First Seen": pd.to_datetime(group.get("Date"), errors="coerce").min(),
                         "Last Seen": group["_last"].max()})
    iris = (getattr(ds, "ip_intel", None) or {}).get(address) or {}
    listed = {r["Domain"] for r in rows}
    rows += [{"Domain": d, "Analyzed": d in analyzed, "Names": "(Iris: current IP)", "Records": 0,
              "First Seen": pd.NaT, "Last Seen": pd.NaT} for d in sorted(iris.get("domains") or ()) if d not in listed]
    table = pd.DataFrame(rows, columns=USE_COLUMNS)
    return table.sort_values(["Analyzed", "Last Seen"], ascending=[False, False], na_position="last") \
        .reset_index(drop=True)


def certificates_served(ds, address):
    """SERVED_COLUMNS: certificates the Certificate API saw served on the address (or an address in the range)."""
    events = _frame(ds, "cert_hostnames")
    if events.empty or "IP" not in events:
        return pd.DataFrame(columns=SERVED_COLUMNS)
    if is_cidr(address):
        network = ipaddress.ip_network(address, strict=False)
        rows = events[events["IP"].astype(str).map(lambda ip: _in(ip, network))]
    else:
        rows = events[events["IP"].astype(str) == address]
    if rows.empty:
        return pd.DataFrame(columns=SERVED_COLUMNS)
    ssl = _frame(ds, "ssl")
    by_hash = ssl.drop_duplicates("Hash").set_index("Hash") if "Hash" in ssl else pd.DataFrame()

    def cert(sha, column):
        return str(by_hash.at[sha, column]) if not by_hash.empty and sha in by_hash.index and column in by_hash else ""

    table = pd.DataFrame({
        "SHA-256": rows["Cert_SHA256"].astype(str), "Hostname": rows["Hostname"].astype(str),
        "First Seen": pd.to_datetime(rows["First Seen"], errors="coerce", utc=True),
        "Last Seen": pd.to_datetime(rows["Last Seen"], errors="coerce", utc=True)})
    table["Common Name"] = table["SHA-256"].map(lambda s: cert(s, "Common Name"))
    table["Issuer"] = table["SHA-256"].map(lambda s: cert(s, "Issuer"))
    table["JA4X"] = table["SHA-256"].map(lambda s: cert(s, "JA4X"))
    return table.drop_duplicates(["SHA-256", "Hostname"]).sort_values("Last Seen", ascending=False,
                                                                       na_position="last")[SERVED_COLUMNS]


def certificates_naming(ds, address):
    """NAMED_COLUMNS: certificates with the address (or an address in the range) among their SAN IPs."""
    ssl = _frame(ds, "ssl")
    if ssl.empty:
        return pd.DataFrame(columns=NAMED_COLUMNS)
    network = ipaddress.ip_network(address, strict=False) if is_cidr(address) else None

    def names_it(row):
        if str(row.get("Domain")) == address:
            return True
        ips = [p.strip() for col in ("SAN IPv4", "SAN IPv6") for p in str(row.get(col) or "").split(",") if p.strip()]
        return any(_in(ip, network) for ip in ips) if network is not None else address in ips

    rows = ssl[[names_it(r) for r in ssl.to_dict("records")]]
    if rows.empty:
        return pd.DataFrame(columns=NAMED_COLUMNS)
    sans = rows.apply(lambda r: ", ".join(p for p in (str(r.get("SAN IPv4") or ""), str(r.get("SAN DNS") or ""))
                                          if p and p != "nan")[:120], axis=1)
    table = pd.DataFrame({"SHA-256": rows.get("Hash"), "Common Name": rows.get("Common Name"),
                          "Issuer": rows.get("Issuer"), "Not Before": rows.get("Not Before"),
                          "Not After": rows.get("Not After"), "JA4X": rows.get("JA4X"), "SANs": sans})
    return table.drop_duplicates("SHA-256").reset_index(drop=True)[NAMED_COLUMNS]


def routing(ds, address):
    """The BGPDB view of one address or range: its origin rows, the usual one, every upstream, the more-specifics
    inside its prefixes (or the range), and the AS paths."""
    from core import bgp
    origins = _frame(ds, "bgp_origins")
    if not origins.empty:
        if is_cidr(address):
            mine = origins["Domains"].astype(str).map(lambda v: address in {d.strip() for d in v.split(",")})
        else:
            mine = origins["IP"].astype(str) == address
        origins = origins[mine]
    resolved = _frame(ds, "resolution_routing")
    main = bgp.main_origins(origins).sort_values("Updates", ascending=False).iloc[0] if not origins.empty else None
    prefixes = set(origins["Prefix"].astype(str).str.rstrip("+")) if not origins.empty else set()
    routes = _frame(ds, "bgp_routes")
    routes = routes[routes["Prefix"].isin(prefixes)] if not routes.empty else routes
    upstreams = [u for ups in bgp.prefix_upstreams(routes).values() for u in ups]
    near = _frame(ds, "bgp_neighbours")
    if not near.empty:
        near = near[near["Covering Range"].isin(prefixes | ({address} if is_cidr(address) else set()))]
    asns = _frame(ds, "bgp_asns")
    networks = asns[asns["ASN"].isin(set(origins["Origin"]) | set(upstreams))] if not asns.empty and not origins.empty \
        else pd.DataFrame()
    resolved_row = resolved[resolved["IP"].astype(str) == address] if "IP" in resolved else pd.DataFrame()
    return {"origins": origins, "main": main, "upstreams": list(dict.fromkeys(upstreams)), "routes": routes,
            "more_specifics": near, "networks": networks, "resolved": resolved_row}


def badges(ds, address, alerts_count=0):
    """[(text, colour)] for the header: routing status, VPNDB verdict, Tor, CDN / private, alerts."""
    out = []
    route = routing(ds, address)
    if route["main"] is not None:
        status = route["main"]["Status"]
        out.append((f"Routing: {status}", {"Valid": "green", "Unauthorized": "red"}.get(status, "gray")))
    elif not route["resolved"].empty:
        status = route["resolved"].iloc[0].get("Status", "")
        out.append((f"Routing: {status}", {"Valid": "green", "Unauthorized": "red"}.get(status, "gray")))
    if is_ip_address(address):
        label = vpndb_label(ds, address)
        if label:
            exit_ = any(c.lower() in label.lower() for c in EXIT_CATEGORIES)
            out.append((f"VPNDB: {label}", "orange" if exit_ else "blue"))
        table = _frame(ds, "anonymizers")
        row = table[table["IP"].astype(str) == address] if not table.empty else table
        if not row.empty and str(row.iloc[0].get("Tor") or "") not in ("", "nan", "None"):
            out.append((f"Tor: {row.iloc[0]['Tor']}", "violet"))
        if not is_public_ip(address):
            out.append(("Private / reserved", "gray"))
        elif cdn_for_ip(address):
            out.append((f"CDN: {cdn_for_ip(address)}", "blue"))
    else:
        prefixes = _frame(ds, "prefixes")
        row = prefixes[prefixes["CIDR"] == address] if not prefixes.empty else prefixes
        if not row.empty and row.iloc[0].get("Top Provider"):
            out.append((f"VPNDB: {row.iloc[0]['Top Provider']} ({row.iloc[0]['Known Exits']} known exits)", "orange"))
    if alerts_count:
        out.append((f"{alerts_count} alert(s)", "red"))
    return out


def why(ds, address, alerts):
    """One plain sentence on what stands out about the address, or ''."""
    parts = []
    if alerts is not None and not alerts.empty and "Threat Type" in alerts:
        top = alerts["Threat Type"].value_counts().index[:2]
        parts.append(f"named by {len(alerts)} alert(s) ({', '.join(top)})")
    route = routing(ds, address)
    if route["main"] is not None and route["main"]["Status"] == "Unauthorized":
        parts.append(f"announced by {route['main']['Origin']} without RPKI / IRR authorization")
    label = vpndb_label(ds, address) if is_ip_address(address) else ""
    if label and any(c.lower() in label.lower() for c in EXIT_CATEGORIES):
        parts.append(f"a {label} exit in VPNDB")
    domains = domains_using(ds, address)
    if len(domains) > 1:
        parts.append(f"{len(domains)} domains seen on it ({int(domains['Analyzed'].sum())} of the run's)")
    return ("It is " if parts and parts[0].startswith(("a ", "announced")) else "") + "; ".join(parts) + "." \
        if parts else ""


def range_addresses(ds, cidr, alerts=None):
    """RANGE_COLUMNS: the addresses of a range the run has something on, busiest first."""
    network = ipaddress.ip_network(cidr, strict=False)
    uses = _ip_uses(ds)
    rows = {}
    if not uses.empty:
        inside = uses[uses["IP"].astype(str).map(lambda ip: _in(ip, network))]
        for ip, group in inside.groupby(inside["IP"].astype(str)):
            rows[ip] = {"Address": ip, "Names": group["RRName"].nunique(),
                        "Domains": group["RRName"].astype(str).map(lambda n: registrable_domain(n.rstrip(".")) or n)
                        .nunique()}
    vpn = _frame(ds, "range_ips")
    if not vpn.empty:
        for row in vpn[vpn["CIDR"] == cidr].to_dict("records"):
            entry = rows.setdefault(str(row["IP"]), {"Address": str(row["IP"]), "Names": 0, "Domains": 0})
            entry["VPNDB"] = " · ".join(str(v) for v in (row.get("Category"), row.get("Top Provider") or
                                                          row.get("Provider")) if v and str(v) != "nan")
    named = alert_ips(alerts)
    for entry in rows.values():
        entry.setdefault("VPNDB", "")
        entry["Alerts"] = sum(1 for _, ips in named if entry["Address"] in ips)
    table = pd.DataFrame(list(rows.values()), columns=RANGE_COLUMNS)
    return table.sort_values(["Alerts", "Names", "Domains"], ascending=False).reset_index(drop=True)


__all__ = ["candidates", "domains_using", "certificates_served", "certificates_naming", "routing", "badges", "why",
           "range_addresses", "alerts_naming", "names_on", "kind_of"]
