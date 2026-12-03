"""
Threat profile: one query over everything the loaded run collected. Every source is folded into one link table
(domain → hostname → IP → prefix → network, domain → certificate → JA4X / public key / issuer, domain → name server,
mail server, CNAME target, tracker, registrar, email domain, redirect), so any value in it (a domain, an IP, a prefix,
an ASN, a certificate hash, a JA4X, a name server, a tracker code, a registrar...) can be put in the centre: what is
linked to it within two steps, the alerts on those domains or naming it, and when each link was seen. No lookup.
"""
import ipaddress
import re
from dataclasses import dataclass, field

import pandas as pd

from core.correlation import NS_FIELDS
from core.helpers import extract_ip_addresses, is_ip_address, registrable_domain
from core.network_intel import IP_RECORD_TYPES, record_types
from integrations.enrichment import extract_iris_profile, extract_web_trackers

LINK_COLUMNS = ["A", "B", "Relation", "Source", "First Seen", "Last Seen"]
# What each kind of value is, in the order the profile lists them
KINDS = ["Domain", "Hostname", "IP", "Prefix", "Network", "Certificate", "JA4X", "Public key", "Issuer",
         "Name server", "Mail server", "Tracker", "Registrar", "Email domain"]
GENERIC = {"Issuer", "Registrar"}   # shared by design (a CA, a registrar): never a path to a second step
HUB_DEGREE = 40      # a value linked to more than this is not walked through to a second step (a CDN IP, a big NS)
FIRST_STEP_MAX, SECOND_STEP_MAX = 80, 120
JA4X_RE = re.compile(r"^[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$")
HEX_RE = re.compile(r"^[0-9a-f]{32,64}$")
ASN_RE = re.compile(r"^(?:as)?(\d{1,10})$", re.I)
TRACKER_FIELDS = re.compile(r"(?:CODES?|GA4?|GTM|ADSENSE|ANALYTICS|PIXEL|HOTJAR|STATCOUNTER|YANDEX|BAIDU)$", re.I)


def node_id(kind, value):
    return f"{kind}|{value}"


def split_id(nid):
    kind, _, value = str(nid).partition("|")
    return kind, value


def _host(value):
    return str(value or "").strip().lower().rstrip(".")


def _name_kind(name, targets):
    """Domain for a registrable domain or an analyzed target, Hostname for a name under one."""
    return "Domain" if name in targets or registrable_domain(name) == name else "Hostname"


def _network(value):
    match = ASN_RE.match(str(value or "").strip())
    return f"AS{match.group(1)}" if match else ""


def _filled(value):
    return value is not None and str(value).strip() not in ("", "nan", "NaT", "None", "<NA>")


class _Links:
    def __init__(self, targets):
        self.rows, self.notes, self.targets = [], {}, set(targets)

    def add(self, a, b, relation, source="", first=None, last=None):
        if a and b and a != b and split_id(a)[1] and split_id(b)[1]:
            self.rows.append((a, b, relation, source, first, last))

    def name(self, value):
        value = _host(value)
        if not value:
            return ""
        return node_id("IP", value) if is_ip_address(value) else node_id(_name_kind(value, self.targets), value)

    def note(self, nid, text):
        if nid and _filled(text):
            self.notes.setdefault(nid, str(text))


def _pdns(links, pdns):
    if pdns is None or pdns.empty or "Field" not in pdns:
        return
    types = record_types(pdns)
    first = pdns["First Seen"] if "First Seen" in pdns else pd.Series(None, index=pdns.index)
    last = pdns["Last Seen"] if "Last Seen" in pdns else pd.Series(None, index=pdns.index)
    rrname = pdns["RRName"] if "RRName" in pdns else pdns["Domain"]
    for domain, name, rtype, value, f, la, source in zip(pdns["Domain"], rrname, types, pdns["Value"].astype(str),
                                                       first, last, pdns.get("Source", pd.Series("", index=pdns.index))):
        owner = links.name(name if _filled(name) else domain)
        apex = links.name(domain)
        if is_ip_address(str(domain)):         # an IP target: the names DNSDB saw on it
            apex = node_id("IP", str(domain))
        if owner != apex:
            links.add(apex, owner, "names on it" if apex.startswith("IP|") else "has name", source, f, la)
        if rtype in IP_RECORD_TYPES:
            for ip in extract_ip_addresses(value):
                links.add(owner, node_id("IP", ip), "resolves to", source, f, la)
        elif rtype in NS_FIELDS:
            for host in value.split("\n"):
                links.add(owner, node_id("Name server", _host(host)), "name server", source, f, la)
        elif rtype == "MX":
            for host in value.split("\n"):
                links.add(owner, node_id("Mail server", _host(host.split()[-1] if host.split() else "")),
                          "mail server", source, f, la)
        elif rtype == "CNAME":
            links.add(owner, links.name(value), "CNAME to", source, f, la)


def _history(links, dh):
    """Domain History: hosting IPs, name servers, redirects and tracker codes (certificates come from ssl)."""
    if dh is None or dh.empty or "Field" not in dh:
        return
    types = record_types(dh)
    for domain, rtype, value, when in zip(dh["Domain"], types, dh["Value"].astype(str), dh.get("Date", dh.get(
            "Timestamp"))):
        owner = links.name(domain)
        if rtype in IP_RECORD_TYPES:
            for ip in extract_ip_addresses(value):
                links.add(owner, node_id("IP", ip), "hosted on", "Domain History", when, when)
        elif rtype in NS_FIELDS:
            for host in value.split("\n"):
                links.add(owner, node_id("Name server", _host(host)), "name server", "Domain History", when, when)
        elif rtype in ("REDIRECT_DOMAIN",):
            links.add(owner, links.name(value), "redirects to", "Domain History", when, when)
        elif TRACKER_FIELDS.search(rtype) and rtype != "SSL_INFO":
            for code in re.split(r"[\n,]", value):
                if code.strip():
                    links.add(owner, node_id("Tracker", f"{rtype}: {code.strip()}"), "tracker", "Domain History",
                              when, when)


def _certificates(links, ssl, hostnames):
    if ssl is not None and not ssl.empty and "Hash" in ssl:
        for cert in ssl.to_dict("records"):
            digest = str(cert.get("Hash") or "").strip().lower()
            if not digest or digest == "nan":
                continue
            cid = node_id("Certificate", digest)
            first, last = cert.get("Not Before Date", cert.get("Not Before")), cert.get("Not After Date",
                                                                                     cert.get("Not After"))
            source = cert.get("Source", "")
            links.add(links.name(cert.get("Domain")), cid, "certificate", source, first, last)
            links.note(cid, f"CN={cert.get('Common Name', '')}")
            if _filled(cert.get("JA4X")):
                links.add(cid, node_id("JA4X", str(cert["JA4X"]).strip().lower()), "JA4X", source, first, last)
            if _filled(cert.get("Public Key SHA256")):
                links.add(cid, node_id("Public key", str(cert["Public Key SHA256"]).strip().lower()), "public key",
                          source, first, last)
            issuer = cert.get("Issuer Org") if _filled(cert.get("Issuer Org")) else cert.get("Issuer")
            if _filled(issuer):
                links.add(cid, node_id("Issuer", str(issuer).strip()), "issued by", source, first, last)
            sans = cert.get("SAN DNS")
            names = sans if isinstance(sans, (list, tuple)) else str(sans or "").replace(",", "\n").split("\n")
            for name in [_host(n) for n in names if _filled(n)][:20]:
                if not name.startswith("*.") and name:
                    links.add(cid, links.name(name), "names", source, first, last)
    if hostnames is not None and not hostnames.empty and "Cert_SHA256" in hostnames:
        for row in hostnames.to_dict("records"):
            digest = str(row.get("Cert_SHA256") or "").strip().lower()
            if not digest or digest == "nan":
                continue
            cid, when = node_id("Certificate", digest), row.get("Timestamp")
            links.add(links.name(row.get("Hostname")), cid, "certificate", row.get("Source", ""), when, when)
            if _filled(row.get("IP")) and is_ip_address(str(row["IP"])):
                links.add(node_id("IP", str(row["IP"])), cid, "serves", row.get("Source", ""), when, when)


def _iris(links, enrichment):
    for domain, obj in (enrichment or {}).items():
        owner, profile = links.name(domain), extract_iris_profile(obj)
        for entry in profile["ips"]:
            ip = node_id("IP", entry["ip"])
            links.add(owner, ip, "hosted on", "Iris Investigate")
            if entry.get("asn"):
                network = node_id("Network", f"AS{entry['asn']}")
                links.add(ip, network, "in network", "Iris Investigate")
                links.note(network, entry.get("isp"))
        for host in profile["name_servers"]:
            links.add(owner, node_id("Name server", host), "name server", "Iris Investigate")
        for host in profile["mx_hosts"]:
            links.add(owner, node_id("Mail server", host), "mail server", "Iris Investigate")
        if profile["registrar"]:
            links.add(owner, node_id("Registrar", profile["registrar"]), "registrar", "Iris Investigate",
                      profile["create_date"], profile["create_date"])
        for email in profile["email_domains"]:
            links.add(owner, node_id("Email domain", email), "registration email", "Iris Investigate")
        if profile["redirect_domain"]:
            links.add(owner, links.name(profile["redirect_domain"]), "redirects to", "Iris Investigate")
        for tracker in extract_web_trackers(obj):
            links.add(owner, node_id("Tracker", f"{tracker['Platform']}: {tracker['Code']}"), "tracker",
                      "Iris Investigate")


def _routing(links, origins, anonymizers):
    if origins is not None and not origins.empty and "Prefix" in origins:
        for row in origins.to_dict("records"):
            prefix = str(row.get("Prefix") or "").rstrip("+")
            if not prefix:
                continue
            pid, network = node_id("Prefix", prefix), _network(row.get("Origin"))
            first, last = row.get("First Seen"), row.get("Last Seen")
            if _filled(row.get("IP")):
                links.add(node_id("IP", str(row["IP"])), pid, "in prefix", "BGP", first, last)
            if network:
                nid = node_id("Network", network)
                links.add(pid, nid, f"announced by ({row.get('Status') or 'unknown'})", "BGP", first, last)
                links.note(nid, row.get("AS Name"))
    if anonymizers is not None and not anonymizers.empty and "IP" in anonymizers:
        for row in anonymizers.to_dict("records"):
            label = " · ".join(str(row[c]) for c in ("Category", "Provider") if _filled(row.get(c)))
            links.note(node_id("IP", str(row["IP"])), f"VPNDB: {label}" if label else "")


def _dates(series):
    parsed = pd.to_datetime(series, errors="coerce", utc=True, format="mixed")
    return parsed.dt.tz_localize(None)


def build_links(ds):
    """
    (links, notes): every link of the run as rows A, B, Relation, Source, First Seen, Last Seen (A and B are
    "Kind|value" ids, one row per pair and relation) and a short note per value (a network's name, an IP's VPNDB
    verdict, a certificate's CN).
    """
    links = _Links(ds.selected_domains)
    _pdns(links, ds.pdns_utc)
    _history(links, getattr(ds, "dh_utc", None))
    _certificates(links, ds.ssl_utc, ds.cert_hostnames)
    _iris(links, ds.enrichment)
    _routing(links, ds.bgp_origins, ds.anonymizers)
    for target in ds.selected_domains:      # every target is a value, even with no link
        links.notes.setdefault(node_id("IP", target) if is_ip_address(target) else links.name(target), "Target")
    if not links.rows:
        return pd.DataFrame(columns=LINK_COLUMNS), links.notes
    frame = pd.DataFrame(links.rows, columns=LINK_COLUMNS)
    frame["First Seen"], frame["Last Seen"] = _dates(frame["First Seen"]), _dates(frame["Last Seen"])
    frame["Source"] = frame["Source"].fillna("").astype(str)
    grouped = frame.groupby(["A", "B", "Relation"], as_index=False, sort=False).agg(
        Source=("Source", lambda s: ", ".join(sorted({v for v in s if v}))),
        **{"First Seen": ("First Seen", "min"), "Last Seen": ("Last Seen", "max")})
    return grouped[LINK_COLUMNS], links.notes


def run_links(ds):
    """build_links(), built once per dataset and kept with it."""
    if "picture_links" not in ds.derived:
        ds.derived["picture_links"] = build_links(ds)
    return ds.derived["picture_links"]


def values(links, notes):
    """Every value of the run: id, Kind, Value, Links (how many), Note."""
    ends = pd.concat([links["A"], links["B"]], ignore_index=True)
    degree = ends.value_counts()
    ids = list(dict.fromkeys([*degree.index, *notes]))
    rows = [(nid, *split_id(nid), int(degree.get(nid, 0)), notes.get(nid, "")) for nid in ids]
    return pd.DataFrame(rows, columns=["id", "Kind", "Value", "Links", "Note"])


def guess_kind(query):
    """What the query looks like: IP, Prefix, Network, JA4X, Hash (a certificate or a key), Domain or Text."""
    text = str(query or "").strip()
    if is_ip_address(text):
        return "IP"
    if "/" in text and is_ip_address(text.split("/")[0]):
        return "Prefix"
    if ASN_RE.match(text) and text.lower().startswith("as"):
        return "Network"
    if JA4X_RE.match(text.lower()):
        return "JA4X"
    if HEX_RE.match(text.lower()):
        return "Hash"
    if "." in text and " " not in text:
        return "Domain"
    return "Text"


@dataclass
class Match:
    query: str
    kind: str                                         # guess_kind()
    centres: list = field(default_factory=list)       # ids of the values that are the query
    similar: pd.DataFrame = field(default_factory=pd.DataFrame)   # values that contain it (no exact match)


def find(table, query, limit=12):
    """The run's values that are `query` (case does not matter; AS13335 or 13335 for a network; an IP inside a
    queried prefix when the run has no such prefix), else up to `limit` values that contain it."""
    text = str(query or "").strip().rstrip(".")
    kind = guess_kind(text)
    if not text or table.empty:
        return Match(text, kind)
    lowered = table["Value"].str.lower()
    wanted = {text.lower()}
    if kind == "Network" or text.isdigit():
        wanted.add(_network(text).lower())
    hit = table[lowered.isin(wanted)]
    if hit.empty and kind == "Prefix":
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            network = None
        if network is not None:
            ips = table[table["Kind"] == "IP"]
            hit = ips[[_inside(v, network) for v in ips["Value"]]]
    if not hit.empty:
        return Match(text, kind, list(hit.sort_values("Links", ascending=False)["id"]))
    similar = table[lowered.str.contains(re.escape(text.lower()), regex=True)] if len(text) >= 3 else table.iloc[:0]
    return Match(text, kind, similar=similar.sort_values("Links", ascending=False).head(limit))


def _inside(value, network):
    try:
        return ipaddress.ip_address(value) in network
    except ValueError:
        return False


@dataclass
class Picture:
    centres: list
    nodes: pd.DataFrame        # id, Kind, Value, Step (0 centre, 1, 2), Links, Note
    links: pd.DataFrame        # the links among the nodes
    domains: list              # the analyzed domains in the profile (whose alerts count)
    alerts: pd.DataFrame       # their alerts (and alerts naming a centre), most severe first; "Names it" column
    timeline: pd.DataFrame     # Link, Relation, Start, End: the dated links of the centres and their first step


def _neighbours(links):
    adjacency = {}
    for a, b in zip(links["A"], links["B"]):
        adjacency.setdefault(a, set()).add(b)
        adjacency.setdefault(b, set()).add(a)
    return adjacency


def picture(links, notes, centres, alerts=None, targets=(), severity_rank=None):
    """The neighbourhood of `centres` (two steps; values shared by design or by more than HUB_DEGREE are not walked
    through), the alerts that concern it and the dated links for a timeline."""
    adjacency = _neighbours(links) if not links.empty else {}
    degree = {nid: len(near) for nid, near in adjacency.items()}
    centres = [c for c in centres if c in adjacency or c in notes]
    step = {c: 0 for c in centres}
    first = sorted({n for c in centres for n in adjacency.get(c, ()) if n not in step}, key=lambda n: -degree[n])
    for nid in first[:FIRST_STEP_MAX]:
        step[nid] = 1
    second = set()
    for nid in [n for n, s in step.items() if s == 1]:
        if split_id(nid)[0] in GENERIC or degree.get(nid, 0) > HUB_DEGREE:
            continue
        second |= {n for n in adjacency.get(nid, ()) if n not in step}
    for nid in sorted(second, key=lambda n: -degree[n])[:SECOND_STEP_MAX]:
        step[nid] = 2
    nodes = pd.DataFrame([(nid, *split_id(nid), s, degree.get(nid, 0), notes.get(nid, ""))
                          for nid, s in step.items()], columns=["id", "Kind", "Value", "Step", "Links", "Note"])
    kept = links[links["A"].isin(step) & links["B"].isin(step)] if not links.empty else links
    targets = {str(t).lower() for t in targets}
    domains = sorted({v for k, v in zip(nodes["Kind"], nodes["Value"]) if k in ("Domain", "IP") and v in targets}
                     | {registrable_domain(v) for k, v in zip(nodes["Kind"], nodes["Value"])
                        if k == "Hostname" and registrable_domain(v) in targets})
    return Picture(centres, nodes, kept.reset_index(drop=True), domains,
                   related_alerts(alerts, domains, [split_id(c)[1] for c in centres], severity_rank),
                   timeline(kept, centres, step))


def related_alerts(alerts, domains, named, severity_rank=None):
    """The alerts on `domains` or whose triggering IOCs name one of `named`; most severe first."""
    if alerts is None or alerts.empty or "Domain" not in alerts:
        return pd.DataFrame()
    named = [n.lower() for n in named if n]
    iocs = alerts["Triggering IOCs"].astype(str).str.lower() if "Triggering IOCs" in alerts else \
        pd.Series("", index=alerts.index)
    names_it = iocs.map(lambda text: any(n in text for n in named))
    keep = alerts["Domain"].isin(domains) | names_it
    found = alerts[keep].assign(**{"Names it": names_it[keep]})
    rank = found["Severity"].map(severity_rank or {}).fillna(9) if "Severity" in found else 0
    return found.assign(_r=rank).sort_values(["_r", "Names it"], ascending=[True, False], kind="stable") \
        .drop(columns="_r").reset_index(drop=True)


def timeline(links, centres, step, limit=40):
    """The dated links that touch a centre or its first step: one bar per link (a point when seen once)."""
    if links.empty:
        return pd.DataFrame(columns=["Link", "Relation", "Start", "End"])
    near = {n for n, s in step.items() if s <= 1}
    dated = links[(links["A"].isin(near) | links["B"].isin(near))
                  & (links["First Seen"].notna() | links["Last Seen"].notna())].copy()
    if dated.empty:
        return pd.DataFrame(columns=["Link", "Relation", "Start", "End"])
    dated["Start"] = dated["First Seen"].fillna(dated["Last Seen"])
    dated["End"] = dated["Last Seen"].fillna(dated["First Seen"])
    dated["Link"] = [f"{split_id(a)[1]} → {split_id(b)[1]}" for a, b in zip(dated["A"], dated["B"])]
    dated = dated.sort_values("End", ascending=False).head(limit)
    return dated[["Link", "Relation", "Start", "End"]].sort_values("Start").reset_index(drop=True)


PLURALS = {"IP": "IPs", "JA4X": "JA4X", "Network": "networks", "Public key": "public keys", "Email domain":
           "email domains", "Name server": "name servers", "Mail server": "mail servers"}


def plural(kind, count):
    """"1 IP", "3 IPs", "2 certificates": the kind's name for `count` values."""
    if count == 1:
        return kind if kind in ("IP", "JA4X") else kind.lower()
    return PLURALS.get(kind, kind.lower() + "s")


def summary_lines(pic):
    """A few plain lines on what the profile shows: how much is linked, when, and what stands out."""
    lines = []
    nodes = pic.nodes[pic.nodes["Step"] > 0]
    counts = nodes["Kind"].value_counts()
    if not counts.empty:
        lines.append("Linked within two steps: " + ", ".join(f"{n:,} {plural(k, n)}" for k, n in counts.items()))
    if not pic.timeline.empty:
        start, end = pic.timeline["Start"].min(), pic.timeline["End"].max()
        lines.append(f"Seen from {start:%Y-%m-%d} to {end:%Y-%m-%d}")
    verdicts = pd.Series([str(n).removeprefix("VPNDB: ") for n in pic.nodes["Note"] if str(n).startswith("VPNDB:")])
    if not verdicts.empty:
        lines.append("VPNDB on its addresses: " + ", ".join(f"{v} ({n})" for v, n in verdicts.value_counts().items()))
    bad = pic.links[pic.links["Relation"].str.contains("Unauthorized|Invalid", case=False, na=False)]
    if not bad.empty:
        lines.append(f"{len(bad)} route(s) announced without authorization (RPKI / IRR)")
    return lines
