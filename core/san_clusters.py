"""
Shared-certificate clusters: domains requested together on one certificate, grouped across certificates.

A certificate authority checks control of every name on a certificate before it issues it, so the registered domains
(eTLD+1) on one certificate were in the hands of one requester at that moment. Linking every certificate's domains,
and following the links across certificates, groups the domains into clusters: certificates {a, b, c}, {c, d} and
{d, e} make one cluster {a, b, c, d, e}. (The method of Infoblox's "Connecting dots with SSL certificates", 2026.)

What is left out, because it links unrelated customers rather than one operator:
- certificates naming a shared CDN / platform host (cert_inputs.SHARED_SAN_SUFFIXES: Cloudflare, Fastly, Akamai …);
- certificates naming more than `max_domains` registered domains (bulk / shared-hosting certificates);
- IP addresses (a shared IP is hosting, not a request).

Per cluster: its domains and certificates, the bridges (a domain or certificate whose removal splits the cluster: the
weakest point of the grouping, worth checking first), and, given `flagged` domains (known bad, high risk, brand
look-alikes …), the flagged share, a risk tier and the leads: the unflagged domains of a cluster that has flagged
ones ("guilt by association": leads to check, not verdicts).

Pure: no API call, no Streamlit. figure() draws a cluster with plotly.
"""
import hashlib
import math
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from core.cert_inputs import SHARED_SAN_SUFFIXES
from core.cert_profile import names as cert_names
from core.cert_profile import when
from core.helpers import is_ip_address, registrable_domain

MAX_DOMAINS = 20          # a certificate naming more registered domains than this is a bulk certificate: left out
DRAW_DOMAINS = 150        # domains drawn per cluster; the best-connected first
TIERS = ((0.5, "High"), (0.2, "Medium"), (0.0, "Low"))   # flagged share at or above -> risk tier (any flagged)
COLUMNS = ["Cluster", "Risk", "Domains", "Certificates", "Flagged", "Flagged %", "Leads", "Bridges", "First issued",
           "Last issued", "Domain list"]
STYLE = {"Domain": ("#4C68FD", "circle"), "Flagged": ("#EF4444", "circle"), "Analyzed": ("#16A34A", "circle"),
         "Certificate": ("#F59E0B", "triangle-up")}


@dataclass
class Cluster:
    id: str                                   # stable for the same domains: "K-" and a hash of them
    domains: list                             # registered domains, sorted
    certificates: list                        # certificate hashes, newest first
    names: dict = field(default_factory=dict)          # hash -> the certificate's registered domains, sorted
    bridges: list = field(default_factory=list)        # domains whose removal splits the cluster
    bridge_certificates: list = field(default_factory=list)   # certificates whose removal splits it
    flagged: list = field(default_factory=list)
    first: pd.Timestamp = None
    last: pd.Timestamp = None

    @property
    def share(self):
        return len(self.flagged) / len(self.domains) if self.domains else 0.0

    @property
    def risk(self):
        if not self.flagged:
            return ""
        return next(tier for cutoff, tier in TIERS if self.share >= cutoff)

    @property
    def leads(self):
        """The unflagged domains of a cluster with flagged ones."""
        return [d for d in self.domains if d not in set(self.flagged)] if self.flagged else []


@dataclass
class Result:
    clusters: list                            # [Cluster], the most flagged first, then the largest
    certificates: int = 0                     # certificates looked at
    linking: int = 0                          # certificates naming 2+ registered domains (they make the links)
    shared: int = 0                           # left out: a shared CDN / platform name
    bulk: int = 0                             # left out: more than max_domains registered domains


def _is_shared(name):
    return any(name == s or name.endswith("." + s) for s in SHARED_SAN_SUFFIXES)


def certificate_domains(cert):
    """The registered domains a certificate names (common name and DNS SANs; IPs left out), sorted."""
    found = {registrable_domain(n) for n in cert_names(cert) if not is_ip_address(n.lstrip("*."))}
    return sorted(d for d in found if d and "." in d)


def _cluster_id(domains):
    return "K-" + hashlib.sha1("\n".join(domains).encode()).hexdigest()[:8]


def _cut_vertices(adjacency):
    """The nodes whose removal disconnects their connected component (iterative Tarjan)."""
    index, low, cut, counter = {}, {}, set(), 0
    for root in adjacency:
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        children = 0
        stack = [(root, None, iter(adjacency[root]))]
        while stack:
            node, parent, neighbours = stack[-1]
            for nxt in neighbours:
                if nxt == parent:
                    continue
                if nxt in index:
                    low[node] = min(low[node], index[nxt])
                    continue
                index[nxt] = low[nxt] = counter
                counter += 1
                if node == root:
                    children += 1
                stack.append((nxt, node, iter(adjacency[nxt])))
                break
            else:
                stack.pop()
                if parent is not None:
                    low[parent] = min(low[parent], low[node])
                    if parent != root and low[node] >= index[parent]:
                        cut.add(parent)
        if children > 1:
            cut.add(root)
    return cut


def build(certs, flagged=(), max_domains=MAX_DOMAINS):
    """
    The shared-certificate clusters (Result) of `certs`: a DataFrame or records with Hash, Common Name and SAN DNS (or
    Alt Names List) and, when known, Not Before. `flagged`: registered domains to mark (a set, or a predicate).
    Only clusters of two or more domains are kept.
    """
    rows = certs.to_dict("records") if isinstance(certs, pd.DataFrame) else list(certs or [])
    if callable(flagged):
        is_flagged = flagged
    else:
        marked = {str(x).lower() for x in flagged}
        is_flagged = marked.__contains__
    result = Result(clusters=[], certificates=len(rows))
    parent = {}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    linking = {}
    issued = {}
    for row in rows:
        digest = str(row.get("Hash") or "").strip()
        names = cert_names(row)
        if not digest or not names:
            continue
        if any(_is_shared(n.lstrip("*.")) for n in names):
            result.shared += 1
            continue
        domains = certificate_domains(row)
        if len(domains) > max_domains:
            result.bulk += 1
            continue
        if len(domains) < 2 or digest in linking:
            continue
        linking[digest] = domains
        issued[digest] = when(row.get("Not Before"))
        for d in domains:
            parent.setdefault(d, d)
        for d in domains[1:]:
            a, b = root(domains[0]), root(d)
            if a != b:
                parent[b] = a
    result.linking = len(linking)
    groups = {}
    for d in parent:
        groups.setdefault(root(d), []).append(d)
    certs_of = {}
    for digest, domains in linking.items():
        certs_of.setdefault(root(domains[0]), []).append(digest)
    for key, domains in groups.items():
        hashes = certs_of.get(key, [])
        adjacency = {("d", d): set() for d in domains}
        for h in hashes:
            adjacency[("c", h)] = {("d", d) for d in linking[h]}
            for d in linking[h]:
                adjacency[("d", d)].add(("c", h))
        cut = _cut_vertices(adjacency)
        stamp = {h: issued[h] for h in hashes}           # naive UTC (cert_profile.when)
        stamps = pd.Series([s for s in stamp.values() if pd.notna(s)], dtype=object)
        newest = sorted(hashes, key=lambda h: (pd.isna(stamp[h]), -(stamp[h].value if pd.notna(stamp[h]) else 0), h))
        domains = sorted(domains)
        result.clusters.append(Cluster(
            id=_cluster_id(domains), domains=domains, certificates=newest, names={h: linking[h] for h in newest},
            bridges=sorted(v for k, v in cut if k == "d"), bridge_certificates=sorted(v for k, v in cut if k == "c"),
            flagged=[d for d in domains if is_flagged(d)],
            first=stamps.min() if not stamps.empty else None, last=stamps.max() if not stamps.empty else None))
    result.clusters.sort(key=lambda c: (-len(c.flagged), -c.share, -len(c.domains), c.domains[0]))
    return result


def table(result, analyzed=()):
    """One row per cluster (COLUMNS); `analyzed`: domains of the run, counted out of the leads."""
    analyzed = {str(d).lower() for d in analyzed}
    rows = []
    for c in result.clusters:
        leads = [d for d in c.leads if d not in analyzed]
        rows.append({"Cluster": c.id, "Risk": c.risk, "Domains": len(c.domains), "Certificates": len(c.certificates),
                     "Flagged": len(c.flagged), "Flagged %": round(100 * c.share), "Leads": len(leads),
                     "Bridges": ", ".join(c.bridges), "First issued": c.first, "Last issued": c.last,
                     "Domain list": ", ".join(c.domains)})
    return pd.DataFrame(rows, columns=COLUMNS)


def certificate_table(cluster, certs=None):
    """The cluster's certificates: Hash, the registered domains it links, whether it is a bridge, and (from `certs`,
    when given) its common name, issuer and Not Before."""
    info = {}
    if isinstance(certs, pd.DataFrame) and not certs.empty and "Hash" in certs:
        info = {str(r["Hash"]).strip(): r for r in certs.to_dict("records")}
    rows = []
    for h in cluster.certificates:
        row = info.get(h, {})
        rows.append({"Hash": h, "Common Name": str(row.get("Common Name") or ""),
                     "Issuer": str(row.get("Issuer Org") or row.get("Issuer") or ""), "Not Before": when(row.get("Not Before")),
                     "Links": len(cluster.names[h]), "Bridge": h in cluster.bridge_certificates,
                     "Domains": ", ".join(cluster.names[h])})
    return pd.DataFrame(rows)


def describe(cluster, analyzed=()):
    """Short sentences about one cluster."""
    n, k = len(cluster.domains), len(cluster.certificates)
    lines = [f"{n} registered domains linked by {k} certificate{'s' if k != 1 else ''}: every certificate here was "
             "requested for names from more than one of them, and the certificate authority checked control of "
             "all of them."]
    if cluster.flagged:
        lines.append(f"{len(cluster.flagged)} of {n} flagged ({round(100 * cluster.share)}%, risk "
                     f"{cluster.risk.lower()}).")
        leads = [d for d in cluster.leads if d not in {str(a).lower() for a in analyzed}]
        if leads:
            lines.append(f"{len(leads)} unflagged domain{'s' if len(leads) != 1 else ''} share certificates with the "
                         "flagged ones: leads to check, not verdicts.")
    if cluster.bridges or cluster.bridge_certificates:
        parts = []
        if cluster.bridges:
            parts.append(f"domain{'s' if len(cluster.bridges) != 1 else ''} {', '.join(cluster.bridges[:5])}")
        if cluster.bridge_certificates:
            parts.append(f"{len(cluster.bridge_certificates)} certificate"
                         f"{'s' if len(cluster.bridge_certificates) != 1 else ''}")
        lines.append(f"The grouping hangs on {' and '.join(parts)}: without them the cluster splits. A shared "
                     "reseller or hosting certificate shows up here, so check these first.")
    else:
        lines.append("No single domain or certificate holds it together: the links are redundant, which makes one "
                     "operator more likely.")
    return lines


def _layout(nodes, edges, iterations=120):
    """Force-directed positions (Fruchterman-Reingold), the same for the same graph."""
    n = len(nodes)
    if n == 1:
        return np.zeros((1, 2))
    angle = np.linspace(0, 2 * math.pi, n, endpoint=False)
    pos = np.c_[np.cos(angle), np.sin(angle)]
    index = {node: i for i, node in enumerate(nodes)}
    pairs = np.array([(index[a], index[b]) for a, b in edges], dtype=int).reshape(-1, 2)
    k = math.sqrt(4.0 / n)
    temp = 0.2
    for _ in range(iterations):
        delta = pos[:, None, :] - pos[None, :, :]
        dist = np.maximum(np.linalg.norm(delta, axis=2), 1e-3)
        move = (delta / dist[..., None] * (k * k / dist)[..., None]).sum(axis=1)
        if len(pairs):
            d = pos[pairs[:, 0]] - pos[pairs[:, 1]]
            length = np.maximum(np.linalg.norm(d, axis=1), 1e-3)
            pull = d * (length / k)[:, None]
            np.add.at(move, pairs[:, 0], -pull)
            np.add.at(move, pairs[:, 1], pull)
        size = np.maximum(np.linalg.norm(move, axis=1), 1e-9)
        pos += move / size[:, None] * np.minimum(size, temp)[:, None]
        temp = max(temp * 0.97, 0.01)
    return pos


def figure(cluster, analyzed=(), height=560):
    """The cluster as a plotly figure: domains (red: flagged, green: analyzed in this run) and the certificates that
    link them (triangles); bridges are drawn larger. Big clusters show their DRAW_DOMAINS best-connected domains."""
    import plotly.graph_objects as go
    analyzed = {str(d).lower() for d in analyzed}
    degree = {d: 0 for d in cluster.domains}
    for domains in cluster.names.values():
        for d in domains:
            degree[d] += 1
    shown = set(sorted(cluster.domains, key=lambda d: (-degree[d], d))[:DRAW_DOMAINS])
    certs = [h for h in cluster.certificates if sum(d in shown for d in cluster.names[h]) >= 2]
    nodes = [("d", d) for d in cluster.domains if d in shown] + [("c", h) for h in certs]
    edges = [(("c", h), ("d", d)) for h in certs for d in cluster.names[h] if d in shown]
    pos = dict(zip(nodes, _layout(nodes, edges)))
    fig = go.Figure()
    xs, ys = [], []
    for a, b in edges:
        xs += [pos[a][0], pos[b][0], None]
        ys += [pos[a][1], pos[b][1], None]
    fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines", hoverinfo="skip", showlegend=False,
                             line=dict(width=0.8, color="rgba(127,127,127,0.45)")))
    flagged, bridges = set(cluster.flagged), set(cluster.bridges) | set(cluster.bridge_certificates)
    labelled = len(shown) <= 40

    def kind(node):
        if node[0] == "c":
            return "Certificate"
        return "Flagged" if node[1] in flagged else "Analyzed" if node[1] in analyzed else "Domain"
    for name, (colour, symbol) in STYLE.items():
        members = [node for node in nodes if kind(node) == name]
        if not members:
            continue
        fig.add_trace(go.Scatter(
            x=[pos[m][0] for m in members], y=[pos[m][1] for m in members], name=name,
            mode="markers+text" if labelled and name != "Certificate" else "markers",
            text=[m[1] if m[0] == "d" else "" for m in members], textposition="top center", textfont=dict(size=10),
            hovertext=[(f"<b>{m[1]}</b><br>{degree[m[1]]} certificate(s)" if m[0] == "d" else
                        f"<b>Certificate</b> {m[1][:16]}…<br>{', '.join(cluster.names[m[1]][:6])}")
                       + ("<br><i>Bridge: removing it splits the cluster</i>" if m[1] in bridges else "")
                       for m in members],
            hoverinfo="text",
            marker=dict(color=colour, symbol=symbol, size=[16 if m[1] in bridges else 11 for m in members],
                        line=dict(width=[3 if m[1] in bridges else 1 for m in members], color="white"))))
    fig.update_layout(height=height, dragmode="pan", margin=dict(t=10, l=10, r=10, b=10),
                      legend=dict(orientation="h", yanchor="top", y=-0.02, x=0.5, xanchor="center"),
                      xaxis=dict(visible=False, range=_padded([p[0] for p in pos.values()], 0.3)),
                      yaxis=dict(visible=False, scaleanchor="x", range=_padded([p[1] for p in pos.values()], 0.15)))
    return fig


def _padded(values, share):
    """An axis range around `values` with `share` of their span (at least 0.5) added on both sides: room for labels."""
    low, high = float(min(values)), float(max(values))
    pad = max(high - low, 0.5) * share
    return [low - pad, high + pad]
