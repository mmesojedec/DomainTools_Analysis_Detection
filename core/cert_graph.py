"""
The infrastructure picture of one certificate: the certificate in the centre; on the inner ring who issued it, its
public key, its JA4X, the domains it names and the IP addresses seen serving it; on the outer ring the host names
under each domain and the other certificates of the set linked to it (same key, same JA4X, same names). Colours and
markers follow the main app's Threat profile graph.
"""
import math
from dataclasses import dataclass

import pandas as pd
import plotly.graph_objects as go

from core import cert_profile as cp
from core import ja4x
from core.helpers import registrable_domain

KIND_STYLE = {
    "Certificate": ("#F59E0B", "triangle-up"), "Related certificate": ("#FBBF24", "triangle-up-open"),
    "Issuer": ("#A3A3A3", "pentagon"), "Public key": ("#EF4444", "star-diamond"), "JA4X": ("#D946EF", "star"),
    "Domain": ("#4C68FD", "circle"), "Hostname": ("#7C8CF8", "circle-open"), "IP": ("#16A34A", "square"),
}
SEVERITY_COLOURS = {"Critical": "#DC2626", "High": "#EF4444", "Medium-High": "#F97316", "Medium": "#F59E0B",
                    "Low": "#3B82F6"}
MAX_DOMAINS, MAX_NAMES, MAX_IPS, MAX_RELATED = 12, 5, 15, 12


@dataclass
class Picture:
    nodes: pd.DataFrame     # id, Kind, Value, Step, Note
    links: pd.DataFrame     # A, B, Relation


def picture(cert, related=None, served=None):
    """The certificate's Picture (see the module docstring)."""
    nodes, links = {}, []

    def node(kind, value, step, note=""):
        nid = f"{kind}|{value}"
        if nid not in nodes or nodes[nid]["Step"] > step:
            nodes[nid] = {"id": nid, "Kind": kind, "Value": value, "Step": step, "Note": note}
        return nid

    def link(a, b, relation):
        links.append({"A": a, "B": b, "Relation": relation})

    digest = cp.text(cert.get("Hash"))
    centre = node("Certificate", cp.text(cert.get("Common Name")) or digest[:16], 0, f"SHA-256 {digest[:16]}…")
    if issuer := cp.text(cert.get("Issuer Org")) or cp.text(cert.get("Issuer")):
        link(centre, node("Issuer", issuer, 1, cp.text(cert.get("Issuer"))), "issued by")
    key = cp.text(cert.get("Public Key SHA256"))
    key_id = node("Public key", key[:16] + "…", 1, f"{cp.text(cert.get('Public Key Algo'))} "
                                                   f"{cp.text(cert.get('Public Key Bits'))} bits") if key else None
    if key_id:
        link(centre, key_id, "public key")
    value = ja4x.normalize(cert.get("JA4X"))
    ja4x_id = node("JA4X", value, 1, (ja4x.known_ja4x(value) or ("",))[0]) if value else None
    if ja4x_id:
        link(centre, ja4x_id, "JA4X")
    by_domain = {}
    for name in sorted(cp.names(cert)):
        if "." not in name:      # a common name that is no host name ("Major Cobalt Strike")
            continue
        by_domain.setdefault(registrable_domain(name.lstrip("*.")) or name, []).append(name)
    for domain, names in sorted(by_domain.items(), key=lambda item: -len(item[1]))[:MAX_DOMAINS]:
        domain_id = node("Domain", domain, 1, f"{len(names)} name(s) on the certificate")
        link(centre, domain_id, "names")
        for name in [n for n in names if n != domain][:MAX_NAMES]:
            link(domain_id, node("Hostname", name, 2), "subdomain")
    if served is not None and not served.empty:
        for ip, rows in list(served.groupby("IP", sort=False))[:MAX_IPS]:
            if not ip:
                continue
            seen = rows["Seen"].max()
            ip_id = node("IP", ip, 1, f"seen serving it{f' on {seen:%Y-%m-%d}' if pd.notna(seen) else ''}")
            link(centre, ip_id, "served by")
            for host in rows["Hostname"].dropna().unique()[:MAX_NAMES]:
                if host:
                    domain = registrable_domain(host) or host
                    host_id = node("Hostname", host, 2)
                    link(ip_id, host_id, "serves")
                    if f"Domain|{domain}" in nodes:
                        link(f"Domain|{domain}", host_id, "subdomain")
    if related is not None and not related.empty:
        via = {"Same public key": key_id, "Same JA4X": ja4x_id}
        for row in related.drop_duplicates("Hash").head(MAX_RELATED).to_dict("records"):
            parent = via.get(row["Relation"]) or centre
            other = node("Related certificate", cp.text(row.get("Common Name")) or str(row["Hash"])[:16], 2,
                         f"{row['Relation']} · {cp.text(row.get('Issuer'))}")
            link(parent, other, row["Relation"].lower())
    frame = pd.DataFrame(list(nodes.values()), columns=["id", "Kind", "Value", "Step", "Note"])
    return Picture(frame, pd.DataFrame(links, columns=["A", "B", "Relation"]))


def _layout(pic):
    """The centre in the middle, the inner ring grouped by kind, the outer ring next to the value that leads to it."""
    nodes = pic.nodes
    pos = {nid: (0.0, 0.0) for nid in nodes.loc[nodes["Step"] == 0, "id"]}
    order = {kind: i for i, kind in enumerate(KIND_STYLE)}
    first = nodes[nodes["Step"] == 1].assign(_o=lambda f: f["Kind"].map(order)).sort_values("_o", kind="stable")
    angles = {}
    for i, nid in enumerate(first["id"]):
        angles[nid] = 2 * math.pi * i / max(1, len(first)) + math.pi / 2
        pos[nid] = (math.cos(angles[nid]), math.sin(angles[nid]))
    parent = {}
    for a, b in zip(pic.links["A"], pic.links["B"]):
        if a in angles and b not in angles and b not in pos:
            parent.setdefault(b, a)
    groups = {}
    for nid in nodes.loc[nodes["Step"] == 2, "id"]:
        groups.setdefault(parent.get(nid), []).append(nid)
    spread = 2 * math.pi / max(1, len(first)) * 0.8
    for i, (via, members) in enumerate(groups.items()):
        base = angles.get(via, 2 * math.pi * i / max(1, len(groups)))
        for j, nid in enumerate(members):
            offset = (j - (len(members) - 1) / 2) * min(spread / max(1, len(members)), 0.14)
            radius = 1.75 + 0.2 * (j % 2)
            pos[nid] = (radius * math.cos(base + offset), radius * math.sin(base + offset))
    return pos


def figure(pic, severity=None, height=560):
    """The Picture as a plotly figure; `severity`: the certificate's worst flag (the centre's ring colour)."""
    pos = _layout(pic)
    fig = go.Figure()
    xs, ys = [], []
    for a, b in zip(pic.links["A"], pic.links["B"]):
        if a in pos and b in pos:
            xs += [pos[a][0], pos[b][0], None]
            ys += [pos[a][1], pos[b][1], None]
    fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines", hoverinfo="skip", showlegend=False,
                             line=dict(width=0.8, color="rgba(127,127,127,0.4)")))
    labelled = (pic.nodes["Step"] == 1).sum() <= 24
    for kind, (colour, symbol) in KIND_STYLE.items():
        subset = pic.nodes[(pic.nodes["Kind"] == kind) & pic.nodes["id"].isin(pos)]
        if subset.empty:
            continue
        size = [30 if s == 0 else 14 if s == 1 else 10 for s in subset["Step"]]
        text = [v if s == 0 or (labelled and s == 1) else "" for v, s in zip(subset["Value"], subset["Step"])]
        ring = [SEVERITY_COLOURS.get(severity, "white") if s == 0 else "white" for s in subset["Step"]]
        fig.add_trace(go.Scatter(
            x=[pos[i][0] for i in subset["id"]], y=[pos[i][1] for i in subset["id"]], mode="markers+text", name=kind,
            text=[t[:26] + "…" if len(t) > 27 else t for t in text], textposition="top center", textfont=dict(size=10),
            hovertext=[f"<b>{kind}</b><br>{v}" + (f"<br>{n}" if n else "") for v, n in zip(subset["Value"], subset["Note"])],
            hoverinfo="text",
            marker=dict(color=colour, symbol=symbol, size=size,
                        line=dict(width=[4 if s == 0 and severity else 1 for s in subset["Step"]], color=ring))))
    fig.update_layout(height=height, dragmode="pan", margin=dict(t=10, l=10, r=10, b=10),
                      legend=dict(orientation="h", yanchor="top", y=-0.02, x=0.5, xanchor="center"),
                      xaxis=dict(visible=False, range=[-2.3, 2.3]),
                      yaxis=dict(visible=False, range=[-2.2, 2.3], scaleanchor="x"))
    return fig


def counts(pic):
    """{kind: how many} of the nodes around the centre, for the caption."""
    around = pic.nodes[pic.nodes["Step"] > 0]
    return around["Kind"].value_counts().to_dict()
