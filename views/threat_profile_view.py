"""
Threat profile page (Overview): type any value the run holds (a domain, IP, prefix, ASN, certificate hash, JA4X, name
server, tracker code, registrar...) and see it on one screen: a verdict strip, what is linked to it within two steps
as a graph (click a node to put it in the centre), the alerts on those domains or naming it, grouped by theme, when
each link was seen, and the next pages to open. Every data page has the same search box in its status line. No
lookup: the loaded run only (Look it up opens the page that can search for it).
"""
import math

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core import threat_profile as tp
from core.next_steps import SEVERITY_RANK
from views import navigation, ui

PAGE = "threat_profile"
QUERY_KEY = "picture_query"          # the page's query box
PENDING_KEY = "picture_pending"      # a value to put in the box on the next run (a clicked node, an example)
RECENT_KEY = "picture_recent"        # the last queries of this session
BOX_KEY = "picture_box"              # the search box in the status line of the other data pages
BOX_JUMP_KEY = "picture_box_jump"
RECENT_MAX = 6
PICK_KEY = "picture_pick"            # Switch to: any value of the run, applied at once
RUN_KEY = "picture_run"              # the run the query and the recent list belong to
QUERY_HELP = ("Any value of the loaded run: a domain or hostname, an IP, a prefix (1.2.3.0/24), a network (AS13335), "
              "a certificate SHA-1 / SHA-256, a JA4X, a public key hash, a name server or mail server, a tracker "
              "code, a registrar or a registration email domain. Case does not matter. Part of a value lists the "
              "values that contain it. No lookup is made.")

KIND_STYLE = {   # colour and marker of each kind of value in the graph
    "Domain": ("#4C68FD", "circle"), "Hostname": ("#7C8CF8", "circle"), "IP": ("#16A34A", "square"),
    "Prefix": ("#0D9488", "square-open"), "Network": ("#0E7490", "hexagon"), "Certificate": ("#F59E0B", "triangle-up"),
    "JA4X": ("#D946EF", "star"), "Public key": ("#EF4444", "star-diamond"), "Issuer": ("#A3A3A3", "pentagon"),
    "Name server": ("#06B6D4", "diamond"), "Mail server": ("#38BDF8", "diamond-open"), "Tracker": ("#A855F7", "hexagram"),
    "Registrar": ("#A3A3A3", "pentagon-open"), "Email domain": ("#FB7185", "cross"),
}
SEVERITY_COLOURS = {"Critical": "#DC2626", "High": "#EF4444", "Medium-High": "#F97316", "Medium": "#F59E0B",
                    "Low": "#3B82F6"}


def open_threat_profile(value):
    """Opens the Threat profile on `value`."""
    navigation.go(PAGE, **{PENDING_KEY: str(value)})


def open_button(value, label="Threat profile", key=None, container=None, **kwargs):
    """A button that opens the Threat profile on `value` (any value of the run: a domain, IP, certificate, JA4X...)."""
    kwargs.setdefault("icon", ":material/travel_explore:")
    kwargs.setdefault("type", "tertiary")
    kwargs.setdefault("help", "Everything the loaded run links to it on one screen (no lookup)")
    navigation.jump_button(PAGE, label, state={PENDING_KEY: str(value)}, container=container,
                           button_key=key or f"threat_profile_open::{value}", **kwargs)


def _box_changed():
    st.session_state[BOX_JUMP_KEY] = str(st.session_state.get(BOX_KEY) or "").strip()
    st.session_state[BOX_KEY] = ""


def search_box(container=None):
    """The status line's search box: Enter opens the Threat profile on what was typed."""
    (container or st).text_input("Threat profile", key=BOX_KEY, on_change=_box_changed, width=300,
                                 label_visibility="collapsed", icon=":material/travel_explore:",
                                 placeholder="Profile of… IP, domain, cert, JA4X, ASN",
                                 help="Opens the Threat profile: everything the loaded run links to this value, on "
                                      "one screen. " + QUERY_HELP)
    jump = st.session_state.pop(BOX_JUMP_KEY, None)
    if jump:
        open_threat_profile(jump)


def _remember(query):
    recent = [q for q in st.session_state.get(RECENT_KEY, []) if q != query]
    st.session_state[RECENT_KEY] = [query, *recent][:RECENT_MAX]


def _recentre(value):
    st.session_state[PENDING_KEY] = value


def _picked(key):
    """A pill row's or the picker's callback: its pick goes in the query box on this run, and the pick is cleared
    (set to None rather than dropped, so the browser shows nothing picked and never sends the old pick again)."""
    value = st.session_state.get(key)
    st.session_state[key] = None
    if value:
        _recentre(value)


def _clear_query():
    st.session_state[QUERY_KEY] = ""
    st.session_state.pop(PENDING_KEY, None)


def _same_run():
    """Starts afresh (no profile, no recent values) when another run or dataset is loaded."""
    marker = st.session_state.get("run_created") or "run"
    if st.session_state.get(RUN_KEY) != marker:
        st.session_state[RUN_KEY] = marker
        if PENDING_KEY not in st.session_state:   # opened on a value from another page: keep that one
            st.session_state[QUERY_KEY] = ""
        st.session_state[RECENT_KEY] = []


def _node_clicked(key, centres):
    """The graph's callback: a clicked node (not the centre) goes in the query box."""
    points = st.session_state.get(key, {}).get("selection", {}).get("points", [])
    value = next((p.get("customdata") for p in points if p.get("customdata")), None)
    value = value[0] if isinstance(value, list) else value
    if value and value not in centres:
        _recentre(value)


def render_threat_profile(ctx):
    ds, alerts = ctx.ds, getattr(ctx.view, "active", None)
    st.header("Threat profile", help="One value of the run on one screen: what is linked to it, the alerts behind "
                                     "it and when it was seen. " + QUERY_HELP)
    _same_run()
    if PENDING_KEY in st.session_state:
        st.session_state[QUERY_KEY] = st.session_state.pop(PENDING_KEY)
    links, notes = tp.run_links(ds)
    table = _value_table(ds, links, notes)
    c_query, c_pick = st.columns([3, 2], vertical_alignment="bottom")
    with c_query, st.container(horizontal=True, vertical_alignment="bottom", gap="small"):
        query = st.text_input("Profile of", key=QUERY_KEY, placeholder="e.g. 45.150.167.82, AS201106, a JA4X, *.domain",
                              icon=":material/travel_explore:", help=QUERY_HELP + " Enter applies what you typed.").strip()
        st.button("Clear", key="picture_clear", on_click=_clear_query, icon=":material/close:", disabled=not query,
                  help="Empties the box: the run's values to start from are listed")
    labels = {row["Value"]: f"{row['Value']} · {row['Kind']}" for row in table.to_dict("records")} \
        if not table.empty else {}
    if st.session_state.get(PICK_KEY) not in labels:
        st.session_state[PICK_KEY] = None
    c_pick.selectbox("Switch to", list(labels), index=None, key=PICK_KEY, format_func=labels.get,
                     placeholder=f"Pick any of the run's {len(labels):,} values…", on_change=_picked,
                     args=(PICK_KEY,), help="Type part of a value to find it; picking one opens its profile at once")
    recent = [q for q in st.session_state.get(RECENT_KEY, []) if q != query]
    if recent:
        st.pills("Recent", recent, key="picture_recent_pick", label_visibility="collapsed", on_change=_picked,
                 args=("picture_recent_pick",), help="Profiles opened before in this run")
    if not query:
        _render_examples(table)
        return
    match = tp.find(table, query)
    if not match.centres:
        _render_no_match(match)
        return
    _remember(query)
    pic = tp.picture(links, notes, match.centres, alerts, ds.selected_domains, SEVERITY_RANK)
    _render_verdict(ds, pic, match)
    graph, side = st.columns([3, 2], gap="medium")
    with graph:
        _render_graph(pic)
    with side:
        _render_themes(pic)
        _render_next(pic)
    _render_values(pic)


def _value_table(ds, links, notes):
    if "picture_values" not in ds.derived:
        ds.derived["picture_values"] = tp.values(links, notes)
    return ds.derived["picture_values"]


def _render_examples(table):
    st.caption("Type a value, or start from one of the run's own:")
    examples = []
    for kind in ("Domain", "IP", "Network", "Certificate", "JA4X", "Name server", "Tracker"):
        rows = table[table["Kind"] == kind].sort_values("Links", ascending=False)
        examples += list(rows["Value"].head(2 if kind in ("Domain", "IP") else 1))
    st.pills("Examples", examples, key="picture_examples", label_visibility="collapsed", on_change=_picked,
             args=("picture_examples",))
    counts = table["Kind"].value_counts()
    if not counts.empty:
        st.caption("The run holds " + ", ".join(f"{n:,} {tp.plural(k, n)}" for k, n in counts.items()) + ".")


def _render_no_match(match):
    if not match.similar.empty:
        st.info(f"`{match.query}` is not a value of the run. Values that contain it:", icon=":material/search:")
        labels = {row["Value"]: f"{row['Value']} · {row['Kind']}" for row in match.similar.to_dict("records")}
        st.pills("Values that contain it", list(labels), format_func=labels.get, key="picture_similar",
                 label_visibility="collapsed", on_change=_picked, args=("picture_similar",))
        return
    st.info(f"`{match.query}` is not in the loaded run ({match.kind.lower()}). Look it up on the page that can "
            "search for it (nothing is sent until you press its Search or Analyze):", icon=":material/search_off:")
    _lookup_buttons(match.query, match.kind)


def _lookup_buttons(value, kind):
    with st.container(horizontal=True):
        if kind in ("JA4X", "Hash"):
            from core.certsql import HEADER
            from views.query_editor import set_query
            field = "ja4x" if kind == "JA4X" else "sha256" if len(value) == 64 else "sha1"
            if st.button("Search in CertsQL", key="picture_certsql", icon=":material/badge:", type="tertiary",
                         help=f"Opens CertsQL with `{field} equals …` (one Certificates API query when you Search)"):
                set_query("certsql_query", f'{HEADER}\n{field} equals "{value.lower()}"')
                navigation.go("certsql")
        if kind in ("Domain", "IP", "Prefix", "Text"):
            from views.dnsdb_view import open_search
            if st.button("Search in DNSDB", key="picture_dnsdb", icon=":material/saved_search:", type="tertiary",
                         help="Opens the DNSDB page with the value typed in (one DNSDB query when you Search)"):
                open_search(value)
        if kind in ("Domain", "IP"):
            from views.home_view import START_TARGETS_KEY
            navigation.jump_button("home", "Analyze it (new run)", {START_TARGETS_KEY: value},
                                   button_key="picture_analyze", icon=":material/play_arrow:", type="tertiary",
                                   help="Opens Start with the value as the target (a run when you press Analyze)")


def _worst(alerts):
    if alerts.empty or "Severity" not in alerts:
        return None
    return min(alerts["Severity"], key=lambda s: SEVERITY_RANK.get(s, 9))


def _risk(ds, domains):
    risk = getattr(ds, "risk", None)
    if risk is None or risk.empty or not domains:
        return None
    overall = risk[(risk["Component"] == "Overall Risk") & risk["Domain"].isin(domains)]
    scores = pd.to_numeric(overall["Score"], errors="coerce").dropna()
    return int(scores.max()) if not scores.empty else None


def _render_verdict(ds, pic, match):
    centre = pic.nodes[pic.nodes["Step"] == 0]
    kinds = sorted(set(centre["Kind"]))
    title = match.query if len(centre) != 1 else centre["Value"].iloc[0]
    note = "; ".join(n for n in centre["Note"] if n) or ""
    alerts = pic.alerts
    worst = _worst(alerts)
    status = []
    if worst:
        counts = alerts["Severity"].value_counts()
        status += [(f"{n} {s}", ui.severity_tone(s)) for s, n in
                   sorted(counts.items(), key=lambda item: SEVERITY_RANK.get(item[0], 9))]
    else:
        status.append(("No alert", "good"))
    named = int(alerts["Names it"].sum()) if "Names it" in alerts else 0
    if named:
        status.append((f"{named} alert(s) name it", "bad"))
    lead = f"{len(centre)} values of the run match ({', '.join(kinds)})" if len(centre) > 1 else ", ".join(kinds)
    finding = alerts["Threat Type"].iloc[0] if worst and "Threat Type" in alerts else ""
    ui.show(ui.hero(title, " · ".join(p for p in (lead, note) if p), status,
                    f"{finding} ({alerts['Domain'].iloc[0]})" if finding else "", note_label="Worst finding"))
    nodes = pic.nodes[pic.nodes["Step"] > 0]
    count = nodes["Kind"].value_counts()
    first = pic.timeline["Start"].min() if not pic.timeline.empty else None
    last = pic.timeline["End"].max() if not pic.timeline.empty else None
    risk = _risk(ds, pic.domains)
    ui.show(ui.stats([
        ui.stat("Risk", risk if risk is not None else "–", help="Highest Iris Investigate risk score of the analyzed "
                                                                "domains in the profile", tone=ui.score_tone(risk)),
        ui.stat("Analyzed domains", len(pic.domains), help="Targets of the run within two steps: their alerts count"),
        ui.stat("Domains & names", int(count.get("Domain", 0) + count.get("Hostname", 0))),
        ui.stat("IPs", int(count.get("IP", 0))),
        ui.stat("Certificates", int(count.get("Certificate", 0))),
        ui.stat("First seen", f"{first:%Y-%m-%d}" if first is not None and pd.notna(first) else "–"),
        ui.stat("Last seen", f"{last:%Y-%m-%d}" if last is not None and pd.notna(last) else "–")]))
    lines = tp.summary_lines(pic)
    if lines:
        ui.show(ui.bullets(lines))


def _radial(pic):
    """Centre in the middle, the first step on a ring grouped by kind, the second step on an outer ring next to
    the value that leads to it."""
    nodes = pic.nodes.reset_index(drop=True)
    pos = {}
    centres = list(nodes.loc[nodes["Step"] == 0, "id"])
    for i, nid in enumerate(centres):
        angle = 2 * math.pi * i / max(1, len(centres))
        pos[nid] = (0.0, 0.0) if len(centres) == 1 else (0.25 * math.cos(angle), 0.25 * math.sin(angle))
    order = {k: i for i, k in enumerate(tp.KINDS)}
    first = nodes[nodes["Step"] == 1].assign(_o=lambda f: f["Kind"].map(order).fillna(99)) \
        .sort_values(["_o", "Links"], ascending=[True, False])
    angles = {}
    for i, nid in enumerate(first["id"]):
        angles[nid] = 2 * math.pi * i / max(1, len(first))
        pos[nid] = (math.cos(angles[nid]), math.sin(angles[nid]))
    parent = {}
    for a, b in zip(pic.links["A"], pic.links["B"]):
        for x, y in ((a, b), (b, a)):
            if x in angles and y not in pos:
                parent.setdefault(y, x)
    second = nodes[nodes["Step"] == 2]
    groups = {}
    for nid in second["id"]:
        groups.setdefault(parent.get(nid), []).append(nid)
    spread = 2 * math.pi / max(1, len(first)) * 0.8
    for i, (via, members) in enumerate(groups.items()):
        base = angles.get(via, 2 * math.pi * i / max(1, len(groups)))
        for j, nid in enumerate(members):
            offset = (j - (len(members) - 1) / 2) * min(spread / max(1, len(members)), 0.12)
            radius = 1.8 + 0.18 * (j % 3)
            pos[nid] = (radius * math.cos(base + offset), radius * math.sin(base + offset))
    return pos


def _domain_severity(pic):
    """{node id: worst alert severity} for the analyzed domains in the profile."""
    worst = {}
    for domain, severity in zip(pic.alerts.get("Domain", []), pic.alerts.get("Severity", [])):
        if SEVERITY_RANK.get(severity, 9) < SEVERITY_RANK.get(worst.get(domain), 9):
            worst[domain] = severity
    return worst


def graph_figure(pic):
    pos = _radial(pic)
    worst = _domain_severity(pic)
    fig = go.Figure()
    xs, ys = [], []
    for a, b in zip(pic.links["A"], pic.links["B"]):
        if a in pos and b in pos:
            xs += [pos[a][0], pos[b][0], None]
            ys += [pos[a][1], pos[b][1], None]
    fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines", hoverinfo="skip", showlegend=False,
                             line=dict(width=0.7, color="rgba(127,127,127,0.35)")))
    labelled = (pic.nodes["Step"] == 1).sum() <= 30   # the inner ring is named when it fits
    for kind in tp.KINDS:
        subset = pic.nodes[(pic.nodes["Kind"] == kind) & pic.nodes["id"].isin(pos)]
        if subset.empty:
            continue
        colour, symbol = KIND_STYLE.get(kind, ("#888", "circle"))
        ring = [SEVERITY_COLOURS.get(worst.get(v), "white") for v in subset["Value"]]
        size = [26 if s == 0 else 13 if s == 1 else 9 for s in subset["Step"]]
        text = [v if s == 0 or (labelled and s == 1) else "" for v, s in zip(subset["Value"], subset["Step"])]
        hover = [f"<b>{kind}</b><br>{v}" + (f"<br>{n}" if n else "") + (f"<br>Worst alert: {worst[v]}"
                                                                         if v in worst else "")
                 + f"<br>{lk} link(s) in the run<br><i>Click to put it in the centre</i>"
                 for v, n, lk in zip(subset["Value"], subset["Note"], subset["Links"])]
        fig.add_trace(go.Scatter(
            x=[pos[i][0] for i in subset["id"]], y=[pos[i][1] for i in subset["id"]], mode="markers+text",
            name=kind, text=[t[:28] + "…" if len(t) > 29 else t for t in text], textposition="top center",
            textfont=dict(size=10), customdata=list(subset["Value"]), hovertext=hover, hoverinfo="text",
            marker=dict(color=colour, symbol=symbol, size=size, line=dict(width=[3 if v in worst else 1
                                                                                 for v in subset["Value"]],
                                                                          color=ring))))
    fig.update_layout(height=560, dragmode="pan", margin=dict(t=10, l=10, r=10, b=10), clickmode="event+select",
                      legend=dict(orientation="h", yanchor="top", y=-0.02, x=0.5, xanchor="center"),
                      xaxis=dict(visible=False, range=[-2.3, 2.3]), yaxis=dict(visible=False, range=[-2.2, 2.3],
                                                                                scaleanchor="x"))
    return fig


def _render_graph(pic):
    ui.section("What is linked", len(pic.nodes) - (pic.nodes["Step"] == 0).sum(), "within two steps",
               help="The value in the centre, what the run links to it on the inner ring (grouped by kind) and what "
                    "those link to on the outer ring. Values shared by design (a CA, a registrar) or by more than "
                    f"{tp.HUB_DEGREE} others are not followed further. Analyzed domains have a ring in the colour of "
                    "their worst alert. Click a node to put it in the centre.")
    if len(pic.nodes) <= 1:
        st.caption("Nothing in the run is linked to it.")
        return
    key = f"picture_graph::{'|'.join(pic.centres)[:200]}"
    st.plotly_chart(graph_figure(pic), width="stretch", selection_mode="points", key=key,
                    on_select=lambda: _node_clicked(key, [tp.split_id(c)[1] for c in pic.centres]),
                    config={"displaylogo": False})


def _render_themes(pic):
    alerts = pic.alerts
    ui.section("Threat themes", alerts["Category"].nunique() if "Category" in alerts else 0,
               help="The alerts of the profile grouped by category: how many, the worst severity and the findings.")
    if alerts.empty or "Category" not in alerts:
        st.caption("No alert on the analyzed domains in the profile, and none names it.")
        return
    cards = []
    for category, group in alerts.groupby(alerts["Category"].fillna("Other").replace("", "Other"), sort=False):
        worst = _worst(group)
        findings = list(dict.fromkeys(group["Threat Type"]))
        cards.append((SEVERITY_RANK.get(worst, 9), -len(group), ui.card(
            category, f"{len(group)} alert(s)", tone=ui.severity_tone(worst), status=[(worst, ui.severity_tone(worst))],
            lead=", ".join(findings[:4]) + (f" +{len(findings) - 4}" if len(findings) > 4 else ""))))
    ui.show(*[c for *_, c in sorted(cards, key=lambda item: item[:2])[:6]])


def _render_next(pic):
    ui.section("Next moves", help="The pages that show the centre in detail (no lookup), and searches outside the "
                                  "run (a query only when you press Search there).")
    centre = pic.nodes[pic.nodes["Step"] == 0].head(1)
    if centre.empty:
        return
    kind, value = centre["Kind"].iloc[0], centre["Value"].iloc[0]
    with st.container(horizontal=True, wrap=True):
        if kind == "IP":
            from views.ip_profile_view import open_button
            open_button(value, label="IP profile", key="picture_ip")
        if kind in ("Domain", "Hostname") and value in pic.domains:
            navigation.jump_button("profile", "Domain profile", {"profile_domain": value}, button_key="picture_dom",
                                   type="tertiary", icon=":material/domain:")
        if kind == "Certificate":
            from views.cert_profile_view import open_button as open_cert
            open_cert(value, label="Certificate profile", key="picture_cert")
        if kind in ("Prefix", "Network"):
            navigation.jump_button("bgp", "BGP", button_key="picture_bgp", type="tertiary", icon=":material/hub:")
        if kind == "JA4X":
            navigation.jump_button("certs", "Certificates (JA4X)", button_key="picture_certs", type="tertiary",
                                   icon=":material/badge:")
        if pic.domains:
            navigation.jump_button("alerts", "Alerts", button_key="picture_alerts", type="tertiary",
                                   icon=":material/warning:")
        _lookup_buttons(value, {"Hostname": "Domain", "Certificate": "Hash", "Public key": "Hash"}.get(kind, kind))


VALUES_SHOWN = 24   # values drawn per kind (the rest are counted)


def short(value, kind):
    """A value as a pill label: hashes and JA4X shortened (the full value is in the query box once picked)."""
    value = str(value)
    if kind in ("Certificate", "Public key") and len(value) > 16:
        return value[:12] + "…"
    return value if len(value) <= 40 else value[:38] + "…"


def _pill_label(row):
    note = str(row["Note"] or "")
    note = note.removeprefix("VPNDB: ").removeprefix("CN=")
    return f"{short(row['Value'], row['Kind'])} · {note}" if note and note != "Target" else \
        short(row["Value"], row["Kind"]) + (" · target" if note == "Target" else "")


def _render_values(pic):
    """Every linked value, one card per kind: the values linked to the centre, then those one step further; a pick
    puts it in the centre."""
    nodes = pic.nodes[pic.nodes["Step"] > 0]
    ui.section("Linked values", len(nodes), "by kind", help="One card per kind of value. *Linked* values are linked "
                                                           "to the centre; *Further* ones to a linked value. Notes: a "
                                                           "certificate's CN, a network's name, an IP's VPNDB verdict. "
                                                           "Pick a value to put it in the centre.")
    if nodes.empty:
        st.caption("Nothing in the run is linked to it.")
        return
    kinds = [k for k in tp.KINDS if (nodes["Kind"] == k).any()]
    columns = st.columns(3, gap="small")
    for i, kind in enumerate(kinds):
        group = nodes[nodes["Kind"] == kind].sort_values(["Step", "Links"], ascending=[True, False])
        with columns[i % 3].container(border=True):
            name = tp.plural(kind, len(group))
            st.markdown(f"**{name[0].upper() + name[1:]}** · {len(group):,}")
            for step, title in ((1, "Linked"), (2, "Further")):
                rows = group[group["Step"] == step]
                if rows.empty:
                    continue
                labels = {r["Value"]: _pill_label(r) for r in rows.head(VALUES_SHOWN).to_dict("records")}
                key = f"picture_values::{kind}::{step}"
                st.pills(title, list(labels), format_func=labels.get, key=key, on_change=_picked, args=(key,))
                if len(rows) > VALUES_SHOWN:
                    st.caption(f"+{len(rows) - VALUES_SHOWN:,} more")
