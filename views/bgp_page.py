"""
BGP page (BGPDB): who announces the run's hosting IPs, since when, whether the registries allow it, through which
networks, and what else is announced next to them. Tabs: Overview (findings and the IP table), Routing map (domain →
prefix → origin → upstream, and the AS paths of a prefix), Origin timeline (who announced each prefix when), Networks
(the origin and upstream ASes), More-specific prefixes (inside the run's prefixes), VPNDB match and Responses (as received, as curl).
"""
import copy

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core import bgp
from integrations import ripestat
from integrations.bgpdb import curl_command
from views import navigation, ui
from views.alert_tools import THREAT_TYPE_KEY
from views.common import chart, selected_rows, selection_key

PAGE_TAB_KEY = "bgp_tab"
TAGLINE = "Who announces the hosting IPs on the internet, since when, and whether the registries allow it."
TABS = ["Overview", "Routing map", "Origin timeline", "Networks", "More-specific prefixes", "VPNDB match",
        "Resolved addresses", "Registration", "Responses"]
RULES = [*bgp.FINDINGS, bgp.EXIT_ON_UNSTABLE, bgp.TOR_ORIGIN, bgp.MOVED]
SEVERITY_BADGES = {"Critical": "red", "High": "red", "Medium-High": "orange", "Medium": "violet", "Low": "blue"}
STATUS_BADGES = {bgp.VALID: "green", bgp.UNAUTHORIZED: "red", bgp.UNVERIFIED: "gray", bgp.LOCAL_LEAK: "orange"}
# worst first: a link or prefix node takes the colour of the worst origin behind it
STATUS_RANK = (bgp.UNAUTHORIZED, bgp.LOCAL_LEAK, bgp.UNVERIFIED, bgp.VALID)


def _worse(a, b):
    return min(a, b, key=lambda s: STATUS_RANK.index(s) if s in STATUS_RANK else len(STATUS_RANK))
HOW_TO_READ = {
    "Overview": (
        "Every public hosting IP of the run (no CDN addresses) was looked up in BGPDB, the routing table history of "
        "about the last 30 days.",
        "**Prefix** = the block of addresses the IP is announced in; **origin** = the network (AS) that announces it.",
        "**Valid** = RPKI (or IRR) authorizes that origin; **Unauthorized** = a registry names another origin; "
        "**Not in RPKI / IRR** = nobody registered it (common, not a finding on its own).",
        "Findings: an origin conflict (two networks claim the block, one without authorization), an unauthorized "
        "origin, a newly announced prefix, a young network, a barely visible route. Each one is also an alert.",
        "Select an IP to see every origin, path and network BGPDB knows for it.",
    ),
    "Routing map": (
        "Left to right: your domain → the prefix of its IP → the network that announces it → the upstream networks "
        "that carry it (each network seen in front of the origin on the AS paths, the most route collectors first; "
        "up to 4). A flow takes the colour of its usual origin: **green** = "
        "authorized, **red** = without authorization, **grey** = not in RPKI / IRR.",
        "A **prefix box** takes the colour of the worst origin ever seen for it, so a thin red link to another network "
        "behind a green flow still shows. **Orange** = a private AS number (64496–65535, 4200000000+, …) seen by one "
        "or two route collectors: that collector's peer leaking its internal AS, not a hijack and not a finding.",
        "Below: the AS paths seen towards one prefix, cut to their last two hops (upstream → origin, BGPDB "
        "`hops=2`; prepending such as `AS17318(x4)` is dropped). The thicker the arrow, the more route collectors saw "
        "it; the origin is on the right.",
    ),
    "Origin timeline": (
        "One row per prefix and network that announced it, from the first to the last time BGPDB saw it (a "
        "single announcement is drawn 8 hours wide so it shows; hover for the exact times).",
        "**Green** = authorized origin, **red** = unauthorized, **orange** = a private AS at one collector. A short "
        "red bar on top of a long green one is what a "
        "hijack or route leak looks like.",
        "Bars starting on the first day of the data only mean *at least that old*.",
    ),
    "Networks": (
        "The origin networks of the run's prefixes and the upstreams that carry them.",
        "**Registered** = when the RIR registered the AS: young networks (under a year) host a large share of "
        "malicious infrastructure. **Collectors** = how widely the network is seen; **Upstreams / Downstreams** = "
        "neighbour networks it buys transit from / sells it to.",
        "A network with one upstream and no downstreams is a stub: normal for small companies, and for bulletproof "
        "hosters behind a single provider.",
    ),
    "More-specific prefixes": (
        "Every prefix announced **inside** each of the run's announced prefixes (BGPDB `prefix` on the prefix the "
        "`ip` lookup returned, e.g. the /22) and inside each CIDR target, and by whom. *Covering Range* is the "
        "prefix or range asked. Nothing listed means nothing smaller is announced inside it.",
        "**Same origin** = carved out by a network that also hosts your domains (traffic engineering, or the "
        "operator's other space: a lead for VPNDB and passive DNS). **Another origin** = a customer's sub-allocation, "
        "or, when **unauthorized**, a more-specific hijack: the more specific route wins, so it draws the traffic.",
    ),
    "VPNDB match": (
        "The run's VPN / proxy / Tor exits (VPNDB) with their routing (BGPDB).",
        "An exit on a newly announced or unauthorized prefix is unusual for a mainstream VPN: it raises *Anonymizer "
        "Exit on Unstable Routing*.",
        "Below, the origin networks that carry exits: a young or single-homed network full of exits is often the "
        "provider's own.",
    ),
    "Resolved addresses": (
        "The addresses the DNS resolution reached beyond the hosting IPs (CNAME, MX and NS targets, SPF hosts), with "
        "their routing from BGPDB: looked up on the DNS resolution page (after *Resolve*, or *Look up the routing*).",
        "**Reached by** = the records of the analyzed domains that resolve to the address. **Collectors** = how many "
        "route collectors see the route (the Super Resolver's reachability); under 5 is flagged.",
        "An unauthorized origin or several origins on a mail server or name server the domain depends on is worth a "
        "look: whoever announces the prefix receives that traffic.",
    ),
    "Registration": (
        "Each hosting IP's network object in its RIR's database (RIPEstat `whois`): the range it belongs to, its net "
        "name, the organisation holding it, the type (e.g. *ASSIGNED PA*, *Direct Allocation*, *Reassigned*), the "
        "country and when it was registered.",
        "**Abuse contact**: where to report abuse of the address (RIPEstat `abuse-contact-finder`), for a takedown "
        "or a report.",
        "A range registered days ago, or reassigned to a customer of a hosting company, says more about who uses "
        "the address than the origin network alone. Turn it on or off under Settings → Collection options → BGP "
        "routing.",
    ),
    "Responses": (
        "Every BGPDB or RIPEstat lookup of the run as received, with the URL, those of the DNS resolution included "
        "(Detail starts with *DNS resolution*). Select one to get it as a curl command.",
    ),
}


def _empty(frame):
    return frame is None or frame.empty


VIEW_KEY = "bgp_view_source"   # the source the switch shows, kept across pages (BGP page, IP profile)
NOTES = {"RIPEstat": " (RIPE RIS: First Seen goes back years; Updates = periods the announcement was seen, Collectors "
                     "= RIS full-feed peers seeing it)",
         "BGPDB": " (about the last 30 days)"}


def _keep_view(key):
    st.session_state[VIEW_KEY] = st.session_state[key]


def source_view(ds, key):
    """
    (the dataset to show, its BGP source): with routing from BGPDB and RIPEstat, a switch picks which one the tables
    show (the alerts always use ds.bgp_source); the choice is kept for the BGP page and the IP profile alike.
    """
    primary = getattr(ds, "bgp_source", "") or bgp.data_source(getattr(ds, "bgp_raw", None))
    other = getattr(ds, "alt_bgp_source", "")
    if not other or _empty(getattr(ds, "alt_bgp_origins", None)):
        return ds, primary
    names = [primary, other]
    if st.session_state.get(VIEW_KEY) not in names:
        st.session_state[VIEW_KEY] = primary
    st.session_state[key] = st.session_state[VIEW_KEY]
    choice = st.segmented_control("BGP routing from", names, key=key, required=True, on_change=_keep_view,
                                  args=(key,),
                                  help=f"This run has routing from both. The alerts and the Risk vector use {primary}"
                                       f"{' (BGPDB answered)' if primary == 'BGPDB' else ''}; the switch changes what "
                                       "the tables and charts here show.")
    if choice == primary:
        return ds, primary
    view = copy.copy(ds)
    for name in ("bgp_origins", "bgp_asns", "bgp_routes", "bgp_neighbours"):
        setattr(view, name, getattr(ds, f"alt_{name}"))
    if hasattr(ds, "derived"):
        view.derived = {}
    return view, other


def render_bgp_page(ds):
    st.header("BGP", help="BGP routing of the run's hosting IPs: announced prefixes and their origin networks, RPKI / "
                          "IRR validity, RIR allocations, AS paths, the networks involved and the prefixes around "
                          "them. From BGPDB (an internal DomainTools service, about the last 30 days) or RIPEstat "
                          "(RIPE NCC's public data from the RIPE RIS route collectors, years of history): Settings → "
                          "Collection options → BGP routing.")
    primary = getattr(ds, "bgp_source", "") or bgp.data_source(ds.bgp_raw)
    ds, source = source_view(ds, "bgp_page_source")
    if _empty(ds.bgp_origins):
        st.caption(TAGLINE)
        st.info("No BGP routing in this run. Keep *Look up BGP routing of the hosting IPs* on (Settings → Collection "
                "options) and analyze again. Routing comes from BGPDB when its host is set (Settings → API "
                "credentials, or the bgpdbq tool's ~/.bgpdbq.conf; reachable on the DomainTools network or VPN), "
                "otherwise from RIPEstat (public): Settings → Collection options → BGP routing.",
                icon=":material/info:")
        if not _empty(getattr(ds, "resolution_routing", None)):
            ui.section("Resolved addresses")
            _resolved(ds)
        if not _empty(getattr(ds, "bgp_registration", None)):
            ui.section("Registration")
            _registration(ds)
        if not _empty(ds.bgp_raw):
            _responses(ds)
        return
    found = bgp.findings(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes)
    ips = bgp.ip_table(ds.bgp_origins, ds.bgp_routes, found, ds.enrichment)
    ui.show(hero(ds, found, source, primary), brief_card(ds, found, source))
    tabs = st.tabs(TABS, key=PAGE_TAB_KEY, on_change="rerun")
    navigation.scroll_to_tab()
    renders = (_overview, _routing_map, _timeline, _networks, _neighbours, _vpndb, _resolved, _registration,
               _responses)
    for tab, name, render in zip(tabs, TABS, renders):
        if tab.open is not False:
            with tab:
                with st.expander("How to read this", icon=":material/help:"):
                    st.markdown("\n".join(f"- {point}" for point in HOW_TO_READ[name]))
                if name in ("Overview", "VPNDB match"):
                    render(ds, found, ips)
                else:
                    render(ds)


def _resolved(ds):
    """The routing of the addresses only the DNS resolution reached (core.resolver.resolved_routing)."""
    from core import resolver as res
    tree, _, routing = res.dataset_tree(ds)
    rows = res.resolved_routing(tree, routing, ds.bgp_origins)
    pending = res.unrouted_ips(tree, ds.bgp_origins, getattr(ds, "resolution_routing", None))
    if rows.empty:
        st.caption("No resolved address beyond the hosting IPs has BGPDB routing yet"
                   + (f" ({len(pending):,} to look up)" if pending else "") + ". Open DNS resolution and click "
                   "*Resolve the DNS tree* (or *Look up the routing*).")
        navigation.link("resolver", "Open DNS resolution", icon=":material/lan:")
        return
    unauthorized = int((rows["Status"] == bgp.UNAUTHORIZED).sum())
    ui.show(ui.stats([ui.stat("Addresses", f"{len(rows):,}"), ui.stat("Origin networks", f"{rows['Origin'].nunique():,}"),
                      ui.stat("Unauthorized", f"{unauthorized:,}", tone="bad" if unauthorized else None),
                      ui.stat(f"Seen by < {res.LOW_VISIBILITY} collectors",
                              f"{int((rows['Collectors'] < res.LOW_VISIBILITY).sum()):,}"),
                      ui.stat("Not looked up yet", f"{len(pending):,}")]))
    picked = st.dataframe(rows, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                          key="bgp_resolved_table", column_config={
                              "Reached By": st.column_config.TextColumn(width="large"),
                              "Warnings": st.column_config.TextColumn(width="large")})
    chosen = picked.selection.rows if picked and picked.selection else []
    if chosen:
        from views.ip_profile_view import open_button
        from views.threat_profile_view import open_button as open_threat
        with st.container(horizontal=True, vertical_alignment="center"):
            open_button(rows.iloc[chosen[0]]["IP"], label=f"Open {rows.iloc[chosen[0]]['IP']} in IP profile",
                        key="bgp_resolved_open")
            open_threat(rows.iloc[chosen[0]]["IP"], key="bgp_resolved_threat")
    st.download_button("Download (CSV)", lambda: rows.to_csv(index=False).encode(), "bgp_resolved_addresses.csv",
                       "text/csv", on_click="ignore", icon=":material/download:", key="bgp_resolved_csv")


def brief(ds, found=None, limit=3, more="on the BGP page"):
    """
    The run's routing in a few plain sentences (Summary, DNS & Hosting): who announces the hosting, and the worst
    findings. [] without BGPDB data.
    """
    origins = ds.bgp_origins
    if _empty(origins):
        return []
    found = bgp.findings(origins, ds.bgp_asns, ds.bgp_routes) if found is None else found
    usual = bgp.main_origins(origins)
    networks = usual.groupby(["Origin", "AS Name"])["IP"].nunique().sort_values(ascending=False)
    top = ", ".join(f"{asn} {name}".strip() + f" ({count} IP{'s' if count != 1 else ''})"
                    for (asn, name), count in networks.head(3).items())
    lines = [f"The hosting IPs are announced in {origins['Prefix'].nunique()} prefix(es) by "
             f"{usual['Origin'].nunique()} network(s): {top}" + (" and others" if len(networks) > 3 else "") + "."]
    valid = int((usual["Status"] == bgp.VALID).sum())
    lines.append(f"{valid} of {len(usual)} usual announcement(s) are authorized by RPKI or IRR"
                 + ("; the rest are not registered (common, not a finding on its own)." if valid < len(usual) else "."))
    if _empty(found):
        lines.append("No routing finding: no origin conflict, unauthorized origin, new prefix or young network.")
    else:
        order = {name: i for i, name in enumerate(bgp.FINDINGS)}
        ranked = found.assign(_o=found["Finding"].map(order)).sort_values("_o")
        lines += [f"**{row['Finding']}** ({row['Domains']}): {row['Detail']}." for _, row in ranked.head(limit).iterrows()]
        if len(found) > limit:
            lines.append(f"{len(found) - limit} more finding(s) {more}.")
    return lines


def brief_card(ds, found, source=""):
    """The routing in a few sentences (brief), its edge in the worst finding's tone: the top of the BGP page (the
    summary bar above it has the finding pills)."""
    return ui.card("In brief", source, tone=finding_pills(found)[0][1],
                   body=ui.bullets(brief(ds, found, more="in Findings on the Overview tab")))


def render_bgp_line(ds):
    """DNS & Hosting: one line on the BGP routing, with a link to the BGP page."""
    if _empty(ds.bgp_origins):
        return
    found = bgp.findings(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes)
    stats = bgp.summary(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes, found)
    c_text, c_link = st.columns([4, 1.3], vertical_alignment="center")
    pills = finding_pills(found)
    ui.show(ui.card("BGP routing", f"{stats['ips']:,} IP(s) in {stats['prefixes']:,} prefix(es), "
                                   f"{stats['origins']:,} origin network(s)", status=pills, tone=pills[0][1]),
            container=c_text)
    navigation.link("bgp", label="BGP page", container=c_link)


def alerts_button(key, container=None, label="BGP routing alerts with their evidence"):
    navigation.jump_button("alerts", label, {THREAT_TYPE_KEY: list(RULES)}, button_key=f"{key}::alerts",
                           container=container, type="tertiary", icon=":material/warning:")


def badges(found):
    """`:red-badge[1 BGP Origin Conflict]` … for the findings, worst first."""
    if _empty(found):
        return ":green-badge[no routing finding]"
    order = {name: i for i, name in enumerate(bgp.FINDINGS)}
    parts = []
    for finding, group in sorted(found.groupby("Finding"), key=lambda kv: order.get(kv[0], 99)):
        worst = min(group["Severity"], key=lambda s: list(SEVERITY_BADGES).index(s) if s in SEVERITY_BADGES else 9)
        parts.append(f":{SEVERITY_BADGES.get(worst, 'gray')}-badge[{len(group)} {finding}]")
    return " ".join(parts)


def finding_pills(found):
    """[(text, tone)] for the findings, worst first (the badges() of the shared look)."""
    if _empty(found):
        return [("No routing finding", "good")]
    order = {name: i for i, name in enumerate(bgp.FINDINGS)}
    out = []
    for finding, group in sorted(found.groupby("Finding"), key=lambda kv: order.get(kv[0], 99)):
        worst = min(group["Severity"], key=lambda s: list(SEVERITY_BADGES).index(s) if s in SEVERITY_BADGES else 9)
        out.append((f"{len(group)} {finding}", ui.tone_of(SEVERITY_BADGES.get(worst, "gray"))))
    return out


def hero(ds, found, source, primary):
    """The page's summary bar: what the run's routing is, the source shown, the findings as pills."""
    stats = bgp.summary(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes, found)
    title = (f"{stats['ips']:,} IP(s) in {stats['prefixes']:,} prefix(es), {stats['origins']:,} origin "
             f"network(s)")
    subtitle = f"Routing from {source}{NOTES.get(source, '')}" + (f". The alerts use {primary}." if source != primary
                                                                  else "")
    return ui.hero(title, subtitle, [(source, "info"), *finding_pills(found)], TAGLINE, note_label="What it answers",
                   eyebrow="BGP routing", mono=False)


# ---- Overview -------------------------------------------------------------------------------------------------------

def _overview(ds, found, ips):
    stats = bgp.summary(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes, found)
    ui.show(ui.stats([
        ui.stat("IPs routed", f"{stats['ips']:,}", help="Hosting IPs the routing source knows an announcement for"),
        ui.stat("Prefixes", f"{stats['prefixes']:,}"),
        ui.stat("Origin networks", f"{stats['origins']:,}"),
        ui.stat("Upstream networks", f"{stats['upstreams']:,}", help="From the most-seen AS path of each prefix"),
        ui.stat("Unauthorized", f"{stats['unauthorized']:,}", "announcements",
                help="Origins RPKI or IRR names as invalid for the prefix", tone="bad" if stats["unauthorized"] else None)]))
    if not _empty(found):
        ui.section("Findings", len(found))
        st.dataframe(found.drop(columns=["AS Name"]), hide_index=True, width="stretch",
                     column_config={"Detail": st.column_config.TextColumn(width="large"),
                                    "First Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
                                    "Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm")})
        alerts_button("bgp_overview")
    ui.section("Hosting IPs", len(ips), help="One row per IP: its most specific announced prefix and usual origin. "
                                         "Origins > 1: other networks announced it too (see Origin timeline).")
    event = st.dataframe(ips, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                         key=selection_key("bgp_ips", ips["IP"]),
                         column_config={"Announced Since": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                        "Findings": st.column_config.TextColumn(width="medium")})
    rows = selected_rows(event, ips)
    if rows:
        _ip_card(ds, ips.iloc[rows[0]]["IP"])
    else:
        st.caption("Select an IP to see every origin, AS path and network BGPDB knows for it.")
    iris_pivot(ds, "bgp_overview")


def iris_pivot(ds, key):
    """Opens IrisQL with the domains Iris sees on one of the run's origin networks or announced prefixes."""
    from core.irisql import DEFAULT_NARROWING, MAX_MATCHES, NARROWING, network_query
    from views.irisql_view import QUERY_KEY as IRISQL_KEY  # the IrisQL page imports view helpers
    from views.query_editor import set_query
    usual = bgp.main_origins(ds.bgp_origins)
    if usual.empty:
        return
    networks = usual.drop_duplicates("Origin")
    options = {row["Origin"]: f"{row['Origin']} {row['AS Name']} (network)".replace("  ", " ")
               for _, row in networks.iterrows()}
    options.update({p.rstrip("+"): f"{p.rstrip('+')} (prefix)" for p in usual["Prefix"].astype(str)})
    c_pick, c_narrow, c_go = st.columns([2.2, 2.2, 1.2], vertical_alignment="bottom")
    picked = c_pick.selectbox("Other domains in Iris on", list(options), format_func=options.get, key=f"{key}::iris",
                              help="Opens IrisQL with the domains Iris Investigate sees on this origin network (ASN) "
                                   "or on this prefix's addresses; edit the query, then Search (one Iris Investigate "
                                   "query per page of results)")
    narrowing = c_narrow.multiselect(
        "Narrow to", list(NARROWING), default=list(DEFAULT_NARROWING), key=f"{key}::iris_narrow",
        placeholder="No narrowing",
        help=f"Iris refuses any query matching more than {MAX_MATCHES:,} domains (it never returns just the first "
             "500): a CDN or cloud network (AS13335 Cloudflare, AS16509 AWS, ...) needs narrowing. A small prefix "
             "(/24) or network usually does not: clear it there.")
    if c_go.button("Open in IrisQL", key=f"{key}::iris_go", icon=":material/manage_search:", type="tertiary"):
        query = network_query(picked, narrowing)
        if query:
            set_query(IRISQL_KEY, query)
            navigation.go("irisql")


def _ip_card(ds, ip):
    from core import ip_profile as ipp
    from views.ip_profile_view import open_button, routing_card
    origins = ds.bgp_origins[ds.bgp_origins["IP"] == ip]
    with st.container(border=True):
        main = bgp.main_origins(origins).iloc[0]
        source = getattr(ds, "bgp_source", "") or bgp.data_source(getattr(ds, "bgp_raw", None))
        ui.show(routing_card(main, ipp.routing(ds, ip), source, title=ip))
        from views.threat_profile_view import open_button as open_threat
        with st.container(horizontal=True, vertical_alignment="center"):
            open_button(ip, label="Open in IP profile", key=f"bgp_ip_profile::{ip}")
            open_threat(ip, key=f"bgp_ip_threat::{ip}")
        ui.section("Every origin seen", len(origins))
        st.dataframe(origins.drop(columns=["IP", "Domains"]), hide_index=True, width="stretch",
                     column_config={"First Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
                                    "Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
                                    "RIR Date": st.column_config.DateColumn(format="YYYY-MM-DD")})
        routes = ds.bgp_routes[ds.bgp_routes["Prefix"].isin(set(origins["Prefix"]))] if not _empty(ds.bgp_routes) \
            else pd.DataFrame()
        if not routes.empty:
            ui.section("AS paths", len(routes), "towards " + ", ".join(sorted(set(routes["Prefix"]))))
            st.dataframe(routes.sort_values("Collectors", ascending=False).head(15), hide_index=True, width="stretch")
        nets = ds.bgp_asns[ds.bgp_asns["ASN"].isin(set(origins["Origin"]))] if not _empty(ds.bgp_asns) else pd.DataFrame()
        if not nets.empty:
            ui.section("Origin networks", len(nets))
            st.dataframe(nets.drop(columns=["Domains"]), hide_index=True, width="stretch",
                         column_config={"Registered": st.column_config.DateColumn(format="YYYY-MM-DD")})
        ui.section("The same lookups as curl", source="BGPDB")
        st.code("\n".join([curl_command("ip", bgp.lookup_block(ip)), curl_command("route", main["Prefix"], 50),
                           curl_command("asn", main["Origin"])]), language="bash")


# ---- Routing map ------------------------------------------------------------------------------------------------------

def sankey_figure(origins, routes):
    """
    Domain → prefix (its usual origin's colour) → every origin AS seen → its upstream ASes (up to UPSTREAMS_SHOWN); unauthorized origins in red,
    collector-local private-AS leaks in orange. A prefix node takes the colour of the worst origin seen for it, so a
    thin red or orange link behind a green flow still shows. A "/24+" prefix stands for more-specific announcements
    inside the /24.
    """
    usual = bgp.main_origins(origins)
    upstreams = bgp.prefix_upstreams(routes)
    labels, index, links = [], {}, {}

    def node(label):
        if label not in index:
            index[label] = len(labels)
            labels.append(label)
        return index[label]

    def link(a, b, status):
        key = (node(a), node(b))
        count, worst = links.get(key, (0, bgp.VALID))
        links[key] = (count + 1, _worse(worst, status) if count else status)

    for _, row in usual.iterrows():   # domain → prefix: one per IP, coloured by the usual origin
        for domain in str(row["Domains"]).split(","):
            if domain.strip():
                link(domain.strip(), row["Prefix"], row["Status"])
    for _, row in origins.drop_duplicates(["Prefix", "Origin"]).iterrows():   # prefix → every origin seen
        link(row["Prefix"], f"{row['Origin']} {row['AS Name']}".strip(), row["Status"])
    for _, row in usual.iterrows():   # origin → each upstream it is seen behind (most collectors first)
        for up in upstreams.get(row["Prefix"], [])[:bgp.UPSTREAMS_SHOWN]:
            link(f"{row['Origin']} {row['AS Name']}".strip(), f"via {up}", row["Status"])
    colors = {bgp.VALID: "rgba(67,160,71,0.45)", bgp.UNAUTHORIZED: "rgba(229,57,53,0.7)",
              bgp.UNVERIFIED: "rgba(158,158,158,0.45)", bgp.LOCAL_LEAK: "rgba(251,140,0,0.7)"}
    prefix_status = {}
    for _, row in origins.iterrows():
        prefix = row["Prefix"]
        prefix_status[prefix] = _worse(prefix_status.get(prefix, row["Status"]), row["Status"])
    node_colors = [bgp.STATUS_COLORS.get(prefix_status[label], "#9e9e9e") if label in prefix_status else "#78909c"
                   for label in labels]
    sources, targets, values, link_colors = [], [], [], []
    for (a, b), (count, status) in links.items():
        sources.append(a)
        targets.append(b)
        values.append(count)
        link_colors.append(colors.get(status, colors[bgp.UNVERIFIED]))
    fig = go.Figure(go.Sankey(node={"label": labels, "pad": 12, "thickness": 14, "color": node_colors},
                              link={"source": sources, "target": targets, "value": values, "color": link_colors}))
    fig.update_layout(margin={"l": 10, "r": 10, "t": 10, "b": 10})
    return fig, len(labels)


def path_graph(routes, origins, asns, limit=25):
    """DOT: the AS paths towards one prefix, edges as thick as their collectors, origins coloured by status."""
    names = dict(zip(asns["ASN"], asns["AS Name"])) if not _empty(asns) else {}
    status = dict(zip(origins["Origin"], origins["Status"])) if not _empty(origins) else {}
    edges = {}
    for _, row in routes.sort_values("Collectors", ascending=False).head(limit).iterrows():
        hops = [h.strip() for h in str(row["Path"]).split("→") if h.strip()]
        for a, b in zip(hops, hops[1:]):
            edges[(a, b)] = edges.get((a, b), 0) + max(1, int(row["Collectors"]))
    nodes = {n for edge in edges for n in edge}
    fill = {bgp.VALID: "#2e7d32", bgp.UNAUTHORIZED: "#c62828", bgp.UNVERIFIED: "#616161", bgp.LOCAL_LEAK: "#ef6c00"}
    lines = ['digraph { graph [rankdir=LR, bgcolor="transparent", nodesep=0.2, ranksep=0.5]; '
             'node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10, fontcolor="white", '
             'color="#555555", fillcolor="#2f2f2f"]; edge [color="#9e9e9e", arrowsize=0.5];']
    top = max(edges.values()) if edges else 1
    for name in sorted(nodes):
        label = f"{name}\\n{names.get(name, '')[:28]}".strip().replace('"', "'")
        color = fill.get(status.get(name), "#2f2f2f")
        lines.append(f'"{name}" [label="{label}", fillcolor="{color}"];')
    for (a, b), weight in edges.items():
        lines.append(f'"{a}" -> "{b}" [penwidth={0.6 + 3.4 * weight / top:.2f}, tooltip="{weight} collector(s)"];')
    return "\n".join(lines) + "}"


def _routing_map(ds):
    fig, count = sankey_figure(ds.bgp_origins, ds.bgp_routes)
    st.markdown("**Domain → prefix → origin network → upstream**")
    chart(fig, key="bgp_sankey", height=max(360, min(1400, 22 * count)))
    if _empty(ds.bgp_routes):
        st.caption("No AS paths in this run.")
        return
    def flagged(status):
        return set(ds.bgp_origins.loc[ds.bgp_origins["Status"] == status, "Prefix"].astype(str).str.rstrip("+"))

    contested, leaked = flagged(bgp.UNAUTHORIZED), flagged(bgp.LOCAL_LEAK)
    seen = ds.bgp_routes.groupby("Prefix")["Collectors"].sum()
    prefixes = sorted(seen.index, key=lambda p: (p not in contested, -seen[p]))
    prefix = st.selectbox("AS paths towards", prefixes, key="bgp_path_prefix",
                          format_func=lambda p: p + ("  ⚠ unauthorized origin seen" if p in contested
                                                     else "  · private-AS leak at one collector" if p in leaked else ""),
                          help="The prefixes of the run's IPs: those with an unauthorized origin first, then the most "
                               "widely seen. A private-AS leak is a route collector's peer leaking its internal AS "
                               "number: shown, but not a finding")
    routes = ds.bgp_routes[ds.bgp_routes["Prefix"] == prefix]
    st.graphviz_chart(path_graph(routes, ds.bgp_origins[ds.bgp_origins["Prefix"] == prefix], ds.bgp_asns),
                      width="content")
    st.caption(f"{len(routes)} path(s); the 25 most widely seen are drawn. Green: authorized origin, red: "
               "unauthorized, grey: not in RPKI / IRR, orange: a private AS seen at one route collector.")


# ---- Origin timeline --------------------------------------------------------------------------------------------------

MIN_BAR = pd.Timedelta(hours=8)   # a one-update announcement still shows as a bar


def timeline_figure(origins):
    """One row per (prefix, origin): when each network announced each prefix, coloured by authorization."""
    frame = origins.drop_duplicates(["Prefix", "Origin"]).copy()
    frame["Network"] = (frame["Origin"] + " " + frame["AS Name"].fillna("")).str.strip()
    frame["Row"] = frame["Prefix"] + "  " + frame["Origin"]
    frame["Seen Until"] = frame["Last Seen"]
    frame["Last Seen"] = frame[["Last Seen"]].join(frame["First Seen"] + MIN_BAR).max(axis=1)
    frame = frame.sort_values(["Prefix", "Updates"], ascending=[True, False])
    fig = px.timeline(frame, x_start="First Seen", x_end="Last Seen", y="Row", color="Status",
                      color_discrete_map=bgp.STATUS_COLORS, hover_name="Network",
                      hover_data={"Seen Until": True, "Collectors": True, "Updates": True, "RPKI": True, "IRR": True,
                                  "Row": False, "Last Seen": False},
                      category_orders={"Row": list(frame["Row"])})
    fig.update_yaxes(title=None)
    fig.update_layout(legend_title_text="", margin={"l": 10, "r": 10, "t": 10, "b": 10})
    return fig


def _timeline(ds):
    origins = ds.bgp_origins
    rows = len(origins.drop_duplicates(["Prefix", "Origin"]))
    chart(timeline_figure(origins), key="bgp_timeline", height=max(260, 28 * rows + 120))
    multi = origins.groupby("Prefix")["Origin"].nunique()
    contested = multi[multi > 1]
    if contested.empty:
        st.caption("Every prefix had one origin in BGPDB's window.")
    else:
        st.caption(f"{len(contested)} prefix(es) announced by more than one network: "
                   + ", ".join(f"{p} ({n})" for p, n in contested.items()))


# ---- Networks ---------------------------------------------------------------------------------------------------------

def _networks(ds):
    nets = ds.bgp_asns
    if _empty(nets):
        st.caption("No network lookups in this run.")
        return
    now = pd.Timestamp.now(tz="UTC").tz_localize(None)
    frame = nets.assign(**{"Age (days)": (now - pd.to_datetime(nets["Registered"])).dt.days})
    young = frame[frame["Age (days)"] <= bgp.NEW_ASN_DAYS]
    stubs = int(((frame["Upstreams"] == 1) & (frame["Downstreams"] == 0)).sum())
    ui.show(ui.stats([ui.stat("Networks", f"{len(frame):,}"),
                      ui.stat("Registered in the last year", f"{len(young):,}", tone="warn" if len(young) else None),
                      ui.stat("Single-upstream stubs", f"{stubs:,}",
                              help="One upstream and no downstream: a small network behind one provider")]))
    plot = frame.dropna(subset=["Registered"]).copy()
    if not plot.empty:
        plot["Label"] = (plot["ASN"] + " " + plot["AS Name"]).str.strip()
        plot["Size"] = plot["Updates"].clip(lower=1).map(lambda v: max(6, min(40, v ** 0.3)))
        fig = px.scatter(plot, x="Registered", y="Collectors", color="Role", size="Size", hover_name="Label",
                         hover_data={"Upstreams": True, "Downstreams": True, "RIR Country": True, "Size": False},
                         color_discrete_map={"origin": "#42a5f5", "upstream": "#ab47bc"})
        fig.add_vrect(x0=now - pd.Timedelta(days=bgp.NEW_ASN_DAYS), x1=now, fillcolor="#e53935", opacity=0.08,
                      line_width=0, annotation_text="registered in the last year", annotation_position="top left")
        fig.update_layout(margin={"l": 10, "r": 10, "t": 30, "b": 10})
        ui.section("Network age and visibility", help="Each dot is a network: when its RIR registered it (x) and "
                                                          "how many route collectors see it (y).")
        chart(fig, key="bgp_networks", height=380)
    ui.section("Networks", len(frame))
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Registered": st.column_config.DateColumn(format="YYYY-MM-DD"),
                                "First Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})


# ---- More-specific prefixes --------------------------------------------------------------------------------------------

def _neighbours(ds):
    near = ds.bgp_neighbours
    if _empty(near):
        st.caption("No more-specific prefixes in this run: nothing smaller is announced inside the run's prefixes, or "
                   "*BGP more-specific prefixes* is off.")
        return
    same = near[near["Same Origin"].astype(bool)]
    unauthorized = int((near["Status"] == bgp.UNAUTHORIZED).sum())
    ui.show(ui.stats([ui.stat("More-specific prefixes", f"{len(near):,}"),
                      ui.stat("By the run's own networks", f"{len(same):,}", help="Leads: the operator's other space",
                              tone="info" if len(same) else None),
                      ui.stat("Unauthorized", f"{unauthorized:,}", tone="bad" if unauthorized else None)]))
    group = near.apply(lambda r: "Same origin as the run" if r["Same Origin"] else
                       "Unauthorized" if r["Status"] == bgp.UNAUTHORIZED else "Another origin", axis=1)
    counts = near.assign(Group=group).groupby(["Covering Range", "Group"]).size().reset_index(name="Prefixes")
    fig = px.bar(counts, x="Prefixes", y="Covering Range", color="Group", orientation="h",
                 color_discrete_map={"Same origin as the run": "#42a5f5", "Another origin": "#757575",
                                     "Unauthorized": "#e53935"})
    fig.update_layout(margin={"l": 10, "r": 10, "t": 10, "b": 10}, legend_title_text="")
    chart(fig, key="bgp_neighbours", height=max(220, 40 * counts["Covering Range"].nunique() + 120))
    st.dataframe(near.sort_values(["Same Origin", "Covering Range", "Prefix"], ascending=[False, True, True]),
                 hide_index=True, width="stretch",
                 column_config={"First Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "RIR Date": st.column_config.DateColumn(format="YYYY-MM-DD")})
    if not same.empty:
        st.caption("Prefixes of the same origin are worth checking in VPNDB (CIDR targets) and passive DNS.")
        st.code("\n".join(sorted(set(same["Prefix"]))), language="text")


# ---- VPNDB match ------------------------------------------------------------------------------------------------------

def _vpndb(ds, found, ips):
    if _empty(ds.anonymizers):
        st.info("No VPNDB verdicts in this run: with a VPNDB key and *Check hosting IPs for VPN, residential proxy "
                "and Tor* on, the exits are matched with their routing here.", icon=":material/info:")
        return
    exits = bgp.vpndb_ip_match(ips, ds.anonymizers)
    ui.section("Anonymizer exits and their routing", len(exits), "VPNDB")
    if exits.empty:
        st.caption("None of the run's VPN / proxy / Tor exits has a BGP record in this run.")
    else:
        unstable = exits["Findings"].astype(str).map(lambda f: any(u in f for u in bgp.UNSTABLE))
        if unstable.any():
            st.warning(f"{int(unstable.sum())} exit(s) on newly announced or unauthorized prefixes "
                       f"(*{bgp.EXIT_ON_UNSTABLE}*).", icon=":material/warning:")
        st.dataframe(exits, hide_index=True, width="stretch",
                     column_config={"Announced Since": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})
    networks = bgp.vpndb_asn_match(ds.bgp_asns, ds.anonymizers, ds.hosting_asns)
    ui.section("Origin networks that carry exits", len(networks), "VPNDB")
    if networks.empty:
        st.caption("No origin network of the run carries a known exit.")
    else:
        st.dataframe(networks, hide_index=True, width="stretch",
                     column_config={"Registered": st.column_config.DateColumn(format="YYYY-MM-DD")})
    _vpndb_jump(networks, exits)


def _vpndb_jump(networks, exits):
    """Opens the VPNDB page filtered to the networks and exits above (its banner clears the filter)."""
    from views.vpndb_page import FOCUS_KEY  # the VPNDB page links back here
    asns = sorted(set(networks["ASN"])) if not networks.empty else []
    ips = sorted(set(exits["IP"])) if not exits.empty else []
    if not asns and not ips:
        navigation.link("vpndb", label="VPNDB page", icon=":material/vpn_lock:")
        return
    shown = ", ".join(asns[:4]) + (f" +{len(asns) - 4}" if len(asns) > 4 else "")
    label = " · ".join(part for part in (f"{len(asns)} network(s): {shown}" if asns else "",
                                         f"{len(ips)} exit IP(s)" if ips else "") if part)
    c_jump, c_all = st.columns([2, 1])
    navigation.jump_button("vpndb", "Open VPNDB filtered to these", {FOCUS_KEY: {"asns": asns, "ips": ips,
                                                                             "label": label}},
                           button_key="bgp_vpndb_focus", container=c_jump, icon=":material/filter_alt:",
                           type="tertiary", help=f"The VPNDB page with every tab narrowed to {label}; its banner "
                                                 "clears the filter")
    navigation.jump_button("vpndb", "VPNDB page (everything)", {FOCUS_KEY: None}, button_key="bgp_vpndb_all",
                           container=c_all, icon=":material/vpn_lock:", type="tertiary")


# ---- Responses --------------------------------------------------------------------------------------------------------

def _registration(ds):
    """Each hosting IP's registry network object and abuse contact (RIPEstat)."""
    frame = getattr(ds, "bgp_registration", None)
    if _empty(frame):
        st.caption("No registration in this run: turn on *Registration and abuse contact of each hosting IP* under "
                   "Settings → Collection options → BGP routing, then analyze again.")
        return
    recent = int((pd.to_datetime(frame["Registered"], errors="coerce")
                  >= pd.Timestamp.now() - pd.Timedelta(days=365)).sum())
    abuse = int((frame["Abuse Contact"] != "").sum())
    ui.show(ui.stats([ui.stat("IPs", f"{len(frame):,}"),
                      ui.stat("Organisations", f"{frame['Organisation'].replace('', None).nunique():,}"),
                      ui.stat("With an abuse contact", f"{abuse:,}", f"of {len(frame):,}",
                              share=abuse / len(frame) if len(frame) else None),
                      ui.stat("Registered in the last year", f"{recent:,}", tone="warn" if recent else None)]))
    picked = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                          key="bgp_registration_table",
                          column_config={"Registered": st.column_config.DateColumn("Registered", format="YYYY-MM-DD"),
                                         "Abuse Contact": st.column_config.TextColumn(width="medium")})
    chosen = picked.selection.rows if picked and picked.selection else []
    if chosen:
        from views.ip_profile_view import open_button
        from views.threat_profile_view import open_button as open_threat
        with st.container(horizontal=True, vertical_alignment="center"):
            open_button(frame.iloc[chosen[0]]["IP"], label=f"Open {frame.iloc[chosen[0]]['IP']} in IP profile",
                        key="bgp_registration_open")
            open_threat(frame.iloc[chosen[0]]["IP"], key="bgp_registration_threat")
    st.download_button("Download (CSV)", lambda: frame.to_csv(index=False).encode(), "ip_registration.csv",
                       "text/csv", on_click="ignore", icon=":material/download:", key="bgp_registration_csv")


def _responses(ds):
    raw = ds.bgp_raw
    if _empty(raw):
        st.caption("No BGPDB or RIPEstat lookups recorded.")
        return
    shown = raw.drop(columns=["Response"])
    event = st.dataframe(shown, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                         key=selection_key("bgp_raw", shown["URL"]))
    rows = selected_rows(event, shown)
    if rows:
        row = raw.iloc[rows[0]]
        limit = None
        if "limit=" in str(row["URL"]):
            limit = str(row["URL"]).split("limit=")[-1]
        if row["Command"] in ripestat.CALLS:
            st.code(f"curl -s '{row['URL']}' | jq .data", language="bash")
        else:
            st.code(curl_command(row["Command"], row["Argument"], limit), language="bash")
        st.code(str(row["Response"])[:20000], language="json")
