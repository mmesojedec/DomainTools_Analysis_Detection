"""
IP profile page (Overview): one IP address or CIDR range on one screen, like the Domain and Certificate profiles. The
IP and CIDR targets come first, then the domains' hosting IPs and the addresses the DNS resolution reached. Cards per
source (Iris hosting, BGP routing, VPNDB, names and domains on it, certificates, alerts), an action row, a range view
for CIDR targets, and on-demand lookups for the hosting IPs a run did not look up in full.
"""
import ipaddress

import pandas as pd
import streamlit as st

from config import PIVOT_STRONG_MAX, PIVOT_USEFUL_MAX, TARGET_IRIS_DOMAINS
from core import bgp
from core import ip_profile as ipp
from core.address_targets import names_on
from core.certsql import certificates_query
from core.helpers import is_cidr, is_ip_address
from core.irisql import similar_query
from integrations import bgpdb
from integrations.dnsdb import _lookup_urls
from integrations.http import StatusLog
from views import navigation, ui
from views.query_editor import set_query

SELECTED_KEY = "ip_profile_address"
FROM_KEY = "ip_profile_from"   # the analyzed domain the picker is narrowed to
EVENTS_DONE_KEY = "ip_profile_events_done"   # addresses whose certificate events were looked up here
DATE = st.column_config.DatetimeColumn(format="YYYY-MM-DD")


def open_button(address, label="IP profile", key=None, container=None, **kwargs):
    """A button that opens the IP profile on `address` (an IP or a CIDR range)."""
    kwargs.setdefault("icon", ":material/lan:")
    kwargs.setdefault("type", "tertiary")
    navigation.jump_button("ip_profile", label, state={SELECTED_KEY: str(address), FROM_KEY: "All domains"}, container=container,
                           button_key=key or f"ip_profile_open::{address}", **kwargs)


def open_address(address):
    navigation.go("ip_profile", **{SELECTED_KEY: str(address), FROM_KEY: "All domains"})   # the From filter can't hide it


def _label(table):
    rows = {r["Address"]: r for r in table.to_dict("records")}

    def label(address):
        row = rows.get(address)
        if row is None:
            return address
        origin = ipp.short_list(row.get("From"))
        if origin and row["Kind"] == "Past hosting" and pd.notna(row.get("Last Seen")):
            origin += f" ({row['Last Seen']:%Y})"
        extras = [row["Kind"]] + ([origin] if origin else []) + ([f"{row['Alerts']} alert(s)"] if row["Alerts"] else []) + \
            ([row["VPNDB"]] if row["VPNDB"] else []) + ([row["Routing"]] if row["Routing"] == "Unauthorized" else [])
        return f"{address} · {' · '.join(extras)}"
    return label


def render_ip_profile(ctx):
    ds, alerts = ctx.ds, ctx.view.active
    targets = list(ctx.collected.targets) if ctx.collected is not None else []
    st.header("IP profile", help="One IP address or CIDR range: its hosting, BGP routing, VPNDB verdict, the names "
                                 "and domains seen on it, the certificates naming it or served on it, and the alerts "
                                 "naming it. IP and CIDR targets first, then the domains' hosting IPs and the "
                                 "addresses the DNS resolution reached. Built from the loaded data; the lookups a "
                                 "hosting IP did not get can be made here, one click each.")
    table = ipp.candidates(ds, targets, alerts)
    options = list(table["Address"]) if not table.empty else []
    picked = st.session_state.get(SELECTED_KEY)
    if picked and picked not in options and (is_ip_address(picked) or is_cidr(picked)):
        options.insert(0, picked)   # opened from a page on an address the run has little on
    if not options:
        st.info("This run has no IP address to show: no IP or CIDR target, and no hosting IP was collected.")
        return
    if picked not in options:
        st.session_state[SELECTED_KEY] = options[0]
    origins = sorted({d for v in table["From"] for d in str(v).split(", ") if d}) if not table.empty else []
    c_from, c_pick, c_count = st.columns([1.2, 3, 1], vertical_alignment="bottom")
    origin = c_from.selectbox("From", ["All domains", *origins], key=FROM_KEY,
                              help="Only the addresses tied to this domain (its current IPs, past and present "
                                   "records, name and mail servers, certificates)")
    listed = table
    if origin != "All domains":
        tied = set(ipp.addresses_from(table, origin))
        options = [a for a in options if a in tied] or options
        listed = table[table["Address"].isin(tied)]
        if st.session_state.get(SELECTED_KEY) not in options:
            st.session_state[SELECTED_KEY] = options[0]
    address = c_pick.selectbox("IP address or range", options, key=SELECTED_KEY, format_func=_label(table),
                               help="Each address with how it ties to the analyzed domains (Kind) and which ones. "
                                    + " ".join(f"**{k}**: {v}." for k, v in ipp.KIND_HELP.items()))
    with c_count.popover(f"{'All ' if listed is table else ''}{len(listed):,} addresses", icon=":material/list:",
                         width="stretch"):
        st.dataframe(listed, hide_index=True, width="stretch", height=320,
                     column_config={"Kind": st.column_config.TextColumn(help="How it ties to the analyzed domains"),
                                    "From": st.column_config.TextColumn(help="The analyzed domains it comes from"),
                                    "Last Seen": DATE})
    naming = ipp.alerts_naming(alerts, address)
    links = ipp.connections(ds, address, targets)
    row = table[table["Address"] == address]
    _header(ds, address, naming, targets, kind=row.iloc[0]["Kind"] if not row.empty else None)
    render_connections(links)
    _actions(ds, address)
    if is_cidr(address):
        _range(ctx, address, naming)
    else:
        _single(ctx, address, naming, links)


# ---- header and actions -----------------------------------------------------------------------------------------------

def _header(ds, address, naming, targets, kind=None):
    kind = kind or ipp.kind_of(address, targets)
    if is_cidr(address):
        network = ipaddress.ip_network(address, strict=False)
        kind += f" · IPv{network.version}, {network.num_addresses:,} addresses"
    else:
        kind += f" · IPv{ipaddress.ip_address(address).version}"
    status = [(text, ui.tone_of(colour)) for text, colour in ipp.badges(ds, address, len(naming))]
    domains = ipp.domains_using(ds, address)
    served, named = ipp.certificates_served(ds, address), ipp.certificates_naming(ds, address)
    route = ipp.routing(ds, address)
    analyzed = int(domains["Analyzed"].sum()) if not domains.empty else 0
    tiles = [ui.stat("Domains seen on it", f"{len(domains):,}", help="From passive DNS, Domain History and Iris"),
             ui.stat("The run's domains", f"{analyzed:,}", f"of {len(domains):,}" if len(domains) else "",
                     help="Analyzed domains that used it", share=analyzed / len(domains) if len(domains) else None),
             ui.stat("Alerts naming it", f"{len(naming):,}", help="Active alerts whose evidence names it",
                     tone="bad" if len(naming) else None),
             ui.stat("Certificates", f"{len(set(served['SHA-256']) | set(named['SHA-256'])):,}",
                     help="Served on it (Certificate events) or naming it (SAN IP)"),
             ui.stat("Upstreams", f"{len(route['upstreams']):,}", help="Networks seen in front of its origin (BGP)")]
    ui.show(ui.hero(address, kind, status, ipp.why(ds, address, naming)),
            '<div style="height:10px"></div>', ui.stats(tiles))


def _curls(address):
    lines = []
    if bgpdb.load_bgpdb_host():
        block = address if is_cidr(address) else bgp.lookup_block(address)
        lines.append(f"# BGPDB: prefixes and origins\n{bgpdb.curl_command('ip', block)}")
    url = _lookup_urls(address)[0]
    lines.append("# DNSDB: names on it (reverse IP)\ncurl -s -H \"X-API-Key: $DNSDB_API_KEY\" "
                 f"-H 'Accept: application/x-ndjson' '{url}?limit=1000'")
    if not is_cidr(address):   # Certificate Events take one address
        from config import CERT_EVENTS_MAX_RECORDS
        from core import cert_commands
        from integrations.certificates import EVENTS_PAGE_SIZE, events_start_time
        body = {"start_time": events_start_time(), "ip": address, "limit": min(EVENTS_PAGE_SIZE, CERT_EVENTS_MAX_RECORDS)}
        forms = cert_commands.events("ip", body)
        lines.append("# Certificates seen on it (Certificate Events), DomainTools Python SDK\n"
                     + forms[cert_commands.SDK_CLI] + "\n# The same request as curl\n" + forms[cert_commands.CURL])
    return "\n\n".join(lines)


def _actions(ds, address):
    from views.certsql_view import QUERY_KEY as CERTSQL_KEY  # the query pages import the profiles' helpers
    from views.irisql_view import QUERY_KEY as IRISQL_KEY
    from views.recent_view import open_sightings
    from views.threat_profile_view import open_button as open_threat
    with st.container(horizontal=True, vertical_alignment="center"):
        open_threat(address, key="ipp_threat")
        if st.button("Where else seen", key="ipp_seen", icon=":material/visibility:", type="tertiary",
                     help="Runs → Indicator Sightings for this address (local files, no API query)"):
            open_sightings(address)
        if st.button("Domains on it in IrisQL", key="ipp_irisql", icon=":material/manage_search:", type="tertiary",
                     help="Opens IrisQL with the domains whose current IPs are this address (or in this range); "
                          "Search there runs it (one Iris Investigate query)"):
            set_query(IRISQL_KEY, similar_query(address))
            navigation.go("irisql")
        if st.button("Search in DNSDB", key="ipp_dnsdb", icon=":material/saved_search:", type="tertiary",
                     help="Opens the DNSDB page with this address (or range): names that resolved into it, with the "
                          "query, dnsdbq command and Scout link shown first; Search there runs it (one DNSDB query)"):
            from views.dnsdb_view import open_search
            open_search(address)
        if st.button("Certificates in CertsQL", key="ipp_certsql", icon=":material/badge:", type="tertiary",
                     help="Opens CertsQL with certificates naming this address (or an address in the range)"):
            set_query(CERTSQL_KEY, certificates_query(address))
            navigation.go("certsql")
        domains = [d for d in ipp.domains_using(ds, address)["Domain"] if not d.startswith("(")]
        on = getattr(ds, "target_domains", None)
        if on is not None and not on.empty:
            domains = list(dict.fromkeys(list(on.loc[on["Target"] == address].sort_values(
                "Risk Score", ascending=False, na_position="last")["Domain"]) + domains))
        domains = [d for d in domains if d not in set(ds.selected_domains)][:25]
        if domains:
            from views.hunt_actions import analyze_button
            analyze_button(domains, address, key=f"ipp_analyze::{address}", label=f"Analyze {len(domains)} domain(s)",
                           help="Analyzes the domains seen on it that are not in this run yet (the riskiest Iris "
                                f"domains first: {', '.join(domains[:3])}{', …' if len(domains) > 3 else ''}) as a "
                                "new run linked to this one.")
        with st.popover("Copy", icon=":material/content_copy:"):
            st.code(address, language="text")
            st.caption("The same lookups outside the app (keys from the environment):")
            st.code(_curls(address), language="bash")


NO_TIE = "No record of the run ties it to an analyzed domain: it came from a lookup on another page."


def connections_card(links, limit=4, summary=None, empty=NO_TIE):
    """Why the address (or certificate: `summary` is its sentence) is in the run: the strongest tie in a sentence,
    then up to `limit` ties as rows."""
    if links is None or links.empty:
        return ui.card("Why it's in this run", "how it ties to what was analyzed", empty=empty)
    rows = []
    for row in ipp.fold_connections(links).head(limit).to_dict("records"):
        first, last = ipp._date(row["First Seen"]), ipp._date(row["Last Seen"])
        dates = (last if first in ("", last) else f"{first} → {last}") if last else ""
        value = " · ".join(p for p in (row["Relation"], row["Via"] if row["Via"] != row["From"] else "",
                                       row["Source"], dates, WHEN_TEXT.get(row["When"], "")) if p)
        rows.append((row["From"], value))
    when = set(links["When"])
    tone = "info" if when & {"Now", "In window"} else "warn" if "Past" in when else None
    status = [(WHEN_TEXT[w], WHEN_TONE[w]) for w in ("Now", "In window", "Past") if w in when]
    return ui.card("Why it's in this run", "how it ties to what was analyzed", rows, tone=tone, status=status,
                   lead=ipp.connection_summary(links) if summary is None else summary)


WHEN_TEXT = {"Now": "current", "In window": "in the window", "Past": "past (before the window)"}
WHEN_TONE = {"Now": "good", "In window": "info", "Past": "warn"}


def render_connections(links, limit=4, summary=None, empty=NO_TIE):
    """The card, and every tie in an expander when the card folded or cut some."""
    ui.show(connections_card(links, limit, summary, empty))
    if links is not None and len(links) > min(limit, len(ipp.fold_connections(links))):   # rows folded or cut
        with st.expander(f"All {len(links):,} ties", icon=":material/link:"):
            st.dataframe(links, hide_index=True, width="stretch", height=min(320, 35 * (len(links) + 1) + 3),
                         column_config={"First Seen": DATE, "Last Seen": DATE})


# ---- one address ------------------------------------------------------------------------------------------------------

def _single(ctx, address, naming, links=None):
    ds = ctx.ds
    if (getattr(ds, "ip_intel", None) or {}).get(address):
        c_host, c_route = st.columns(2)
        with c_host:
            _hosting(ds, address)
        with c_route:
            _routing(ds, address)
    else:       # nothing in Iris: a one-line note, and routing beside registration (no tall half-empty row)
        st.markdown(hosting_note(ds, address, links), help=HOSTING_NOTE_HELP)
        if _registration_row(ds, address) is not None:
            c_route, c_reg = st.columns(2)
            with c_route:
                _routing(ds, address, registration=c_reg)
        else:
            _routing(ds, address)
    _vpndb(ds, address)
    _names_and_domains(ctx, address)
    _certificates(ctx, address)
    _alerts(naming)


def _hosting(ds, address):
    ui.show(hosting_card(ds, address))


HOSTING_NOTE_HELP = ("Hosting (ASN, ISP, country, how many domains share it) comes from Iris Investigate for the run's "
                     "domains' current IPs. This address is not one of them: an IP target, a past or a resolved "
                     "address. *Domains on it in Iris* below finds other domains on it (one Iris Investigate query, "
                     "the same as IrisQL ip matches).")


def hosting_note(ds, address, links=None):
    """One line instead of the Hosting card when Iris has nothing on the address for the run's domains: the run's
    own tie to it (when and how), the domain's current IPs, and where to find who uses it now."""
    on = getattr(ds, "target_domains", None)
    found = on[on["Target"] == address] if on is not None and not on.empty else pd.DataFrame()
    known = ""
    records = links[links["Relation"].str.endswith("record")] if links is not None and not links.empty else pd.DataFrame()
    if not records.empty:
        row = records.iloc[0]
        when = ipp._date(row["Last Seen"])
        current = ipp.current_ips(ds, row["From"])
        known = (f"{row['From']} last pointed here {when} (passive DNS)" if when else f"{row['From']} pointed here") \
            + (f"; its current IPs: {', '.join(current[:3])}" if current else "") + ". "
    more = (f"Iris has {len(found):,} other domain(s) on it now: *Domains on it in Iris* below." if not found.empty
            else "Who uses it now: *Domains on it in Iris* below (one Iris Investigate query).")
    return (f":material/dns: **Hosting** · :gray[Iris Investigate] — not a current IP of the run's domains. "
            f"{known}{more}")

def hosting_card(ds, address):
    """The Hosting card (Iris Investigate): ASN, ISP, country, how many domains share the address (pivot strength)."""
    intel = (getattr(ds, "ip_intel", None) or {}).get(address)
    on = getattr(ds, "target_domains", None)
    found = on[on["Target"] == address] if on is not None and not on.empty else pd.DataFrame()
    if not intel:
        if not found.empty:
            empty = (f"None of the run's domains has it as a current IP in Iris, but Iris has {len(found):,} "
                     "other domain(s) on it now: see Domains on it in Iris below.")
        else:
            empty = ("None of the run's domains has it as a current IP in Iris (it is an IP target, a past or a "
                     "resolved address). Other domains in Iris may use it: Find the domains on it in Iris below "
                     "(one Iris Investigate query, the same as IrisQL ip matches).")
        return ui.card("Hosting", "Iris Investigate", empty=empty)
    count = intel.get("count")
    strength, tone = (("", None) if not count else ("strong pivot", "good") if count <= PIVOT_STRONG_MAX
                      else ("useful pivot", "info") if count <= PIVOT_USEFUL_MAX else ("weak pivot", "warn"))
    rows = [("ASN", intel.get("asn")), ("ISP", intel.get("isp")), ("Country", intel.get("country")),
            ("Domains on it in Iris", f"{count:,}" if count else "",
             "Shared hosting (many domains on one IP) makes it a weak pivot"),
            ("The run's domains on it now", ui.chips(sorted(intel.get("domains") or ())) if intel.get("domains") else "")]
    return ui.card("Hosting", "Iris Investigate", rows, tone=tone, status=[(strength, tone)] if strength else ())


def _routing(ds, address, registration=None):
    """The BGP routing card, then the registration (in the `registration` container when given)."""
    from views.bgp_page import source_view
    if getattr(ds, "alt_bgp_source", ""):     # both sources: the switch over the card
        with st.container(horizontal=True, horizontal_alignment="right"):
            view, source = source_view(ds, "ipp_bgp_source")
    else:
        view, source = source_view(ds, "ipp_bgp_source")
    _routing_facts(view, address, source)
    if registration is None:
        _registration(ds, address)
    else:
        with registration:
            _registration(ds, address)


def _registration_row(ds, address):
    frame = getattr(ds, "bgp_registration", None)
    if frame is None or frame.empty or address not in set(frame["IP"].astype(str)):
        return None
    return frame[frame["IP"].astype(str) == address].iloc[0]


def _registration(ds, address):
    """The address's registry network object and abuse contact (RIPEstat), when the run looked them up."""
    row = _registration_row(ds, address)
    if row is None:
        return
    registered = pd.to_datetime(row.get("Registered"), errors="coerce")
    rows = [("Range", ui.mono(row.get("Range")) if row.get("Range") else ""), ("Net name", row.get("Net Name")),
            ("Organisation", row.get("Organisation")), ("Description", row.get("Description")),
            ("Type", row.get("Type")), ("Country", row.get("Country")),
            ("Registered", f"{registered:%Y-%m-%d}" if pd.notna(registered) else ""),
            ("Abuse contact", row.get("Abuse Contact"))]
    rir = str(row.get("RIR") or "")
    ui.show(ui.card("Registration", "RIPEstat", rows, status=[(rir, "info")] if rir else ()))


def routing_card(main, route, source="BGPDB", title="BGP routing"):
    """The BGP routing card: the prefix and its origin with the route's validity, the RIR, age, visibility, the other
    origins and the upstreams."""
    status = str(main["Status"])
    upstreams = list(route["upstreams"])
    rows = [("RIR", f"{main.get('RIR') or ''} {main.get('RIR Country') or ''}".strip()),
            ("Announced since", f"{main['First Seen']:%Y-%m-%d}" if pd.notna(main.get("First Seen")) else ""),
            ("Route collectors" if source == "BGPDB" else "RIS peers seeing it", str(main.get("Collectors") or "")),
            ("Other origins seen", ui.chips(sorted(set(route["origins"]["Origin"]) - {main["Origin"]}), mono=True)
             if set(route["origins"]["Origin"]) - {main["Origin"]} else ""),
            ("Upstreams", ui.chips(upstreams[:8] + ([f"+{len(upstreams) - 8}"] if len(upstreams) > 8 else []), mono=True)
             if upstreams else "")]
    lead = ui.Html(f"{ui.mono(main['Prefix'])} announced by <b>{ui._e(main['Origin'])}</b> "
                   f"{ui._e(main.get('AS Name') or '')}")
    return ui.card(title, source, rows, tone=ui.tone_of(status), status=[(status, ui.tone_of(status))],
                   lead=lead)


def _routing_facts(ds, address, source="BGPDB"):
    route = ipp.routing(ds, address)
    main = route["main"]
    if main is None:
        resolved = route["resolved"]
        if not resolved.empty:
            ui.show(ui.card("BGP routing", "the DNS resolution's routing lookups"))
            st.dataframe(resolved.astype(str), hide_index=True, width="stretch")
        else:
            ui.show(ui.card("BGP routing", source, empty="Not looked up (BGP routing off, a private address, or over "
                                                         "the run's limit)."))
        return
    ui.show(routing_card(main, route, source))
    if not route["more_specifics"].empty:
        ui.section("More-specific prefixes announced inside it", len(route["more_specifics"]))
        st.dataframe(route["more_specifics"][["Prefix", "Origin", "Status", "Collectors"]], hide_index=True,
                     width="stretch", height=150)
    navigation.link("bgp", label="BGP page", icon=":material/hub:")


def _vpndb(ds, address):
    from views.ip_card import render_ip_card
    if ipaddress.ip_address(address).version == 6:
        ui.show(ui.card("VPN, proxy and Tor", "VPNDB", empty="VPNDB does not collect IPv6 addresses."))
        return
    ui.section("VPN, proxy and Tor", source="VPNDB")
    table = getattr(ds, "anonymizers", None)
    row = table[table["IP"].astype(str) == address].iloc[0].to_dict() \
        if table is not None and not table.empty and address in set(table["IP"].astype(str)) else {"IP": address}
    if len(row) == 1:
        st.caption("Not in this run's VPNDB check (over its budget, or the check was off). The *Full VPNDB answer* "
                   "tab fetches its verdict on demand.")
    render_ip_card(row, "ipp", ds)


def _names_and_domains(ctx, address):
    ds = ctx.ds
    c_names, c_iris = st.columns(2)
    with c_names:
        domains = ipp.domains_using(ds, address)
        ui.section("Domains seen on it", len(domains), "passive DNS, Domain History, Iris",
                   help="Passive DNS and Domain History of the run (the analyzed domains' own records and, for an IP "
                         "target, every name DNSDB saw on it), and the run's domains Iris has on it now. Select an "
                         "analyzed domain for its profile.")
        if domains.empty:
            st.caption("No DNS record of the run points to it.")
        else:
            picked = st.dataframe(domains, hide_index=True, width="stretch", height=260, on_select="rerun",
                                  selection_mode="single-row", key=f"ipp_domains::{address}",
                                  column_config={"First Seen": DATE, "Last Seen": DATE})
            rows = picked.selection.rows if picked and picked.selection else []
            if rows and domains.iloc[rows[0]]["Analyzed"]:
                navigation.jump_button("profile", f"Open {domains.iloc[rows[0]]['Domain']} in Domain profile",
                                       {"profile_domain": domains.iloc[rows[0]]["Domain"]}, button_key="ipp_domain_go",
                                       icon=":material/domain:", type="tertiary")
    with c_iris:
        _iris_domains(ctx, address)


def _iris_domains(ctx, address):
    ds = ctx.ds
    on = getattr(ds, "target_domains", None)
    rows = on[on["Target"] == address] if on is not None and not on.empty else pd.DataFrame()
    ui.section("Domains on it in Iris", len(rows), "Iris Investigate",
               help="Iris Investigate's reverse lookup: domains whose current IPs are this address (or in the range), "
                     f"up to {TARGET_IRIS_DOMAINS}, riskiest first.")
    if not rows.empty:
        st.dataframe(rows.drop(columns=["Target"]), hide_index=True, width="stretch", height=260)
        return
    st.caption("Not looked up for this address: IP and CIDR targets get it in the run; a hosting IP on demand.")
    st.button(f"Find the domains on it in Iris (1 Iris Investigate query, up to {TARGET_IRIS_DOMAINS})",
              key=f"ipp_iris::{address}", on_click=_lookup_iris, args=(ctx, address), icon=":material/search:")


def _certificates(ctx, address):
    ds = ctx.ds
    served, named = ipp.certificates_served(ds, address), ipp.certificates_naming(ds, address)
    c_served, c_named = st.columns(2)
    with c_served:
        ui.section("Certificates served on it", served["SHA-256"].nunique(), "Certificate events",
                   help="Certificate events: where the Certificate API saw each certificate served. Select one for "
                         "its Certificate profile.")
        if served.empty:
            st.caption("None in the run's certificate events.")
            if is_ip_address(address) and not _events_looked_up(ctx, address):
                st.button("Look up the certificate events on this IP (Certificate API, last 365 days)",
                          key=f"ipp_events::{address}", on_click=_lookup_events, args=(ctx, address),
                          icon=":material/badge:")
        else:
            _cert_table(served, f"ipp_served::{address}")
    with c_named:
        ui.section("Certificates naming it", len(named), "SAN IPs",
                   help="Certificates with this address among their SAN IPs (Certificate Search)")
        if named.empty:
            st.caption("No certificate of the run names it.")
        else:
            _cert_table(named, f"ipp_named::{address}")


def _cert_table(table, key):
    from views.cert_profile_view import open_button as open_cert
    picked = st.dataframe(table, hide_index=True, width="stretch", height=220, on_select="rerun",
                          selection_mode="single-row", key=key, column_config={"First Seen": DATE, "Last Seen": DATE})
    rows = picked.selection.rows if picked and picked.selection else []
    if rows:
        open_cert(table.iloc[rows[0]]["SHA-256"], key=f"{key}::open")


def _alerts(naming):
    ui.section("Alerts naming it", len(naming))
    if naming.empty:
        st.caption("No active alert names this address.")
        return
    cols = [c for c in ("Domain", "Threat Type", "Severity", "Confidence", "Category", "Threat Logic") if c in naming]
    st.dataframe(naming[cols], hide_index=True, width="stretch",
                 column_config={"Threat Logic": st.column_config.TextColumn("Why", width="large")})
    navigation.link("alerts", label="Alerts with their evidence")


# ---- a range ----------------------------------------------------------------------------------------------------------

def _range(ctx, cidr, naming):
    ds = ctx.ds
    c_route, c_vpn = st.columns(2)
    with c_route:
        _routing(ds, cidr)
    with c_vpn:
        prefixes = getattr(ds, "prefixes", None)
        row = prefixes[prefixes["CIDR"] == cidr] if prefixes is not None and not prefixes.empty else pd.DataFrame()
        facts = [(k, str(v)) for k, v in row.iloc[0].items() if k != "CIDR"] if not row.empty else []
        ui.show(ui.card("VPN, proxy and Tor in the range", "VPNDB", facts,
                        empty="Not looked up in VPNDB (the VPNDB check was off, or no key)."))
    addresses = ipp.range_addresses(ds, cidr, ctx.view.active)
    ui.section("Addresses in the range with data", len(addresses),
               help="Every address of the range that the run has something on: names in passive DNS, a VPNDB "
                     "verdict, alerts. Select one to open its own profile.")
    if addresses.empty:
        st.caption("No address of the range has data yet.")
    else:
        picked = st.dataframe(addresses, hide_index=True, width="stretch", height=260, on_select="rerun",
                              selection_mode="single-row", key=f"ipp_range::{cidr}")
        rows = picked.selection.rows if picked and picked.selection else []
        if rows:
            open_button(addresses.iloc[rows[0]]["Address"], label=f"Open {addresses.iloc[rows[0]]['Address']}",
                        key="ipp_range_open")
    c_names, c_iris = st.columns(2)
    with c_names:
        names = names_on(ds.pdns, cidr)
        ui.section("Names in passive DNS", names["Name"].nunique(), "DNSDB")
        st.dataframe(names.drop_duplicates("Name").head(500), hide_index=True, width="stretch", height=260,
                     column_config={"First Seen": DATE, "Last Seen": DATE})
    with c_iris:
        _iris_domains(ctx, cidr)
    _certificates(ctx, cidr)
    _alerts(naming)


# ---- on-demand lookups -----------------------------------------------------------------------------------------------

def _events_looked_up(ctx, address):
    """Whether the run (an IP target) or this page already asked the Certificate API for the IP's events."""
    if address in st.session_state.get(EVENTS_DONE_KEY, set()):
        return True
    statuses = getattr(ctx.collected, "statuses", None) or []
    return any(s.get("Source") == "Cert Events (IP)" and str(s.get("Target")) == address for s in statuses)


def _finish(ctx, log, message):
    from views.sidebar import APP_RERUN_KEY, TOAST_KEY
    ctx.collected.statuses = list(ctx.collected.statuses) + log.rows
    st.session_state[TOAST_KEY] = message
    st.session_state[APP_RERUN_KEY] = True


def _lookup_iris(ctx, address):
    """Button callback: Iris's domains on one address, kept with the run (saved with it and its offline copy)."""
    from integrations.collector import TARGET_DOMAIN_COLUMNS, collect_target_domains
    log = StatusLog()
    found = collect_target_domains([address], log)
    current = ctx.collected.target_domains if ctx.collected.target_domains is not None else pd.DataFrame(
        columns=TARGET_DOMAIN_COLUMNS)
    merged = pd.concat([current[current["Target"] != address] if not current.empty else current, found],
                       ignore_index=True)
    ctx.collected.target_domains = ctx.ds.target_domains = merged
    error = next((r["Detail"] for r in log.rows if r.get("Status") == "Error"), "")
    _finish(ctx, log, f"Iris: {len(found):,} domain(s) on {address}." + (f" {error}" if error else ""))


def _lookup_events(ctx, address):
    """Button callback: the Certificate API's events on one IP, added to the run's certificate events."""
    from integrations.certificates import fetch_cert_events_ip
    from integrations.fetch_runner import _safe_call
    log = StatusLog()
    result = _safe_call(fetch_cert_events_ip, "Cert Events (IP)", address, address)
    log.record(result)
    rows = pd.DataFrame([{"Domain": address, "Hostname": ev.get("hostname", address), "RRName": ev.get("hostname", address),
                          "IP": address, "Cert_SHA256": ev.get("sha256", "N/A"), "Source": "Cert API (IP Events)",
                          "Timestamp": ev.get("event_timestamp") or ev.get("first_seen"),
                          "First Seen": ev.get("first_seen"), "Last Seen": ev.get("last_seen")}
                         for ev in (result.data or [])])
    st.session_state.setdefault(EVENTS_DONE_KEY, set()).add(address)   # no button again, even with no event
    for owner in (ctx.collected, ctx.ds):
        current = getattr(owner, "cert_hostnames", None)
        owner.cert_hostnames = pd.concat([current, rows], ignore_index=True) if current is not None else rows
    _finish(ctx, log, f"Certificate API: {len(result.data or []):,} event(s) on {address}."
            + (f" {result.error}" if result.error else ""))
