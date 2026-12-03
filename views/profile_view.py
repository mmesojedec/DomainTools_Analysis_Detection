"""Domain profile page: everything about one domain on one screen, with links to the pages that go deeper."""
import pandas as pd
import streamlit as st

from core import bgp
from core.anonymizers import ANONYMIZER_CATEGORIES, for_domains, shared_exit
from core.certsql import certificates_query
from core.cname import dataset_cname_map
from core.helpers import is_cidr, is_ip_address
from core.idn import unicode_label
from core.irisql import similar_query
from core.ja4x import note as ja4x_note
from core.network_intel import explode_ip_events
from core.next_steps import SEVERITY_RANK
from core.risk_profile import drivers_text, score_drivers
from core.threat_detection.risk_rules import risk_pattern
from core.triage import DOMAIN, STATUS_COLORS, STATUS_HELP, STATUSES, load_triage, set_status, status_of
from integrations.enrichment import extract_iris_profile
from integrations.risk import risk_components
from views import navigation, ui
from views.anonymizer_view import alerts_button, selectable_table
from views.history_cap import render_history_cap_notice
from views.query_editor import set_query

LATEST_PER_TYPE = 5


def latest_dns(pdns, domain, per_type=LATEST_PER_TYPE):
    """The most recently seen passive DNS values of `domain`, a few per record type."""
    if pdns is None or pdns.empty:
        return pd.DataFrame(columns=["Type", "Name", "Value", "Last Seen"])
    rows = pdns[pdns["Domain"] == domain]
    if rows.empty:
        return pd.DataFrame(columns=["Type", "Name", "Value", "Last Seen"])
    rows = rows.sort_values("Last Seen", ascending=False).drop_duplicates(["Field", "RRName", "Value"])
    rows = rows.groupby("Field", sort=False).head(per_type)
    return rows.rename(columns={"Field": "Type", "RRName": "Name"})[["Type", "Name", "Value", "Last Seen"]] \
        .sort_values(["Type", "Last Seen"], ascending=[True, False]).reset_index(drop=True)


def _local(series, tz):
    return pd.to_datetime(series, errors="coerce").dt.tz_localize("UTC").dt.tz_convert(tz).dt.tz_localize(None)


def _render_verdict(domain):
    """The analyst's verdict on the whole domain, kept between runs (dt_triage.json)."""
    status, note = status_of(load_triage(), domain)
    with st.form(f"verdict_{domain}", border=True):
        c_status, c_note, c_save = st.columns([1.2, 3, 1], vertical_alignment="bottom")
        choice = c_status.selectbox("Verdict on this domain", STATUSES, index=STATUSES.index(status),
                                    key=f"verdict_status_{domain}", help=STATUS_HELP)
        text = c_note.text_input("Note", value=note, key=f"verdict_note_{domain}",
                                 placeholder="Why: e.g. registered by the same actor as …, ticket number")
        if c_save.form_submit_button("Save verdict", width="stretch"):
            set_status([(domain, DOMAIN)], choice, text)
            st.toast(f"{domain} marked {choice}.")
            st.rerun()


VPNDB_COLUMNS = ["IP", "Seen In", "Category", "Provider", "Confidence", "Sharing", "IOC Value", "Tor", "Infrastructure",
                 "ASN", "AS Organization", "Country", "Last Seen", "Geo Mismatch", "Basis", "Note"]


def domain_vpndb(table, domain, current_ips, window_ips):
    """The VPNDB rows of the domain's IPs, anonymizer exits first, with where the domain used each IP."""
    rows = for_domains(table, [domain])
    if rows.empty:
        return pd.DataFrame(columns=VPNDB_COLUMNS)

    def seen_in(ip):
        return " + ".join(name for name, ips in (("Iris (now)", current_ips), ("passive DNS", window_ips))
                          if ip in ips) or "passive DNS (before the window)"

    rows = rows.assign(**{"Seen In": rows["IP"].map(seen_in),
                          "_order": (~rows["Category"].isin(ANONYMIZER_CATEGORIES)).astype(int)})
    return rows.sort_values(["_order", "IP"], kind="stable")[VPNDB_COLUMNS].reset_index(drop=True)


def _render_vpndb(ds, domain, current_ips, window_ips):
    """VPNDB's verdict on each IP the domain resolves to (now in Iris, or in the window's passive DNS)."""
    rows = domain_vpndb(ds.anonymizers, domain, current_ips, window_ips)
    with st.container():
        ui.section("VPNDB", len(rows) if not rows.empty else None, "which VPN or proxy provider operates behind each IP",
                   help="Each public IPv4 address the domain resolves to, now (Iris Investigate) or in the analysis "
                         "window (passive DNS), checked in VPNDB. Not observed is not an all-clear: VPNDB only knows "
                         "the exits it measured or that public lists name.")
        if rows.empty:
            st.caption("No VPNDB verdicts for this domain: turn on *Check hosting IPs for VPN, residential proxy and "
                       "Tor* (Settings → Collection options) with a VPNDB key, then analyze again."
                       if ds.anonymizers is None or ds.anonymizers.empty else
                       "None of the domain's IPs was checked in VPNDB (IPv6, private, CDN or over the per-domain limit).")
            return
        ui.show(vpndb_card(rows))
        selectable_table(rows, f"profile_vpndb_{domain}", ds.anonymizers, ds=ds, column_config={
            "Seen In": st.column_config.Column("Seen in", help="Iris (now): a current IP of the domain; passive DNS: "
                                                               "used in the analysis window, or before it")})
        c_alerts, c_dns = st.columns(2)
        alerts_button(f"profile_vpndb_{domain}", c_alerts)
        navigation.link("vpndb", label="Every checked IP (VPNDB page)", container=c_dns)


BGP_IP_COLUMNS = ["IP", "Prefix", "Origin", "AS Name", "Status", "Origins", "Announced Since", "Collectors", "RIR Country",
                  "Iris Country", "Upstream", "Findings"]


def _render_bgp(ds, domain):
    """BGPDB: who announces the domain's hosting IPs, whether the registries allow it, and the routing findings."""
    from views.bgp_page import alerts_button as bgp_alerts_button
    with st.container():
        ui.section("BGP routing", source="who announces each hosting IP on the internet",
                   help="Each public hosting IP of the domain (no CDN addresses) looked up in BGPDB, about the last "
                         "30 days of the global routing table: the prefix it is announced in, the network (origin AS) "
                         "that announces it, whether RPKI / IRR authorize that network, and the routing findings.")
        origins = getattr(ds, "bgp_origins", None)
        if origins is None or origins.empty:
            st.caption("No BGPDB data in this run: add a BGPDB host (Settings → API credentials, or ~/.bgpdbq.conf) "
                       "and keep *Look up BGP routing of the hosting IPs* on (Settings → Collection options), then analyze again.")
            return
        mine = bgp.for_domain(origins, domain)
        if mine.empty:
            st.caption("None of the domain's IPs was looked up in BGPDB (CDN, private, or over the per-run limit), "
                       "or BGPDB knows no announcement for them.")
            return
        found = bgp.for_domain(bgp.findings(origins, ds.bgp_asns, ds.bgp_routes), domain)
        source = getattr(ds, "bgp_source", "") or bgp.data_source(getattr(ds, "bgp_raw", None))
        ui.show(bgp_card(mine, found, getattr(ds, "bgp_asns", None), source))
        ips = bgp.ip_table(mine, ds.bgp_routes, found=found, enrichment=ds.enrichment)
        st.dataframe(ips[[c for c in BGP_IP_COLUMNS if c in ips.columns]], hide_index=True, width="stretch",
                     column_config={"Announced Since": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                    "Origins": st.column_config.NumberColumn(
                                        "Origins", help="Networks that announced the prefix in the last ~30 days; "
                                                        "more than 1: see the BGP page's Origin timeline"),
                                    "Findings": st.column_config.TextColumn(width="medium")})
        if not found.empty:
            ui.section("Routing findings", len(found))
            st.dataframe(found[["Finding", "Severity", "Prefix", "ASN", "Detail"]], hide_index=True, width="stretch",
                         column_config={"Detail": st.column_config.TextColumn(width="large")})
        c_alerts, c_page = st.columns(2)
        bgp_alerts_button(f"profile_bgp_{domain}", c_alerts)
        navigation.link("bgp", label="Routing map and timeline (BGP page)", container=c_page)


def vpndb_card(rows):
    """The VPNDB verdicts of a domain's IPs in one card: how many are anonymizer exits, by category."""
    from views.ip_card import category_tone
    flagged = rows[rows["Category"].isin(ANONYMIZER_CATEGORIES)]
    if flagged.empty:
        return ui.card("Anonymizer exits", "VPNDB", status=[("None", "good")],
                       lead=f"VPNDB attributes none of the domain's {len(rows)} checked IP(s) to a VPN, proxy or Tor.",
                       tone="good")
    shared = int(flagged.apply(shared_exit, axis=1).sum())
    status = [(f"{count} {name}", category_tone(name)) for name, count in flagged["Category"].value_counts().items()]
    lead = (f"{len(flagged)} of {len(rows)} checked IP(s) are anonymizer exits"
            + (f"; {shared} shared exit(s): they identify the service, not the actor." if shared else "."))
    providers = sorted({str(p) for p in flagged["Provider"] if p and str(p) != "nan"}) if "Provider" in flagged else []
    return ui.card("Anonymizer exits", "VPNDB", [("Providers", ui.chips(providers) if providers else "")],
                   tone="warn", status=status, lead=lead)


def bgp_card(mine, found, asns, source):
    """The domain's routing in one card: its origin networks with their validity and registration, the findings as
    pills."""
    from views.bgp_page import finding_pills
    usual = bgp.main_origins(mine)
    networks = usual.drop_duplicates("Origin")
    registered = {}
    if asns is not None and not asns.empty:
        for _, row in asns[asns["ASN"].isin(set(usual["Origin"]))].dropna(subset=["Registered"]).iterrows():
            registered[row["ASN"]] = (f"registered {pd.Timestamp(row['Registered']):%Y-%m-%d} ({row['RIR'] or '?'}"
                                      f"{', ' + row['RIR Country'] if row['RIR Country'] else ''})")
    rows = []
    for _, row in networks.head(6).iterrows():
        status = str(row["Status"])
        value = ui.Html(" ".join(part for part in (ui._e(row["AS Name"]), ui.pill(status, ui.tone_of(status)),
                                                   f'<span class="muted">{ui._e(registered.get(row["Origin"], ""))}'
                                                   "</span>") if part))
        rows.append((row["Origin"], value))
    if len(networks) > 6:
        rows.append(("More", f"{len(networks) - 6} other origin network(s): see the table"))
    statuses = set(usual["Status"])
    tone = "bad" if bgp.UNAUTHORIZED in statuses else "good" if statuses == {bgp.VALID} else None
    lead = f"{mine['IP'].nunique()} IP(s) in {mine['Prefix'].nunique()} prefix(es), {len(networks)} origin network(s)"
    return ui.card("Origin networks", source, rows, tone=tone, status=finding_pills(found), lead=lead)


def _render_similar(ctx, domain):
    """The run's domains built most like this one, and look-alikes in earlier saved runs (no API query)."""
    from core import similarity as sim
    from views.similarity_view import THRESHOLD_KEY, current_weights, scored, similar_earlier
    with st.container():
        ui.section("Similar domains", source="built like this one (hosting, DNS, certificates, registration, naming)",
                   help="Infrastructure similarity, not attribution: read the shared values. Hunt → Domain "
                         "similarity has every pair, the clusters and the weights.")
        if "/" in domain:
            st.caption("Not for CIDR targets.")
            return
        feats, counts, pairs = scored(ctx, current_weights())
        threshold = st.session_state.get(THRESHOLD_KEY, sim.DEFAULT_THRESHOLD)
        mine = pairs[(pairs["Domain A"] == domain) | (pairs["Domain B"] == domain)] if not pairs.empty else pairs
        mine = mine[mine["Similarity %"] >= threshold] if not mine.empty else mine
        if mine.empty:
            st.caption(f"No domain of this run is {threshold} % similar or more.")
        else:
            other = mine.apply(lambda r: r["Domain B"] if r["Domain A"] == domain else r["Domain A"], axis=1)
            st.dataframe(mine.assign(Domain=other.map(unicode_label))[["Domain", "Similarity %", "Rare Shared",
                                                                       "Shared Values"]].head(8),
                         hide_index=True, width="stretch", column_config={
                             "Similarity %": st.column_config.ProgressColumn("Similarity", format="%.0f %%",
                                                                             min_value=0, max_value=100)})
        if domain in feats:
            earlier = similar_earlier(domain, feats[domain], counts, st.session_state.get("run_created"))
            if not earlier.empty:
                ui.section("In earlier runs", len(earlier))
                st.dataframe(earlier.head(5), hide_index=True, width="stretch", column_config={
                    "Similarity %": st.column_config.ProgressColumn("Similarity", format="%.0f %%", min_value=0,
                                                                    max_value=100)})
        navigation.link("similarity", label="Every pair, clusters and weights (Domain similarity)")


RISK_SCORES = ("Proximity", "Malware", "Phishing", "Spam")


def _score_tile(name, score):
    known = score is not None and score == score
    return ui.stat(name, f"{score:.0f}" if known else "–", tone=ui.score_tone(score) if known else None,
                   share=score / 100 if known else None)


def risk_parts(found):
    """The risk score's components as tiles (a bar per score, coloured by band), the threat profile's threats and
    evidence as a card."""
    profile = found.get("Threat profile") or {}
    tiles = [_score_tile(name, (found.get(name) or {}).get("Score")) for name in RISK_SCORES]
    tiles.append(_score_tile("Threat profile", profile.get("Score")))
    parts = [ui.stats(tiles)]
    rows = [("Threats", profile.get("Threats")), ("Evidence", profile.get("Evidence"))]
    if any(value for _, value in rows):
        parts += ['<div style="height:8px"></div>', ui.card("Threat profile", "what it predicts and why", rows,
                                                            tone=ui.score_tone(profile.get("Score")))]
    return parts


def _render_risk(ds, domain, thresholds):
    """The DomainTools risk score's components as numbers, like the metrics above; the threat profile last, with the
    threats it predicts and the evidence it is based on."""
    found = risk_components(ds.risk).get(domain) if not ds.risk.empty else None
    ui.section("DomainTools risk score", source="Iris Investigate")
    if not found:
        st.caption("Iris Investigate gave no risk score for this domain.")
        return
    ui.show(*risk_parts(found))
    pattern = risk_pattern(found, thresholds["proximity_min"], thresholds["threat_profile_max"])
    if pattern:
        st.warning(f"**Proximity {pattern[0]:g}** while Malware, Phishing and Spam are all "
                   f"{thresholds['threat_profile_max']:g} or less: a harmless-looking domain next to known bad "
                   "infrastructure. On an established domain that recently moved its hosting, name servers, "
                   "registrar or registrant, that is how a hijack looks (*Possible Domain Hijack*); otherwise "
                   "shared hosting or a new actor domain (*Benign-Looking Domain in Malicious Neighborhood*). "
                   "See the Alerts below.", icon=":material/travel_explore:")


def _render_actions(domain):
    """One row of next moves for the domain: where else it was seen, IrisQL / CertsQL searches, a copyable name."""
    from views.certsql_view import QUERY_KEY as CERTSQL_KEY  # the query pages import this page's helpers
    from views.irisql_view import QUERY_KEY as IRISQL_KEY
    from views.recent_view import open_sightings
    from views.threat_profile_view import open_button as open_threat
    with st.container(horizontal=True, vertical_alignment="center"):
        open_threat(domain, key="profile_threat")
        if st.button("Where else seen", key="profile_seen", icon=":material/visibility:", type="tertiary",
                     help="Runs → Indicator Sightings for this domain (local files, no API query)"):
            open_sightings(domain)
        if st.button("Similar domains / IPs in IrisQL", key="profile_irisql", icon=":material/manage_search:",
                     type="tertiary",
                     help="Opens IrisQL with a query for domains hosted on this IP (or range), or for a domain, domains "
                          "whose name contains its name; edit it, then Search (one Iris Investigate query)"):
            set_query(IRISQL_KEY, similar_query(domain))
            navigation.go("irisql")
        if st.button("Search in DNSDB", key="profile_dnsdb", icon=":material/saved_search:", type="tertiary",
                     help="Opens the DNSDB page with *.domain (every name under it); edit it there (a regex, a "
                          "record type, a time window), then Search (one DNSDB query)"):
            from views.dnsdb_view import open_search
            open_search(domain if is_ip_address(domain) or is_cidr(domain) else f"*.{domain}")
        if st.button("Its certificates in CertsQL", key="profile_certsql", icon=":material/badge:", type="tertiary",
                     help="Opens CertsQL with a query for certificates naming this IP (or an address in the range), "
                          "or this domain or its subdomains; Search there runs it"):
            set_query(CERTSQL_KEY, certificates_query(domain))
            navigation.go("certsql")
        with st.popover("Copy", icon=":material/content_copy:"):
            st.code(domain, language="text")


PAST_WHEN = {"In window": "In the window", "Past": "Before the window"}


def _render_past_ips(ds, domain):
    """The addresses the domain used before (passive DNS / Domain History) that Iris no longer lists, each one a
    click away from its IP profile."""
    from core import ip_profile as ipp
    past = ipp.past_ips(ds, domain)
    if past.empty:
        return
    earlier = int((past["When"] == "Past").sum())
    with st.expander(f"Past IPs ({len(past):,}" + (f", {earlier:,} before the window)" if earlier else ")"),
                     icon=":material/history:"):
        st.caption("Addresses the domain or a name under it resolved to (passive DNS, Domain History) that are not "
                   "among its current IPs in Iris Investigate. They are why the IP profile lists them as *Hosting* "
                   "or *Past hosting*.")
        shown = past.assign(When=past["When"].map(PAST_WHEN).fillna(past["When"]),
                            **{c: _local(past[c], ds.timezone) for c in ("First Seen", "Last Seen")})
        date = st.column_config.DatetimeColumn(format="YYYY-MM-DD")
        picked = st.dataframe(shown, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                              height=min(320, 35 * (len(shown) + 1) + 3), key=f"profile_past_ips::{domain}",
                              column_config={"First Seen": date, "Last Seen": date, "Names": st.column_config.Column(
                                  help="The names that resolved to it: the domain or names under it")})
        rows = picked.selection.rows if picked and picked.selection else []
        ip = past.iloc[rows[0] if rows else 0]["IP"]
        from views.ip_profile_view import open_button as open_ip
        open_ip(ip, label=f"Open {ip} in IP profile", key="profile_past_ip_open")


def domain_hero(domain, iris, ip_count, profile, ranked, verdict, why):
    """The summary bar: the domain, its registrar, age and hosting, its verdict, risk and worst alert as pills, and
    why the score is what it is."""
    created = pd.to_datetime(iris.get("create_date"), errors="coerce")
    facts = [iris.get("registrar") or "", f"created {created:%Y-%m-%d}" if pd.notna(created) else "",
             f"{ip_count} current IP(s)" if ip_count else "no current IP"]
    status = [(f"Verdict: {verdict}", ui.tone_of(STATUS_COLORS.get(verdict, "gray")))]
    if profile is not None and pd.notna(profile.get("Unified Risk")):
        status.append((f"Unified risk {profile['Unified Risk']:.0f}", ui.score_tone(profile["Unified Risk"])))
    if not ranked.empty:
        worst = ranked.iloc[0]["Severity"]
        status.append((f"{len(ranked)} alert(s) · {worst}", ui.severity_tone(worst)))
    return ui.hero(unicode_label(domain), " · ".join(f for f in facts if f), status, why, note_label="Why this score")


def domain_tiles(profile, alerts, ranked, cnames, certs):
    unified = profile["Unified Risk"] if profile is not None else None
    dt_risk = profile["Domain Risk Score"] if profile is not None else None
    known = [v is not None and pd.notna(v) for v in (unified, dt_risk)]
    worst = ranked.iloc[0]["Severity"] if not ranked.empty else ""
    return [
        ui.stat("Unified risk", f"{unified:.0f}" if known[0] else "–", "/ 100",
                help="DomainTools risk score plus the telemetry penalty vectors",
                tone=ui.score_tone(unified) if known[0] else None, share=unified / 100 if known[0] else None),
        ui.stat("DomainTools risk", f"{dt_risk:.0f}" if known[1] else "–", help="Risk score from DomainTools",
                tone=ui.score_tone(dt_risk) if known[1] else None),
        ui.stat("Alerts", f"{len(alerts):,}", worst, tone=ui.severity_tone(worst) if worst else None,
                help="Active alerts in the analysis window, and the highest severity among them"),
        ui.stat("CNAME hostnames", f"{cnames['Hostname'].nunique():,}" if not cnames.empty else "0",
                help="In the analysis window"),
        ui.stat("Certificates", f"{certs['Hash'].nunique() if 'Hash' in certs else len(certs):,}",
                help="In the analysis window")]


def registration_card(iris):
    """Iris Investigate's registration facts of the domain as a card."""
    def text(value):
        return "" if value is None or (not isinstance(value, (list, dict)) and pd.isna(value)) else str(value)
    rank = iris.get("popularity_rank")
    rows = [("Registrar", text(iris.get("registrar"))), ("Created", text(iris.get("create_date"))[:10]),
            ("Expires", text(iris.get("expiration_date"))[:10]), ("First seen", text(iris.get("first_seen"))[:10]),
            ("Web server", text(iris.get("server_type"))), ("Website response", text(iris.get("website_response"))),
            ("Popularity rank", f"{rank:,}" if rank else "not ranked"),
            ("Redirects to", text(iris.get("redirect_domain") or iris.get("redirect"))),
            ("Email domains", ui.chips(iris.get("email_domains") or []) if iris.get("email_domains") else "")]
    return ui.card("Registration", "Iris Investigate", rows)


def render_profile(ctx):
    ds, view, profiles = ctx.ds, ctx.view, ctx.profiles
    domains = [d for d in ds.selected_domains if not is_ip_address(d) and not is_cidr(d)]   # IPs: the IP profile
    st.header("Domain profile", help="One domain: risk, registration, hosting, VPNDB, BGP routing, DNS, CNAMEs, "
                                     "certificates, history and alerts. Each section links to the page with the full detail.")
    if not domains:
        st.info("No domain is selected in the toolbar's *Domains* filter."
                + (" IP addresses and CIDR ranges are on the **IP profile**." if ds.selected_domains else ""))
        if ds.selected_domains:
            navigation.link("ip_profile", label="Open the IP profile")
        return
    if st.session_state.get("profile_domain") not in domains:
        st.session_state["profile_domain"] = domains[0]
    domain = st.selectbox("Domain", domains, key="profile_domain", format_func=unicode_label)

    profile = profiles[profiles["Domain"] == domain].iloc[0] if not profiles.empty and domain in set(profiles["Domain"]) else None
    alerts = view.active[view.active["Domain"] == domain] if not view.active.empty else view.active
    ranked = alerts.assign(_r=alerts["Severity"].map(SEVERITY_RANK).fillna(9)).sort_values("_r") if not alerts.empty else alerts
    cmap = dataset_cname_map(ds)
    mine = cmap[cmap["Domain"] == domain] if not cmap.empty else cmap
    certs = ds.ssl[ds.ssl["Domain"] == domain] if not ds.ssl.empty else ds.ssl
    iris = extract_iris_profile(ds.enrichment.get(domain, {}))
    ips = pd.DataFrame(iris["ips"]).rename(columns={"ip": "IP", "asn": "ASN", "isp": "ISP", "country": "Country"})
    drivers = score_drivers(profile, view.active) if profile is not None else None
    verdict, _ = status_of(load_triage(), domain)
    ui.show(domain_hero(domain, iris, len(ips), profile, ranked, verdict, drivers_text(drivers) if drivers else ""),
            '<div style="height:10px"></div>',
            ui.stats(domain_tiles(profile, alerts, ranked, mine, certs)))
    if profile is not None and profile.get("DIF Breakdown"):
        st.caption(f"**DIF** `{profile['DIF Fingerprint']}` — {profile['DIF Breakdown']}")
    _render_verdict(domain)
    _render_actions(domain)
    _render_risk(ds, domain, ctx.thresholds)

    c_reg, c_host = st.columns(2)
    with c_reg:
        ui.show(registration_card(iris))
    with c_host:
        ui.section("Hosting", len(ips), "Iris Investigate")
        if ips.empty:
            st.caption("No current IP address.")
        else:
            picked = st.dataframe(ips, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                                  key=f"profile_hosting_ips::{domain}")
            rows = picked.selection.rows if picked and picked.selection else []
            from views.ip_profile_view import open_button as open_ip
            open_ip(ips.iloc[rows[0]]["IP"] if rows else ips.iloc[0]["IP"],
                    label=f"Open {ips.iloc[rows[0]]['IP'] if rows else ips.iloc[0]['IP']} in IP profile",
                    key="profile_ip_open")
        ui.show(ui.card("Name servers and mail", "Iris Investigate", [
            ("Name servers", ui.chips(iris["name_servers"], mono=True) if iris["name_servers"] else "none"),
            ("Mail (MX)", ui.chips(iris["mx_hosts"], mono=True) if iris["mx_hosts"] else "none"),
            ("SPF", ui.mono(iris["spf"][:200]) if iris["spf"] else "")]))
        navigation.link("dns", label="Hosting and DNS of every domain")
    _render_past_ips(ds, domain)
    window_ips = set(explode_ip_events(ds.pdns_utc[ds.pdns_utc["Domain"] == domain])["IP"].astype(str)) \
        if not ds.pdns_utc.empty else set()
    _render_vpndb(ds, domain, set(ips["IP"].astype(str)) if not ips.empty else set(), window_ips)
    _render_bgp(ds, domain)
    _render_similar(ctx, domain)

    ui.section("Alerts", len(ranked))
    if ranked.empty:
        st.caption("No active alerts for this domain in the analysis window.")
    else:
        st.dataframe(ranked[[c for c in ("Threat Type", "Severity", "Confidence", "Status", "Category", "Threat Logic")
                             if c in ranked.columns]], hide_index=True,
                     width="stretch", column_config={"Threat Logic": st.column_config.TextColumn("Why", width="large")})
        navigation.link("alerts", label="Alerts with their evidence")

    c_dns, c_cname = st.columns(2)
    with c_dns:
        ui.section("Latest passive DNS records", help=f"The {LATEST_PER_TYPE} most recently seen values per record type, "
                                                "from the passive DNS of the analysis window")
        dns = latest_dns(ds.pdns_utc, domain)
        if dns.empty:
            st.caption("No passive DNS records in the analysis window.")
        else:
            st.dataframe(dns.assign(**{"Last Seen": _local(dns["Last Seen"], ds.timezone)}), hide_index=True,
                         width="stretch", height=280,
                         column_config={"Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm")})
    with c_cname:
        ui.section("CNAME chains", mine["Hostname"].nunique() if not mine.empty else 0)
        if mine.empty:
            st.caption("No CNAME records in the analysis window.")
        else:
            current = mine[mine["Current"]]
            st.markdown(f"{mine['Hostname'].nunique():,} hostname(s) with a CNAME, "
                        f"{int(current['External'].sum()):,} current external, "
                        f"{int((current['Outcome'] == 'Dead end').sum()):,} dead end(s), "
                        f"{int((current['Outcome'] == 'Not chased').sum()):,} not chased yet.")
            top = mine.groupby("Target")["Hostname"].nunique().sort_values(ascending=False).head(5)
            st.dataframe(top.rename("Hostnames").reset_index(), hide_index=True, width="stretch")
            navigation.jump_button("cname", "Open this domain's CNAME chains", {"cname_domains": [domain]},
                                   button_key="profile_cname", icon=":material/route:")

    c_cert, c_hist = st.columns(2)
    with c_cert:
        ui.section("Newest certificates", certs["Hash"].nunique() if "Hash" in certs else len(certs))
        if certs.empty:
            st.caption("No certificates in the analysis window.")
        else:
            cols = [c for c in ("Common Name", "Issuer", "Not Before", "Not After", "JA4X", "Source") if c in certs]
            from core.cert_profile import most_relevant, when
            newest = certs.assign(_nb=certs["Not Before"].map(when) if "Not Before" in certs else pd.NaT) \
                .sort_values("_nb", ascending=False, na_position="last")
            shown = newest.drop_duplicates("Hash" if "Hash" in certs else cols).head(8)[cols].astype(str)
            if "JA4X" in shown:
                shown = shown.assign(JA4X=[f"{value} · {note}" if note else value for value, note in
                                           zip(shown["JA4X"].replace("nan", ""), shown["JA4X"].map(ja4x_note))])
            st.dataframe(shown, hide_index=True, width="stretch")
            c_every, c_open = st.columns(2)
            with c_every:
                navigation.link("certs", label="Every certificate")
            if "Hash" in newest:
                from core.cert_profile import certificates
                from views.cert_profile_view import open_button
                best = most_relevant(certificates(certs), domain)
                if best:
                    open_button(best, label="Domain's certificate in Certificate profile",
                                key="profile_cert_open", container=c_open, domain=domain)
        every = ds.ssl_all_utc[ds.ssl_all_utc["Domain"] == domain] if not ds.ssl_all_utc.empty else certs
        if not every.empty:
            from views.ssl_view import render_ja4x_notes  # the Certificates page imports this page's helpers
            render_ja4x_notes(every, f"profile_ja4x_{domain}", title="**JA4X of this domain's certificates**",
                              empty="{count} JA4X value(s), none on a built-in list or unusual.", window_ssl=certs)
    with c_hist:
        ui.section("Latest Domain History changes")
        history = ds.dh[ds.dh["Domain"] == domain] if not ds.dh.empty else ds.dh
        render_history_cap_notice([domain], key="profile_history_rest")
        if history.empty:
            st.caption("No Domain History changes in the analysis window.")
        else:
            cols = [c for c in ("Timestamp", "Field", "Before", "After") if c in history]
            latest = history.assign(_ts=pd.to_datetime(history.get("Timestamp"), errors="coerce", utc=True)) \
                .sort_values("_ts", ascending=False, na_position="last")
            st.dataframe(latest.head(10)[cols].astype(str), hide_index=True, width="stretch")
            navigation.link("raw", label="Every record")
