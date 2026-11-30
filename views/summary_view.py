"""
Summary page: the analysis in numbers. Every domain with what drives its risk, the analysis details, top alerts, a
short pointer to the hunt (the hunting work itself is on the Hunt map), linked domains, run statistics, and what is
new since the last analysis, each one click from the page that shows it.
"""
import time

import pandas as pd
import plotly.express as px
import streamlit as st

from core import bgp
from core.anonymizers import PROXY, RESIDENTIAL, TOR, VPN, anonymizer_rows, shared_exit
from core.helpers import md_escape
from core.hunt_stats import (
    alerts_by_category,
    cluster_callouts,
    data_health,
    glance_stats,
    lifecycle_stats,
    shared_infrastructure,
    weekly_activity,
)
from core.hunt_tree import hunt_trail, trail_steps, trail_text
from core.idn import has_ace, to_unicode
from core.intel_data import SEVERITY_ICONS
from core.next_steps import SEVERITY_RANK
from core.persistence import find_watch, load_all_runs, load_settings, remove_watch, save_watch
from core.risk_profile import drivers_text, score_drivers
from core.triage import domain_verdicts, load_triage, open_alerts, triage_counts
from core.use_cases import PROFILES_SETTING, find_case
from integrations.cache import age_text
from views import navigation, ui
from views.address_targets_view import render_address_targets
from views.alert_tools import HEATMAP_SEVERITY_COLORS, SEVERITY_ORDER, THREAT_TYPE_KEY
from views.anonymizer_view import alerts_button, domain_verdict_text, ip_check_only, render_ip_check, render_networks, selectable_table
from views.bgp_page import alerts_button as bgp_alerts_button
from views.bgp_page import finding_pills
from views.collection_progress import PROGRESS_KEY, render_last_collection
from views.common import chart, selected_rows, selection_key
from views.history_cap import render_history_cap_notice
from views.hunt_actions import current_run_id
from views.hunt_plan_view import KIND_LABELS, plan
from views.idn_display import display_name, enabled
from views.risk_view import kpi_tiles
from views.ssl_view import CERT_TAB_KEY, SELF_SIGNED_TAB, render_ja4x_notes

SIGNAL_BADGES = {"Strong": "green", "Useful": "blue"}
DIFF_KINDS = ["IP", "Name Server", "MX", "Certificate", "Web Tracker", "Hostname"]


def domain_overview(profiles, alerts, verdicts=None, anonymizers=None):
    """One row per domain: risk, what drives it, alerts, the worst severity, the most severe alert and the verdict;
    with VPNDB verdicts, how many of its IPs are VPN, proxy or Tor exits."""
    columns = ["Domain", "Unified Risk", "Verdict", "Alerts", "Open", "Worst Severity", "Top Alert", "Risk Drivers",
               "DIF Fingerprint"]
    if profiles is None or profiles.empty:
        return pd.DataFrame(columns=columns)
    verdicts = verdicts or {}
    rows = []
    for row in profiles.to_dict("records"):
        mine = alerts[alerts["Domain"] == row["Domain"]] if not alerts.empty else alerts
        ranked = mine.assign(_r=mine["Severity"].map(SEVERITY_RANK).fillna(9)).sort_values("_r") if not mine.empty else mine
        still_open = open_alerts(mine)
        rows.append({"Domain": row["Domain"], "Unified Risk": row["Unified Risk"],
                     "Verdict": verdicts.get(row["Domain"], "New"), "Alerts": len(mine),
                     "Open": len(still_open) if still_open is not None else len(mine),
                     "Worst Severity": ranked.iloc[0]["Severity"] if not ranked.empty else "",
                     "Top Alert": ranked.iloc[0]["Threat Type"] if not ranked.empty else "",
                     "Risk Drivers": drivers_text(score_drivers(row, alerts)),
                     "DIF Fingerprint": row.get("DIF Fingerprint", "")})
    frame = pd.DataFrame(rows, columns=columns)
    if anonymizers is not None and not anonymizers.empty:
        frame.insert(frame.columns.get_loc("Top Alert") + 1, "VPNDB",
                     frame["Domain"].map(lambda d: domain_verdict_text(anonymizers, d)))
    return frame.sort_values(["Unified Risk", "Alerts"], ascending=False).reset_index(drop=True)


SEVERITY_PILLS = (("Critical", "bad"), ("High", "bad"), ("Medium-High", "warn"), ("Medium", "warn"), ("Low", "info"))


def summary_hero(stats, overview, high_risk_cutoff=70):
    """The summary bar: how many domains, what the run covers, the alerts by severity and the riskiest domain."""
    severity = [(f"{stats['Alerts'][name]} {name}", tone) for name, tone in SEVERITY_PILLS if stats["Alerts"].get(name)]
    subtitle = " · ".join([f"{stats['IPs']:,} IP(s)", f"{stats['Certificates']:,} certificate(s)",
                           f"{stats['Hostnames']:,} hostname(s)"]
                          + ([f"records first seen {stats['First event']:%Y-%m-%d} → {stats['Last event']:%Y-%m-%d}"]
                             if stats.get("First event") is not None else []))
    note = ""
    if overview is not None and not overview.empty:
        top = overview.iloc[0]
        note = f"{top['Domain']} ({top['Unified Risk']:.0f}/100)" + (f": {top['Risk Drivers']}" if top["Risk Drivers"]
                                                                      else "")
        severity.insert(0, (f"Max risk {top['Unified Risk']:.0f}", ui.score_tone(top["Unified Risk"],
                                                                                   high=high_risk_cutoff)))
    return ui.hero(f"{stats['Domains']:,} domain(s) analyzed", subtitle, severity or [("No alerts", "good")], note,
                   note_label="Riskiest", mono=False)


def linked_card(callouts):
    """Linked domains (cluster_callouts) as one card: a row per cluster with its strength."""
    rows = [(f"{c['Size']} domains", ui.Html(ui.pill(c["Strength"], "good" if c["Strength"] == "Strong" else "info")
                                             + " " + ui._e(c["Text"]))) for c in callouts]
    strong = any(c["Strength"] == "Strong" for c in callouts)
    return ui.card(f"{len(callouts)} cluster(s)", "shared certificate, key, tracker, or IP and name server", rows,
                   tone="special" if strong else "info")


def lifecycle_card(life):
    """Registrations and expiries in the lifecycle window (lifecycle_stats)."""
    days, newest = life["Days"], life["Newest domain"]

    def dated(items):
        return f"{len(items)}" + (f" — {_dated(items, plain=True)}" if items else "")
    soon = bool(life["Domains expiring"] or life["Certificates expiring"])
    return ui.card("Lifecycle", f"the last / next {days} days", [
        ("Newest domain", f"{newest[0]}, registered {newest[1]:%Y-%m-%d}" if newest
         else "no registration date (Iris Investigate)"),
        (f"Registered in the last {days} days", dated(life["Registered recently"])),
        ("Domains expiring", dated(life["Domains expiring"])),
        ("Certificates expiring", dated(life["Certificates expiring"]))],
        tone="warn" if life["Registered recently"] or soon else None)


def health_card(health):
    """Lookup outcomes of the run (data_health)."""
    status = [(f"{health['OK']:,} OK", "good")]
    status += [(f"{health['Partial']:,} partial", "warn")] if health["Partial"] else []
    status += [(f"{health['Failed']:,} failed", "bad")] if health["Failed"] else []
    tone = "bad" if health["Failed"] else "warn" if health["Partial"] else "good"
    oldest = health["Oldest cached"]
    return ui.card("Data health", f"{health['Lookups']:,} lookups", [
        ("No data", f"{health['No data']:,}" if health["No data"] else ""),
        ("From cache", f"{health['Cached']:,}" if health["Cached"] else ""),
        ("Oldest cached", f"fetched {age_text(time.time() - oldest)} ago" if oldest else "")],
        tone=tone, status=status, empty="Every lookup answered live.")


def render_use_case_plan():
    """The steps of the use case picked on the Start page: links to tick off as you go, with the share done."""
    case = find_case(st.session_state.get("use_case"), load_settings().get(PROFILES_SETTING))
    if case is None:
        return
    with st.container(border=True):
        steps = [(number, key, text) for number, (key, text) in enumerate(case.steps, 1)
                 if navigation.page(key) is not None]
        state = f"plan_step::{case.key}::{current_run_id()}"
        done = sum(bool(st.session_state.get(f"{state}::{number}")) for number, _, _ in steps)
        st.markdown(f"**{case.title}** — " + ("your plan" if case.steps else "custom profile in use"))
        if steps:
            st.progress(done / len(steps), text=f"{done} of {len(steps)} step(s) done")
        for number, key, text in steps:
            c_check, c_link = st.columns([0.4, 8], vertical_alignment="center")
            c_check.checkbox("Done", key=f"{state}::{number}", label_visibility="collapsed",
                             help="Tick the step once you have done it (kept for this run)")
            navigation.link(key, label=f"{number}. {text}", container=c_link)
        c1, c2 = st.columns([1, 4])
        if c1.button("Clear plan", key="clear_use_case"):
            st.session_state.pop("use_case", None)
            st.rerun()
        navigation.link("home", label="Pick another use case", container=c2)


def _render_hunt_trail():
    run_id = current_run_id()
    if not run_id:
        return
    trail = hunt_trail(load_all_runs(), run_id)
    if len(trail_steps(trail)) > 1:   # runs of the same targets again are no trail
        c_text, c_link = st.columns([5, 1], vertical_alignment="center")
        c_text.markdown(":material/account_tree: **Hunt trail:** " + trail_text(trail))
        navigation.link("hunt_tree", label="Hunt map", container=c_link, icon=":material/account_tree:")


def _metric(column, label, value, page=None, link=None, help_text=None, tone=None):
    ui.tile(column, label, value, help=help_text, tone=tone)
    if page:
        navigation.link(page, label=link, container=column)


def _render_glance(ds, alerts):
    """The run in numbers, each linked to the page that lists them."""
    stats = glance_stats(ds, alerts)
    row1 = st.columns(4)
    _metric(row1[0], "Domains", f"{stats['Domains']:,}", "profile", "Profiles")
    _metric(row1[1], "IPs", f"{stats['IPs']:,}", "dns", "Hosting", "Unique IPs in passive DNS and Iris Investigate")
    _metric(row1[2], "ASNs", f"{stats['ASNs']:,}", "dns", "Hosting networks", "Hosting networks of the current IPs "
                                                                                "(Iris Investigate)")
    _metric(row1[3], "Name servers", f"{stats['Name servers']:,}", "dns", "Name servers")
    row2 = st.columns(4)
    _metric(row2[0], "Certificates", f"{stats['Certificates']:,}", "certs", "Certificates")
    _metric(row2[1], "Self-signed", f"{stats['Self-signed']:,}", tone="warn" if stats["Self-signed"] else None,
            help_text="Self-signed certificates, rated Critical to Low on the Certificates page")
    if navigation.page("certs") is not None:
        if row2[1].button("Self-Signed tab", key="summary_self_signed", type="tertiary",
                          icon=":material/verified_user:"):
            navigation.open_tab("certs", CERT_TAB_KEY, SELF_SIGNED_TAB)
    _metric(row2[2], "Hostnames", f"{stats['Hostnames']:,}", "hostnames", "Hostname Inventory",
            "Distinct names in passive DNS")
    _metric(row2[3], "Passive DNS records", f"{stats['Passive DNS records']:,}", "raw", "Records")


def _render_vpndb_glance(ds):
    """The VPNDB row of Analysis Details: the checked hosting IPs and the anonymizer exits among them."""
    table = ds.anonymizers
    if table is None or table.empty:
        return
    flagged = anonymizer_rows(table)
    ui.section("VPNDB", source="which VPN or proxy provider operates behind the hosting IPs",
               help="The run's public IPv4 hosting addresses checked in VPNDB. Shared exits identify the service, "
                     "not the actor; dedicated ones (few users) are worth pivoting on.")
    row3 = st.columns(4)
    _metric(row3[0], "IPs checked", f"{len(table):,}", "vpndb", "VPNDB page",
            "Current Iris IPs and passive DNS addresses of the domains (public IPv4, no CDN)")
    vpn = int(flagged["Category"].isin((VPN, PROXY, "Relay")).sum())
    residential = int((flagged["Category"] == RESIDENTIAL).sum())
    tor = int((flagged["Category"] == TOR).sum())
    _metric(row3[1], "VPN / proxy exits", f"{vpn:,}", tone="warn" if vpn else None,
            help_text="Commercial VPN, datacenter proxy and relay exits")
    _metric(row3[2], "Residential proxy exits", f"{residential:,}", tone="warn" if residential else None,
            help_text="Home or mobile connections rented out as proxy exits")
    _metric(row3[3], "Tor relays / exits", f"{tor:,}", tone="special" if tor else None)
    if not flagged.empty:
        shared = int(flagged.apply(shared_exit, axis=1).sum())
        st.caption(f"{len(flagged)} anonymizer exit(s)" + (f", {shared} shared (they identify the service, not the "
                                                           "actor)" if shared else ""))
        selectable_table(flagged[["IP", "Domains", "Category", "Provider", "Confidence", "Sharing", "IOC Value",
                                  "AS Organization", "Country"]], "summary_vpndb", table, ds=ds)


def _render_bgp_glance(ds):
    """The BGP row of Analysis Details: the hosting's routing in numbers and a short description (BGPDB)."""
    if ds.bgp_origins is None or ds.bgp_origins.empty:
        return
    found = bgp.findings(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes)
    stats = bgp.summary(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes, found)
    ui.section("BGP routing", source="who announces the hosting IPs, and whether the registries allow it",
               help="BGPDB's routing table history (about the last 30 days) for the run's public hosting IPs: the "
                     "announced prefix, the origin network, RPKI / IRR validity, the AS paths and the networks.")
    row = st.columns(4)
    _metric(row[0], "IPs routed", f"{stats['ips']:,}", "bgp", "BGP page")
    _metric(row[1], "Prefixes", f"{stats['prefixes']:,}", help_text="Announced blocks the hosting IPs are in")
    _metric(row[2], "Origin networks", f"{stats['origins']:,}", help_text="The ASes that usually announce them")
    _metric(row[3], "Routing findings", f"{stats['findings']:,}", tone="bad" if stats["findings"] else None,
            help_text="Origin conflicts, unauthorized origins, new prefixes, young networks, thin routes")
    ui.show(ui.pills(finding_pills(found), left=True))
    st.caption("What it means, finding by finding, is at the top of the BGP page.")


def _render_hunt_pointer(alerts, leads, start):
    """
    Where the hunting goes on from here, in one box: open alerts to decide, suggested steps and strong leads. The work
    itself (alert decisions, what to check next, the suggested hunt, more leads) is on the Hunt map.
    """
    counts = triage_counts(alerts)
    open_count = counts["New"] + counts["Investigating"]
    branches = [lead for lead in leads if not lead["Stop"]]
    hunt_map = navigation.page("hunt_tree") is not None
    ui.section("Where to go next", help="The hunting work of this run (alert decisions, what to check next, the suggested hunt "
                             "and the leads to follow) is on the Hunt map, next to the map of the hunt it grows."
                             + ("" if hunt_map else " The Hunt map is part of Analyst mode (sidebar)."))
    with st.container(border=True):
        parts = [f"**{open_count:,}** open alert(s) to decide" if not alerts.empty else "no alerts",
                 f"**{len(start)}** indicator(s) to confirm first" if start else "",
                 f"**{len(branches)}** lead(s) worth following" if branches else "no lead worth following"]
        st.markdown(" · ".join(p for p in parts if p))
        if start:
            first = start[0]
            st.caption(f"Start with the {KIND_LABELS.get(first['kind'], first['kind'])} `{first['value']}`: {md_escape(first['why'])}")
        with st.container(horizontal=True):
            if hunt_map and st.button(
                    "Open the Hunt map", key="summary_hunt_map", icon=":material/account_tree:", type="primary",
                    help="Next steps, the suggested hunt and leads to follow, with the map of this hunt (no API "
                         "call)"):
                navigation.open_tab("hunt_tree", "hunt_map_tab", "This hunt")
            if open_count:
                navigation.link("alerts", label="Review the open alerts")
        if not hunt_map:
            st.caption("Turn on *Analyst mode* in the sidebar for the Hunt map: what to check next, the suggested hunt "
                       "and the leads.")


def _render_clusters(correlation):
    callouts = cluster_callouts(correlation)
    if not callouts:
        return
    ui.section("Linked domains", len(callouts), help="Domains that share a certificate, public key or tracker, or "
                                                     "both an IP and a name server: probably run by the same operator.")
    ui.show(linked_card(callouts))
    navigation.jump_button("dns", "Infrastructure clusters and graph", {"dns_tab": "Campaign & hosting",
                                                                        navigation.SCROLL_TAB_KEY: "Campaign & hosting"},
                           button_key="summary_clusters", type="tertiary", icon=":material/hub:")


def _render_domains(profiles, alerts, verdicts, anonymizers=None):
    ui.section("Domains", len(profiles) if profiles is not None else None, help="Select a domain to open its profile. Risk drivers: the parts of the Unified Risk "
                                                                            "score, largest first (0.4 × the DomainTools score, 0.3 × each risk vector, with "
                                 "its most severe alert).")
    overview = domain_overview(profiles, alerts, verdicts, anonymizers)
    if not enabled() and overview["Domain"].map(has_ace).any():   # switch off: the Unicode form next to xn-- names
        overview.insert(1, "Unicode", overview["Domain"].map(lambda d: to_unicode(d) if has_ace(d) else ""))
    event = st.dataframe(overview, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                         key=selection_key("summary_domains", overview["Domain"]), column_config={
        "Unified Risk": st.column_config.ProgressColumn("Unified risk", min_value=0, max_value=100, format="%d"),
        "Verdict": st.column_config.Column("Verdict", help="Your verdict on the domain (Domain profile)"),
        "Alerts": st.column_config.NumberColumn("Alerts"),
        "Open": st.column_config.NumberColumn("Open", help="Alerts not yet marked Benign or Malicious"),
        "Worst Severity": st.column_config.Column("Worst severity"),
        "Top Alert": st.column_config.Column("Top alert", width="medium"),
        "VPNDB": st.column_config.Column("VPNDB", width="medium", help="The domain's checked IPs VPNDB attributes to "
                                                                      "a VPN, proxy or Tor exit, and by whom"),
        "Risk Drivers": st.column_config.Column("Risk drivers", width="large",
                                                help="Points each part adds to the Unified Risk score"),
    })
    rows = selected_rows(event, overview)
    if rows:
        navigation.jump_button("profile", f"Open the profile of {display_name(overview.iloc[rows[0]]['Domain'])}",
                               {"profile_domain": overview.iloc[rows[0]]["Domain"]}, button_key="summary_open_profile",
                               type="primary", icon=":material/domain:")


def _render_top_alerts(alerts, ds=None, outside_slot=None):
    ui.section("Top alerts", len(alerts), help="The ten most severe active alerts with their triage status. The Alerts "
                                               "page has all of them with their evidence.")
    if alerts.empty:
        st.caption("No active alerts in the analysis window.")
        if outside_slot:
            outside_slot()
        return
    top = alerts.assign(_r=alerts["Severity"].map(SEVERITY_RANK).fillna(9)).sort_values("_r").head(10)
    shown = top[[c for c in ("Domain", "Threat Type", "Severity", "Confidence", "Status", "Category")
                 if c in top.columns]].copy()
    shown["Severity"] = [f"{SEVERITY_ICONS.get(sev, '')} {sev}" for sev in shown["Severity"]]
    picked = st.dataframe(shown, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                          key="summary_top_alerts")
    rows = picked.selection.rows if picked is not None else []
    if rows:   # a picked alert opens Alerts filtered to its rule (the pick is dropped, so coming back stays here)
        threat_type = shown.iloc[rows[0]]["Threat Type"]
        del st.session_state["summary_top_alerts"]
        navigation.go("alerts", **{THREAT_TYPE_KEY: [threat_type]})
    st.caption("Pick a row to open Alerts filtered to that finding.")
    if outside_slot:   # the detections the analysis window hides
        outside_slot()
    with st.container(horizontal=True, vertical_alignment="center"):   # three buttons of one kind: one line
        navigation.jump_button("alerts", f"All {len(alerts):,} alert(s) with their evidence",
                               button_key="summary_all_alerts", type="tertiary", icon=":material/warning:")
        if ds is not None and ds.bgp_origins is not None and not ds.bgp_origins.empty \
                and not bgp.findings(ds.bgp_origins, ds.bgp_asns, ds.bgp_routes).empty:
            bgp_alerts_button("summary_bgp")
        if ds is not None and ds.anonymizers is not None and not anonymizer_rows(ds.anonymizers).empty:
            alerts_button("summary_vpndb")


def category_figure(counts):
    """Alerts by category, stacked by severity (alerts_by_category); also used by the report."""
    fig = px.bar(counts, x="Alerts", y="Category", color="Severity", orientation="h",
                 color_discrete_map=HEATMAP_SEVERITY_COLORS,
                 category_orders={"Severity": SEVERITY_ORDER, "Category": list(counts["Category"].cat.categories)})
    fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), legend_title_text="", yaxis_title="",
                      xaxis_title="", legend=dict(orientation="h", y=1.02, yanchor="bottom", x=0))
    return fig


def activity_figure(activity):
    """Events per week by activity (weekly_activity); also used by the report."""
    fig = px.line(activity, x="Week", y="Events", color="Activity", markers=False)
    fig.update_layout(margin=dict(t=10, l=10, r=10, b=10), legend_title_text="", xaxis_title="",
                      legend=dict(orientation="h", y=-0.25))
    return fig


def _render_categories(alerts):
    ui.section("Alerts by category", help="Where the risk comes from, coloured by severity")
    counts = alerts_by_category(alerts)
    if counts.empty:
        st.caption("No alerts.")
    else:
        chart(category_figure(counts), key="summary_categories",
              height=max(220, 40 * counts["Category"].nunique() + 120))


def _render_shared(ds):
    ui.section("Top shared infrastructure", help="The most used hosting networks, registrars, name servers and "
                                                 "certificate issuers. Shared: two or more of your domains use it, a "
                                                 "lead to one operator unless it is a big provider.")
    shared = shared_infrastructure(ds)
    if shared.empty:
        st.caption("No hosting, registrar, name server or issuer data.")
    else:
        st.dataframe(shared, hide_index=True, width="stretch", height=min(420, 35 * (len(shared) + 1) + 3),
                     column_config={"Shared": st.column_config.CheckboxColumn("Shared"),
                                    "Domains": st.column_config.NumberColumn("Domains"),
                                    "Domain List": st.column_config.Column("Domains using it", width="medium")})


def _render_activity(ds):
    activity = weekly_activity(ds)
    ui.section("Activity per week", help="Registrations, name-server and IP changes, new certificates and new "
                                         "hostnames of all domains together (the last 52 weeks of the analysis "
                                         "window). Bursts stand out.")
    if activity.empty:
        st.caption("No dated activity in the analysis window.")
    else:
        chart(activity_figure(activity), key="summary_activity", height=260)
    ui.show(lifecycle_card(lifecycle_stats(ds)))


def _dated(items, limit=5, plain=False):
    return ", ".join(f"{name if plain else md_escape(name)} ({when:%Y-%m-%d})" for name, when in items[:limit]) + \
        (f" … +{len(items) - limit}" if len(items) > limit else "")


def _render_health(ds):
    health = data_health(st.session_state.get("collected").statuses if st.session_state.get("collected") else [],
                         st.session_state.get(PROGRESS_KEY))
    ui.section("Data health", help="How the run's lookups went: answered, partial (stopped at a limit), no data, "
                                   "failed, or served from the cache.")
    ui.show(health_card(health))
    render_history_cap_notice(ds.selected_domains, compact=True)
    if health["Partial"]:
        st.caption("Partial: a lookup stopped at its limit, so older records may be missing.")
    navigation.link("sources", label="Every lookup's status")


def _render_since_last_run(view, new_alerts, targets):
    watch = find_watch(targets)
    ui.section("What's new since the last analysis", help="Compared with the previous saved analysis of this "
                                                            "exact target list. Watch the list to rerun it from Run "
                                                            "History and see only what changed.")
    c_watch, c_note = st.columns([1.2, 4], vertical_alignment="center")
    if watch:
        c_note.caption(f"Watched as **{md_escape(watch['name'])}** (Runs → Compare & trends → Watched lists).")
        if c_watch.button("Stop watching", key="summary_unwatch", icon=":material/visibility_off:"):
            remove_watch(targets)
            st.rerun()
    elif c_watch.button("Watch this list", key="summary_watch", icon=":material/visibility:",
                        help="Saves the target list so you can rerun it from Runs → Compare & trends; each rerun shows what is "
                             "new here."):
        save_watch(", ".join(targets[:3]) + (f" +{len(targets) - 3}" if len(targets) > 3 else ""), targets)
        st.toast("Watching this target list.")
        st.rerun()
    if not view.previous_snapshot:
        st.caption("No earlier run of this target list yet: the next run shows what changed.")
        return
    diff = view.artifact_diff
    added = diff[diff["Change"] == "Added"] if diff is not None and not diff.empty else pd.DataFrame(
        columns=["Domain", "Artifact", "Value", "Change"])
    tiles = [ui.stat("New alerts", f"{new_alerts:,}", tone="bad" if new_alerts else None),
             ui.stat("Resolved", f"{len(view.resolved):,}", tone="good" if len(view.resolved) else None)]
    tiles += [ui.stat(f"New {kind.lower()}s" if kind != "MX" else "New MX", f"{int((added['Artifact'] == kind).sum()):,}")
              for kind in DIFF_KINDS]
    ui.show(ui.stats(tiles))
    if not added.empty:
        with st.expander(f"{len(added):,} new value(s)"):
            st.dataframe(added[["Domain", "Artifact", "Value"]], hide_index=True, width="stretch")
    if new_alerts:
        new = view.active[view.new_mask.reindex(view.active.index, fill_value=False)]
        st.dataframe(new[["Domain", "Threat Type", "Severity", "Confidence"]], hide_index=True, width="stretch")
    navigation.link("history", label="Compare runs")


def render_summary(ctx, window_banner, outside_slot=None):
    """
    The Summary in groups: Overview (summary bar, scores, what the run covers, VPNDB and BGP in numbers, the domains),
    Alerts (top alerts, the detections outside the window, alerts by category), Infrastructure (linked domains, shared
    infrastructure, JA4X), Hunt, Activity (per week, lifecycle) and This run (what is new, data health).
    """
    ds, view, profiles = ctx.ds, ctx.view, ctx.profiles
    alerts = view.active
    verdicts = domain_verdicts(load_triage(), ds.selected_domains)
    cutoff = ctx.thresholds["high_risk_score"]
    st.header("Summary", help="The analysis in groups: an overview with every domain, the alerts, where the hunt goes "
                              "next, the infrastructure, the activity, and what changed since the last analysis.")
    if ip_check_only(ds):   # IP check use case: VPNDB verdicts only
        render_ip_check(ds, alerts)
        render_use_case_plan()
        return
    window_banner()
    _render_hunt_trail()

    ui.group("Overview", help="What this analysis covers, in the analysis window: the domains, their scores and the "
                              "records. Each number links to the page that lists it.")
    overview = domain_overview(profiles, alerts, verdicts, ds.anonymizers)
    ui.show(summary_hero(glance_stats(ds, alerts), overview, cutoff), ui.stats(kpi_tiles(profiles, cutoff)))
    _render_glance(ds, alerts)
    _render_vpndb_glance(ds)
    _render_bgp_glance(ds)
    _render_domains(profiles, alerts, verdicts, ds.anonymizers)
    render_address_targets(ds, list(ctx.collected.targets), cutoff)
    if ds.prefixes is not None and not ds.prefixes.empty:   # CIDR targets (VPNDB)
        render_networks(ds)

    ui.group("Alerts")
    _render_top_alerts(alerts, ds, outside_slot)
    _render_categories(alerts)

    ui.group("Infrastructure")
    _render_clusters(ctx.threats.correlation)
    _render_shared(ds)
    render_ja4x_notes(ds.ssl_all_utc if not ds.ssl_all_utc.empty else ds.ssl, "summary_ja4x", window_ssl=ds.ssl)

    ui.group("Hunt")
    leads, start, _ = plan(ds, alerts)   # also keeps the suggested steps with the run, for the Hunt map
    _render_hunt_pointer(alerts, leads, start)
    render_use_case_plan()

    ui.group("Activity")
    _render_activity(ds)

    ui.group("This run")
    new_alerts = int(view.new_mask.sum()) if view.new_mask is not None else 0
    _render_since_last_run(view, new_alerts, list(ctx.collected.targets))
    _render_health(ds)
    render_last_collection()
