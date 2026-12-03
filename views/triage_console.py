"""
Alerts page → Triage layout: a split-pane console. The detection queue on the left (most severe first, narrowed by
the page's Status and Threat type filters); the picked alert in an inspector on the right: what fired and why, its
ATT&CK techniques, the infrastructure path behind it (domain → IP → prefix → origin network, with RPKI / IRR and
VPNDB), its indicators to copy, the evidence, your verdict and the next moves (profiles, DNSDB, suppress). No lookup:
the loaded run only.
"""
import pandas as pd
import streamlit as st

from core import alert_path
from core.alert_grouping import alert_evidence
from core.helpers import is_ip_address
from core.intel_data import SEVERITY_ICONS
from core.next_steps import SEVERITY_RANK
from core.persistence import add_suppression
from core.timezone import apply_tz_shift
from core.triage import STATUS_COLORS, STATUS_HELP, STATUSES, set_status
from views import navigation, ui
from views.alert_tools import _tactic_rows
from views.common import selected_rows, selection_key
from views.ip_card import category_tone

QUEUE_COLUMNS = ["Severity", "Domain", "Threat Type", "Confidence", "Status"]
QUEUE_SHOWN = ["Severity", "Domain", "Threat Type"]   # the narrow queue: the inspector has the rest


def queue(alerts, statuses=()):
    """The alerts to triage, most severe first (then by domain and finding); only `statuses` when given."""
    if alerts is None or alerts.empty:
        return pd.DataFrame(columns=QUEUE_COLUMNS)
    shown = alerts if not statuses or "Status" not in alerts else alerts[alerts["Status"].isin(statuses)]
    rank = shown["Severity"].map(SEVERITY_RANK).fillna(9)
    return shown.assign(_r=rank).sort_values(["_r", "Domain", "Threat Type"], kind="stable").drop(columns="_r")


def techniques(alert):
    """["T1583.001 Domains (Resource Development)", ...]: the alert's ATT&CK techniques with name and tactic."""
    rows = _tactic_rows(pd.DataFrame([alert])) if "MITRE ATT&CK" in alert else pd.DataFrame()
    return [" ".join(p for p in (r["Technique"], r["Name"], f"({r['Tactic']})") if p) for _, r in rows.iterrows()] \
        if not rows.empty else []


def alert_card(alert):
    """What fired and why: the finding, its domain, severity / confidence / status / category pills and the logic."""
    severity, status = str(alert.get("Severity", "")), str(alert.get("Status", "New") or "New")
    pills = [(severity, ui.severity_tone(severity))]
    pills += [(f"Confidence: {alert['Confidence']}", "neutral")] if alert.get("Confidence") else []
    pills += [(status, ui.tone_of(STATUS_COLORS.get(status, "gray")))]
    first = pd.to_datetime(alert.get("First Detected"), errors="coerce")
    tags = techniques(alert)
    return ui.card(alert.get("Threat Type", ""), alert.get("Domain", ""), [
        ("ATT&CK", ui.chips(tags, mono=False) if tags else ""),
        ("Category", alert.get("Category", "")),
        ("First detected", f"{first:%Y-%m-%d %H:%M}" if pd.notna(first) else ""),
        ("Runs seen", alert.get("Runs Seen", "")),
        ("Occurrences", alert.get("Occurrences", "")),
        ("Your note", alert.get("Triage Note", ""))],
        tone=ui.severity_tone(severity), status=pills, lead=alert.get("Threat Logic", ""))


def _route_pill(status):
    return ui.pill(status, ui.tone_of(status)) if status else None


def path_card(domain, rows):
    """The infrastructure behind the alert, one chain per address: domain → IP → prefix → origin → status, VPNDB."""
    if rows is None or rows.empty:
        return ui.card("Infrastructure path", "BGP routing and VPNDB of the run",
                       empty="The alert names no IP and the domain has no current hosting IP in Iris Investigate.")
    chains = []
    for row in rows.to_dict("records"):
        origin = " ".join(p for p in (row["Origin"], row["AS Name"]) if p)
        vpn = ui.pill(row["VPNDB"], category_tone(row["VPNDB"].split(" · ")[0])) if row["VPNDB"] else None
        note = row["Seen As"] + ("" if row["Prefix"] else " · no routing in the run")
        ip = None if row["IP"] == domain else row["IP"]   # an alert on an IP target starts at the IP
        others = [ui.pill(f"also {o}", "bad" if "Unauthorized" in o else "neutral")
                  for o in row["Other Origins"].split(", ")[:3] if o]
        chains.append(ui.path([domain, ip, row["Prefix"], origin, _route_pill(row["Status"]), *others, vpn], note))
    bad = (rows["Status"] == "Unauthorized").any() or rows["Other Origins"].str.contains("Unauthorized").any()
    exits = rows["VPNDB"].map(lambda v: category_tone(v.split(" · ")[0]) in ("warn", "special")).any()
    return ui.card("Infrastructure path", "BGP routing and VPNDB of the run", body=ui.Html("".join(chains)),
                   tone="bad" if bad else "warn" if exits else "info")


def indicators(alert, rows):
    """The values to copy: the evidence's pivotable artifacts, then the addresses on the path."""
    evidence = alert_evidence(pd.DataFrame([alert]))
    values = [str(v) for v in evidence["Artifact"].dropna() if str(v).strip()] if not evidence.empty else []
    values += list(rows["IP"]) if rows is not None and not rows.empty else []
    return list(dict.fromkeys(values))


@st.fragment
def render_console(alerts, ds, timezone="UTC"):
    """The split-pane triage console (a fragment: picking a row reruns only the console). The page's Status and
    Threat type filters above narrow the queue."""
    shown = queue(alerts)
    if shown.empty:
        return
    left, right = st.columns([1, 2.2], gap="medium")
    with left:
        ui.section("Detection queue", len(shown), help="Most severe first. Pick a row to inspect it on the right.")
        table = shown[[c for c in QUEUE_SHOWN if c in shown]].copy()
        table["Severity"] = [SEVERITY_ICONS.get(s, "") or s for s in table["Severity"]]
        event = st.dataframe(
            table, hide_index=True, width="stretch", height=min(640, 35 * (len(table) + 1) + 3), on_select="rerun",
            selection_mode="single-row",
            key=selection_key("triage_queue", shown["Domain"] + "|" + shown["Threat Type"]),
            column_config={"Severity": st.column_config.TextColumn("", width=32, help="Severity"),
                           "Threat Type": st.column_config.TextColumn("Finding", width="medium")})
    rows = selected_rows(event, table)
    alert = shown.iloc[rows[0] if rows else 0].to_dict()
    with right:
        ui.section("Inspector", help="The picked alert (the first one until you pick a row): why it fired, the "
                                     "infrastructure behind it, its indicators and evidence, your verdict.")
        if not rows:
            st.caption("Showing the most severe alert; pick a row to inspect another.")
        _render_inspector(alert, ds, timezone)


def _render_inspector(alert, ds, timezone):
    domain = str(alert.get("Domain", ""))
    key = f"{domain}|{alert.get('Threat Type', '')}"
    path = alert_path.infra_path(ds, alert)
    ui.show(alert_card(alert), path_card(domain, path))
    _render_verdict(alert, key)
    values = indicators(alert, path)
    if values:
        st.markdown(f"**Indicators** ({len(values)})", help="The evidence's artifacts and the addresses on the path, "
                                                          "one per line; the copy icon copies them all.")
        st.code("\n".join(values), language=None, height=min(220, 26 * len(values) + 30))
    evidence = apply_tz_shift(alert_evidence(pd.DataFrame([alert])), ["Time"], timezone)
    with st.expander(f"Evidence ({len(evidence)})", icon=":material/description:", expanded=True):
        st.dataframe(evidence[["Time", "Field", "Value", "Artifact"]], hide_index=True, width="stretch",
                     column_config={"Time": st.column_config.DatetimeColumn(f"Time ({timezone})",
                                                                           format="YYYY-MM-DD HH:mm")})
    if str(alert.get("Triggering IOCs") or "").strip():
        with st.expander("Raw IOC text", icon=":material/data_object:"):
            st.code(str(alert["Triggering IOCs"]), language="text")
    _render_actions(alert, domain, path, key)


def _render_verdict(alert, key):
    """Your verdict on this alert (dt_triage.json), as on the grouped layout."""
    current = str(alert.get("Status", "New") or "New")
    with st.form(f"triage_console_form::{key}", border=False):
        status = st.segmented_control("Verdict", STATUSES, default=current if current in STATUSES else "New",
                                      key=f"triage_console_status::{key}", help=STATUS_HELP)
        note = st.text_input("Note", value=str(alert.get("Triage Note", "") or ""),
                             key=f"triage_console_note::{key}",
                             placeholder="Why: e.g. known vendor, confirmed phishing kit, ticket number")
        if st.form_submit_button("Save verdict", type="primary", icon=":material/gavel:"):
            set_status([(alert["Domain"], alert["Threat Type"])], status or "New", note)
            st.toast(f"Marked {status or 'New'}.")
            st.rerun()


def _render_actions(alert, domain, path, key):
    from views.threat_profile_view import open_button as open_threat
    with st.container(horizontal=True, vertical_alignment="center"):
        open_threat(domain, key=f"triage_console_threat::{key}")
        if not is_ip_address(domain):
            navigation.jump_button("profile", "Domain profile", {"profile_domain": domain},
                                   button_key=f"triage_console_profile::{key}", type="tertiary",
                                   icon=":material/domain:")
        address = domain if is_ip_address(domain) else (path["IP"].iloc[0] if not path.empty else None)
        if address:
            from views.ip_profile_view import open_button
            open_button(address, label=f"IP profile ({address})", key=f"triage_console_ip::{key}")
        if st.button("Search in DNSDB", key=f"triage_console_dnsdb::{key}", type="tertiary",
                     icon=":material/saved_search:", help="Opens the DNSDB page with *.domain, ready to Search "
                                                         "(one DNSDB query)"):
            from views.dnsdb_view import open_search
            open_search(domain if is_ip_address(domain) else f"*.{domain}")
        if st.button("Suppress", key=f"triage_console_suppress::{key}", type="tertiary",
                     icon=":material/notifications_off:",
                     help="Hides this finding for this domain (Manage Suppressions below undoes it)"):
            add_suppression(domain, alert["Threat Type"], "Suppressed from the triage console")
            st.rerun()
