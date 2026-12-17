"""
Results toolbar: one row under the status line of every results page, shown once a run or dataset is loaded. It
fine-tunes what the pages show from the data already collected, with no new lookups: the analysis window, the
domains, the hosting network (BGPDB origin, VPNDB verdict), a hostname focus, the record types, the alert severities and confidences, and the most used detection
thresholds. Each change re-runs the detection rules on the loaded data and updates every page.

Every filter lives in its own session-state key (the source of truth), so the analysis is built once per app run,
before the page draws, and keeps the choices while a page without the toolbar is open. The widgets have keys of their
own (WIDGET_PREFIX + the filter's key), set from the filter before they are drawn and copied back when changed: a
widget's state is dropped by Streamlit on pages that do not draw it and can be resent by the browser, so it never
holds the filter itself. Every filter in force is listed under the toolbar, each with its own remove button, and
Reset filters clears them all.
"""
import dataclasses
from dataclasses import dataclass, field

import pandas as pd
import streamlit as st

from config import THRESHOLD_SPECS
from core import bgp
from core.helpers import md_escape
from core.hostnames import focus_from_hostnames
from core.intel_data import CONFIDENCE_ORDER, SEVERITY_ORDER
from core.use_cases import history_period_days
from core.window import CUSTOM_RANGE, DEFAULT_WINDOW
from views import navigation
from views.idn_display import display_name
from views.sidebar import _hostname_options, focus_key, is_analyst, render_analysis_window, run_again

SEVERITY_KEY, CONFIDENCE_KEY = "flt_severity", "flt_confidence"
# The Alerts page's own filters (views.alert_tools): listed under the toolbar on that page, cleared by Reset filters
ALERT_STATUS_KEY, ALERT_TYPE_KEY, ALERT_SEARCH_KEY, ALERT_NEW_KEY = ("flt_status", "flt_threat_type", "flt_alert_search",
                                                                     "flt_only_new")
ALERT_NEW_APPLIES_KEY = "flt_only_new_applies"   # False while no earlier run lets "first detected only" apply
CERT_FOCUS_KEY = "cert_focus"   # views.ssl_view.CERT_FOCUS_KEY: the Certificates page narrowed to one certificate / JA4X
# the thresholds analysts change most, in the toolbar's Detection popover; every one is on Settings
COMMON_THRESHOLDS = ("risk_score", "high_risk_score", "nrd_days", "flux_ips", "entropy")
SPECS = {spec.key: spec for spec in THRESHOLD_SPECS}


@dataclass
class ViewFilters:
    domains: list = field(default_factory=list)       # the domains (and IP / CIDR targets) the pages show
    dh_types: list = field(default_factory=list)      # Domain History record types kept
    pdns_types: list = field(default_factory=list)    # passive DNS record types kept
    host_focus: dict = field(default_factory=dict)    # {apex: [hostnames]}; empty: every hostname
    severities: list = field(default_factory=lambda: list(SEVERITY_ORDER))
    confidences: list = field(default_factory=lambda: list(CONFIDENCE_ORDER))


def _marker():
    return st.session_state.get("run_created") or "run"


def domains_key():
    return f"view_domains::{_marker()}"


def dh_key():
    return f"view_dh_types::{_marker()}"


def pdns_key():
    return f"view_pdns_types::{_marker()}"


def asn_key():
    return f"view_asns::{_marker()}"


def vpndb_key():
    return f"view_vpndb::{_marker()}"


def _split(value):
    return {d.strip() for d in str(value).split(",") if d.strip()}


def network_options(collected):
    """
    ({ASN: label}, {ASN: domains}, {VPNDB verdict: domains}) of the loaded run: the usual BGP origin network of each
    domain's hosting IPs (BGPDB) and the VPNDB verdict of each (VPN, Tor, Not anonymous, ...). Empty without that data.
    """
    labels, by_asn, by_verdict = {}, {}, {}
    origins = getattr(collected, "bgp_origins", None)
    if origins is not None and not origins.empty:
        for _, row in bgp.main_origins(origins).iterrows():
            labels.setdefault(row["Origin"], f"{row['Origin']} {row['AS Name']}".strip())
            by_asn.setdefault(row["Origin"], set()).update(_split(row["Domains"]))
    checked = getattr(collected, "anonymizers", None)
    if checked is not None and not checked.empty and "Category" in checked:
        for _, row in checked.iterrows():
            if row["Category"]:
                by_verdict.setdefault(str(row["Category"]), set()).update(_split(row["Domains"]))
    return labels, by_asn, by_verdict


def network_domains(collected, asns, verdicts):
    """
    The domains whose hosting matches the Network filter: any picked origin network AND any picked VPNDB verdict
    (a group left empty does not filter). None when nothing is picked.
    """
    if not asns and not verdicts:
        return None
    _, by_asn, by_verdict = network_options(collected)
    keep = None
    for picked, index in ((asns, by_asn), (verdicts, by_verdict)):
        if picked:
            found = set().union(*(index.get(value, set()) for value in picked))
            keep = found if keep is None else keep & found
    return keep


def filter_options(collected):
    """(domains and IP / CIDR targets, Domain History record types, passive DNS record types) of the loaded run."""
    found = []
    for frame in (collected.dh, collected.pdns, collected.ssl):
        if not frame.empty:
            found.extend(frame["Domain"].dropna().unique())
    checked = getattr(collected, "anonymizers", None)
    if checked is not None and not checked.empty:   # IP targets checked in VPNDB (IP check use case)
        found.extend(ip for ip in checked["IP"] if ip in collected.targets)
    ranges = getattr(collected, "prefixes", None)
    if ranges is not None and not ranges.empty:   # CIDR targets (VPNDB)
        found.extend(ranges["CIDR"])
    present = set(found)
    domains = list(dict.fromkeys(d for d in collected.targets if d in present)) + sorted(present - set(collected.targets))
    dh = sorted(collected.dh["Field"].dropna().unique()) if not collected.dh.empty else []
    pdns = sorted(collected.pdns["Field"].dropna().unique()) if not collected.pdns.empty else []
    return domains, dh, pdns


WIDGET_PREFIX = "w::"   # a filter's widget key: WIDGET_PREFIX + the filter's own key


def _keep(key, allowed, default):
    """The value of filter `key` (`default` while it was never set), limited to `allowed`. The stored value is left
    as it is: a value out of `allowed` now (a hostname of a domain filtered out) comes back with its domain."""
    value = st.session_state.get(key, default)
    allowed = set(allowed)
    return [v for v in (value or []) if v in allowed]


def _store(key):
    """A filter widget's callback: its value becomes the filter's."""
    st.session_state[key] = list(st.session_state.get(WIDGET_PREFIX + key) or [])


def _filter_select(container, label, options, key, default=(), **kwargs):
    """A multiselect for filter `key`: drawn from the filter's value (`default` while never set), written back on
    change. Returns the picked values."""
    state = st.session_state
    widget = WIDGET_PREFIX + key
    value = _keep(key, options, list(default))
    if state.get(widget) != value:   # before the widget is drawn: setting its state is allowed here
        state[widget] = value
    return container.multiselect(label, options, key=widget, on_change=_store, args=(key,), **kwargs)


def _clear_button(container, keys, label, button_key, values=None):
    """Clear inside a filter's popover, when the filter narrows anything."""
    container.button(label, key=button_key, on_click=_set_filters, args=(values or dict.fromkeys(keys, []),),
                     icon=":material/filter_alt_off:", type="tertiary")


def _set_filters(values):
    """Callback: sets filters ({key: value}) and drops their widgets' state, so the widgets show the new values."""
    for key, value in values.items():
        st.session_state[key] = value
        st.session_state.pop(WIDGET_PREFIX + key, None)


def _focus_options(collected, domains):
    selected = set(domains)
    return [h for h, apex in _hostname_options(collected) if apex in selected]


def filter_state(collected):
    """
    The filters picked for the loaded run (all domains, record types, hostnames, severities and confidences until
    narrowed). Read before the page draws: the toolbar's widgets write the same session state.
    """
    all_domains, all_dh, all_pdns = filter_options(collected)
    domains = _keep(domains_key(), all_domains, []) or all_domains
    labels, _, by_verdict = network_options(collected)
    matching = network_domains(collected, _keep(asn_key(), labels, []), _keep(vpndb_key(), by_verdict, []))
    if matching is not None and any(d in matching for d in domains):   # no match: the filter is not applied
        domains = [d for d in domains if d in matching]
    dh = _keep(dh_key(), all_dh, []) or all_dh
    pdns = _keep(pdns_key(), all_pdns, []) or all_pdns
    if not is_analyst():   # the simple mode keeps every record type
        dh, pdns = all_dh, all_pdns
    hostnames = _focus_options(collected, domains)
    initial = [h for hosts in (getattr(collected, "host_focus", None) or {}).values() for h in hosts]
    focus = _keep(focus_key(), hostnames, initial) if hostnames else []
    severities = _keep(SEVERITY_KEY, SEVERITY_ORDER, list(SEVERITY_ORDER))
    confidences = _keep(CONFIDENCE_KEY, CONFIDENCE_ORDER, list(CONFIDENCE_ORDER))
    return ViewFilters(domains, dh, pdns, focus_from_hostnames(focus), severities, confidences)


def filter_alerts(view, filters):
    """The alert view with only the picked severities and confidences (risk scores still count every alert)."""
    active = view.active
    if active.empty or (len(filters.severities) == len(SEVERITY_ORDER)
                        and len(filters.confidences) == len(CONFIDENCE_ORDER)):
        return view
    keep = active["Severity"].isin(filters.severities) & active["Confidence"].isin(filters.confidences)
    changes = {"active": active[keep]}
    for name in ("new_mask", "first_detected_mask"):
        mask = getattr(view, name, None)
        if isinstance(mask, pd.Series):
            changes[name] = mask[keep.reindex(mask.index, fill_value=False)]
    return dataclasses.replace(view, **changes)


def _changed_thresholds():
    return [spec for spec in THRESHOLD_SPECS if st.session_state.get(spec.state_key, spec.default) != spec.default]


def _reset_filters(collected=None):
    """Every filter back to showing everything, the default thresholds, no BGP focus (the analysis window stays)."""
    _set_filters({**dict.fromkeys((domains_key(), dh_key(), pdns_key(), focus_key(), asn_key(), vpndb_key()), []),
                  SEVERITY_KEY: list(SEVERITY_ORDER), CONFIDENCE_KEY: list(CONFIDENCE_ORDER)})
    st.session_state.pop(VPNDB_FOCUS_KEY, None)
    st.session_state.pop(CERT_FOCUS_KEY, None)
    _clear_alert_page()
    _reset_thresholds()


def _clear_alert_page():
    """The Alerts page's status, threat type, search and first-detected filters back to everything."""
    from core.triage import STATUSES
    state = st.session_state
    state[ALERT_STATUS_KEY], state[ALERT_TYPE_KEY] = list(STATUSES), []
    state[ALERT_SEARCH_KEY], state[ALERT_NEW_KEY] = "", False
    from views.alert_tools import clear_heatmap
    clear_heatmap()


def _clear_heatmap():
    from views.alert_tools import clear_heatmap
    clear_heatmap()


def _alert_statuses():
    from core.triage import STATUSES
    return list(STATUSES)


def _clear_window():
    st.session_state["analysis_window"] = DEFAULT_WINDOW


def clear_filter(name):
    """Callback of a chip under the toolbar: removes the one filter `name` (as active_filters names it)."""
    clearers = {
        "Window": _clear_window,
        "Domains": lambda: _set_filters({domains_key(): []}),
        "Network": lambda: _set_filters({asn_key(): [], vpndb_key(): []}),
        "Hostnames": lambda: _set_filters({focus_key(): []}),
        "Record types": lambda: _set_filters({dh_key(): [], pdns_key(): []}),
        "Alerts": lambda: _set_filters({SEVERITY_KEY: list(SEVERITY_ORDER), CONFIDENCE_KEY: list(CONFIDENCE_ORDER)}),
        "Detection": _reset_thresholds,
        "Filtered from BGP": _clear_vpndb_focus,
        "Alert status": lambda: st.session_state.__setitem__(ALERT_STATUS_KEY, _alert_statuses()),
        "Threat type": lambda: st.session_state.__setitem__(ALERT_TYPE_KEY, []),
        "Alert search": lambda: st.session_state.__setitem__(ALERT_SEARCH_KEY, ""),
        "First detected only": lambda: st.session_state.__setitem__(ALERT_NEW_KEY, False),
        "Heatmap cells": _clear_heatmap,
        "Certificate focus": lambda: st.session_state.pop(CERT_FOCUS_KEY, None),
    }
    clearers.get(name, lambda: None)()


def _reset_thresholds():
    for spec in THRESHOLD_SPECS:
        st.session_state[spec.state_key] = spec.default


def _count(picked, total, noun):
    return f"{noun} · all" if not picked or len(picked) == total else f"{noun} · {len(picked)} of {total}"


def render_results_toolbar(collected, filters):
    """The toolbar row: every control changes the pages at once, from the loaded data (no API query)."""
    all_domains, all_dh, all_pdns = filter_options(collected)
    state = st.session_state
    with st.container(horizontal=True, wrap=True, vertical_alignment="bottom", gap="small", key="results_toolbar"):
        render_analysis_window(st, width=190)
        with st.popover(_count(_keep(domains_key(), all_domains, []), len(all_domains), "Domains"), icon=":material/language:",
                        help="Only these domains (and IP or CIDR targets) on every page"):
            picked = _filter_select(st, "Domains", all_domains, domains_key(), format_func=display_name,
                                    placeholder=f"All {len(all_domains)} domains")
            if picked:
                _clear_button(st, [domains_key()], "Show every domain", "toolbar_clear_domains")
        hostnames = _focus_options(collected, filters.domains)
        if hostnames:
            focus = [h for hosts in (filters.host_focus or {}).values() for h in hosts]
            with st.popover(f"Hostnames · {len(focus)}" if focus else "Hostnames · all", icon=":material/dns:",
                            help="Focus on chosen hostnames"):
                initial = [h for hosts in (getattr(collected, "host_focus", None) or {}).values() for h in hosts]
                picked = _filter_select(
                    st, "Focus on hostnames", hostnames, focus_key(), default=initial, placeholder="All hostnames",
                    help="Leave empty to analyze every hostname. Choosing hostnames keeps only their passive DNS "
                         "records (and names under them), the certificates covering them and their certificate "
                         "events, for their domains only. Domain History and Iris Investigate (with risk scores) "
                         "stay domain-wide. See Hostname Inventory for every hostname.")
                if picked:
                    _clear_button(st, [focus_key()], "Every hostname", "toolbar_clear_hostnames")
        if is_analyst() and (all_dh or all_pdns):
            picked = len(filters.dh_types) + len(filters.pdns_types)
            label = "Record types · all" if picked == len(all_dh) + len(all_pdns) else \
                f"Record types · {picked} of {len(all_dh) + len(all_pdns)}"
            with st.popover(label, icon=":material/filter_list:",
                            help="Leave record types out of the analysis: alerts, risk, timelines and records"):
                st.caption("The detection rules, risk scores, charts and Evidence records use only the types kept.")
                kept = []
                if all_pdns:
                    kept += _filter_select(st, "Passive DNS record types", all_pdns, pdns_key(), placeholder="Every type")
                if all_dh:
                    kept += _filter_select(st, "Domain History record types", all_dh, dh_key(), placeholder="Every type")
                if kept:
                    _clear_button(st, [pdns_key(), dh_key()], "Every record type", "toolbar_clear_types")
        labels, _, by_verdict = network_options(collected)
        if labels or by_verdict:
            picked = len(_keep(asn_key(), labels, [])) + len(_keep(vpndb_key(), by_verdict, []))
            with st.popover(f"Network · {picked} picked" if picked else "Network · all", icon=":material/hub:",
                            help="Only the domains hosted on chosen networks (BGPDB origin) or with a chosen VPNDB "
                                 "verdict, on every page"):
                if labels:
                    _filter_select(st, "Origin network (BGPDB)", sorted(labels), asn_key(), format_func=labels.get,
                                   placeholder="Every network",
                                   help="The network that normally announces the domain's hosting IPs. A domain on "
                                        "several networks is kept when any of them is picked")
                if by_verdict:
                    _filter_select(st, "VPNDB verdict", sorted(by_verdict), vpndb_key(), placeholder="Every verdict",
                                   help="A domain is kept when any of its checked IPs has a picked verdict (VPN, "
                                        "Tor, Residential proxy, Not anonymous, Not observed, ...)")
                matching = network_domains(collected, state.get(asn_key()), state.get(vpndb_key()))
                if matching is not None:
                    shown = [d for d in (_keep(domains_key(), all_domains, []) or all_domains) if d in matching]
                    if shown:
                        st.caption(f"{len(shown)} domain(s) match: {', '.join(shown[:8])}"
                                   + (" …" if len(shown) > 8 else ""))
                    else:
                        st.warning("No selected domain matches both: the Network filter is not applied.")
                st.caption("Both picked: a domain must match one network and one verdict.")
                if picked:
                    _clear_button(st, [asn_key(), vpndb_key()], "Every network", "toolbar_clear_network")
        narrowed = len(filters.severities) < len(SEVERITY_ORDER) or len(filters.confidences) < len(CONFIDENCE_ORDER)
        with st.popover("Alerts · filtered" if narrowed else "Alerts · all", icon=":material/warning:",
                        help="Alerts shown on Summary, Alerts, Domain profile and exports"):
            _filter_select(st, "Severity", SEVERITY_ORDER, SEVERITY_KEY, default=SEVERITY_ORDER,
                           placeholder="No severity picked")
            _filter_select(st, "Confidence", CONFIDENCE_ORDER, CONFIDENCE_KEY, default=CONFIDENCE_ORDER,
                           placeholder="No confidence picked")
            st.caption("Risk scores still count every alert.")
            if narrowed:
                _clear_button(st, [], "Every alert", "toolbar_clear_alerts",
                              {SEVERITY_KEY: list(SEVERITY_ORDER), CONFIDENCE_KEY: list(CONFIDENCE_ORDER)})
        changed = _changed_thresholds()
        with st.popover(f"Detection · {len(changed)} changed" if changed else "Detection · defaults",
                        icon=":material/tune:", help="The most used detection thresholds"):
            for key in COMMON_THRESHOLDS:
                spec = SPECS[key]
                st.slider(spec.label, min_value=spec.min_value, max_value=spec.max_value, step=spec.step,
                          key=spec.state_key, help=spec.help)
            with st.container(horizontal=True):
                st.button("Reset to defaults", key="toolbar_reset_thresholds", on_click=_reset_thresholds,
                          icon=":material/restart_alt:", type="tertiary", disabled=not changed)
                navigation.link("settings", label="Every threshold")
        focus = state.get(VPNDB_FOCUS_KEY)
        if focus and current_page() == "vpndb":
            with st.popover("BGP focus · on", icon=":material/hub:",
                            help="Set by the BGP page's VPNDB match: every VPNDB tab shows only these networks "
                                 "and exits"):
                st.markdown(focus.get("label") or "Origin networks from the BGP page")
                if focus.get("asns"):
                    st.caption("Networks: " + ", ".join(focus["asns"]))
                if focus.get("ips"):
                    st.caption("Exit IPs: " + ", ".join(focus["ips"][:20]) + (" …" if len(focus["ips"]) > 20 else ""))
                st.button("Clear BGP focus", key="toolbar_clear_focus", on_click=_clear_vpndb_focus,
                          icon=":material/filter_alt_off:", type="tertiary")
    render_active_filters(collected, filters)


VPNDB_FOCUS_KEY = "vpndb_focus"   # views.vpndb_page.FOCUS_KEY: set by the BGP page, applies on the VPNDB page
CURRENT_PAGE_KEY = "current_page"   # the page key app.py is drawing (set before the toolbar)


def current_page():
    return st.session_state.get(CURRENT_PAGE_KEY)


def _clear_vpndb_focus():
    st.session_state.pop(VPNDB_FOCUS_KEY, None)


def active_filters(collected, filters, state=None, page=None):
    """
    [(name, text)] for every filter that narrows the pages now: a non-default window, domains, network, hostnames,
    record types, alert levels, changed thresholds and (on the VPNDB page) the BGP focus. Empty: nothing narrowed.
    """
    state = st.session_state if state is None else state
    all_domains, all_dh, all_pdns = filter_options(collected)
    found = []
    window = state.get("analysis_window") or DEFAULT_WINDOW
    if window != DEFAULT_WINDOW:
        picked = state.get("analysis_window_range")
        found.append(("Window", f"{picked[0]} → {picked[1]}" if window == CUSTOM_RANGE and isinstance(picked, (list, tuple))
                      and len(picked) == 2 else window))
    if 0 < len(filters.domains) < len(all_domains):
        found.append(("Domains", f"{len(filters.domains)} of {len(all_domains)}: " + ", ".join(
            display_name(d) for d in filters.domains[:4]) + (" …" if len(filters.domains) > 4 else "")))
    labels, _, _ = network_options(collected)
    networks = [labels.get(a, a) for a in state.get(asn_key()) or []] + list(state.get(vpndb_key()) or [])
    if networks:
        found.append(("Network", ", ".join(networks[:4]) + (" …" if len(networks) > 4 else "")))
    hosts = [h for hosts in (filters.host_focus or {}).values() for h in hosts]
    if hosts:
        found.append(("Hostnames", ", ".join(hosts[:4]) + (" …" if len(hosts) > 4 else "")))
    kept = len(filters.dh_types) + len(filters.pdns_types)
    if kept < len(all_dh) + len(all_pdns):
        found.append(("Record types", f"{kept} of {len(all_dh) + len(all_pdns)}"))
    if len(filters.severities) < len(SEVERITY_ORDER) or len(filters.confidences) < len(CONFIDENCE_ORDER):
        found.append(("Alerts", " · ".join(part for part in (
            ", ".join(filters.severities) if len(filters.severities) < len(SEVERITY_ORDER) else "",
            "confidence " + ", ".join(filters.confidences) if len(filters.confidences) < len(CONFIDENCE_ORDER) else "")
            if part) or "none"))
    changed = [spec.label for spec in THRESHOLD_SPECS
               if state.get(spec.state_key, spec.default) != spec.default]
    if changed:
        found.append(("Detection", f"{len(changed)} threshold(s) changed: " + ", ".join(changed[:3])
                      + (" …" if len(changed) > 3 else "")))
    focus = state.get(VPNDB_FOCUS_KEY)
    if focus and (page or current_page()) == "vpndb":
        found.append(("Filtered from BGP", focus.get("label") or "origin networks"))
    if (page or current_page()) == "alerts":   # the Alerts page's own filters, set there or by a link to it
        statuses = state.get(ALERT_STATUS_KEY)
        if isinstance(statuses, list) and len(statuses) < len(_alert_statuses()):
            found.append(("Alert status", ", ".join(statuses) or "none"))
        if state.get(ALERT_TYPE_KEY):
            types = list(state[ALERT_TYPE_KEY])
            found.append(("Threat type", ", ".join(types[:3]) + (" …" if len(types) > 3 else "")))
        if str(state.get(ALERT_SEARCH_KEY) or "").strip():
            found.append(("Alert search", str(state[ALERT_SEARCH_KEY]).strip()))
        if state.get(ALERT_NEW_KEY) and state.get(ALERT_NEW_APPLIES_KEY, True):   # not while it can't apply
            found.append(("First detected only", "on"))
        from views.alert_tools import heatmap_cells
        if cells := heatmap_cells(state):
            found.append(("Heatmap cells", f"{cells} selected"))
    if (page or current_page()) == "certs" and state.get(CERT_FOCUS_KEY):   # set by an indicator's details
        focus = str(state[CERT_FOCUS_KEY])
        found.append(("Certificate focus", focus if len(focus) <= 24 else focus[:22] + "…"))
    return found


def render_active_filters(collected, filters):
    """One line under the toolbar naming every filter in force, with Reset filters; nothing when none is."""
    found = active_filters(collected, filters)
    if not found:
        return
    with st.container(border=True, horizontal=True, wrap=True, vertical_alignment="center", gap="small",
                      key="active_filters"):
        st.markdown(":material/filter_alt: **Filters applied:**", width="content")
        for name, text in found:   # one chip per filter: click it to remove that filter only
            short = text if len(text) <= 60 else text[:58] + "…"
            st.button(f"{name}: {short}", key=f"toolbar_clear_chip::{name}", on_click=clear_filter, args=(name,),
                      icon=":material/close:", help=f"Remove this filter ({md_escape(text)})")
        st.button("Reset filters", key="toolbar_reset", on_click=_reset_filters, args=(collected,),
                  icon=":material/filter_alt_off:", type="tertiary",
                  help="Every domain, network, hostname, record type, severity and confidence, the default "
                       "thresholds and the BGP focus (the analysis window stays)")


def render_window_coverage(collected, window, run_options, created):
    """
    A note when the window starts before the Domain History this run fetched (a period of N days): widening the
    window needs the older changes, so it offers to run the targets again with this window.
    """
    options = run_options or {}
    mode = options.get("opt_history_mode")
    picked = options.get("analysis_window_range")
    days = history_period_days(mode, options.get("opt_history_days"), options.get("analysis_window"),
                               picked[0] if isinstance(picked, (list, tuple)) and picked else None,
                               today=pd.Timestamp(created).date() if created else None)
    created = pd.to_datetime(created, errors="coerce", utc=True)
    if not days or pd.isna(created):
        return
    fetched_from = created.tz_localize(None) - pd.Timedelta(days=days)
    if window.start is not None and window.start >= fetched_from - pd.Timedelta(days=1):
        return
    state = st.session_state
    new_options = {**options, "analysis_window": state.get("analysis_window")}
    if state.get("analysis_window") == CUSTOM_RANGE and state.get("analysis_window_range"):
        new_options["analysis_window_range"] = [str(day) for day in state["analysis_window_range"]]
    new_options["opt_history_mode"] = "window"   # the new run fetches Domain History for the window picked
    with st.container(horizontal=True, vertical_alignment="center"):
        st.caption(f":orange[:material/history:] This run fetched Domain History for the last {days:,} days only "
                   f"(from {fetched_from:%Y-%m-%d}); older changes are not in it. The other sources cover the window.")
        st.button("Run again with this window", key="toolbar_rerun_window", on_click=run_again,
                  args=(list(collected.targets), new_options), icon=":material/replay:", type="tertiary",
                  help="A new live run of the same targets with this window (it uses API queries)")
