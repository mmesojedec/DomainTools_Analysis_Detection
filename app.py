#!/usr/bin/env python3
"""DomainTools Analytics & Detection - Streamlit entry point (collection, filtering, and lens dispatch)."""
import dataclasses
import hashlib
import pickle

import pandas as pd
import streamlit as st

from config import SEED_MAX_TARGETS, SETTINGS_FILE, SUPPRESSIONS_FILE, TRIAGE_FILE
from core import bgp, run_jobs
from core.account import unavailable_stages
from core.allowlist import ALLOWLIST_SETTING
from core.api_usage import queries_by_product
from core.cert_inputs import idn_conversions, parse_inputs, run_key_labels
from core.dataset import build_dataset
from core.helpers import md_escape, normalize_to_apex
from core.offline import format_size, incremental_base, load_offline_dataset, save_offline_dataset, update_offline_manifest
from core.persistence import (
    apply_suppressions,
    collect_run_artifacts,
    load_runs,
    load_settings,
    load_suppressions,
    new_alert_mask,
    runs_before,
    save_snapshot,
    target_set_key,
)
from core.risk_profile import generate_digital_risk_profile
from core.run_history import alert_lifecycle, diff_artifacts, first_detected_mask, format_created, resolved_since
from core.threat_detection import detect_threat_flags
from core.triage import attach_status, calibrate_alerts, domain_verdicts, load_triage, rule_feedback
from core.window import resolve_window
from integrations.account import account_products
from integrations.cache import clear_all_caches, prune_cache, refreshing
from integrations.certificates import merge_search_certs
from integrations.collector import collect_all, resolve_seeds, restore_cached_chases, restore_cached_resolutions
from integrations.credentials import clear_credential_cache
from integrations.http import StatusLog
from views import idn_display, navigation, run_panel
from views.account_view import render_account_page
from views.alert_tools import AlertView
from views.anonymizer_view import render_anonymizer_summary
from views.api_usage_view import skipped_products_note
from views.bgp_page import render_bgp_line, render_bgp_page
from views.campaign_view import render_campaign_lens
from views.cert_profile_view import render_cert_profile
from views.certsql_view import CERTS_KEY as CERTSQL_CERTS_KEY
from views.certsql_view import ORIGIN_KEY as CERTSQL_ORIGIN_KEY
from views.certsql_view import render_certsql_page
from views.cname_view import render_cname_lens
from views.collection_progress import PROGRESS_KEY, plan_tracker
from views.collection_progress import summary as collection_summary
from views.common import empty_state, install_copy_fallback, render_outside_window, render_window_banner
from views.dnsdb_view import ORIGIN_KEY as DNSDB_ORIGIN_KEY
from views.dnsdb_view import render_dnsdb_page
from views.docs_view import DOCS_PATH, doc_url, render_doc_page
from views.export_view import render_export_lens
from views.history_view import render_offline_datasets, render_run_history
from views.home_view import render_home
from views.hostname_view import render_hostname_lens
from views.hunt_map_view import render_hunt_map
from views.infra_view import INFRA_TABS, render_infra_tab
from views.ip_profile_view import render_ip_profile
from views.irisql_view import ORIGIN_KEY as IRISQL_ORIGIN_KEY
from views.irisql_view import render_irisql_page
from views.profile_view import render_profile
from views.query_view import render_query_lens
from views.quota_banner import render_quota_banners
from views.raw_view import render_cache_panel, render_raw_lens, render_status_panel
from views.recent_view import render_recent_page, render_recent_teaser
from views.resolver_view import render_resolver_lens
from views.results_toolbar import (
    CURRENT_PAGE_KEY,
    filter_alerts,
    filter_state,
    render_results_toolbar,
    render_window_coverage,
)
from views.risk_view import render_risk_lens
from views.seed_view import render_seed_preview, render_seed_provenance, render_seed_query_step
from views.settings_view import brand_watchlist, render_settings
from views.sidebar import (
    HUNT_KEY,
    LookupSettings,
    current_thresholds,
    init_state,
    is_analyst,
    pending_lookup,
    render_analyst_options,
    render_apex_notice,
    render_idn_notice,
    render_logo,
    run_options,
    show_pending_toast,
)
from views.similarity_view import render_similarity_page
from views.sources_view import render_data_sources
from views.ssl_view import render_ssl_lens
from views.summary_view import render_summary
from views.threat_profile_view import PAGE as THREAT_PAGE
from views.threat_profile_view import render_threat_profile, search_box
from views.tor_page import render_tor_page
from views.triage_view import render_triage_lens
from views.vpndb_page import render_vpndb_page
from views.welcome_view import render_welcome

st.set_page_config(layout="wide", page_title="DomainTools Analytics and Detection")
idn_display.install()   # "Show international domains in Unicode": decodes xn-- names where tables, text and charts are drawn
OFFLINE_SAVE_ERROR = "offline_save_error"   # why the last "Save offline copy" click failed
LAST_SETTINGS_KEY = "last_live_settings"   # LookupSettings of the last live run (Cached details re-runs it)
RERUN_KEY = "queued_rerun"                 # LookupSettings of a re-run asked for in Cached details
ANALYZING_KEY = "analysis_pending"         # a run was just loaded: its first build_context shows its steps
RUN_OPTIONS_KEY = "run_options"            # use case, window and collection options of the last Analyze
HUNT_PARENT_KEY = "hunt_parent"            # {"id", "via"} of a run started from a lead, saved with its snapshot


def _frame_digest(df):
    """Cache key for frames holding list/dict cells (which Streamlit's default DataFrame hasher cannot hash)."""
    try:
        row_hashes = pd.util.hash_pandas_object(df, index=True).to_numpy().tobytes()
        return hashlib.sha256(row_hashes + repr((tuple(df.columns), df.shape)).encode()).hexdigest()
    except TypeError:
        return hashlib.sha256(pickle.dumps(df, protocol=pickle.HIGHEST_PROTOCOL)).hexdigest()


CACHE_HASH_FUNCS = {pd.DataFrame: _frame_digest}

@st.cache_data(show_spinner=False, max_entries=16, hash_funcs=CACHE_HASH_FUNCS)
def run_threat_engine(events, thresholds, risk, ssl, enrichment, cert_events, ip_observations, brands, official_domains,
                      window_start=None, cname_chases=None, cname_rdata=None, anonymizers=None, exit_weeks=None,
                      neighbour_ranges=None, hosting_asns=None, tor_overview=None, verdicts=None, allowlist="",
                      bgp_origins=None, bgp_asns=None, bgp_routes=None, bgp_previous=None, resolutions=None,
                      pdns_coverage=None, ct_logs=None):
    return detect_threat_flags(
        events, thresholds, risk_df=risk, ssl_df=ssl, enrichment_data=enrichment, cert_events_df=cert_events,
        ip_observations=ip_observations, brands=brands, official_domains=official_domains,
        history_gaps=True, window_start=window_start, cname_chases=cname_chases, cname_rdata=cname_rdata,
        anonymizers=anonymizers, vpndb_context={"exit_weeks": exit_weeks, "neighbour_ranges": neighbour_ranges,
                                                "hosting_asns": hosting_asns, "tor_overview": tor_overview},
        verdicts=verdicts, allowlist=allowlist,
        bgp_frames={"origins": bgp_origins, "asns": bgp_asns, "routes": bgp_routes, "previous": bgp_previous},
        resolutions=resolutions, pdns_coverage=pdns_coverage, ct_logs=ct_logs,
    )


def analyst_inputs():
    """What the analyst's files add to the detections: domain verdicts (Malicious ones link their cluster) and the
    infrastructure allowlist text."""
    return {"verdicts": domain_verdicts(load_triage()), "allowlist": load_settings().get(ALLOWLIST_SETTING, "")}


def vpndb_frames(ds):
    """The VPNDB context frames the anonymizer rules read (see collector.collect_anonymizer_context), the BGPDB
    frames of the BGP routing rules, the DNS resolution lookups of the dangling DNS rules, and the CT log entries of
    the certificate anomaly rules."""
    return {"exit_weeks": ds.exit_weeks, "neighbour_ranges": ds.neighbour_ranges, "hosting_asns": ds.hosting_asns,
            "tor_overview": ds.tor_overview, "bgp_origins": ds.bgp_origins, "bgp_asns": ds.bgp_asns,
            "bgp_routes": ds.bgp_routes, "bgp_previous": previous_bgp_routing(ds), "resolutions": ds.resolutions,
            "pdns_coverage": ds.pdns_coverage, "ct_logs": getattr(ds, "ctl", None)}


def previous_bgp_routing(ds):
    """Each domain's routing in its latest earlier saved run (any target list), for *Hosting Moved to a New Network*."""
    origins = getattr(ds, "bgp_origins", None)
    if origins is None or origins.empty:
        return {}
    created = st.session_state.get("run_created")
    return bgp.previous_routing(runs_before(created) if created else [], routed_domains(ds))


def count_alerts_outside_window(ds, thresholds, windowed_alerts, suppressions):
    """(domain, threat type) detections that only exist on full history, i.e. hidden by the analysis window."""
    if ds.window.is_all_time:
        return 0, pd.DataFrame()
    full = run_threat_engine(ds.events_all_utc, thresholds, ds.risk, ds.ssl_all_utc, ds.enrichment, ds.cert_hostnames_all,
                             ds.ip_observations, *brand_watchlist(), cname_chases=ds.cname_chases, cname_rdata=ds.cname_rdata,
                             anonymizers=ds.anonymizers,
                             **vpndb_frames(ds), **analyst_inputs())
    full_active, _ = apply_suppressions(full.alerts, suppressions)
    if full_active.empty:
        return 0, full_active
    in_window = set(zip(windowed_alerts["Domain"], windowed_alerts["Threat Type"])) if not windowed_alerts.empty else set()
    outside = full_active[[key not in in_window for key in zip(full_active["Domain"], full_active["Threat Type"])]]
    return len(outside), outside


@st.cache_data(show_spinner=False, max_entries=16, hash_funcs=CACHE_HASH_FUNCS)
def build_risk_profiles(domains, alerts, risk, ssl, pdns, enrichment, routed_domains=()):
    return generate_digital_risk_profile(domains, alerts, risk, ssl, pdns, enrichment, routed_domains)


def reuse_dataset(collected, selected_domains, selected_dh, selected_pdns, timezone, window, host_focus):
    """
    build_dataset() for these filters, rebuilt only when the loaded run or a filter changes: switching lenses and
    clicking widgets reuse the dataset instead of rebuilding it (and the hostname inventory) on every rerun.
    """
    key = (id(collected), tuple(selected_domains), tuple(selected_dh), tuple(selected_pdns), timezone, window.label,
           window.start, window.end, repr(sorted((host_focus or {}).items())))
    memo = st.session_state.get("dataset_memo")
    if memo and memo[0] == key and memo[1] is collected:
        return memo[2]
    ds = build_dataset(collected, selected_domains, selected_dh, selected_pdns, timezone, window, host_focus)
    st.session_state.dataset_memo = (key, collected, ds)   # holding `collected` keeps its id from being reused
    return ds


def run_key(collected):
    """Run-history key: the analyzed targets plus the certificate inputs they were derived from."""
    return target_set_key(run_key_labels(collected.targets, getattr(collected, "seed_inputs", None) or []))


def run_collection(settings, direct=False):
    """
    Analyze clicked: plain domains / IPs are collected directly. Certificate inputs first go through two steps in the
    main area: review the recognized searches (no API calls), then pick the derived domains / IPs to analyze. With
    `direct` (a step of the suggested hunt) both steps are skipped: the searches run as recognized and the derived
    targets pre-selected are analyzed right away.
    """
    items = parse_inputs(settings.raw_input)
    st.session_state.idn_conversions = idn_conversions(settings.raw_input)
    plain, st.session_state.apex_conversions = normalize_to_apex([i.value for i in items if not i.is_certificate])
    seeds = [i for i in items if i.is_certificate]
    if not plain and not seeds:
        st.sidebar.warning("Enter at least one domain, IP address, or certificate.")
        return
    st.session_state[LAST_SETTINGS_KEY] = settings
    st.session_state[RUN_OPTIONS_KEY] = run_options()   # saved with the run: Recent runs → Run again
    if settings.force_refresh:
        clear_all_caches()
        clear_credential_cache()
    else:
        prune_cache()
    st.session_state.pop("seed_preview", None)
    if not seeds:
        collect_targets(settings, plain)
        return
    if direct:
        search_seeds({"settings": settings, "plain": plain}, seeds)
        preview = st.session_state.pop("seed_preview")
        derived = preview["resolution"].derived
        selected = [] if derived.empty else derived.loc[derived["Analyze"], "Target"].tolist()[:SEED_MAX_TARGETS]
        if not plain and not selected:
            st.warning("The certificate searches found no domains or IPs to analyze (shared CDN names and private "
                       "IPs are not offered).")
            return
        collect_targets(settings, list(dict.fromkeys(plain + selected)), preview["seeds"], preview["resolution"],
                        selected, direct=True)
        return
    st.session_state.pop("seed_query_editor", None)
    st.session_state.seed_queries = {"settings": settings, "plain": plain, "items": seeds}


def search_seeds(state, items):
    """Runs the reviewed certificate searches and moves on to choosing the derived targets."""
    with st.status(f"Searching certificates for {len(items)} input(s)...", expanded=False) as status:
        resolution = resolve_seeds(items, max_selected=state["settings"].seed_preselect)
        status.update(label=f"Certificate inputs resolved: {len(resolution.derived)} domain(s) / IP(s) found", state="complete")
    st.session_state.pop("seed_preview_editor", None)
    st.session_state.seed_preview = {"settings": state["settings"], "plain": state["plain"],
                                     "seeds": [i.label for i in resolution.items], "resolution": resolution}


def landing(collected, resolution=None):
    """
    (page key, state) a new analysis opens on: the Summary, or, for one target alone, its profile (one IP address or
    CIDR range: the IP profile; one domain: the Domain profile; one certificate input that found one certificate: the
    Certificate profile). The Summary still lists everything, and the profile links back.
    """
    from core.helpers import is_cidr, is_ip_address, normalize_cidr
    from views.cert_profile_view import SELECTED_KEY as CERT_KEY
    from views.ip_profile_view import SELECTED_KEY as IP_KEY
    if collected is None:
        return "summary", {}
    hits = [h for h in getattr(resolution, "hits", None) or [] if h.get("sha256")]
    if resolution is not None:
        digests = list(dict.fromkeys(h["sha256"] for h in hits))
        return ("cert_profile", {CERT_KEY: digests[0]}) if len(resolution.items) == 1 and len(digests) == 1 \
            else ("summary", {})
    targets = [str(t).strip() for t in collected.targets or [] if str(t).strip()]
    if len(targets) != 1:
        return "summary", {}
    target = targets[0]
    if is_ip_address(target) or is_cidr(target):
        return "ip_profile", {IP_KEY: normalize_cidr(target) or target}
    domains = list(collected.domain_targets or [])
    return ("profile", {"profile_domain": domains[0]}) if len(domains) == 1 else ("summary", {})


def collect_targets(settings, targets, seed_inputs=(), resolution=None, selected=(), host_focus=None, direct=False):
    """
    Starts collecting all telemetry for `targets` in the background (core.run_jobs; the run bar shows its progress
    on every page); finish_collection() activates it once it is done. Certificate-input provenance is attached then.
    `host_focus` ({apex: [hostnames]}) is the initial hostname focus; those hostnames are looked up on their own only
    where an apex lookup stopped at its limit. `direct`: a suggested-hunt step (it does not open a page when done).
    """
    products = account_products() if not settings.vpndb_only else None   # at most one query an hour
    pdns_base = incremental_base(target_set_key(run_key_labels(targets, seed_inputs)), "DNSDB Scout",
                                 settings.dnsdb_limit) if settings.pdns_incremental else None
    options = dict(
        include_ct=settings.include_ct, ct_max_hashes=settings.ct_max_hashes, pivot_ips=settings.pivot_ips,
        pivot_max_ips=settings.pivot_max_ips, txt_records=settings.txt_records, caa_lookup=settings.caa_lookup,
        cname_lookup=settings.cname_lookup, vpndb_check=settings.vpndb_check, vpndb_only=settings.vpndb_only,
        vpndb_max_ips=settings.vpndb_max_ips, vpndb_details=settings.vpndb_details,
        vpndb_context=settings.vpndb_context, bgp_check=settings.bgp_check, bgp_max_ips=settings.bgp_max_ips,
        bgp_context=settings.bgp_context, seed_hits=resolution.hits if resolution is not None else None,
        host_focus=host_focus, history_days=settings.history_days, history_max=settings.history_max,
        pdns_base=pdns_base, unavailable=unavailable_stages(products))

    def collect(progress):   # in the worker thread: no Streamlit call
        return collect_all(list(targets), settings.dnsdb_limit, progress=progress, **options)

    context = {"settings": settings, "seed_inputs": list(seed_inputs), "resolution": resolution,
               "selected": list(selected), "direct": direct,
               "origins": [st.session_state.pop(k, None) for k in (IRISQL_ORIGIN_KEY, CERTSQL_ORIGIN_KEY,
                                                                    DNSDB_ORIGIN_KEY)],   # targets from a query page
               "search_hits": st.session_state.pop(CERTSQL_CERTS_KEY, None),
               "hunt_parent": st.session_state.get(HUNT_PARENT_KEY),
               "run_options": st.session_state.get(RUN_OPTIONS_KEY)}
    run_panel.start(targets, plan_tracker(settings), collect, context, st.session_state.get(CURRENT_PAGE_KEY, ""),
                    note=skipped_products_note(products), wrap=refreshing if settings.fresh else None)


def finish_collection(job):
    """A finished background run (claimed by this session): its checklist, provenance, offline copy and activation."""
    context, collected, settings = job.context, job.collected, job.context["settings"]
    st.session_state[PROGRESS_KEY] = job.tracker.snapshot()
    st.session_state[LAST_SETTINGS_KEY] = settings
    st.session_state[RUN_OPTIONS_KEY] = context["run_options"]
    if context["hunt_parent"]:
        st.session_state[HUNT_PARENT_KEY] = context["hunt_parent"]
    else:
        st.session_state.pop(HUNT_PARENT_KEY, None)
    errors = sum(1 for row in collected.statuses if row["Status"] == "Error")
    done = f"Collection complete: {collection_summary(st.session_state[PROGRESS_KEY])}"
    st.toast(f"{done} ({errors} source error(s) - see the Data sources page)" if errors else done,
             icon=":material/error:" if errors and not collected.has_data else ":material/task_alt:")
    resolution, selected = context["resolution"], context["selected"]
    if resolution is not None:
        collected.seed_inputs = list(context["seed_inputs"])
        collected.seeds = resolution.seeds
        derived = resolution.derived
        collected.derived = derived[derived["Target"].isin(selected)].drop(columns="Analyze").reset_index(drop=True) \
            if not derived.empty else derived
        collected.statuses = list(resolution.statuses) + list(collected.statuses)
    for origin in context["origins"]:   # targets from a query page
        if origin:
            collected.statuses = [origin] + list(collected.statuses)
    search_hits = context["search_hits"]
    if search_hits:   # the certificates that picked the targets, even when the per-domain lookups do not return them
        collected.ssl = merge_search_certs(collected.ssl, search_hits, collected.targets)
    created = pd.Timestamp.now(tz="UTC").isoformat()
    key = run_key(collected)
    st.session_state.offline_pending_id = None
    origin = {"mode": "live", "created": created}
    if settings.save_offline:
        try:
            manifest = save_offline_dataset(collected, settings.collection_summary(), run_key=key)
        except OSError as exc:
            st.sidebar.error(f"Offline copy could not be saved: {exc}")
        else:
            st.session_state.offline_pending_id = manifest["id"]
            origin["offline_id"] = manifest["id"]
            st.toast(f"Offline copy saved ({format_size(manifest['size_bytes'])}).")
    _activate_dataset(collected, key, created, origin, save_run=True)


def open_new_run(resolution=None):
    """Opens a run that was just loaded: the hunt map when it grows a hunt, else its Summary or lone target's profile."""
    if (st.session_state.get(HUNT_PARENT_KEY) or {}).get("id") and navigation.page("hunt_tree") is not None:
        navigation.open_tab("hunt_tree", "hunt_map_tab", "This hunt")   # a run that grows a hunt: its map
    page_key, state = landing(st.session_state.get("collected"), resolution)
    navigation.go(page_key, **state)


def load_offline(settings):
    """Loads a saved offline dataset: no API calls; window, thresholds, and filters then re-analyze it."""
    try:
        collected, manifest = load_offline_dataset(settings.offline_id)
    except (OSError, ValueError) as exc:
        st.sidebar.error(f"Offline dataset could not be loaded: {exc}")
        return
    st.session_state.pop(PROGRESS_KEY, None)   # the checklist belongs to the last live run
    key = run_key(collected)
    origin = {"mode": "offline", "created": manifest.get("created"), "offline_id": manifest["id"], "manifest": manifest}
    _activate_dataset(collected, key, manifest.get("created"), origin, save_run=False)
    st.session_state.current_run_id = manifest.get("run_id")


def _activate_dataset(collected, key, created, origin, save_run):
    """
    Makes `collected` the active dataset. Lifecycle history = earlier runs (from any target list) covering these
    targets; 'Changes Since Last Run' compares against the previous run of this exact target list.
    CNAME chases and DNS resolution lookups still in the lookup cache are restored first (no API calls).
    """
    log = StatusLog()
    restored = restore_cached_chases(collected, log)
    restored += restore_cached_resolutions(collected, log)
    if restored:
        collected.statuses = list(collected.statuses) + log.rows
    st.session_state.collected = collected
    st.session_state.data_origin = origin
    st.session_state.run_history_before = runs_before(created, domains=collected.targets)
    same_list = [r for r in load_runs(key) if pd.to_datetime(r.get("created"), utc=True, errors="coerce") < pd.to_datetime(created, utc=True)]
    st.session_state.previous_snapshot = same_list[-1] if same_list else None
    st.session_state.run_artifacts = collect_run_artifacts(collected)
    st.session_state.run_created = created
    st.session_state.snapshot_pending = key if save_run else None
    st.session_state.current_run_id = None
    st.session_state[ANALYZING_KEY] = True


def build_alert_view(threats):
    """Suppressions, run-to-run comparison, and alert lifecycle (first detected / runs seen) for the current run."""
    suppressions = load_suppressions()
    active, suppressed = apply_suppressions(threats.alerts, suppressions)
    previous = st.session_state.get("previous_snapshot")
    history = st.session_state.get("run_history_before", [])
    current_artifacts = st.session_state.get("run_artifacts", {})

    lifecycle = alert_lifecycle(history, active, st.session_state.get("run_created"))
    if not active.empty:
        active = active.copy()
        keys = list(zip(active["Domain"].astype(str), active["Threat Type"].astype(str)))
        first = lifecycle["First Detected"].to_dict()
        runs_seen = lifecycle["Runs Seen"].to_dict()
        active["First Detected"] = pd.to_datetime([first.get(k) for k in keys], utc=True).tz_localize(None)
        active["Runs Seen"] = [runs_seen.get(k, 1) for k in keys]
        triage = load_triage()
        active = calibrate_alerts(attach_status(active, triage), rule_feedback(triage))
    return AlertView(
        active=active, suppressed=suppressed, suppressions=suppressions, previous_snapshot=previous,
        new_mask=new_alert_mask(active, previous),
        artifact_diff=diff_artifacts(previous.get("artifacts", {}), current_artifacts) if previous else pd.DataFrame(),
        first_detected_mask=first_detected_mask(active, lifecycle) if history else None,
        resolved=resolved_since(previous, active),
        history_runs=len(history),
    )


def save_pending_snapshot(view, profiles, host_focus=None):
    """Saves the freshly collected run once (first render after Analyze), including alerts, risk, and DIF."""
    pending = st.session_state.pop("snapshot_pending", None)
    if not pending:
        return
    collected = st.session_state.collected
    snapshot = save_snapshot(pending, collected.targets, st.session_state.get("run_artifacts", {}), view.active,
                             window_label=st.session_state.get("window_label"), profiles=profiles,
                             seeds=getattr(collected, "seed_inputs", None), host_focus=host_focus,
                             parent=st.session_state.pop(HUNT_PARENT_KEY, None),
                             queries=queries_by_product(collected.statuses),
                             options=st.session_state.get(RUN_OPTIONS_KEY), continue_list=True)
    st.session_state.current_run_id = snapshot["id"]
    offline_id = st.session_state.pop("offline_pending_id", None)
    if offline_id:
        update_offline_manifest(offline_id, run_id=snapshot["id"])


def save_offline_now():
    """Button callback: saves the run on screen as an offline dataset (no API calls), linked to its saved run."""
    collected = st.session_state.get("collected")
    origin = st.session_state.get("data_origin") or {}
    if collected is None or origin.get("mode") != "live" or origin.get("offline_id"):
        return
    settings = st.session_state.get(LAST_SETTINGS_KEY)
    try:
        manifest = save_offline_dataset(collected, settings.collection_summary() if settings else {},
                                        run_key=run_key(collected))
    except OSError as exc:
        st.session_state[OFFLINE_SAVE_ERROR] = str(exc)
        return
    origin["offline_id"] = manifest["id"]
    if st.session_state.get("current_run_id"):   # already in Runs & Diffs: link the dataset to that run
        update_offline_manifest(manifest["id"], run_id=st.session_state.current_run_id)
    else:
        st.session_state.offline_pending_id = manifest["id"]
    st.toast(f"Offline copy saved ({format_size(manifest['size_bytes'])}): Data → Saved datasets.")


def render_origin_banner():
    origin = st.session_state.get("data_origin") or {}
    if origin.get("mode") == "offline":
        manifest = origin.get("manifest", {})
        settings = manifest.get("settings", {})
        st.info(f"**Offline dataset** collected {format_created(manifest.get('created'), 'UTC')} UTC "
                f"({manifest.get('provider')}" + (f", DNSDB limit {int(settings['dnsdb_limit']):,}" if settings.get("dnsdb_limit") else "")
                + ") — no API calls are made. Change the analysis window, thresholds, or filters to re-analyze it.")


def rerun_settings(collected, fresh):
    """
    LookupSettings to analyze `collected`'s targets again: an offline dataset's recorded collection settings, else
    the last live run's; None when neither is known.
    """
    origin = st.session_state.get("data_origin") or {}
    recorded = origin.get("manifest", {}).get("settings") or {} if origin.get("mode") == "offline" else {}
    base = st.session_state.get(LAST_SETTINGS_KEY)
    if recorded:
        names = {f.name for f in dataclasses.fields(LookupSettings)}
        try:
            base = LookupSettings(raw_input="", force_refresh=False, run=False,
                                  **{k: v for k, v in recorded.items() if k in names and k not in ("raw_input", "run")})
        except TypeError:   # an older dataset that did not record every setting
            pass
    if base is None:
        return None
    return dataclasses.replace(base, raw_input="\n".join(collected.targets), run=True, mode="live", force_refresh=False,
                               fresh=fresh, save_offline=False)


def _render_cache_details(collected, timezone):
    """Cached details panel; a re-run asked for there is queued and picked up at the top of the next app run."""
    can_rerun = rerun_settings(collected, False) is not None
    choice = render_cache_panel(collected.statuses, timezone, st.session_state.get("run_created"), can_rerun,
                                expanded=True)
    if choice:
        st.session_state[RERUN_KEY] = rerun_settings(collected, choice == "fresh")
        st.rerun()


def render_docs_link():
    st.sidebar.caption(f"See the **[Documentation]({doc_url()})**.")


@dataclasses.dataclass
class Context:
    """What every page of this run works from (empty before an analysis is loaded)."""
    timezone: str = "UTC"
    window: object = None
    thresholds: dict = None
    collected: object = None
    ds: object = None
    threats: object = None
    view: object = None
    profiles: pd.DataFrame = None
    outside: tuple = (0, None)
    filters: object = None   # the results toolbar's choices (views.results_toolbar.ViewFilters)


CTX = Context()


def build_context(collected, timezone, window, thresholds, step=lambda label: None):
    """
    Dataset, detections, alert view and risk profiles of the loaded run, for the results toolbar's filters and the
    window; the alert view keeps only the severities and confidences picked. `step(label)` is told what runs next.
    """
    filters = filter_state(collected)
    context = _build_context(collected, timezone, window, thresholds, filters, step)
    return dataclasses.replace(context, view=filter_alerts(context.view, filters), filters=filters)


def _build_context(collected, timezone, window, thresholds, filters, step):
    step("Building the timelines, passive DNS and certificate tables...")
    ds = reuse_dataset(collected, filters.domains, filters.dh_types, filters.pdns_types, timezone, window,
                       filters.host_focus)
    # Detections, alert view and risk profiles depend only on the dataset, the thresholds and the analyst's files
    # (settings: brand watchlist; suppressions; triage): reused across reruns and pages until one of them changes
    key = (id(ds), repr(sorted(thresholds.items())), _mtimes(), id(st.session_state.get("previous_snapshot")),
           id(st.session_state.get("run_history_before")), id(st.session_state.get("run_artifacts")))
    memo = st.session_state.get(CONTEXT_MEMO_KEY)
    if memo and memo[0] == key and memo[1] is ds and not st.session_state.get("snapshot_pending"):
        return dataclasses.replace(memo[2], timezone=timezone, window=window, collected=collected)
    step("Running the detection rules...")
    threats = run_threat_engine(ds.events_utc, thresholds, ds.risk, ds.ssl_utc, ds.enrichment, ds.cert_hostnames,
                                ds.ip_observations, *brand_watchlist(), window.start,
                                cname_chases=ds.cname_chases, cname_rdata=ds.cname_rdata, anonymizers=ds.anonymizers,
                                **vpndb_frames(ds), **analyst_inputs())
    step("Comparing with earlier runs and building the risk profiles...")
    view = build_alert_view(threats)
    profiles = build_risk_profiles(ds.selected_domains, view.active.drop(columns=["Evidence"], errors="ignore"), ds.risk,
                                   ds.ssl, ds.pdns, ds.enrichment, routed_domains(ds))
    save_pending_snapshot(view, profiles, ds.host_focus)
    context = Context(timezone, window, thresholds, collected, ds, threats, view, profiles)
    st.session_state[CONTEXT_MEMO_KEY] = (key, ds, context)   # holding `ds` keeps its id from being reused
    return context


CONTEXT_MEMO_KEY = "context_memo"


def routed_domains(ds):
    """The domains whose hosting BGPDB answered for: only they get the BGP Routing risk vector."""
    origins = getattr(ds, "bgp_origins", None)
    if origins is None or origins.empty:
        return ()
    return tuple(sorted({d.strip() for value in origins["Domains"].astype(str) for d in value.split(",") if d.strip()}))


def _mtimes():
    """Modification times of the files the analysis reads (settings, suppressions, triage decisions)."""
    return tuple(path.stat().st_mtime_ns if path.exists() else 0
                 for path in (SETTINGS_FILE, SUPPRESSIONS_FILE, TRIAGE_FILE))


def _pending_step(key, page):
    """
    The certificate-input step `key` (seed_queries / seed_preview) waiting in the main area, or None. It belongs to
    the page it opened on: opening another page from the menu cancels it (as its Cancel button does), so the menu is
    never stuck behind it.
    """
    state = st.session_state.get(key)
    if not state:
        return None
    opened_on = state.setdefault("page", page)
    if opened_on == page:
        return state
    st.session_state.pop(key, None)
    st.toast("Certificate search cancelled: you opened another page. Click Analyze again to start it over.",
             icon=":material/cancel:")
    return None


def render_status_chip():
    """One line on top of every data page: where the data comes from and how its lookups went."""
    collected = CTX.collected
    origin = st.session_state.get("data_origin") or {}
    where = f"Offline dataset {format_created(origin.get('manifest', {}).get('created'), 'UTC')} UTC" \
        if origin.get("mode") == "offline" else "Live run"
    statuses = pd.DataFrame(collected.statuses) if collected.statuses else pd.DataFrame(columns=["Status", "Detail"])
    cached = int(statuses["Detail"].astype(str).str.contains("From cache").sum()) if "Detail" in statuses else 0
    errors, partial = int((statuses["Status"] == "Error").sum()), int((statuses["Status"] == "Partial").sum())
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):   # wraps on narrow screens
        st.caption(f"{where} · {', '.join(collected.targets[:4])}{' …' if len(collected.targets) > 4 else ''} · "
                   f"{CTX.window.label} · {len(statuses):,} lookups, {cached:,} from cache"
                   + (f" · :red[{errors} error(s)]" if errors else "") + (f" · :orange[{partial} partial]" if partial else ""))
        with st.popover("Targets", icon=":material/content_copy:", help="Copy the analyzed targets"):
            st.code("\n".join(collected.targets), language="text")
        if origin.get("mode") == "live" and not origin.get("offline_id"):
            st.button("Save offline copy", key="save_offline_now", on_click=save_offline_now, type="tertiary",
                      icon=":material/save:",
                      help="Saves everything this run collected, with the lookups made since (CNAME chases ...), to "
                           "dt_offline/ (local, git-ignored), so it can be re-analyzed later without API calls.")
        elif origin.get("mode") == "live":
            st.caption(":material/check: Offline copy saved")
        navigation.link("sources", label="Data sources")
        if st.session_state.get(CURRENT_PAGE_KEY) != THREAT_PAGE:   # that page has its own query box
            search_box()
    if st.session_state.get(OFFLINE_SAVE_ERROR):
        st.error(f"Offline copy could not be saved: {st.session_state.pop(OFFLINE_SAVE_ERROR)}")
    if CTX.ds.host_focus:
        st.info("**Hostname focus:** " + md_escape("; ".join(f"{apex}: {', '.join(hosts)}"
                                                           for apex, hosts in CTX.ds.host_focus.items()))
                + ". Passive DNS, certificates and certificate events of these domains are limited to these hostnames; "
                  "clear *Hostnames* in the toolbar to see everything.")


DEFERRED = []   # parts of the page drawn last, into a slot higher up (slow, and not needed to read the rest)


def outside_window():
    """
    The detections only full history has (hidden by the window): the detection rules run again on every record, so it
    is computed when a page shows it, once per dataset, thresholds and analyst files, not on every filter change.
    """
    key = (id(CTX.ds), repr(sorted(CTX.thresholds.items())), _mtimes(), len(CTX.view.active))
    memo = st.session_state.get("outside_memo")
    if memo and memo[0] == key and memo[1] is CTX.ds:
        return memo[2]
    outside = count_alerts_outside_window(CTX.ds, CTX.thresholds, CTX.view.active, CTX.view.suppressions)
    st.session_state["outside_memo"] = (key, CTX.ds, outside)
    return outside


def _window_banner():
    """The window banner now; the count of detections outside the window fills in after the rest of the page."""
    render_window_banner(CTX.ds)
    _outside_window_slot()


def _outside_window_slot():
    """A slot for the detections outside the analysis window, filled after the rest of the page (slow)."""
    if CTX.ds.window.is_all_time:
        return
    slot = st.empty()
    slot.caption(":material/hourglass_top: Checking full history for detections outside the window...")

    def fill():
        count, alerts = outside_window()
        if not count:
            slot.empty()
            return
        with slot.container():
            render_outside_window(count, alerts)
    DEFERRED.append(fill)


def data_page(render):
    """A page that needs a loaded analysis: the status line, then `render`; a pointer to Start before that."""
    def page():
        if CTX.ds is None:
            collected = st.session_state.get("collected")
            if collected is not None and not collected.has_data:
                render_status_panel(collected.statuses, expanded=True)
                st.warning("Analysis completed, but no telemetry or historical data was returned for the provided targets.")
            else:
                empty_state("No analysis loaded yet. Enter targets on the Start page and click "
                            "**Analyze**, or load a saved dataset.", "home", "Go to the Start page")
                navigation.link("offline", label="Saved datasets")
            return
        render_status_chip()
        render_toolbar()
        DEFERRED.clear()
        render()
        while DEFERRED:
            DEFERRED.pop(0)()
    return page


def render_toolbar():
    """The results toolbar under the status line, and a note when the window reaches past the fetched history."""
    render_results_toolbar(CTX.collected, CTX.filters)
    if (st.session_state.get("data_origin") or {}).get("mode") == "live":   # the options are this run's own
        render_window_coverage(CTX.collected, CTX.window, st.session_state.get(RUN_OPTIONS_KEY),
                               st.session_state.get("run_created"))


def page_home():
    render_home(CTX.ds is not None, lambda: render_recent_teaser(CTX.timezone))


def page_alerts():
    _window_banner()
    render_risk_lens(CTX.ds, CTX.profiles, CTX.threats, CTX.thresholds, CTX.view)


DNS_TAB_KEY = "dns_tab"


def page_dns():
    st.header(navigation.title("dns"), help="Domain History and passive DNS over time, subdomains and IP clusters, web "
                                            "trackers and TXT fingerprints, and the campaign and hosting view.")
    render_anonymizer_summary(CTX.ds)
    render_bgp_line(CTX.ds)
    names = [*INFRA_TABS, "Campaign & hosting"]
    tabs = st.tabs(names, key=DNS_TAB_KEY, on_change="rerun")
    navigation.scroll_to_tab()
    for tab, name in zip(tabs, names):   # only the open tab is drawn (about 17 charts on one scroll otherwise)
        if tab.open is not False:
            with tab:
                if name == "Campaign & hosting":
                    render_campaign_lens(CTX.ds, CTX.threats, CTX.view.active)
                else:
                    render_infra_tab(CTX.ds, name)


def page_sources():
    st.header("Data sources", help="How every lookup of this run went, and how much of it came from the lookup cache.")
    render_origin_banner()
    render_apex_notice(st.session_state.get("apex_conversions"))
    render_idn_notice(st.session_state.get("idn_conversions"))
    live = (st.session_state.get("data_origin") or {}).get("mode") == "live"   # timings belong to the last Analyze
    render_data_sources(CTX.collected.statuses, st.session_state.get(PROGRESS_KEY) if live else None)
    _render_cache_details(CTX.collected, CTX.timezone)
    render_seed_provenance(CTX.collected)


def page_history():
    collected = st.session_state.get("collected")
    render_run_history(run_key(collected) if collected is not None else None, CTX.timezone,
                       st.session_state.get("current_run_id"))


EVIDENCE_TAB_KEY = "evidence_tab"


def page_evidence():
    st.header(navigation.title("evidence"), help="What the run collected, as received, and every lookup it made as a "
                                                 "query or command to reuse outside the app.")
    names = ["Records", "Lookup queries"]
    tabs = st.tabs(names, key=EVIDENCE_TAB_KEY, on_change="rerun")
    navigation.scroll_to_tab()
    if tabs[0].open is not False:
        with tabs[0]:
            render_raw_lens(CTX.ds)
    if tabs[1].open is not False:
        with tabs[1]:
            render_query_lens(CTX.collected, st.session_state.get("run_created"))


PAGE_FUNCTIONS = {
    "home": page_home,
    "irisql": render_irisql_page,
    "certsql": render_certsql_page,
    "dnsdb_search": render_dnsdb_page,
    "recent": lambda: render_recent_page(CTX.timezone, page_history),
    "threat_profile": data_page(lambda: render_threat_profile(CTX)),
    "summary": data_page(lambda: render_summary(CTX, lambda: render_window_banner(CTX.ds), _outside_window_slot)),
    "profile": data_page(lambda: render_profile(CTX)),
    "cert_profile": lambda: (data_page(lambda: render_cert_profile(CTX.ds, CTX.view.active))() if CTX.ds is not None
                             else render_cert_profile(None)),   # without a run: CertsQL results, SHA-256 lookups
    "ip_profile": data_page(lambda: render_ip_profile(CTX)),
    "alerts": data_page(page_alerts),
    "dns": data_page(page_dns),
    "vpndb": data_page(lambda: render_vpndb_page(CTX.ds)),
    "bgp": data_page(lambda: render_bgp_page(CTX.ds)),
    "tor": data_page(lambda: render_tor_page(CTX.ds)),
    "cname": data_page(lambda: render_cname_lens(CTX.ds, CTX.collected)),
    "resolver": data_page(lambda: render_resolver_lens(CTX.ds, CTX.collected)),
    "certs": data_page(lambda: render_ssl_lens(CTX.ds, CTX.threats, CTX.thresholds, CTX.profiles)),
    "hostnames": data_page(lambda: render_hostname_lens(CTX.ds)),
    "triage": data_page(lambda: render_triage_lens(CTX.ds)),
    "similarity": data_page(lambda: render_similarity_page(CTX)),
    "hunt_tree": lambda: ((render_status_chip(), render_toolbar()) if CTX.ds is not None else None,
                          render_hunt_map(CTX.timezone, CTX)),
    "sources": data_page(page_sources),
    "evidence": data_page(page_evidence),
    "export": data_page(lambda: render_export_lens(CTX, st.session_state.get("run_created"))),
    "offline": render_offline_datasets,
    "settings": render_settings,
    "account": render_account_page,
    "docs": lambda: render_doc_page(st.query_params.get("doc"), st.query_params.get("topic", "")),
}


TOOLBAR_PAGES = {"threat_profile", "summary", "profile", "cert_profile", "ip_profile", "alerts", "dns", "vpndb", "bgp", "tor", "cname", "resolver", "certs", "hostnames", "triage",
                 "similarity", "hunt_tree", "sources", "evidence", "export"}   # results pages: the analysis window is in their toolbar


def main():
    global CTX
    init_state()
    nav = navigation.build(PAGE_FUNCTIONS, is_analyst())
    st.session_state[CURRENT_PAGE_KEY] = navigation.current_key(nav)   # the results toolbar's page-specific filters
    render_logo()
    install_copy_fallback()
    show_pending_toast()
    render_welcome()   # first start: the disclaimer, then the API keys
    if nav.url_path == DOCS_PATH:   # the documentation draws its own sidebar (topic tree and search)
        with idn_display.paused():
            nav.run()
        return
    render_docs_link()
    settings = pending_lookup()
    settings = st.session_state.pop(RERUN_KEY, None) or settings   # a re-run asked for on the Data sources page
    hunt = st.session_state.pop(HUNT_KEY, None)   # "Analyze now" on a lead: its targets are set already
    direct = bool(hunt and hunt.get("direct"))   # a suggested-hunt step: no certificate review screens
    if hunt and not settings.run and settings.mode == "live" and settings.raw_input.strip():
        settings = dataclasses.replace(settings, run=True)
        st.session_state[HUNT_PARENT_KEY] = {"id": hunt.get("id"), "via": hunt.get("via")}
    elif settings.run:
        st.session_state.pop(HUNT_PARENT_KEY, None)
    queued = st.session_state.pop(run_panel.START_KEY, None)   # the going run was stopped for this one
    if queued:
        settings, direct = queued["settings"], queued["direct"]
        if queued["hunt_parent"]:
            st.session_state[HUNT_PARENT_KEY] = queued["hunt_parent"]
    elif settings.run and settings.mode != "offline" and run_jobs.running():   # one run at a time: ask first
        st.session_state[run_panel.QUEUED_KEY] = {"settings": settings, "direct": direct,
                                                  "hunt_parent": st.session_state.get(HUNT_PARENT_KEY)}
        settings = dataclasses.replace(settings, run=False)
    loaded = st.session_state.get("collected")
    toolbar_page = navigation.current_key(nav) in TOOLBAR_PAGES and loaded is not None and loaded.has_data
    window_choice, timezone = render_analyst_options(navigation.page("settings"), show_window=not toolbar_page)
    window = resolve_window(window_choice.preset, window_choice.custom_range, timezone)
    st.session_state.window_label = window.label
    thresholds = current_thresholds()
    CTX = Context(timezone, window, thresholds)

    page = navigation.current_key(nav)
    if settings.run:
        if settings.mode == "offline":
            before = st.session_state.get("collected")
            st.session_state.apex_conversions = []
            st.session_state.idn_conversions = []
            load_offline(settings)
            if st.session_state.get("collected") is not before:
                open_new_run()
        else:
            run_collection(settings, direct=direct)   # a background run (or the certificate review steps first)
    job = run_panel.session_job()
    if run_panel.should_open(job, page) and run_jobs.claim(job):
        run_panel.forget()
        finish_collection(job)
        if not job.context.get("direct"):
            open_new_run(job.context.get("resolution"))
    run_panel.render(page)
    render_apex_notice(st.session_state.get("apex_conversions"))
    render_idn_notice(st.session_state.get("idn_conversions"))

    queries = _pending_step("seed_queries", nav.url_path)
    if queries:
        action, items = render_seed_query_step(queries)
        if action is None:
            return
        st.session_state.pop("seed_queries", None)
        if action == "search":
            search_seeds(queries, items)
        st.rerun()

    preview = _pending_step("seed_preview", nav.url_path)
    if preview:
        action, choice = render_seed_preview(preview)
        if action is None:
            return
        st.session_state.pop("seed_preview", None)
        if action == "analyze":
            selected, host_focus = choice
            targets = list(dict.fromkeys(preview["plain"] + selected))
            collect_targets(preview["settings"], targets, preview["seeds"], preview["resolution"], selected, host_focus)
        st.rerun()

    collected = st.session_state.get("collected")
    if collected is not None and collected.has_data:
        if st.session_state.pop(ANALYZING_KEY, False):
            box = st.empty()
            with box.status("Analyzing the collected data...", expanded=True) as status:
                CTX = build_context(collected, timezone, window, thresholds, step=st.write)
                status.update(label="Analysis complete", state="complete")
            box.empty()
        else:
            CTX = build_context(collected, timezone, window, thresholds)
    if nav.url_path != "account":   # the Account page shows them with its tables
        render_quota_banners()
    nav.run()

main()
