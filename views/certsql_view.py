"""
CertsQL page (top menu): step 1 runs a CertsQL query (Certificate Search) and
lists the matching certificates with the domains, IPs and hostnames they name; step 2 picks domains and IPs (from the
certificates ticked *Use*) and a use case, and analyzes them as a new run.
"""
import json

import pandas as pd
import plotly.express as px
import streamlit as st

from config import CERTSQL_DEFAULT_RESULTS, CERTSQL_MAX_RESULTS, CERTSQL_PAGE_SIZE, SEED_DEFAULT_TARGETS, SEED_MAX_TARGETS
from core import cert_records as cr
from core.certsql import (
    CERTIFICATE_COLUMNS,
    CURL_FORMATS,
    DEFAULT_SORT,
    HEADER,
    SELECT_FIELDS,
    SORT_FIELDS,
    SORT_ORDERS,
    certificate_frame,
    commands,
    error_hint,
    examples,
    field_text,
    field_values,
    new_fields,
    normalize,
    order_label,
    problems,
    query_cost,
    selected,
    sort_term,
    sort_text,
    target_field_columns,
    target_field_frame,
    target_frames,
    used_hits,
)
from core.persistence import load_settings
from core.query_breakdown import cert_summary, monthly, names_per_cert, san_ips, validity_classes
from core.use_cases import PROFILES_SETTING, find_case
from integrations.certificates import fetch_certsql
from views import ui
from views.analyze_selection import hunt_parent, render_analyze_selection
from views.common import chart
from views.query_editor import query_actions, query_editor, set_query
from views.query_layout import code_panel, last_search_card, split, tiles
from views.sidebar import apply_use_case, start_hunt

QUERY_KEY = "certsql_query"
EXAMPLE_KEY = "certsql_example"
STATE_KEY = "certsql_search"   # {"query", "max_results", "sort", "result", "certs", "domains", "ips", "hosts", ...}
CASE_KEY = "certsql_use_case"
ORIGIN_KEY = "certsql_origin"   # the search's Data sources row, attached to the next run (Lookup Queries → CertsQL)
CERTS_KEY = "certsql_origin_certs"   # the search's used certificates, added to the next run's certificates
MAX_KEY, SORT_KEY, PRESELECT_KEY = "certsql_max_results", "certsql_sort", "certsql_preselect"   # sticky (sidebar.py)
ORDER_KEY = "certsql_sort_order"   # sticky (sidebar.py)
FIELDS_KEY = "certsql_fields"      # sticky (sidebar.py): extra fields shown in every results tab
COLOR = "#2e8b57"
QUERY_HELP = ("One predicate per line: `field operator value` (lowercase), with `AND` on its own line between clauses. "
              "Lines in one clause are OR'ed. Values are JSON: `\"text\"`, numbers, `true` / `false`, `[\"a\", \"b\"]`; "
              "dates are `\"YYYY-MM-DD\"`. Comments start with `#` or `//`. The `# CertsQL-1.0` line is added when "
              "missing. To bind predicates to one policy, constraint or address: `field matches_element (`, the "
             "predicates on the next lines (fields relative to it), then `)` on its own line. Fields and operators: "
             "Documentation → CertsQL.")


def _load_example():
    name = st.session_state.get(EXAMPLE_KEY)
    if name:
        set_query(QUERY_KEY, f"{HEADER}\n{examples()[name]}")


SERVED_LOOKUP_MAX = 10   # certificates whose serving hosts one click looks up (one Certificate Events request each)


def _served_by_hash():
    from views.cert_profile_view import SERVED_KEY
    return {h: e["events"] for h, e in (st.session_state.get(SERVED_KEY) or {}).items()}


def _with_served_ips(ips, hashes):
    """The IP table plus the public IPs seen serving the used certificates (looked up with *Find the IPs serving
    them*): Via "Served", for certificates that name no IP, e.g. a C2's self-signed one."""
    served = cr.served_ips(_served_by_hash(), hashes)
    rows = [{"Analyze": False, "Target": ip, "Via": "Served (certificate events)", "Hostnames": 0,
             "Certificates": len(digests), "Example Certificate": digests[0]}
            for ip, digests in served.items() if ip not in set(ips["Target"] if not ips.empty else [])]
    return pd.concat([ips, pd.DataFrame(rows, columns=ips.columns)], ignore_index=True) if rows else ips


def _derive(state, preselect):
    """Domain / IP / hostname tables from the certificates ticked *Use*."""
    used = used_hits(state["result"].data, state["certs"])
    state["domains"], state["ips"], state["hosts"] = target_frames(used, preselect)
    state["ips"] = _with_served_ips(state["ips"], {h.get("sha256") for h in used})
    state["version"] = state.get("version", 0) + 1


def _find_served(state, digests):
    """Button callback: looks up the hosts serving `digests` and adds their IPs to the IPs tab."""
    from views.cert_profile_view import look_up_served
    state["served_errors"] = look_up_served(digests)
    _derive(state, state["preselect"])


def _served_button(state, certs, key):
    """*Find the IPs serving them*: the used certificates whose serving hosts are not looked up yet, up to
    SERVED_LOOKUP_MAX (one request each)."""
    looked = set(_served_by_hash())
    todo = [h for h in certs.loc[certs["Use"].astype(bool), "SHA-256"] if h and h not in looked][:SERVED_LOOKUP_MAX]
    st.button(f"Find the IPs serving them ({len(todo)} API call{'s' if len(todo) != 1 else ''})" if todo
              else "Serving hosts looked up", key=key, disabled=not todo, on_click=_find_served, args=(state, todo),
              icon=":material/dns:", help=f"Looks up the hosts seen serving the used certificates (Certificate Events "
                                          f"API, one request per certificate, at most {SERVED_LOOKUP_MAX} per click) and "
                                          "adds their public IPs to the IPs tab, to analyze; the Certificate profile "
                                          "shows them under Where seen.")
    for error in state.pop("served_errors", None) or []:
        st.error(error, icon=":material/error:")


def _search(query, max_results, sort, preselect):
    result = fetch_certsql(query, int(max_results), (sort["field"], sort["order"]) if sort else ())
    previous = st.session_state.get(STATE_KEY) or {}
    state = {"query": query, "max_results": int(max_results), "sort": sort, "result": result,
             "certs": certificate_frame(result.data), "preselect": preselect,
             "version": previous.get("version", 0), "cert_version": previous.get("cert_version", 0) + 1}
    _derive(state, preselect)
    st.session_state[STATE_KEY] = state


def _tick(table, how, count=0):
    """Button callback: ticks the `count` most-named targets, all of them (up to the run limit), or none."""
    state = st.session_state[STATE_KEY]
    frame = state[table].copy()
    frame["Analyze"] = False
    if how != "none" and not frame.empty:
        frame.loc[frame.index[:count or SEED_MAX_TARGETS], "Analyze"] = True
    state[table] = frame
    state["version"] += 1


def _use_all(value):
    state = st.session_state[STATE_KEY]
    state["certs"] = state["certs"].assign(Use=value)
    state["cert_version"] += 1
    _derive(state, state["preselect"] if value else 0)


def _label(query):
    lines = [line.strip() for line in query.splitlines()[1:] if line.strip() and not line.strip().startswith(("#", "//"))]
    return f"CertsQL: {lines[0] if lines else ''}" + (" …" if len(lines) > 1 else "")


def search_status(state):
    """The search as a Data sources row of the run it leads to; `Request` lets Lookup Queries rebuild it."""
    result = state["result"]
    total = result.extras.get("total") or len(result.data)
    plus = "+" if result.extras.get("relation") == "gte" else ""
    row = {**result.status_row(), "Source": "CertsQL", "Target": _label(state["query"])[len("CertsQL: "):]}
    if not result.error:
        row["Status"] = "OK" if result.data else "No data"
        row["Detail"] = (f"{len(result.data):,} of {total:,}{plus} matching certificates fetched"
                         + (f"; {row['Detail']}" if row["Detail"] else ""))
    row["Request"] = {"query": state["query"], "max_results": state["max_results"], "sort": state["sort"],
                      "pages": result.extras.get("pages", 1)}
    return row


def _analyze(targets, case_key, state):
    case = find_case(case_key, load_settings().get(PROFILES_SETTING))
    if case is not None:
        apply_use_case(case)
    st.session_state[ORIGIN_KEY] = search_status(state)
    st.session_state[CERTS_KEY] = used_hits(state["result"].data, state["certs"])
    start_hunt(targets, _label(state["query"]), hunt_parent("certsql"))


def render_certsql_page():
    st.header("CertsQL", help="Find certificates with a CertsQL query (DomainTools Certificate Search, technology "
                              "preview), then analyze the domains and IPs they name with a use case.")
    st.caption("**Step 1:** write a CertsQL query and search: the matching certificates are listed with the domains, "
               "IPs and hostnames they cover. **Step 2:** untick certificates you don't want under *Use*, tick the "
               "domains and IPs to look into, choose whether to analyze the domains, the IPs or both, pick a use case "
               "and click Analyze.")
    sample = examples()
    st.session_state.setdefault(QUERY_KEY, f"{HEADER}\n")   # empty until an example is picked or typed
    st.session_state.setdefault(MAX_KEY, CERTSQL_DEFAULT_RESULTS)
    st.session_state.setdefault(PRESELECT_KEY, SEED_DEFAULT_TARGETS)
    if st.session_state.get(SORT_KEY) not in SORT_FIELDS or st.session_state.get(ORDER_KEY) not in SORT_ORDERS:
        st.session_state[SORT_KEY], st.session_state[ORDER_KEY] = DEFAULT_SORT   # also replaces an old one-box choice
    left, right = split()
    with left:
        st.selectbox("Start from an example", [""] + list(sample), key=EXAMPLE_KEY, on_change=_load_example,
                     format_func=lambda name: name or "Choose an example to load it into the query…",
                     help="Dates in the examples are counted from today and written out, so they work before the "
                          "API accepts `within` (\"the last 30 days\").")
        text = query_editor("certsql", QUERY_KEY, "CertsQL query", help=QUERY_HELP)
        query = normalize(text)
        issues = problems(query)
        c1, c2 = st.columns(2)
        max_results = c1.number_input("Certificates to fetch", min_value=1, max_value=CERTSQL_MAX_RESULTS, step=100,
                                      key=MAX_KEY,
                                      help=f"Pages of {CERTSQL_PAGE_SIZE} certificates are requested until this many "
                                           "(each page is one Certificate Search request). The total is shown either "
                                           "way (exact up to 10,000).")
        preselect = c2.number_input("Pre-select the most named", min_value=0, max_value=SEED_MAX_TARGETS, step=5,
                                    key=PRESELECT_KEY,
                                    help="Domains and IPs ticked for analysis right after the search (named by the "
                                         "most certificates first).")
        sort_field = c1.selectbox(
            "Sort by", list(SORT_FIELDS), key=SORT_KEY, format_func=lambda f: SORT_FIELDS[f][0],
            help="A field of each certificate, not a date in your query: the API orders every matching certificate by "
                 "it before paging, so when more match than you fetch, it decides which ones you get (e.g. issue date, "
                 "newest first: the most recently issued). Sent as `sort`: issue date = `validity_not_before`, expiry "
                 "date = `validity_not_after`, validity length = `validity_duration_days`, key size = "
                 "`public_key_bits`.")
        order = c2.selectbox("Order", SORT_ORDERS, key=ORDER_KEY, format_func=lambda o: order_label(sort_field, o),
                             help="The direction, worded for the field: newest, latest, longest or largest first is "
                                  "descending (`desc`); oldest, soonest, shortest or smallest first is ascending "
                                  "(`asc`).")
        sort = sort_term(sort_field, order)
        fields = _fields_picker()
        if issues and not query.splitlines()[1:]:   # nothing typed yet: a hint, not a warning
            st.caption(":material/edit_note: Pick an example above, or start typing a field name on line 2: "
                       "suggestions appear as you type.")
        else:
            for issue in issues:
                st.warning(issue, icon=":material/edit_note:")
        cost = query_cost(max_results, CERTSQL_PAGE_SIZE)
        if query_actions(QUERY_KEY, HEADER, f"Up to {cost} Certificate Search request{'' if cost == 1 else 's'}; "
                         "the same search again within the cache lifetime costs none.", (STATE_KEY, EXAMPLE_KEY)):
            if not query.splitlines()[1:]:
                st.warning("Type a query or pick an example first.", icon=":material/edit_note:")
            elif issues:
                st.warning("Fix the query first (see above): nothing was searched.", icon=":material/edit_note:")
            else:
                with st.spinner("Searching certificates..."):
                    _search(query, max_results, sort, int(preselect))
    state = st.session_state.get(STATE_KEY)
    with right:
        curl_format = st.segmented_control(
            "Query in the curl command", CURL_FORMATS, default=CURL_FORMATS[0], key="certsql_curl_format",
            help="**JSON**: the query is escaped into the JSON body (newlines as `\\n`, quotes as `\\\"`). **Text**: "
                 "the query is written as it is, one condition per line, and jq builds the JSON body from it (needs jq "
                 "1.6+ and curl 7.82+). Both send the same request.") or CURL_FORMATS[0]
        code_panel(commands(query, min(int(max_results), CERTSQL_PAGE_SIZE), sort, curl_format, fields), "certsql",
                   height=280)
        if state:
            last_search_card(state, query, _facts(state), _label(state["query"]).split(": ", 1)[-1])
    if state:
        st.divider()
        _render_results(state)


def _facts(state):
    result = state["result"]
    plus = "+" if result.extras.get("relation") == "gte" else ""
    pages = result.extras.get("pages", 1)
    facts = [f"{result.extras.get('total') or 0:,}{plus} matching", f"{len(result.data):,} fetched",
             "from the cache" if result.cached_at else f"{pages:,} request{'' if pages == 1 else 's'}"]
    return facts + (["error"] if result.error else [])


def _fields_picker():
    """*Fields*: CertsQL fields added as columns to every results tab (the API's `select`)."""
    if any(field not in SELECT_FIELDS for field in st.session_state.get(FIELDS_KEY) or []):   # a field no longer offered
        st.session_state[FIELDS_KEY] = [f for f in st.session_state[FIELDS_KEY] if f in SELECT_FIELDS]
    return st.multiselect(
        "Fields", SELECT_FIELDS, key=FIELDS_KEY,
        placeholder="Add certificate fields to the results…",
        help="CertsQL fields shown as extra columns in every results tab: the certificate's value on Certificates, the "
             "values of the certificates naming it (most common first) on Domains, IPs and Hostnames, and a chart "
             "each on Breakdown. A search returns every field of each certificate, so changing these updates the "
             "tables at once, with no new request. The commands under *The same search outside the app* send them as "
             "`select`: exactly these fields, in the order picked.")


def _with_fields(state, fields):
    """The result tables with the picked fields added: (certificates, domains, IPs, hostnames)."""
    certs, domains, ips, hosts = state["certs"], state["domains"], state["ips"], state["hosts"]
    if not fields:
        return certs, domains, ips, hosts
    hits = state["result"].data or []
    by_hash = {hit.get("sha256"): hit for hit in hits if isinstance(hit, dict)}
    certs = certs.assign(**{f: certs["SHA-256"].map(lambda h, f=f: field_text(by_hash.get(h, {}), f))
                            for f in new_fields(fields, certs, "certificates")})
    used = used_hits(hits, state["certs"])
    key = (tuple(fields), tuple(sorted(hit.get("sha256") or "" for hit in used)))
    cached = state.get("field_columns")
    if not cached or cached[0] != key:   # worked out once per picked fields and used certificates, not on every click
        cached = state["field_columns"] = (key, target_field_columns(used, fields),
                                           target_field_columns(used, fields, key="hostname"))
    _, targets, hostnames = cached
    return (certs, target_field_frame(used, domains, fields, columns=targets),
            target_field_frame(used, ips, fields, columns=targets),
            target_field_frame(used, hosts, fields, column="Hostname", key="hostname", columns=hostnames))


def _render_results(state):
    result = state["result"]
    ui.section("Results", help="The query these results came from is under *Last search* above; edit the query and "
                                 "search again to change them.")
    if result.error:
        st.error(f"Certificate Search: {result.error}" + (f" ({len(result.data):,} certificates fetched before it)"
                                                          if result.data else ""))
        if hint := error_hint(result.error, state["query"]):
            st.info(hint, icon=":material/tips_and_updates:")
        if not result.data:
            return
    total = result.extras.get("total") or 0
    plus = "+" if result.extras.get("relation") == "gte" else ""
    c1, c2, c3, c4, c5 = st.columns(5)
    ui.tile(c1, "Matching certificates", f"{total:,}{plus}",
              help="Exact up to 10,000; 10,000+ means at least that many." if plus else None)
    ui.tile(c2, "Fetched", f"{len(result.data):,}")
    ui.tile(c3, "Domains", f"{len(state['domains']):,}")
    ui.tile(c4, "IPs", f"{len(state['ips']):,}")
    ui.tile(c5, "Requests", "cached" if result.cached_at else f"{result.extras.get('pages', 1):,}",
              help="From the lookup cache: this search was run before within the cache lifetime." if result.cached_at
              else None)
    if result.truncated:
        st.info(f"{total:,}{plus} certificates match; the first {len(result.data):,} (by {sort_text(state['sort'])}) "
                "are listed. Narrow the query or raise *Certificates to fetch*.", icon=":material/info:")
    if not result.data:
        st.info("No certificate matches this query.")
        return

    fields = [f for f in st.session_state.get(FIELDS_KEY) or [] if f in SELECT_FIELDS]
    certs, domains, ips, hosts = _with_fields(state, fields)
    _render_fingerprints(result.data)
    if domains.empty and ips.empty:
        with st.container(border=True):
            st.markdown("**These certificates name no domain or IP address**",
                        help="A C2 server's self-signed certificate often names only its tool (AsyncRAT Server), so "
                             "there is nothing to analyze from its names.")
            st.caption("Open one in the **Certificate profile** (Certificates tab) to see every field, its flags and "
                       "related certificates, or find the IP addresses seen serving them and analyze those.")
            _served_button(state, certs, "certsql_served_empty")
    used = int(certs["Use"].sum())
    # Fixed tab names: the open tab is remembered by its name, so a count in it (which changes as certificates are
    # ticked) would open the first tab after every tick. The counts are in each tab instead.
    tabs = st.tabs(["Domains", "IPs", "Hostnames", "Certificates", "Breakdown", "Collection", "Raw JSON"],
                   key="certsql_tabs", on_change="rerun")
    target_help = {
        "Via": st.column_config.Column("Via", help="SAN DNS / SAN IP: named in a certificate's Subject Alternative "
                                                   "Names; CN: its common name (only when it has no SANs)."),
        "Hostnames": st.column_config.NumberColumn("Hostnames", help="Hostnames under this domain in the certificates"),
        "Certificates": st.column_config.NumberColumn("Certificates", help="Certificates (ticked Use) naming it")}
    with tabs[0]:
        st.caption(f"**{len(domains):,} domain(s).** Registered domains the used certificates name, most named first. "
                   "Shared CDN names (Cloudflare SNI, Akamai, …) are left out.")
        domains = _editor(state, "domains", domains, target_help)
    with tabs[1]:
        st.caption(f"**{len(ips):,} IP(s).** Public IPs in the used certificates' SANs, and the ones seen serving "
                   "them once looked up (Via: Served).")
        _served_button(state, certs, "certsql_served_ips")
        ips = _editor(state, "ips", ips, target_help)
    with tabs[2]:
        st.caption(f"**{len(hosts):,} hostname(s).** Every hostname (wildcards included) in the used certificates, with "
                   "its registered domain. Analyzing a domain looks up all of its subdomains.")
        st.dataframe(hosts, hide_index=True, width="stretch")
    with tabs[3]:
        st.caption(f"**{used:,} of {len(certs):,} certificate(s) used.** Untick a certificate to leave its names out of the "
                   "Domains, IPs and Hostnames tabs (and so out of the analysis).")
        _render_certificates(state, certs)
    with tabs[4]:
        _breakdown(certs, domains, used_hits(result.data, state["certs"]), fields)
    with tabs[5]:
        from views.cert_collection import render as render_collection
        st.caption("Every fetched certificate in the Certificates page's views: overview, validity and keys, JA4X and "
                   "C2, self-signed, issuers and policies, key reuse, families and anomalies, shared certificates, "
                   "field breakdown. No run needed.")
        render_collection(cr.frame(result.data), "certsql_collection")
    with tabs[6]:
        st.download_button("Download the certificates (JSON)", json.dumps(result.data, indent=1, default=str),
                           file_name="certsql_results.json", mime="application/json", icon=":material/download:")
        st.json(result.data[:20], expanded=False)
        if len(result.data) > 20:
            st.caption(f"The first 20 of {len(result.data):,} records; the download has all of them.")
    render_analyze_selection("certsql", selected(domains, "Target"), selected(ips, "Target"), _analyze, state)


def _render_fingerprints(hits):
    """A fingerprint card per known or code-generated JA4X in the results (most certificates first, at most 3)."""
    from core import ja4x
    from views.ssl_view import render_ja4x_card  # lazy: the Certificates page is heavy to import
    values = pd.Series([ja4x.normalize(hit.get("ja4x")) for hit in hits if isinstance(hit, dict)], dtype=str)
    values = values[values.map(lambda v: bool(v) and bool(ja4x.known_ja4x(v) or ja4x.generated_layout(v)))]
    if values.empty:
        return
    rows = pd.DataFrame([{"JA4X": hit.get("ja4x") or "", "Hash": hit.get("sha256") or "",
                          "Common Name": hit.get("subject_common_name") or "",
                          "Subject Org": hit.get("subject_organization") or ""} for hit in hits if isinstance(hit, dict)])
    for value, count in values.value_counts().head(3).items():
        match = ja4x.known_ja4x(value)
        with st.expander(f"Fingerprint: {match[0] if match else 'code-generated layout'} · {count:,} of these "
                         f"certificates", icon=":material/fingerprint:", expanded=True):
            render_ja4x_card(value, rows, key=f"certsql_card_{value}")


def _render_certificates(state, certs):
    with st.container(horizontal=True, vertical_alignment="center"):
        st.caption("Use:", width="content")
        st.button("All", key="certsql_use_all", on_click=_use_all, args=(True,), type="tertiary",
                  icon=":material/select_all:")
        st.button("None", key="certsql_use_none", on_click=_use_all, args=(False,), type="tertiary",
                  icon=":material/deselect:")
    edited = st.data_editor(
        certs, key=f"certsql_editor::certs::{state['cert_version']}", hide_index=True, width="stretch",
        disabled=[c for c in certs.columns if c != "Use"],
        column_config={
            "Use": st.column_config.CheckboxColumn("Use", help="Untick to leave this certificate's names out of the "
                                                               "Domains, IPs and Hostnames tabs"),
            "Not Before": st.column_config.DateColumn("Not Before"),
            "Not After": st.column_config.DateColumn("Not After"),
            "Days": st.column_config.NumberColumn("Days", help="Validity period in days", format="%d"),
            "JA4X": st.column_config.Column("JA4X", help="How the certificate was generated (issuer, subject and "
                                                         "extension layout). The same JA4X across certificates points to "
                                                         "the same tool or framework; search it with `ja4x equals`. "
                                                         "Empty while the API doesn't return it.")})
    if edited["Use"].tolist() != certs["Use"].tolist():   # the used set changed: re-derive the target tables
        state["certs"] = edited[CERTIFICATE_COLUMNS]   # the picked fields are added again when drawn
        _derive(state, state["preselect"])
        st.rerun()
    _open_in_profile(certs)


def _open_in_profile(certs):
    """Any fetched certificate opens in the Certificate profile, with or without a domain, IP or run."""
    from views import navigation
    from views.cert_profile_view import CERTSQL, SELECTED_KEY, SOURCE_KEY
    if certs.empty:
        return
    labels = {row["SHA-256"]: f"{row['Common Name'] or '(no common name)'} · {row['Issuer'] or '?'} · "
                              f"{row['Not Before']} · {row['SHA-256'][:12]}" for row in certs.to_dict("records")}
    c_pick, c_go = st.columns([3, 1], vertical_alignment="bottom")
    digest = c_pick.selectbox("Look at one certificate", list(labels), format_func=labels.get,
                              key="certsql_profile_pick")
    navigation.jump_button("cert_profile", "Open in Certificate profile", state={SELECTED_KEY: digest,
                                                                                  SOURCE_KEY: CERTSQL},
                           button_key="certsql_profile_open", container=c_go, icon=":material/badge:",
                           type="primary", width="stretch",
                           help="Every field, its flags, connections and related certificates; no run needed")


def _editor(state, table, frame, column_config):
    with st.container(horizontal=True, vertical_alignment="center"):
        st.caption("Tick:", width="content")
        st.button(f"{SEED_DEFAULT_TARGETS} most named", key=f"certsql_top_{table}", on_click=_tick,
                  args=(table, "top", SEED_DEFAULT_TARGETS), type="tertiary", icon=":material/done_all:",
                  help="Named by the most certificates first")
        st.button(f"First {SEED_MAX_TARGETS}" if len(frame) > SEED_MAX_TARGETS else "All", key=f"certsql_all_{table}",
                  on_click=_tick, args=(table, "all"), type="tertiary", icon=":material/select_all:",
                  help=f"A run analyzes at most {SEED_MAX_TARGETS} targets")
        st.button("None", key=f"certsql_none_{table}", on_click=_tick, args=(table, "none"), type="tertiary",
                  icon=":material/deselect:")
    return st.data_editor(
        frame, key=f"certsql_editor::{table}::{state['version']}", hide_index=True, width="stretch",
        disabled=[c for c in frame.columns if c != "Analyze"],
        column_config={"Analyze": st.column_config.CheckboxColumn("Analyze", help="Include in the analysis run"),
                       **column_config})


def _breakdown(certs, domains, hits=(), fields=()):
    used = certs[certs["Use"].astype(bool)]
    if used.empty:
        st.info("No certificate is ticked *Use*.")
        return
    summary = cert_summary(certs)
    median = summary["median_days"]
    levels = summary["validation"]
    tiles([
        ("Certificates used", f"{summary['used']:,}", None),
        ("Issuers", f"{summary['issuers']:,}", "Distinct issuers among the certificates ticked Use."),
        ("Median validity", "–" if median is None else f"{median:.0f} days", None),
        ("Validation", " / ".join(f"{level} {count:,}" for level, count in levels.items()) or "–",
         "DV: domain validated; OV: organization validated; EV: extended validation."),
        ("Self-signed", f"{summary['self_signed']:,}", None),
        ("Expired", f"{summary['expired']:,}", None),
        ("Expiring in 30 days", f"{summary['expiring']:,}", None),
        ("Short-lived (≤ 10 days)", f"{summary['short_lived']:,}",
         "Very short validity is typical of automated issuance (ACME clients) and of throwaway infrastructure."),
    ])
    months = used["Not Before"].str[:7].replace("", None).dropna()
    if not months.empty:
        fig = px.histogram(months.sort_values().rename("Issued").to_frame(), x="Issued",
                           color_discrete_sequence=[COLOR])
        fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), yaxis_title="Certificates", xaxis_title=None,
                          title="Issued per month (not before)", bargap=0.05)
        chart(fig, key="certsql_issued", height=220)
    c1, c2 = st.columns(2)
    with c1:
        expiry = monthly(used["Not After"])
        if not expiry.empty:
            fig = px.bar(expiry, x="Month", y="Count", color_discrete_sequence=[COLOR])
            fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), title="Expiring per month (not after)",
                              xaxis_title=None, yaxis_title="Certificates")
            chart(fig, key="certsql_expiry", height=240)
    with c2:
        classes = validity_classes(used["Days"])
        if any(classes.values()):
            fig = px.bar(x=list(classes), y=list(classes.values()), color_discrete_sequence=[COLOR])
            fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), title="Validity length", xaxis_title=None,
                              yaxis_title="Certificates")
            chart(fig, key="certsql_validity", height=240)
    names, wildcards = names_per_cert(used["SANs"])
    c1, c2 = st.columns(2)
    with c1:
        if not names.empty:
            fig = px.histogram(names.rename("Names").to_frame(), x="Names", color_discrete_sequence=[COLOR])
            fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), bargap=0.05, yaxis_title="Certificates",
                              xaxis_title="Names (SANs) per certificate",
                              title=f"Names per certificate · {wildcards:,} of {len(names):,} with a wildcard")
            chart(fig, key="certsql_names", height=240)
    with c2:
        addresses = san_ips(used["SANs"])
        if not addresses.empty:
            fig = px.bar(addresses.sort_values().rename_axis("IP").reset_index(name="Count"), x="Count", y="IP",
                         orientation="h", color_discrete_sequence=[COLOR])
            fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), showlegend=False, title="Top IP (in SANs)",
                              yaxis_title=None, xaxis_title=None)
            chart(fig, key="certsql_san_ips", height=240)
        else:
            st.caption("No certificate names an IP address in its SANs.")
    c1, c2 = st.columns(2)
    series = (("Issuer", used["Issuer"]), ("Validation", used["Validation"]), ("Key", used["Key"]),
              ("Domain", domains.set_index("Target")["Certificates"] if not domains.empty else None))
    for column, (name, values) in zip((c1, c2, c1, c2), series):
        if values is None:
            continue
        counts = values.head(10) if name == "Domain" else \
            values[values.fillna("").astype(str).str.strip() != ""].value_counts().head(10)
        if counts.empty:
            continue
        fig = px.bar(counts.sort_values().rename_axis(name).reset_index(name="Count"), x="Count", y=name,
                     orientation="h", color_discrete_sequence=[COLOR])
        fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), showlegend=False,
                          title=f"Top {name}" + (" (certificates naming it)" if name == "Domain" else ""),
                          yaxis_title=None, xaxis_title=None)
        with column:
            chart(fig, key=f"certsql_top_{name}", height=260)
    if fields:
        st.markdown("##### Selected fields", help="The picked fields' most common values among the certificates ticked "
                                                  "*Use* (a certificate with several values counts once for each).")
        columns = st.columns(2)
        for number, field in enumerate(fields):
            counts = pd.Series([value for hit in hits for value in field_values(hit, field)], dtype=str).value_counts()
            with columns[number % 2]:
                if counts.empty:
                    st.caption(f"**{field}**: no certificate has a value.")
                    continue
                top = counts.head(10)
                fig = px.bar(top.sort_values().rename_axis(field).reset_index(name="Count"), x="Count", y=field,
                             orientation="h", color_discrete_sequence=[COLOR])
                fig.update_layout(margin=dict(t=30, l=10, r=10, b=10), showlegend=False, yaxis_title=None,
                                  xaxis_title=None, title=f"Top {field}" + (f" (10 of {len(counts):,} values)"
                                                                            if len(counts) > 10 else ""))
                chart(fig, key=f"certsql_field_{field}", height=260)
