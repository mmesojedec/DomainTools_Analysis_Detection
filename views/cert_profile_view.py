"""
Certificate profile page (Overview): one certificate field by field (core.cert_profile): the flags and anomalies
against the other certificates of its set (core.cert_anomalies), its anatomy (core.cert_anatomy: every field in one
view, its shape and issuer baseline), its connections (core.cert_graph), the related certificates (shared key, JA4X,
names, the same or a near shape: core.cert_shape), where it was seen and the alerts citing it.

Certificates from: the loaded run, the CertsQL page's search (its certificates need no domain or IP: a C2's
"AsyncRAT Server" certificate names none) or certificates looked up by SHA-256 here. The page works without a run for
the last two. Served now: the hosts the Certificate Events API saw serving a certificate, looked up on demand (one
request per certificate, cached) and kept for the session.
"""
import pandas as pd
import streamlit as st

from core import cert_anomalies as ca
from core import cert_graph, certsql
from core import cert_profile as cp
from core import cert_records as cr
from core.cert_anatomy import anatomy_html
from core.helpers import is_ip_address
from core.intel_data import SEVERITY_ICONS
from integrations.certificates import fetch_certsql
from views import navigation, ui
from views.query_editor import set_query

SELECTED_KEY = "cert_profile_hash"      # the certificate shown (a hash); other pages set it to open one
DOMAIN_KEY = "cert_profile_domain"
ORDER_KEY = "cert_profile_order"
SHOW_KEY = "cert_profile_show"
SOURCE_KEY = "cert_profile_source"      # which certificates the page lists: RUN, CERTSQL or LOOKUPS
LOOKUPS_KEY = "cert_profile_lookups"    # certificate hits looked up by SHA-256 on this page, this session
SERVED_KEY = "cert_profile_served"      # {sha256: {"events": [...], "at": ISO time}}: hosts seen serving it
RUN, CERTSQL, LOOKUPS = "run", "certsql", "lookups"
CERTSQL_STATE = "certsql_search"        # views.certsql_view.STATE_KEY (its search: the result's hits)
ORDER_HELP = ("**Most relevant**: valid certificates first; among them the one for the domain itself (Apex), then a "
              "wildcard over it, then subdomain certificates; served on the website now first; then the newest. "
              "**Newest issued**: by Not Before. **Expiring soonest**: valid ones closest to expiry, then the most "
              "recently expired. **Most severe flag**: what stands out most first.")

# The Show pills: a status pill maps to its Status value, a coverage pill to a way the certificate covers the domain
# (Covers: a *.domain certificate that also names the domain is both Apex and Wildcard); either one within each group
STATUS_PILLS = {"Valid now": "Valid", "Expired": "Expired"}
ROLE_PILLS = {"Apex": "Apex", "Wildcard": "Wildcard", "Subdomain": "Subdomain"}


def show_filter(certs, keep):
    """The certificates the Show pills keep: Valid now / Expired (either one), Served now, and Apex / Wildcard /
    Subdomain (either one); the groups narrow each other."""
    keep = keep or ()
    statuses = [STATUS_PILLS[k] for k in keep if k in STATUS_PILLS]
    if statuses:
        certs = certs[certs["Status"].isin(statuses)]
    if "Served now" in keep:
        certs = certs[certs["Served"]]
    roles = {ROLE_PILLS[k] for k in keep if k in ROLE_PILLS}
    if roles:
        covered = certs["Covers"] if "Covers" in certs else certs["Role"].map(lambda r: [r])
        certs = certs[covered.map(lambda c: bool(roles & set(c or ())))]
    return certs

def show_controls(served_help, reset):
    """The certificate list's filters, one control per question: validity (one choice), served now (on / off) and how
    it covers the domain (any of the picked ways). Returns the picks as show_filter's `keep` list."""
    c_status, c_served, c_roles = st.columns([1.3, 0.9, 1.6], vertical_alignment="bottom")
    if st.session_state.get(f"{SHOW_KEY}_status") not in ("Any", *STATUS_PILLS):   # the start value, set once in
        st.session_state[f"{SHOW_KEY}_status"] = "Any"                            # state (no default: kept keys)
    status = c_status.segmented_control("Validity", ["Any", *STATUS_PILLS], key=f"{SHOW_KEY}_status",
                                        on_change=reset, help="Valid now: within its dates. Expired: past its Not "
                                                              "After.")
    served = c_served.toggle("Served now only", key=f"{SHOW_KEY}_served", on_change=reset, help=served_help)
    roles = c_roles.pills("Covers the domain as (any of)", list(ROLE_PILLS), selection_mode="multi",
                          key=f"{SHOW_KEY}_roles", on_change=reset,
                          help="Apex: names the domain itself. Wildcard: names *.domain. Subdomain: names a host "
                               "under the domain. A certificate can be several (Apex + Wildcard). Pick none to show "
                               "every certificate; pick several to show a certificate that is any of them.")
    return ([status] if status in STATUS_PILLS else []) + (["Served now"] if served else []) + list(roles or [])


def filter_caption(shown, total, keep):
    """'Showing 3 of 12 certificates: valid now · served now · Apex or Wildcard' (or all of them)."""
    parts = [k.lower() for k in keep if k in STATUS_PILLS]
    parts += ["served now"] if "Served now" in keep else []
    roles = [k for k in keep if k in ROLE_PILLS]
    parts += [" or ".join(roles)] if roles else []
    return (f"Showing {shown:,} of {total:,} certificates: " + " · ".join(parts)) if parts else \
        f"Showing all {total:,} certificates."


def no_match_text(certs, keep):
    """Why the Show pills leave nothing: how many of the listed certificates each picked pill keeps on its own."""
    counts = " · ".join(f"{k}: {len(show_filter(certs, [k])):,}" for k in keep)
    return (f"No certificate of the {len(certs):,} listed matches {' + '.join(keep)} ({counts}). Unpick a filter "
            "to see more.")


def _reset():
    """A new domain, order or filter opens the first certificate of the new list."""
    st.session_state.pop(SELECTED_KEY, None)


def open_button(digest, label="Open in Certificate profile", key=None, container=None, domain=None):
    """A button that opens the Certificate profile on certificate `digest` (listed for `domain` when given)."""
    state = {SELECTED_KEY: digest, DOMAIN_KEY: domain or "All domains", f"{SHOW_KEY}_status": "Any",
             f"{SHOW_KEY}_served": False, f"{SHOW_KEY}_roles": []}   # no left-over filter hides it
    navigation.jump_button("cert_profile", label, state=state, container=container,
                           button_key=key or f"cert_profile_open::{digest}", icon=":material/badge:", type="tertiary")


def _severity(values):
    return [f"{SEVERITY_ICONS.get(v, '')} {v}".strip() for v in values]


def certsql_hits():
    """The CertsQL page's last search: its certificate hits (every one fetched), or []."""
    state = st.session_state.get(CERTSQL_STATE) or {}
    result = state.get("result")
    return list(getattr(result, "data", None) or [])


def served_events(digest):
    """(events, looked up at) of a certificate's serving hosts, or (None, None) when not looked up."""
    entry = (st.session_state.get(SERVED_KEY) or {}).get(digest)
    return (entry["events"], entry["at"]) if entry else (None, None)


def look_up_served(digests):
    """Looks up the hosts serving each certificate (Certificate Events API, one cached request each); errors."""
    from integrations.certificates import fetch_cert_events_sha256
    store = st.session_state.setdefault(SERVED_KEY, {})
    errors = []
    for digest in digests:
        result = fetch_cert_events_sha256(digest)
        if result.error:
            errors.append(f"{digest[:12]}…: {result.error}")
            continue
        store[digest] = {"events": list(result.data or []),
                         "at": pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%dT%H:%M:%SZ")}
    return errors


def sources(ds):
    """{source: label} the page can list: the run, the CertsQL search, the certificates looked up here."""
    out = {}
    if ds is not None and not cp.certificates(ds.ssl).empty:
        out[RUN] = f"This run · {len(cp.certificates(ds.ssl)):,} certificates"
    if hits := certsql_hits():
        out[CERTSQL] = f"CertsQL search · {len({h.get('sha256') for h in hits if h.get('sha256')}):,} certificates"
    if lookups := st.session_state.get(LOOKUPS_KEY):
        out[LOOKUPS] = f"Looked up by SHA-256 · {len(lookups):,} certificates"
    return out


def _new_source():
    """Another source: the first certificate, and the filters at "show everything", set as values (not dropped) so
    the browser shows them cleared too."""
    st.session_state.pop(SELECTED_KEY, None)
    st.session_state[DOMAIN_KEY] = "All domains"
    st.session_state[f"{SHOW_KEY}_status"] = "Any"
    st.session_state[f"{SHOW_KEY}_served"] = False
    st.session_state[f"{SHOW_KEY}_roles"] = []


def _lookup(digest):
    """Fetches one certificate by SHA-256 (one Certificates API request) into the Looked up source."""
    digest = digest.strip().lower()
    result = fetch_certsql(certsql.normalize(f'sha256 equals "{digest}"'), 1)
    if result.error:
        st.error(f"Certificate Search: {result.error}", icon=":material/error:")
        return
    if not result.data:
        st.warning("No certificate with that SHA-256 in the Certificate API.", icon=":material/search_off:")
        return
    lookups = [h for h in st.session_state.get(LOOKUPS_KEY) or [] if h.get("sha256") != digest]
    st.session_state[LOOKUPS_KEY] = [*result.data[:1], *lookups]
    _new_source()   # no filter left over from another source may hide the certificate looked up
    st.session_state[SOURCE_KEY], st.session_state[SELECTED_KEY] = LOOKUPS, digest


def _lookup_box(expanded):
    with st.expander("Look up a certificate by SHA-256", icon=":material/search:", expanded=expanded):
        c_sha, c_go = st.columns([4, 1], vertical_alignment="bottom")
        digest = c_sha.text_input("SHA-256", key="cert_profile_lookup_sha", placeholder="64 hex characters")
        valid = len(digest.strip()) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in digest.strip())
        if c_go.button("Look up", disabled=not valid, width="stretch", key="cert_profile_lookup_go",
                       help="Fetches the certificate from the Certificate API (one request) and lists it under "
                            "*Looked up by SHA-256*; no run needed."):
            _lookup(digest)
        if valid:
            from core import cert_commands
            from views.query_layout import commands_expander
            query = certsql.normalize(f'sha256 equals "{digest.strip().lower()}"')
            commands_expander(cert_commands.search(certsql.payload(query, 1)), "cert_profile_lookup")


def _certificates(source, ds):
    """(certificates, run checks or None) of a source; Served is the hosts looked up here (else Iris' website)."""
    if source == RUN:
        certs = cp.certificates(ds.ssl)
        run = ca.cached_run(certs, getattr(ds, "ctl", None))
    else:
        certs = cr.frame(certsql_hits() if source == CERTSQL else st.session_state.get(LOOKUPS_KEY) or [])
        run = ca.cached_run(certs) if not certs.empty else None
    if not certs.empty:
        looked = st.session_state.get(SERVED_KEY) or {}
        status = {h: cr.served_status(cr.served_frame(e["events"]), e["at"])["state"] for h, e in looked.items()}
        old = certs["Served"].astype(bool) if "Served" in certs else pd.Series(False, index=certs.index)
        certs = certs.assign(Served=[bool(o) or status.get(h) == "live" for h, o in zip(certs["Hash"], old)])
    return certs, run


def render_cert_profile(ds, alerts=None):
    st.header("Certificate profile", help="One certificate field by field: what it is, who issued it, its key and "
                                          "extensions, what stands out, and how it relates to the other certificates "
                                          "of the run or search it comes from.")
    options = sources(ds)
    _lookup_box(expanded=not options)
    options = sources(ds)
    if not options:
        st.info("No certificate to show yet. Analyze targets on the Start page, search on **CertsQL**, or look a "
                "certificate up by SHA-256 above.", icon=":material/badge:")
        return
    if st.session_state.get(SOURCE_KEY) not in options:
        wanted = st.session_state.get(SELECTED_KEY)
        st.session_state[SOURCE_KEY] = next((s for s in options if s != RUN and wanted in {
            h.get("sha256") for h in (certsql_hits() if s == CERTSQL else st.session_state.get(LOOKUPS_KEY) or [])}),
            next(iter(options)))
    source = st.selectbox("Certificates from", list(options), format_func=options.get, key=SOURCE_KEY,
                          on_change=_new_source,
                          help="This run: the certificates of the loaded analysis. CertsQL search: every certificate "
                               "the CertsQL page fetched, with or without a domain or IP. Looked up by SHA-256: "
                               "the certificates looked up above. Neither of the last two needs a run.")
    certs, run = _certificates(source, ds)
    if certs.empty:
        st.info("No certificate in the analysis window. Certificates come from the Certificate API and Iris "
                "Investigate (Settings → Collection options).")
        return
    domains = sorted({d for values in certs["Domains"] for d in values}) if "Domains" in certs else []
    if len(domains) > 1:
        c_domain, c_order = st.columns(2)
        domain = c_domain.selectbox("Domain", ["All domains", *domains], key=DOMAIN_KEY, on_change=_reset)
    else:                                   # one domain: no picker, and no empty column for it
        c_order, _ = st.columns(2)
        domain = domains[0] if domains else "All domains"
    order = c_order.selectbox("Order", cp.ORDERS, key=ORDER_KEY, on_change=_reset, help=ORDER_HELP)
    shown = certs if domain == "All domains" else certs[certs["Domains"].map(lambda v: domain in v)]
    shown = cp.cached_ranked(shown, None if domain == "All domains" else domain, order)
    keep = show_controls("On the domain's website today (Iris Investigate), or a host seen serving it in the "
                         f"{cr.LIVE_DAYS} days before its serving hosts were looked up (Where seen).", _reset)
    filtered = show_filter(shown, keep)
    if filtered.empty:
        st.info(no_match_text(shown, keep), icon=":material/filter_alt_off:")
        return
    st.caption(filter_caption(len(filtered), len(shown), keep))
    shown = filtered
    hashes = list(shown["Hash"])
    if st.session_state.get(SELECTED_KEY) not in hashes:      # opened from another page on another domain: show all
        if not keep and st.session_state.get(SELECTED_KEY) in set(certs["Hash"]):
            shown = cp.cached_ranked(certs, None, order)
            hashes = list(shown["Hash"])
        else:
            st.session_state[SELECTED_KEY] = hashes[0]
    labels = {row["Hash"]: cp.label(row) for row in shown.to_dict("records")}
    digest = st.selectbox(f"Certificate ({len(hashes):,})", hashes, format_func=labels.get, key=SELECTED_KEY,
                          help=f"{order} first. The tags say how it covers the domain (Apex, Wildcard, Subdomain), "
                               "whether it is valid now and whether the website serves it now. Other pages open a "
                               "certificate here with *Open in Certificate profile*.")
    cert = shown[shown["Hash"] == digest].iloc[0].to_dict()
    parts = ca.profile(cert, certs, run)
    related, found = parts["related"], parts["found"]
    events, looked_at = served_events(digest)
    served = cr.served_frame(events) if events is not None else None
    _render_summary(cert, found, related, cp.connections(ds, digest, alerts) if source == RUN else None,
                    served_status=cr.served_status(served, looked_at) if served is not None else None)
    t_anatomy, t_infra, t_related, t_seen = st.tabs(["Anatomy", "Infrastructure", "Related certificates",
                                                     "Where seen"])
    with t_anatomy:
        _render_anatomy(cert, found, parts)
    with t_infra:
        _render_infrastructure(cert, parts, served)
    with t_related:
        _render_related(related, parts)
    with t_seen:
        _render_seen(ds if source == RUN else None, digest, alerts if source == RUN else None, served)


def cert_hero(cert, found, related):
    """The certificate's summary bar: its name, issuer and domains, status pills and what stands out."""
    worst = found["Severity"].iloc[0] if not found.empty else None
    status = [(cert["Status"], "good" if cert["Status"] == "Valid" else "bad")] if cert.get("Status") else []
    status += [(f"Covers: {cp.coverage_text(cert)}", "info")] if cp.coverage_text(cert) else []
    status += [("Served now", "good")] if cp._bool(cert.get("Served")) else []
    status += [(f"{len(found)} flag(s) · {worst}", ui.severity_tone(worst))] if worst else [("No flag", "good")]
    issuer = cp.text(cert.get("Issuer Org")) or cp.text(cert.get("Issuer"))
    n_related = len(related["Hash"].unique()) if not related.empty else 0
    subtitle = " · ".join(t for t in [f"issued by {issuer}" if issuer else "",
                                      f"domains: {cp.text(cert.get('Domains'))}" if cp.text(cert.get("Domains")) else "",
                                      f"sources: {cp.text(cert.get('Sources'))}" if cp.text(cert.get("Sources")) else "",
                                      f"{n_related} related certificate(s)"] if t)
    note = found["Finding"].iloc[0] if not found.empty and "Finding" in found else ""
    return ui.hero(cp.text(cert.get("Common Name")) or "(no common name)", subtitle, status, note,
                   note_label="Stands out most")


def cert_tiles(cert, found):
    """Issuer, validation, lifetime, time left, key and the most severe flag as stat tiles."""
    start, end = cp.when(cert.get("Not Before")), cp.when(cert.get("Not After"))
    now = pd.Timestamp.now(tz="UTC").tz_localize(None)
    left = (end - now).days if pd.notna(end) else None
    span = (end - start).days if pd.notna(start) and pd.notna(end) else None
    worst = found["Severity"].iloc[0] if not found.empty else "None"
    return [
        ui.stat("Issuer", cp.text(cert.get("Issuer Org")) or cp.text(cert.get("Issuer")) or "–",
                help=cp.text(cert.get("Issuer")) or None),
        ui.stat("Validation", (cp.text(cert.get("Validation Level")) or "–").upper(), help="DV / OV / EV"),
        ui.stat("Valid for", f"{span}" if span is not None else "–", "days" if span is not None else "",
                help=f"{start:%Y-%m-%d} → {end:%Y-%m-%d}" if span is not None else None),
        ui.stat("Expires in", f"{left}" if left is not None and left >= 0 else "Expired" if left is not None else "–",
                "days" if left is not None and left >= 0 else "",
                tone="bad" if left is not None and left < 0 else "warn" if left is not None and left < 14 else None,
                share=max(0, left) / span if span and left is not None else None),
        ui.stat("Key", f"{cp.text(cert.get('Public Key Algo'))} {cp.text(cert.get('Public Key Bits'))}".strip() or "–"),
        ui.stat("Most severe flag", worst, tone=ui.severity_tone(worst) if not found.empty else "good",
                note=f"{len(found)} flag(s)")]


def served_now(status):
    """The Served now banner (cert_records.served_status): served now, earlier or not, where and since when."""
    looked = f"{status['collected']:%Y-%m-%d}"
    if status["state"] == "none":
        st.info(f"**Not served:** no host was seen presenting it in the year before {looked}: staged for later, or "
                "retired.", icon=":material/sensors_off:")
        return
    latest = status["latest"]
    where = f"`{latest['IP']}`" + (f" ({latest['Hostname']})" if latest.get("Hostname") else "")
    days = status["days"]
    ago = "the day its hosts were looked up" if days == 0 else f"{days} day{'s' if days != 1 else ''} before its " \
                                                               "hosts were looked up"
    if status["state"] == "live":
        st.error(f"**Served now:** {where}, last seen {ago} ({looked}). This certificate is live on the internet.",
                 icon=":material/sensors:")
    else:
        st.warning(f"**Served earlier:** {where}, last seen {ago}: not seen in the {cr.LIVE_DAYS} days before.",
                   icon=":material/history:")
    tiles = [("IP addresses", f"{len(status['ips']):,}", ", ".join(status["ips"][:20]) or None),
             ("Host names", f"{len(status['hosts']):,}", ", ".join(status["hosts"][:20]) or None),
             ("First seen", f"{status['first']:%Y-%m-%d}" if status["first"] is not None else "–", None),
             ("Last seen", f"{status['last']:%Y-%m-%d}" if status["last"] is not None else "–", None)]
    for column, (label, value, hint) in zip(st.columns(4), tiles):
        column.metric(label, value, help=hint)


def _render_summary(cert, found, related, links=None, served_status=None):
    ui.show(cert_hero(cert, found, related), ui.stats(cert_tiles(cert, found)))
    if served_status is not None:
        served_now(served_status)
    from views.threat_profile_view import open_button as open_threat
    with st.container(horizontal=True, vertical_alignment="center"):
        open_threat(str(cert.get("Hash", "")).lower(), label="Threat profile of this certificate",
                    key="cert_profile_threat")
        if cp.text(cert.get("JA4X")):
            open_threat(cp.text(cert.get("JA4X")).lower(), label="Threat profile of its JA4X",
                        key="cert_profile_threat_ja4x")
    if links is not None:
        from views.ip_profile_view import render_connections
        render_connections(links, summary=cp.connection_summary(links),
                           empty="No record of the run ties this certificate to an analyzed domain.")
    ui.section("What stands out", len(found), help="Certificate: the certificate on its own. Issuer baseline, "
                                                    "Certificate Transparency, Other: against the run's other "
                                                    "certificates.")
    if found.empty:
        st.success("Nothing stands out in this certificate.")
    else:
        st.dataframe(found.assign(Severity=_severity(found["Severity"]), Field=found["Field"].map(_field_label))
                     [["Severity", "Check", "Field", "Finding"]], hide_index=True, width="stretch",
                     column_config={"Check": st.column_config.TextColumn(
                         help="Certificate: the certificate on its own. Issuer baseline, Certificate Transparency, "
                              "Other: against the run's other certificates (Certificates → Families has them all)."),
                         "Finding": st.column_config.TextColumn(width="large")})


def _field_label(column):
    return next((f"{section} · {label}" for section, label, c in cp.FIELDS if c == column), column)


def _render_anatomy(cert, found, parts):
    """Every field of the certificate in one view (core.cert_anatomy): the trust flow and verdict, the field
    fingerprint, its shape and issuer baseline, the validity timeline and key strength, then a card per X.509 section
    with the flags under their fields."""
    c_only, c_explain, c_find = st.columns([1, 1, 2])
    only = c_only.toggle("Only filled fields", value=True, key="cert_profile_filled",
                         help="Off: every X.509 field, the empty ones dimmed, so you see what the certificate lacks "
                              "(no organization on a DV certificate, no SCTs, no policy).")
    explain = c_explain.toggle("Explain fields", value=False, key="cert_profile_explain",
                               help="A line under each field saying what it is and what to look for. Hovering a "
                                    "field's name shows the same.")
    query = c_find.text_input("Find a field or value", key="cert_profile_find", placeholder="e.g. sha1, ca:true, "
                              "letsencrypt, a SAN", label_visibility="collapsed")
    st.html(anatomy_html(cert, found, only_filled=only, query=query, explain=explain, family=parts["family"],
                         against=parts["against"]))
    value = cert.get("JA4X")
    if cp.text(value):
        from views.ssl_view import render_ja4x_card
        with st.expander("JA4X: how the certificate was generated", icon=":material/fingerprint:"):
            render_ja4x_card(cp.text(value), key="cert_profile_ja4x")
    with st.expander("As a table (sort, copy)", icon=":material/table:"):
        rows = cp.field_rows(cert).drop(columns="Column")
        if only:
            rows = rows[rows["Value"] != ""]
        st.dataframe(rows, hide_index=True, width="stretch",
                     column_config={"Value": st.column_config.TextColumn(width="large")})


def _render_related(related, parts):
    _shape_search(parts)
    if related.empty:
        st.caption("No other certificate of the run shares this one's public key, notable JA4X, SAN set, common name "
                   "or shape.")
        return
    st.caption("The run's other certificates that share the public key (the same key re-certified, or reused across "
               "sites), a notable or rare JA4X (made by the same tool), the exact SAN set, the common name, or its "
               "shape: **Same shape** is made the same way (issuer, key, validity band, extension layout, policy, "
               "serial length, SAN profile); **Near shape** scores how many of those agree and names what differs.")
    st.dataframe(related, hide_index=True, width="stretch",
                 column_config={"Not Before": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "Not After": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})
    names = {row["Hash"]: f"{row['Common Name'] or '(no CN)'} · {row['Issuer']} · "
                          f"{cp.when(row['Not Before']):%Y-%m-%d} · {row['Hash'][:12]}" if pd.notna(cp.when(row["Not Before"]))
             else f"{row['Common Name']} · {row['Hash'][:12]}" for row in related.to_dict("records")}
    picked = st.selectbox("Open a related certificate", ["", *names], key="cert_related_pick",
                          format_func=lambda h: names.get(h, ""))
    if picked:
        open_button(picked, label="Open it", key="cert_profile_related_open")


def _shape_search(parts):
    family = parts["family"]
    c_text, c_button = st.columns([3, 1], vertical_alignment="center")
    if family["id"]:
        c_text.markdown(f"Shape **{family['id']}** · {family['label']} · {len(family['members'])} certificate(s), "
                        f"{len(family['domains'])} analyzed domain(s)")
    else:
        c_text.caption("Too few known fields to give this certificate a shape.")
    if c_button.button("Search CertsQL for this shape", key="cert_profile_shape_search", icon=":material/badge:",
                       type="tertiary", help="Opens CertsQL with a query for certificates of the same issuer, key, "
                                             "validity band, SAN count and policy from the last 90 days; edit it, "
                                             "then Search there (one Certificates API query)"):
        set_query("certsql_query", parts["query"])
        navigation.go("certsql")


def _render_infrastructure(cert, parts, served):
    """The certificate's connections (core.cert_graph): issuer, key, JA4X, the domains it names and the IPs seen serving
    it; then host names and the linked certificates."""
    pic = cert_graph.picture(cert, parts["related"], served)
    around = cert_graph.counts(pic)
    st.markdown("**Certificate connections**",
                help="The certificate in the centre (ringed in its worst flag's colour); its issuer, public key, JA4X, "
                     "the domains it names and the IPs seen serving it (Where seen → look them up); then host names "
                     "and the other certificates linked to it.")
    st.caption(" · ".join(f"{n} {kind.lower()}{'s' if n != 1 else ''}" for kind, n in around.items())
               or "Nothing linked.")
    worst = parts["found"]["Severity"].iloc[0] if not parts["found"].empty else None
    st.plotly_chart(cert_graph.figure(pic, worst, height=620), width="stretch", config={"displaylogo": False},
                    key=f"cert_profile_graph_{str(cert['Hash'])[:12]}")
    if served is None:
        st.caption("No IPs yet: *Where seen → Look up the hosts serving it* adds them.")


def _render_served(digest, served):
    """The hosts the Certificate Events API saw serving the certificate, with the lookup button."""
    st.markdown("**Hosts seen serving it**", help="Hosts and IP addresses the DomainTools certificate events saw "
                                                  "presenting this certificate in the last year.")
    if served is None:
        st.caption("Not looked up yet.")
        if st.button("Look up the hosts serving it (1 API call)", key=f"cert_profile_served::{digest}",
                     icon=":material/dns:"):
            for error in look_up_served([digest]):
                st.error(error, icon=":material/error:")
            st.rerun()
        from config import CERT_EVENTS_MAX_RECORDS
        from core import cert_commands
        from integrations.certificates import EVENTS_PAGE_SIZE, events_start_time
        from views.query_layout import commands_expander
        body = {"start_time": events_start_time(), "sha256": digest,
                "limit": min(EVENTS_PAGE_SIZE, CERT_EVENTS_MAX_RECORDS)}
        commands_expander(cert_commands.events("sha256", body), f"cert_profile_served_cmd::{digest[:12]}")
    elif served.empty:
        st.caption("No host was seen serving it in the last year.")
    else:
        st.dataframe(served, hide_index=True, width="stretch",
                     column_config={"Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})
    return [] if served is None else [ip for ip in served["IP"] if ip]


def _render_seen(ds, digest, alerts, served=None):
    ips = _render_served(digest, served)
    if ds is None:      # no run to profile the IPs in: analyze them as a new run
        if ips:
            from views.hunt_actions import analyze_button
            unique = list(dict.fromkeys(ips))
            analyze_button(unique[:25], f"Certificate {digest[:12]}", key=f"cert_seen_analyze::{digest}",
                           label=f"Analyze the IPs serving it ({min(len(unique), 25)})",
                           help="Starts a run on the IP addresses seen serving this certificate (up to 25), with the "
                                "current collection options.")
        st.code(digest, language=None)
        return
    seen = cp.where_seen(digest, getattr(ds, "ctl", None), getattr(ds, "cert_observations", None),
                         getattr(ds, "cert_hostnames", None))
    for name, rows in seen.items():
        st.markdown(f"**{name}** ({len(rows):,})")
        st.dataframe(rows, hide_index=True, width="stretch", height=min(320, 35 * (len(rows) + 1) + 3))
        ips += [str(v) for col in ("IP", "Ip") if col in rows for v in rows[col] if is_ip_address(str(v))]
    if ips:   # where it was served: each address has its IP profile
        from views.ip_profile_view import open_button
        c_ip, c_go = st.columns([2, 1], vertical_alignment="bottom")
        ip = c_ip.selectbox("Address it was seen on", list(dict.fromkeys(ips)), key=f"cert_seen_ip::{digest}")
        open_button(ip, label="Open in IP profile", key=f"cert_seen_ip_open::{digest}", container=c_go)
    cited = cp.citing_alerts(digest, alerts)
    if not cited.empty:
        st.markdown(f"**Alerts citing this certificate** ({len(cited):,})")
        st.dataframe(cited[[c for c in ("Severity", "Domain", "Threat Type", "Confidence", "Category") if c in cited]],
                     hide_index=True, width="stretch")
    if not seen and cited.empty:
        st.caption("No CT log entry, observation or hostname event of this certificate in the run, and no alert names "
                   "it. CT log entries and observations are collected for the newest certificates (Settings → "
                   "Collection options).")
    st.code(digest, language=None)
