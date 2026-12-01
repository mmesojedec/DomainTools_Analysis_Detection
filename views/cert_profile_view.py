"""
Certificate profile page (Overview): one certificate of the run, field by field (core.cert_profile): the flags and
anomalies against the run's other certificates (core.cert_anomalies), its anatomy (core.cert_anatomy: every field in
one view, its shape and issuer baseline), the related certificates (shared key, JA4X, names, the same or a near shape:
core.cert_shape), where it was seen and the alerts citing it.
"""
import pandas as pd
import streamlit as st

from core import cert_anomalies as ca
from core import cert_profile as cp
from core.cert_anatomy import anatomy_html
from core.helpers import is_ip_address
from core.intel_data import SEVERITY_ICONS
from views import navigation, ui
from views.query_editor import set_query

SELECTED_KEY = "cert_profile_hash"      # the certificate shown (a hash); other pages set it to open one
DOMAIN_KEY = "cert_profile_domain"
ORDER_KEY = "cert_profile_order"
SHOW_KEY = "cert_profile_show"
ORDER_HELP = ("**Most relevant**: valid certificates first; among them the one for the domain itself (Apex), then a "
              "wildcard over it, then subdomain certificates; served on the website now first; then the newest. "
              "**Newest issued**: by Not Before. **Expiring soonest**: valid ones closest to expiry, then the most "
              "recently expired. **Most severe flag**: what stands out most first.")

# The Show pills: a status pill maps to its Status value, a coverage pill to a way the certificate covers the domain
# (Covers: a *.domain certificate that also names the domain is both Apex and Wildcard); either one within each group
STATUS_PILLS = {"Valid now": "Valid", "Expired": "Expired"}
ROLE_PILLS = {"Apex": "Apex", "Wildcard": "Wildcard", "Subdomain": "Subdomain"}
SHOW_OPTIONS = [*STATUS_PILLS, "Served now", *ROLE_PILLS]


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
    state = {SELECTED_KEY: digest, **({DOMAIN_KEY: domain} if domain else {})}
    navigation.jump_button("cert_profile", label, state=state, container=container,
                           button_key=key or f"cert_profile_open::{digest}", icon=":material/badge:", type="tertiary")


def _severity(values):
    return [f"{SEVERITY_ICONS.get(v, '')} {v}".strip() for v in values]


def render_cert_profile(ds, alerts=None):
    st.header("Certificate profile", help="One certificate of the run, field by field: what it is, who issued it, its "
                                          "key and extensions, what stands out, and how it relates to the run's other "
                                          "certificates.")
    certs = cp.certificates(ds.ssl)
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
    keep = st.pills("Show", SHOW_OPTIONS, selection_mode="multi", key=SHOW_KEY,
                    on_change=_reset, help="Valid now: within its dates. Expired: past its Not After (with Valid now, "
                                           "either one). Served now: on the domain's website today (Iris Investigate). "
                                           "Apex: names the analyzed domain itself. Wildcard: names *.domain. "
                                           "Subdomain: names a host under the domain (www.domain). A certificate can "
                                           "be several, e.g. Apex + Wildcard; several of these pills show either one.")
    filtered = show_filter(shown, keep)
    if filtered.empty:
        st.info(no_match_text(shown, keep), icon=":material/filter_alt_off:")
        return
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
    parts = ca.profile(cert, certs, ca.cached_run(certs, getattr(ds, "ctl", None)))
    related, found = parts["related"], parts["found"]
    _render_summary(cert, found, related, cp.connections(ds, digest, alerts))
    t_anatomy, t_related, t_seen = st.tabs(["Anatomy", "Related certificates", "Where seen"])
    with t_anatomy:
        _render_anatomy(cert, found, parts)
    with t_related:
        _render_related(related, parts)
    with t_seen:
        _render_seen(ds, digest, alerts)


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


def _render_summary(cert, found, related, links=None):
    ui.show(cert_hero(cert, found, related), ui.stats(cert_tiles(cert, found)))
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


def _render_seen(ds, digest, alerts):
    seen = cp.where_seen(digest, getattr(ds, "ctl", None), getattr(ds, "cert_observations", None),
                         getattr(ds, "cert_hostnames", None))
    ips = []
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
