"""
The certificate collection views: the Certificates page's views (Infrastructure → Certificates) for any set of
certificates, without a run (a CertsQL search's results; the Certificate Demo's use cases): overview, validity and keys, JA4X and C2, self-signed, issuers and
policies, key reuse, families and anomalies, shared-certificate clusters, field breakdown. Streamlit; no API call.
"""
import pandas as pd
import plotly.express as px
import streamlit as st

from core import cert_anomalies as ca
from core import cert_profile as cp
from core import cert_shape as shape
from core import ja4x
from core import san_clusters as sc
from core.cert_utils import CABF_VALIDITY_LIMITS, is_weak_public_key

CLUSTERS = "Shared certificates"
TABS = ["Overview", "Validity & keys", "JA4X & C2", "Self-signed", "Issuers & policies", "Key reuse",
        "Families & anomalies", CLUSTERS, "Field breakdown"]
POLICY_NAMES = {"2.23.140.1.2.1": "DV (domain validated)", "2.23.140.1.2.2": "OV (organization validated)",
                "2.23.140.1.2.3": "IV (individual validated)", "2.23.140.1.1": "EV (extended validation)"}
LEVEL_COLOURS = {"EV": "#16a34a", "OV": "#2563eb", "DV": "#f59e0b", "UNKNOWN": "#64748b"}
TIMELINE_MAX, TREEMAP_CERTS, TREEMAP_SANS = 60, 15, 20


def _chart(fig, height=340, key=None):
    fig.update_layout(height=height, margin=dict(t=40, l=10, r=10, b=10))
    st.plotly_chart(fig, width="stretch", config={"displaylogo": False}, key=key)


def _issuer(row):
    return cp.text(row.get("Issuer Org")) or cp.text(row.get("Issuer")) or "(none)"


def _days(certs):
    start = pd.to_datetime(certs["Not Before"], errors="coerce")
    end = pd.to_datetime(certs["Not After"], errors="coerce")
    days = (end - start).dt.days
    return days.fillna(pd.to_numeric(certs.get("Duration"), errors="coerce"))


PARTS = {}   # tab name -> renderer, filled in at the end of the module


def render(certs, key, tabs=None, flagged=None):
    """The views in `tabs` (all when None), one tab each. `key`: a prefix for the widgets (one collection per page).
    `flagged`: a predicate on registered domains marked in the Shared certificates view (the brand look-alikes)."""
    if certs is None or certs.empty:
        st.caption("No certificates to show.")
        return
    names = [name for name in (tabs or TABS) if name in PARTS] or TABS
    for tab, name in zip(st.tabs(names), names):
        with tab:
            if name == CLUSTERS:
                _clusters(certs, key, flagged)
            else:
                PARTS[name](certs, key)


def _overview(certs, key):
    rows = certs.to_dict("records")
    valid = int((certs["Status"] == "Valid").sum()) if "Status" in certs else 0
    self_signed = sum(cp._bool(r.get("Is Self Signed")) for r in rows)
    wildcards = sum(any(n.startswith("*.") for n in cp.names(r)) for r in rows)
    keys = certs["Public Key SHA256"].map(cp.text).replace("", pd.NA).dropna().nunique()
    for column, (label, value) in zip(st.columns(6), [
            ("Certificates", len(certs)), ("Valid now", valid), ("Self-signed", self_signed),
            ("Wildcard", wildcards), ("Issuers", len({_issuer(r) for r in rows})), ("Distinct keys", keys)]):
        column.metric(label, f"{value:,}")
    left, right = st.columns(2)
    with left:
        counts = pd.Series([_issuer(r) for r in rows]).value_counts()
        if len(counts) > 10:
            counts = pd.concat([counts.head(10), pd.Series({"Other": counts.iloc[10:].sum()})])
        _chart(px.pie(names=counts.index, values=counts.values, hole=0.45, title="Who issued them"),
               key=f"{key}_issuers")
    with right:
        levels = certs["Validation Level"].fillna("unknown").astype(str).str.upper().replace("", "UNKNOWN") \
            if "Validation Level" in certs else pd.Series(["UNKNOWN"] * len(certs))
        counts = levels.value_counts()
        _chart(px.pie(names=counts.index, values=counts.values, hole=0.45, title="Validation level",
                      color=counts.index, color_discrete_map=LEVEL_COLOURS), key=f"{key}_levels")
    records = []
    biggest = sorted(rows, key=lambda r: -len(cp.names(r)))[:TREEMAP_CERTS]
    for row in biggest:
        label = f"{cp.text(row.get('Common Name')) or '(no CN)'} · {str(row['Hash'])[:8]}"
        names = sorted(cp.names(row))
        for name in names[:TREEMAP_SANS]:
            records.append({"Certificate": label, "Name": name, "Count": 1})
        if len(names) > TREEMAP_SANS:
            records.append({"Certificate": label, "Name": f"+{len(names) - TREEMAP_SANS} more",
                            "Count": len(names) - TREEMAP_SANS})
    if records:
        st.markdown("**Names on the certificates**", help=f"The {TREEMAP_CERTS} certificates naming the most hosts, "
                                                          f"each with up to {TREEMAP_SANS} names; box size is the "
                                                          "number of names.")
        fig = px.treemap(pd.DataFrame(records), path=["Certificate", "Name"], values="Count",
                         color="Certificate", color_discrete_sequence=px.colors.qualitative.Prism)
        fig.update_traces(root_color="lightgrey")
        _chart(fig, height=420, key=f"{key}_treemap")


def _validity(certs, key):
    frame = certs.assign(Start=pd.to_datetime(certs["Not Before"], errors="coerce"),
                         End=pd.to_datetime(certs["Not After"], errors="coerce"), Days=_days(certs),
                         Issuer=[_issuer(r) for r in certs.to_dict("records")])
    frame = frame.dropna(subset=["Start", "End"])
    if frame.empty:
        st.caption("No validity dates.")
        return
    now = pd.Timestamp.now(tz="UTC").tz_localize(None)
    lanes = frame.sort_values("Start", ascending=False).head(TIMELINE_MAX)
    lanes = lanes.assign(Lane=lanes["Common Name"].map(cp.text).replace("", "(no CN)") + " · " +
                         lanes["Hash"].str[:8])
    fig = px.timeline(lanes, x_start="Start", x_end="End", y="Lane", color="Issuer", hover_name="Common Name",
                      hover_data={"Days": True, "Status": True, "Lane": False},
                      title=f"Validity lifelines (newest {len(lanes)})")
    fig.add_vline(x=now, line_width=2, line_dash="dash", line_color="#f97316")
    fig.update_yaxes(autorange="reversed", title=None)
    _chart(fig, height=max(320, 26 * len(lanes) + 120), key=f"{key}_lifelines")
    left, right = st.columns(2)
    with left:
        fig = px.histogram(frame, x="Days", nbins=40, title="Validity in days")
        for start, days in CABF_VALIDITY_LIMITS:
            fig.add_vline(x=days, line_dash="dot", line_color="#ef4444",
                          annotation_text=f"{days} d (from {start:%Y-%m})", annotation_position="top")
        _chart(fig, key=f"{key}_days")
        st.caption("Red lines: the CA/Browser Forum limits for publicly trusted certificates, by issue date "
                   "(398 days from 2020-09, 200 from 2026-03, 100 from 2027-03, 47 from 2029-03).")
    with right:
        algo = certs["Public Key Algo"].map(cp.text).str.upper().replace("", "?")
        bits = pd.to_numeric(certs["Public Key Bits"], errors="coerce").fillna(0).astype(int).astype(str)
        weak = [is_weak_public_key(b, a) for b, a in zip(certs["Public Key Bits"], certs["Public Key Algo"])]
        keys = pd.DataFrame({"Key": algo + " " + bits, "Weak": ["weak" if w else "ok" for w in weak]})
        counts = keys.value_counts().reset_index(name="Certificates")
        _chart(px.bar(counts, x="Key", y="Certificates", color="Weak", title="Key types",
                      color_discrete_map={"weak": "#ef4444", "ok": "#3b82f6"}), key=f"{key}_keys")
    signatures = certs["Signature Algo"].map(cp.text).replace("", "?").value_counts()
    st.dataframe(signatures.rename_axis("Signature algorithm").reset_index(name="Certificates"), hide_index=True,
                 width="stretch")


def _ja4x(certs, key):
    summary = ja4x.summary(certs)
    notable = ja4x.notable(summary)
    st.markdown(f"**Worth a look** ({len(notable)})", help="Known attack tools and devices, code-generated layouts "
                                                           "(empty issuer) and layouts shared off public CAs.")
    if notable.empty:
        st.caption("No known tool, device or code-generated JA4X among these certificates.")
    else:
        st.dataframe(notable.drop(columns=["In Window"], errors="ignore"), hide_index=True, width="stretch")
    st.markdown(f"**Every JA4X** ({len(summary)})", help="JA4X fingerprints how a certificate was generated (the "
                                                         "order and kind of its fields and extensions), not who it "
                                                         "names: one tool or CA makes the same JA4X.")
    st.dataframe(summary, hide_index=True, width="stretch")


def _self_signed(certs, key):
    rows = [r for r in certs.to_dict("records") if cp._bool(r.get("Is Self Signed"))]
    st.metric("Self-signed", f"{len(rows):,} of {len(certs):,}")
    if not rows:
        st.caption("None is self-signed.")
        return
    table = pd.DataFrame([{"Common name": cp.text(r.get("Common Name")), "Subject DN": cp.text(r.get("Subject DN")),
                           "Days": _days(pd.DataFrame([r])).iloc[0], "Key": f"{cp.text(r.get('Public Key Algo'))} "
                                                                           f"{cp.text(r.get('Public Key Bits'))}",
                           "JA4X": cp.text(r.get("JA4X")), "Known as": (ja4x.known_ja4x(r.get("JA4X")) or ("",))[0],
                           "SHA-256": r["Hash"]} for r in rows])
    st.dataframe(table, hide_index=True, width="stretch")


def _count(values):
    return pd.Series([v for vs in values for v in dict.fromkeys(vs)], dtype=object).value_counts()


def _issuers(certs, key):
    left, right = st.columns(2)
    with left:
        eku = _count(certs["Extended Key Usage"].map(cp._values))
        st.markdown("**Extended key usage**", help="What the certificate may be used for. Code signing or 'any' on "
                                                    "a web certificate is unusual.")
        st.dataframe(eku.rename_axis("Usage").reset_index(name="Certificates"), hide_index=True, width="stretch")
    with right:
        def oids(value):
            out = []
            for item in value if isinstance(value, list) else []:
                oid = item.get("policy_oid") if isinstance(item, dict) else item
                if oid:
                    out.append(POLICY_NAMES.get(str(oid), str(oid)))
            return out
        policies = _count(certs["Certificate Policy"].map(oids))
        st.markdown("**Certificate policies**", help="The CA/Browser Forum policy says how the CA checked the "
                                                     "requester: DV (domain only), OV, IV or EV.")
        st.dataframe(policies.rename_axis("Policy").reset_index(name="Certificates"), hide_index=True,
                     width="stretch")
    countries = certs["Issuer Country"].map(cp.text).replace("", "?").value_counts()
    _chart(px.bar(x=countries.index, y=countries.values, labels={"x": "Issuer country", "y": "Certificates"},
                  title="Issuer country"), height=280, key=f"{key}_countries")


def _key_reuse(certs, key):
    keys = certs.assign(Key=certs["Public Key SHA256"].map(cp.text))
    keys = keys[keys["Key"] != ""]
    shared = []
    for value, group in keys.groupby("Key"):
        if len(group) > 1:
            names = sorted({n for r in group.to_dict("records") for n in cp.names(r)})
            shared.append({"Public key": value, "Certificates": len(group),
                           "Issuers": ", ".join(sorted({_issuer(r) for r in group.to_dict("records")})),
                           "Names": ", ".join(names[:6]) + (f" +{len(names) - 6}" if len(names) > 6 else ""),
                           "First issued": pd.to_datetime(group["Not Before"], errors="coerce").min(),
                           "Last issued": pd.to_datetime(group["Not Before"], errors="coerce").max()})
    if not shared:
        st.success("Every certificate has its own key: no reuse in this set.")
        return
    table = pd.DataFrame(shared).sort_values("Certificates", ascending=False)
    st.warning(f"{len(table):,} public key(s) on more than one certificate: whoever holds the private key made "
               "them all.", icon=":material/key:")
    _chart(px.bar(table.head(15), x=table.head(15)["Public key"].str[:12] + "…", y="Certificates",
                  hover_data=["Issuers", "Names"], title="Certificates per shared key"), height=300,
           key=f"{key}_reuse")
    st.dataframe(table, hide_index=True, width="stretch",
                 column_config={"First issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "Last issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})


def _families(certs, key):
    run = ca.cached_run(certs)
    found = run.anomalies()
    families = shape.families(certs, found, run.shapes())
    c1, c2, c3 = st.columns(3)
    c1.metric("Families", f"{len(families):,}", help="Certificates made the same way (issuer, key, validity band, "
                                                     "extension layout, policy, serial length, SAN profile, …)")
    c2.metric("Anomalies", f"{len(found):,}", help="What a certificate does differently from the others here")
    c3.metric("Most severe", found["Severity"].iloc[0] if not found.empty else "None")
    if not families.empty:
        st.dataframe(families.drop(columns="Hashes"), hide_index=True, width="stretch",
                     column_config={"First issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                    "Last issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})
    if not found.empty:
        st.markdown("**Anomalies**")
        st.dataframe(found, hide_index=True, width="stretch")


def _clusters(certs, key, flagged=None):
    result = sc.build(certs, flagged=flagged or ())
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Clusters", f"{len(result.clusters):,}", help="Groups of two or more registered domains linked by "
                                                            "certificates that name more than one of them")
    c2.metric("Linking certificates", f"{result.linking:,}", help="Certificates naming two or more registered domains")
    c3.metric("Left out", f"{result.shared + result.bulk:,}",
              help=f"{result.shared:,} naming a shared CDN or platform host, {result.bulk:,} naming more than "
                   f"{sc.MAX_DOMAINS} registered domains: they link unrelated customers, not one operator")
    c4.metric("Leads", f"{sum(len(c.leads) for c in result.clusters):,}",
              help="Unflagged domains in clusters with flagged ones" if flagged else "Nothing flagged in this use case")
    if not result.clusters:
        st.success("No two registered domains share a certificate here.")
        return
    st.dataframe(sc.table(result), hide_index=True, width="stretch", column_config={
        "Flagged %": st.column_config.ProgressColumn(format="%d%%", min_value=0, max_value=100),
        "Domain list": st.column_config.TextColumn(width="large"),
        "First issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
        "Last issued": st.column_config.DatetimeColumn(format="YYYY-MM-DD")})
    labels = {c.id: f"{c.id} · {len(c.domains)} domains · {len(c.certificates)} certificate(s)"
                    + (f" · {c.risk} risk" if c.risk else "") for c in result.clusters}
    picked = st.selectbox("Look at one cluster", list(labels), format_func=labels.get, key=f"{key}_cluster")
    cluster = next((c for c in result.clusters if c.id == picked), None)
    if cluster is None:
        return
    for line in sc.describe(cluster):
        st.markdown(f"- {line}")
    _chart(sc.figure(cluster), height=520, key=f"{key}_cluster_graph")
    st.caption("Circles are registered domains (red: flagged), triangles the certificates linking them; bridges are "
               "drawn larger.")
    st.dataframe(sc.certificate_table(cluster, certs), hide_index=True, width="stretch",
                 column_config={"Not Before": st.column_config.DatetimeColumn(format="YYYY-MM-DD"),
                                "Domains": st.column_config.TextColumn(width="large")})


def _breakdown(certs, key):
    st.caption("Per field: how often it is filled, its distinct values, the most common one and values seen on a "
               "single certificate (the outliers worth a look).")
    st.dataframe(cp.field_breakdown(certs), hide_index=True, width="stretch")


PARTS.update(zip(TABS, [_overview, _validity, _ja4x, _self_signed, _issuers, _key_reuse, _families, _clusters,
                         _breakdown]))
