"""Certificates without a run: CertsQL results that name no domain or IP (a C2's default certificate), SHA-256 lookups,
the serving hosts, the Certificate profile's sources and the CertsQL page's Collection tab."""
from streamlit.testing.v1 import AppTest

from core import cert_records as cr

RAT = {"sha256": "a" * 64, "subject_common_name": "AsyncRAT Server", "issuer_common_name": "AsyncRAT Server",
       "subject_dn": "CN=AsyncRAT Server", "issuer_dn": "CN=AsyncRAT Server", "is_self_signed": True,
       "validity_not_before": "2026-11-20T00:00:00Z", "validity_not_after": "2036-11-20T00:00:00Z",
       "public_key_algorithm": "rsa", "public_key_bits": 4096, "public_key_sha256": "b" * 64,
       "ja4x": "7022c563de38_7022c563de38_0147df7a0c11", "san_dns": [], "san_count": 0}
EVENTS = [{"event_timestamp": "2026-12-01T08:00:00Z", "hostname": "", "domain": "", "ip": "45.10.20.30"},
          {"event_timestamp": "2026-11-02T08:00:00Z", "hostname": "", "domain": "", "ip": "10.0.0.1"}]


def test_a_certificate_without_names_is_still_a_certificate_row():
    certs = cr.frame([RAT])
    assert len(certs) == 1 and certs.iloc[0]["Common Name"] == "AsyncRAT Server"
    assert certs.iloc[0]["Domains"] == [""] or not any(certs.iloc[0]["Domains"])
    assert cr.served_ips({"a" * 64: EVENTS}) == {"45.10.20.30": ["a" * 64]}          # private IPs left out
    assert cr.served_ips({"a" * 64: EVENTS}, hashes={"c" * 64}) == {}
    status = cr.served_status(cr.served_frame(EVENTS), "2026-12-03T00:00:00Z")
    assert status["state"] == "live" and status["latest"]["IP"] == "45.10.20.30"


def _profile_page(RAT, EVENTS):
    import streamlit as st

    from integrations.http import FetchResult
    from views import cert_profile_view as v
    st.session_state.setdefault("certsql_search", {"result": FetchResult("CertsQL", "q", data=[RAT])})
    st.session_state.setdefault(v.SERVED_KEY, {"a" * 64: {"events": EVENTS, "at": "2026-12-03T00:00:00Z"}})
    v.render_cert_profile(None)


def test_profile_without_a_run_lists_the_certsql_search():
    at = AppTest.from_function(_profile_page, args=(RAT, EVENTS), default_timeout=60).run()
    assert not at.exception
    assert at.selectbox(key="cert_profile_source").value == "certsql"
    assert [t.label for t in at.tabs][:4] == ["Anatomy", "Infrastructure", "Related certificates", "Where seen"]
    assert any("Served now" in e.value and "45.10.20.30" in e.value for e in at.error)
    assert any("Analyze the IPs serving it" in b.label for b in at.button)


def test_profile_without_anything_offers_the_lookup():
    def page():
        from views.cert_profile_view import render_cert_profile
        render_cert_profile(None)
    at = AppTest.from_function(page, default_timeout=60).run()
    assert not at.exception
    assert any("look a certificate up by SHA-256" in i.value for i in at.info)
    assert any(b.label == "Look up" for b in at.button)


def test_certsql_results_without_names_offer_the_serving_ips(monkeypatch):
    def page(RAT):
        import streamlit as st

        from core.certsql import certificate_frame
        from integrations.http import FetchResult
        from views import certsql_view as v
        state = {"query": "# CertsQL-1.0\nsubject_common_name equals \"AsyncRAT Server\"", "max_results": 10,
                 "sort": None, "result": FetchResult("CertsQL", "q", data=[RAT]), "certs": certificate_frame([RAT]),
                 "preselect": 0, "version": 0, "cert_version": 0}
        v._derive(state, 0)
        st.session_state.setdefault(v.STATE_KEY, state)
        v._render_results(st.session_state[v.STATE_KEY])
    at = AppTest.from_function(page, args=(RAT,), default_timeout=60).run()
    assert not at.exception
    assert any("These certificates name no domain or IP address" in m.value for m in at.markdown)
    assert any(b.label.startswith("Find the IPs serving them (1 API call") for b in at.button)
    assert "Collection" in [t.label for t in at.tabs]
