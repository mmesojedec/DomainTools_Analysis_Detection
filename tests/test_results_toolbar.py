"""Results toolbar: filters read from session state, applied to the loaded run without new lookups."""

import pandas as pd

from core.intel_data import SEVERITY_ORDER


def collected():
    from core.pdns_features import build_pdns_frame
    from integrations.collector import CollectedData
    now = pd.Timestamp("2026-11-01")
    pdns = build_pdns_frame([
        {"Domain": d, "RRName": f"www.{d}", "Field": f, "Value": v, "Count": 1, "Source": "DNSDB", "Bailiwick": d,
         "First Seen": now, "Last Seen": now}
        for d in ("a.com", "b.com") for f, v in (("A", "45.1.2.3"), ("MX", "mx.a.com"))])
    return CollectedData(targets=["a.com", "b.com"], domain_targets=["a.com", "b.com"], pdns=pdns)


def test_filter_alerts_keeps_the_picked_severities_and_their_masks():
    from views.results_toolbar import ViewFilters, filter_alerts
    active = pd.DataFrame({"Severity": ["High", "Low", "Critical"], "Confidence": ["High", "High", "Low"]})
    import dataclasses

    @dataclasses.dataclass
    class View:
        active: pd.DataFrame
        new_mask: pd.Series
        first_detected_mask: object = None

    view = View(active, pd.Series([True, False, True]))
    kept = filter_alerts(view, ViewFilters(severities=["High", "Critical"], confidences=["High"]))
    assert list(kept.active["Severity"]) == ["High"] and list(kept.new_mask) == [True]
    assert filter_alerts(view, ViewFilters()) is view   # every severity and confidence: unchanged


def test_toolbar_filters_change_the_run_view_and_reset(monkeypatch):
    from streamlit.testing.v1 import AppTest

    from views import navigation
    monkeypatch.setattr(navigation, "link", lambda *args, **kwargs: None)   # no page menu in a test app
    data = collected()

    def page():
        import streamlit as st

        from views.results_toolbar import filter_state, render_results_toolbar
        filters = filter_state(st.session_state["data"])
        render_results_toolbar(st.session_state["data"], filters)
        st.session_state["seen"] = (filters.domains, filters.pdns_types, filters.severities)

    at = AppTest.from_function(page)
    at.session_state["data"] = data
    at.session_state["analyst_mode"] = True
    at.run(timeout=30)
    assert not at.exception
    assert at.session_state["seen"] == (["a.com", "b.com"], ["A", "MX"], list(SEVERITY_ORDER))
    assert [p.proto.popover.label for p in at.get("popover")] == ["Domains · all", "Hostnames · all", "Record types · all", "Alerts · all", "Detection · defaults"]
    at.multiselect(key="w::view_domains::run").set_value(["b.com"]).run(timeout=30)
    at.multiselect(key="w::view_pdns_types::run").set_value(["MX"]).run(timeout=30)
    at.multiselect(key="w::flt_severity").set_value(["Critical"]).run(timeout=30)
    assert at.session_state["seen"] == (["b.com"], ["MX"], ["Critical"])
    assert at.get("popover")[0].proto.popover.label == "Domains · 1 of 2"
    at.button(key="toolbar_reset").click().run(timeout=30)
    assert at.session_state["seen"] == (["a.com", "b.com"], ["A", "MX"], list(SEVERITY_ORDER))


def test_window_coverage_offers_a_run_again_when_the_window_reaches_past_the_fetched_history():
    from streamlit.testing.v1 import AppTest
    data = collected()

    def page():
        import streamlit as st

        from core.window import preset_window
        from views.results_toolbar import render_window_coverage
        render_window_coverage(st.session_state["data"], preset_window(st.session_state["window"]),
                               {"opt_history_mode": "days", "opt_history_days": 30}, "2026-11-17T10:00:00Z")

    at = AppTest.from_function(page)
    at.session_state["data"] = data
    at.session_state["window"] = "Last 90 days"
    at.run(timeout=30)
    assert at.button(key="toolbar_rerun_window") and "last 30 days only" in at.caption[0].value
    at.session_state["window"] = "Last 7 days"
    at.run(timeout=30)
    assert not at.button


def test_active_filters_name_every_narrowing_in_force():
    import pandas as pd

    from config import THRESHOLD_SPECS
    from integrations.collector import CollectedData
    from views.results_toolbar import ViewFilters, active_filters, asn_key, vpndb_key
    data = CollectedData(targets=["a.com", "b.com", "c.com"])
    data.pdns = pd.DataFrame([{"Domain": d, "Field": "A", "Value": "1.2.3.4"} for d in ("a.com", "b.com", "c.com")])
    spec = THRESHOLD_SPECS[0]
    state = {"analysis_window": "Last 90 days", asn_key(): [], vpndb_key(): ["VPN"], spec.state_key: spec.default + 1,
             "vpndb_focus": {"label": "2 network(s): AS1, AS2"}}
    filters = ViewFilters(domains=["a.com"], dh_types=[], pdns_types=["A"], severities=["High"])
    found = dict(active_filters(data, filters, state=state, page="vpndb"))
    assert found["Window"] == "Last 90 days" and found["Domains"].startswith("1 of 3")
    assert found["Network"] == "VPN" and found["Alerts"] == "High" and found["Detection"].startswith("1 threshold")
    assert found["Filtered from BGP"] == "2 network(s): AS1, AS2"
    assert "Filtered from BGP" not in dict(active_filters(data, filters, state=state, page="summary"))
    clean = ViewFilters(domains=["a.com", "b.com", "c.com"], pdns_types=["A"])
    assert active_filters(data, clean, state={"analysis_window": "Last 30 days"}, page="summary") == []


def _toolbar_app(monkeypatch, draw_toolbar_key="draw"):
    from streamlit.testing.v1 import AppTest

    from views import navigation
    monkeypatch.setattr(navigation, "link", lambda *args, **kwargs: None)

    def page():
        import streamlit as st

        from views.results_toolbar import filter_state, render_results_toolbar
        filters = filter_state(st.session_state["data"])
        if st.session_state.get("draw", True):   # False: a page without the toolbar (Settings, Runs ...)
            render_results_toolbar(st.session_state["data"], filters)
        st.session_state["seen"] = (filters.domains, filters.pdns_types, filters.severities)

    from config import THRESHOLD_SPECS
    at = AppTest.from_function(page)
    at.session_state["data"] = collected()
    at.session_state["analyst_mode"] = True
    for spec in THRESHOLD_SPECS:   # the app sets them at start (sidebar.init_state)
        at.session_state[spec.state_key] = spec.default
    return at.run(timeout=30)


def test_a_filter_survives_a_page_without_the_toolbar_and_reset_clears_it(monkeypatch):
    at = _toolbar_app(monkeypatch)
    at.multiselect(key="w::view_domains::run").set_value(["b.com"]).run(timeout=30)
    at.session_state["draw"] = False   # another page: Streamlit drops the widget's state
    at.run(timeout=30)
    at.run(timeout=30)
    assert at.session_state["seen"][0] == ["b.com"]
    at.session_state["draw"] = True
    at.run(timeout=30)
    assert at.multiselect(key="w::view_domains::run").value == ["b.com"]   # the widget shows the filter again
    at.button(key="toolbar_reset").click().run(timeout=30)
    assert at.session_state["seen"][0] == ["a.com", "b.com"]
    assert at.multiselect(key="w::view_domains::run").value == []   # and shows it cleared
    at.run(timeout=30)
    assert at.session_state["seen"][0] == ["a.com", "b.com"] and "toolbar_reset" not in [b.key for b in at.button]


def test_each_filter_chip_removes_only_its_filter(monkeypatch):
    at = _toolbar_app(monkeypatch)
    at.multiselect(key="w::view_domains::run").set_value(["b.com"]).run(timeout=30)
    at.multiselect(key="w::flt_severity").set_value(["Critical"]).run(timeout=30)
    chips = [b.key for b in at.button if b.key and b.key.startswith("toolbar_clear_chip::")]
    assert chips == ["toolbar_clear_chip::Domains", "toolbar_clear_chip::Alerts"]
    at.button(key="toolbar_clear_chip::Domains").click().run(timeout=30)
    assert at.session_state["seen"] == (["a.com", "b.com"], ["A", "MX"], ["Critical"])
    assert at.multiselect(key="w::view_domains::run").value == []
    at.button(key="toolbar_clear_chip::Alerts").click().run(timeout=30)
    assert at.session_state["seen"][2] == list(SEVERITY_ORDER) and "toolbar_reset" not in [b.key for b in at.button]


def test_a_cleared_filter_never_comes_back_on_later_runs(monkeypatch):
    at = _toolbar_app(monkeypatch)
    at.multiselect(key="w::view_pdns_types::run").set_value(["MX"]).run(timeout=30)
    at.button(key="toolbar_clear_types").click().run(timeout=30)
    for _ in range(3):   # opening popovers, other widgets: more runs with nothing picked
        at.run(timeout=30)
    assert at.session_state["seen"][1] == ["A", "MX"]
    assert at.multiselect(key="w::view_pdns_types::run").value == []


def test_the_alerts_page_filters_are_listed_there_and_reset_with_the_others():
    from integrations.collector import CollectedData
    from views.results_toolbar import ViewFilters, active_filters
    data = CollectedData(targets=["a.com"])
    filters = ViewFilters(domains=["a.com"])
    state = {"analysis_window": "Last 30 days", "flt_threat_type": ["BGP Hijack"], "flt_status": ["Open"],
             "flt_alert_search": "45.1", "flt_only_new": True}
    found = dict(active_filters(data, filters, state=state, page="alerts"))
    assert found["Threat type"] == "BGP Hijack" and found["Alert status"] == "Open"
    assert found["Alert search"] == "45.1" and found["First detected only"] == "on"
    assert "Threat type" not in dict(active_filters(data, filters, state=state, page="summary"))


def test_reset_filters_clears_a_threat_type_preset_by_a_link(monkeypatch):
    at = _toolbar_app(monkeypatch)
    at.session_state["current_page"] = "alerts"
    at.session_state["flt_threat_type"] = ["BGP Hijack"]   # a link to the Alerts page set it
    at.run(timeout=30)
    assert "toolbar_clear_chip::Threat type" in [b.key for b in at.button]
    at.button(key="toolbar_reset").click().run(timeout=30)
    assert at.session_state["flt_threat_type"] == [] and "toolbar_reset" not in [b.key for b in at.button]


def test_certificate_focus_and_heatmap_cells_are_listed_and_cleared(monkeypatch):
    from integrations.collector import CollectedData
    from views.results_toolbar import ViewFilters, active_filters
    data = CollectedData(targets=["a.com"])
    filters = ViewFilters(domains=["a.com"])
    state = {"analysis_window": "Last 30 days", "cert_focus": "a" * 64,
             "alert_heatmap::0": {"selection": {"points": [{"customdata": ["a.com", "DNS"]}]}},
             "flt_only_new": True, "flt_only_new_applies": False}
    certs = dict(active_filters(data, filters, state=state, page="certs"))
    assert certs["Certificate focus"].startswith("aaaa") and "Heatmap cells" not in certs
    alerts = dict(active_filters(data, filters, state=state, page="alerts"))
    assert alerts["Heatmap cells"] == "1 selected"
    assert "First detected only" not in alerts   # set, but it can't apply without an earlier run
    at = _toolbar_app(monkeypatch)
    at.session_state["current_page"] = "certs"
    at.session_state["cert_focus"] = "a" * 64
    at.run(timeout=30)
    at.button(key="toolbar_clear_chip::Certificate focus").click().run(timeout=30)
    assert "cert_focus" not in at.session_state and "toolbar_reset" not in [b.key for b in at.button]


def test_similarity_weight_buttons_set_the_sliders_without_an_error():
    from streamlit.testing.v1 import AppTest

    def page():
        import streamlit as st

        from core import similarity as sim
        from views import similarity_view as sv
        sv._weights_editor(st.session_state.get(sv.WEIGHTS_KEY) or dict(sim.DEFAULT_WEIGHTS))

    at = AppTest.from_function(page).run(timeout=30)
    assert not at.exception
    first = at.slider[0]
    first.set_value(first.value + 5 if first.value < 50 else first.value - 5).run(timeout=30)
    at.button(key="sim_weights_reset").click().run(timeout=30)
    from core import similarity as sim
    assert not at.exception and at.slider[0].value == list(sim.DEFAULT_WEIGHTS.values())[0]
