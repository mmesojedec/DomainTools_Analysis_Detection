"""The Alerts page's triage console: the queue order, the infrastructure path behind an alert and the inspector cards."""
from types import SimpleNamespace

import pandas as pd

from core import alert_path, bgp
from views import triage_console as tc
from views import ui


def _origins():
    base = dict.fromkeys(bgp.ORIGIN_COLUMNS, "")
    return pd.DataFrame([
        {**base, "IP": "156.234.43.76", "Prefix": "156.234.43.0/24", "Origin": "AS138415", "AS Name": "YANCY",
         "Status": bgp.VALID, "Updates": 50, "Collectors": 9},
        {**base, "IP": "156.234.43.76", "Prefix": "156.234.43.0/24", "Origin": "AS52468", "AS Name": "HIJACK",
         "Status": bgp.UNAUTHORIZED, "Updates": 5, "Collectors": 1}])


def test_named_ips_skip_prefix_network_addresses():
    alert = {"Domain": "a.cc", "Threat Logic": "AS52468 announced 156.234.43.0/24 for 156.234.43.76"}
    assert alert_path.named_ips(alert) == ["156.234.43.76"]


def test_infra_path_shows_the_usual_origin_and_the_unauthorized_one():
    ds = SimpleNamespace(bgp_origins=_origins(), enrichment={},
                         anonymizers=pd.DataFrame({"IP": ["156.234.43.76"], "Category": ["VPN"], "Provider": ["nord"]}))
    rows = alert_path.infra_path(ds, {"Domain": "a.cc", "Triggering IOCs": "156.234.43.76"})
    row = rows.iloc[0]
    assert row["Origin"] == "AS138415" and row["Status"] == bgp.VALID and row["Seen As"] == "Named by the alert"
    assert row["Other Origins"] == "AS52468 (Unauthorized)" and row["VPNDB"] == "VPN · nord"
    card = tc.path_card("a.cc", rows)
    assert "also AS52468 (Unauthorized)" in card and "--dt-tone:#dc2626" in card and "VPN · nord" in card


def test_infra_path_falls_back_to_hosting_and_says_when_there_is_nothing():
    ds = SimpleNamespace(bgp_origins=pd.DataFrame(), anonymizers=pd.DataFrame(), enrichment={})
    assert alert_path.infra_path(ds, {"Domain": "a.cc", "Threat Logic": "no address"}).empty
    assert "names no IP" in tc.path_card("a.cc", alert_path.infra_path(ds, {"Domain": "a.cc"}))


def test_queue_is_most_severe_first():
    alerts = pd.DataFrame({"Domain": ["b", "a", "c"], "Threat Type": ["x", "y", "z"],
                           "Severity": ["Low", "High", "Critical"], "Status": ["New", "Benign", "New"]})
    assert list(tc.queue(alerts)["Severity"]) == ["Critical", "High", "Low"]
    assert tc.queue(pd.DataFrame()).empty


def test_alert_card_has_pills_logic_and_attack():
    alert = {"Domain": "a.cc", "Threat Type": "BGP Origin Conflict", "Severity": "High", "Confidence": "Medium",
             "Status": "Investigating", "Category": "BGP Routing", "Threat Logic": "another <network>",
             "MITRE ATT&CK": "T1557 (Adversary-in-the-Middle)", "Runs Seen": 2}
    card = tc.alert_card(alert)
    assert "Confidence: Medium" in card and "Investigating" in card and "another &lt;network&gt;" in card
    assert "T1557" in card and "--dt-tone:#dc2626" in card


def test_path_builder_joins_steps_with_arrows():
    out = ui.path(["a.cc", "1.2.3.4", None, ui.pill("Valid", "good")], "Hosting now")
    assert out.count('class="arrow"') == 2 and "Hosting now" in out and "Valid" in out


def test_alert_search_matches_any_text_column_ignoring_case():
    import pandas as pd

    from views.alert_tools import search_alerts
    alerts = pd.DataFrame([
        {"Domain": "a.com", "Threat Type": "Fast Flux", "Threat Logic": "9 IPs", "Triggering IOCs": "1.2.3.4"},
        {"Domain": "b.com", "Threat Type": "Fresh Certificate", "Threat Logic": "", "Triggering IOCs": "ABCDEF12"},
        {"Domain": "c.com", "Threat Type": "Typosquat", "Threat Logic": "", "Triggering IOCs": None}])
    assert list(search_alerts(alerts, "abcdef")) == [False, True, False]
    assert list(search_alerts(alerts, "1.2.3")) == [True, False, False]       # no regex: dots are dots
    assert list(search_alerts(alerts, "FLUX")) == [True, False, False]
    assert not search_alerts(alerts, "nothing").any()
