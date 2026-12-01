"""IP profile: the addresses of a run and what each source has on one of them, from the loaded data (no request)."""
from types import SimpleNamespace

import pandas as pd

from core import ip_profile as ipp

SEEN = pd.Timestamp("2026-11-01")


def dataset():
    events = pd.DataFrame({
        "Domain": ["evil.com", "evil.com", "104.21.59.0/24", "93.184.215.14"],
        "RRName": ["evil.com.", "www.evil.com.", "x.other.net.", "y.third.org."],
        "Field": ["A", "A", "A", "A"], "Value": ["93.184.215.14", "93.184.215.14", "104.21.59.7", "93.184.215.14"],
        "Date": [SEEN] * 4, "Last Seen": [SEEN] * 4})
    return SimpleNamespace(
        events_all_utc=events, pdns=events, selected_domains=["evil.com", "104.21.59.0/24", "93.184.215.14"],
        ip_intel={"93.184.215.14": {"asn": 15133, "isp": "Edgecast", "country": "US", "count": 120,
                                    "domains": {"evil.com"}}},
        bgp_origins=pd.DataFrame({"IP": ["93.184.215.14"], "Domains": ["evil.com"], "Prefix": ["93.184.215.0/24"],
                                  "Origin": ["AS15133"], "AS Name": ["EDGECAST"], "Status": ["Unauthorized"],
                                  "Updates": [9], "Collectors": [40], "First Seen": [SEEN], "RIR": ["RIPE"],
                                  "RIR Country": ["EU"]}),
        bgp_routes=pd.DataFrame({"Prefix": ["93.184.215.0/24"] * 2, "Upstream": ["AS174", "AS3356"],
                                 "Collectors": [30, 50], "Updates": [5, 5]}),
        bgp_neighbours=pd.DataFrame(), bgp_asns=pd.DataFrame(), resolution_routing=pd.DataFrame(),
        anonymizers=pd.DataFrame({"IP": ["93.184.215.14"], "Category": ["VPN"], "Provider": ["nordvpn"],
                                  "Tor": [None]}),
        prefixes=pd.DataFrame(), range_ips=pd.DataFrame(), target_domains=pd.DataFrame(),
        ssl=pd.DataFrame({"Domain": ["evil.com"], "Hash": ["aa"], "Common Name": ["evil.com"], "Issuer": ["R3"],
                          "SAN IPv4": ["93.184.215.14"], "SAN DNS": ["evil.com"], "JA4X": [""],
                          "Not Before": [""], "Not After": [""]}),
        cert_hostnames=pd.DataFrame({"Domain": ["evil.com"], "Hostname": ["evil.com"], "IP": ["93.184.215.14"],
                                     "Cert_SHA256": ["aa"], "Source": ["Cert API (Hostname Events)"],
                                     "First Seen": ["2026-10-01"], "Last Seen": ["2026-11-01"]}))


ALERTS = pd.DataFrame({"Domain": ["evil.com"], "Threat Type": ["Unauthorized BGP Origin"], "Severity": ["High"],
                       "Threat Logic": ["AS15133 announces 93.184.215.0/24 (IP 93.184.215.14) without authorization"]})


def test_candidates_put_targets_first_then_the_most_interesting():
    table = ipp.candidates(dataset(), ["evil.com", "104.21.59.0/24", "93.184.215.14"], ALERTS)
    assert list(table["Address"])[:2] == ["93.184.215.14", "104.21.59.0/24"]
    row = table.iloc[0]
    assert (row["Kind"], row["Alerts"], row["Routing"], row["VPNDB"]) == ("IP target", 1, "Unauthorized",
                                                                          "VPN · nordvpn")
    assert "104.21.59.7" not in set(table["Address"])   # a range's addresses are on its range view, not the picker


def test_one_address_from_every_source():
    ds = dataset()
    domains = ipp.domains_using(ds, "93.184.215.14")
    assert list(domains["Domain"]) == ["evil.com", "third.org"] and bool(domains.iloc[0]["Analyzed"])
    assert list(ipp.certificates_served(ds, "93.184.215.14")["Common Name"]) == ["evil.com"]
    assert list(ipp.certificates_naming(ds, "93.184.215.14")["SHA-256"]) == ["aa"]
    route = ipp.routing(ds, "93.184.215.14")
    assert route["main"]["Origin"] == "AS15133" and route["upstreams"] == ["AS3356", "AS174"]
    labels = [text for text, _ in ipp.badges(ds, "93.184.215.14", 1)]
    assert labels == ["Routing: Unauthorized", "VPNDB: VPN · nordvpn", "1 alert(s)"]
    sentence = ipp.why(ds, "93.184.215.14", ipp.alerts_naming(ALERTS, "93.184.215.14"))
    assert "named by 1 alert(s)" in sentence and "without RPKI / IRR authorization" in sentence


def test_a_range_lists_its_addresses_with_data():
    ds = dataset()
    table = ipp.range_addresses(ds, "104.21.59.0/24", ALERTS)
    assert list(table["Address"]) == ["104.21.59.7"] and table.iloc[0]["Names"] == 1
    assert list(ipp.domains_using(ds, "104.21.59.0/24")["Domain"]) == ["other.net"]


def test_a_lone_target_opens_its_profile():
    from app import landing
    one = SimpleNamespace(targets=["104.21.59.7/24"], domain_targets=[])
    assert landing(one) == ("ip_profile", {"ip_profile_address": "104.21.59.0/24"})
    assert landing(SimpleNamespace(targets=["evil.com"], domain_targets=["evil.com"])) == \
        ("profile", {"profile_domain": "evil.com"})
    assert landing(SimpleNamespace(targets=["a.com", "b.com"], domain_targets=["a.com", "b.com"])) == ("summary", {})
    cert = SimpleNamespace(items=["sha256:aa"], hits=[{"sha256": "aa"}])
    assert landing(one, cert) == ("cert_profile", {"cert_profile_hash": "aa"})


def test_a_record_without_a_name_keeps_its_domain():
    ds = dataset()
    extra = pd.DataFrame({"Domain": ["evil.com"], "RRName": [None], "Field": ["A"], "Value": ["93.184.215.14"],
                          "Date": [SEEN], "Last Seen": [SEEN]})
    ds.events_all_utc = ds.pdns = pd.concat([ds.events_all_utc, extra], ignore_index=True)
    domains = ipp.domains_using(ds, "93.184.215.14")   # was: TypeError comparing str and float (a NaN name)
    assert list(domains["Domain"]) == ["evil.com", "third.org"] and domains.iloc[0]["Records"] == 3
    assert ipp.why(ds, "93.184.215.14", None)


def test_hosting_card_points_to_the_iris_lookup():
    from streamlit.testing.v1 import AppTest

    def page():
        from types import SimpleNamespace

        import pandas as pd

        from views.ip_profile_view import _hosting
        found = pd.DataFrame({"Target": ["154.83.31.138"] * 2, "Domain": ["a.example", "b.example"]})
        _hosting(SimpleNamespace(ip_intel={}, target_domains=pd.DataFrame()), "154.83.31.138")
        _hosting(SimpleNamespace(ip_intel={}, target_domains=found), "154.83.31.138")

    at = AppTest.from_function(page).run()
    cards = [element.proto.body for element in at.get("html")]
    assert "Find the domains on it in Iris" in cards[0]
    assert "2 other domain(s)" in cards[1]


def test_hosting_card_names_the_pivot_strength():
    from views.ip_profile_view import hosting_card
    ds = SimpleNamespace(ip_intel={"93.184.215.14": {"asn": "AS15133", "isp": "Edgecast", "country": "US",
                                                     "count": 3, "domains": {"evil.com", "<b>x.com"}}},
                         target_domains=pd.DataFrame())
    card = hosting_card(ds, "93.184.215.14")
    assert "strong pivot" in card and "AS15133" in card and "--dt-tone:#16a34a" in card
    assert "&lt;b&gt;x.com" in card and "<b>x.com" not in card     # values are escaped


def test_routing_card_shows_the_origin_and_its_status():
    from views.ip_profile_view import routing_card
    main = {"Prefix": "93.184.215.0/24", "Origin": "AS15133", "AS Name": "EDGECAST", "Status": "Unauthorized",
            "RIR": "ARIN", "RIR Country": "US", "First Seen": pd.Timestamp("2020-01-02"), "Collectors": 12}
    route = {"origins": pd.DataFrame({"Origin": ["AS15133", "AS666"]}), "upstreams": [f"AS{n}" for n in range(10)]}
    card = routing_card(main, route, "RIPEstat")
    assert "RIS peers seeing it" in card and "AS666" in card and "+2" in card
    assert "Unauthorized" in card and "--dt-tone:#dc2626" in card and "2020-01-02" in card


def test_hosting_note_says_what_the_run_knows():
    from views.ip_profile_view import hosting_note
    ds = SimpleNamespace(ip_intel={"169.47.130.85": {"domains": {"ignorelist.com"}}}, target_domains=pd.DataFrame())
    links = pd.DataFrame([{"From": "ignorelist.com", "Relation": "A record", "Via": "ignorelist.com",
                           "Source": "DNSDB Scout", "First Seen": pd.Timestamp("2019-11-05"),
                           "Last Seen": pd.Timestamp("2019-11-05"), "When": "Past"}])
    note = hosting_note(ds, "169.47.130.86", links)
    assert "\n" not in note and "ignorelist.com last pointed here 2019-11-05" in note
    assert "current IPs: 169.47.130.85" in note and "one Iris Investigate query" in note
    found = pd.DataFrame({"Target": ["1.2.3.4", "1.2.3.4"], "Domain": ["a.com", "b.com"]})
    assert "2 other domain(s)" in hosting_note(SimpleNamespace(ip_intel={}, target_domains=found), "1.2.3.4")


def history_dataset():
    """ignorelist.com: a current IP in Iris, an old A record on another one, and a name server address."""
    events = pd.DataFrame({
        "Domain": ["ignorelist.com", "ignorelist.com", "ignorelist.com"],
        "RRName": ["ignorelist.com.", "ignorelist.com.", "www.ignorelist.com."], "Field": ["A", "A", "A"],
        "Value": ["169.47.130.86", "169.47.130.85", "169.47.130.85"], "Source": ["DNSDB Scout"] * 3,
        "Date": [pd.Timestamp("2019-11-05 01:00"), pd.Timestamp("2026-11-01"), pd.Timestamp("2026-11-02")],
        "Last Seen": [pd.Timestamp("2019-11-05 01:30"), pd.Timestamp("2026-11-30"), pd.Timestamp("2026-11-29")]})
    enrichment = {"ignorelist.com": {"domain": "ignorelist.com", "ip": [{"address": {"value": "169.47.130.85"}}],
                                     "name_server": [{"host": {"value": "ns1.afraid.org"},
                                                      "ip": [{"value": "23.227.184.22"}]}]}}
    return SimpleNamespace(events_all_utc=events, pdns=events, selected_domains=["ignorelist.com"],
                           enrichment=enrichment, ip_intel={"169.47.130.85": {"domains": {"ignorelist.com"}}},
                           window=SimpleNamespace(start=pd.Timestamp("2026-10-31")),
                           bgp_origins=pd.DataFrame(), anonymizers=pd.DataFrame(), resolution_routing=pd.DataFrame(),
                           ssl=pd.DataFrame(), cert_hostnames=pd.DataFrame(), target_domains=pd.DataFrame())


def test_connections_say_which_domain_how_and_when():
    ds = history_dataset()
    past = ipp.connections(ds, "169.47.130.86")
    assert past.iloc[0][["From", "Relation", "When"]].tolist() == ["ignorelist.com", "A record", "Past"]
    summary = ipp.connection_summary(past)
    assert summary.startswith("ignorelist.com resolved to it (A record) on 2019-11-05, before the analysis window")
    now = ipp.connections(ds, "169.47.130.85")
    assert now.iloc[0]["Relation"] == "Current IP" and "In window" in set(now["When"])
    assert ipp.connection_summary(now) == "A current IP of ignorelist.com (Iris Investigate)."
    ns = ipp.connections(ds, "23.227.184.22")
    assert ns.iloc[0][["Relation", "Via"]].tolist() == ["Name server", "ns1.afraid.org"]
    in_range = ipp.connections(ds, "169.47.130.0/24")
    records = in_range[in_range["Relation"] == "A record"].set_index("Via")
    assert set(records.index) == {"ignorelist.com → 169.47.130.85, 169.47.130.86", "www.ignorelist.com → 169.47.130.85"}
    assert ipp.connections(ds, "9.9.9.9").empty


def test_candidates_name_the_kind_and_the_domain():
    table = ipp.candidates(history_dataset(), ["ignorelist.com"]).set_index("Address")
    assert table.loc["169.47.130.85", "Kind"] == "Current hosting"
    assert table.loc["169.47.130.86", ["Kind", "From"]].tolist() == ["Past hosting", "ignorelist.com"]
    assert table.loc["169.47.130.86", "Last Seen"] == pd.Timestamp("2019-11-05 01:30")
    assert list(table.index[:2]) == ["169.47.130.85", "169.47.130.86"]       # current first, past after
    assert ipp.addresses_from(table.reset_index(), "ignorelist.com") == ["169.47.130.85", "169.47.130.86"]
    assert ipp.short_list("a.com, b.com, c.com, d.com") == "a.com, b.com +2"


def test_connections_card_marks_past_ties():
    from views.ip_profile_view import connections_card
    card = connections_card(ipp.connections(history_dataset(), "169.47.130.86"))
    assert "Why it&#x27;s in this run" in card or "Why it's in this run" in card
    assert "past (before the window)" in card and "2019-11-05" in card


def test_past_ips_are_the_domains_other_addresses_with_when():
    past = ipp.past_ips(history_dataset(), "ignorelist.com")
    assert list(past["IP"]) == ["169.47.130.86"]            # 169.47.130.85 is current in Iris: not a past IP
    row = past.iloc[0]
    assert [row["When"], row["Record"], row["Names"], row["Source"]] == ["Past", "A", "ignorelist.com", "DNSDB Scout"]
    assert row["Last Seen"] == pd.Timestamp("2019-11-05 01:30")
    assert ipp.past_ips(history_dataset(), "other.com").empty


def test_domains_using_is_kept_per_dataset_and_returns_copies():
    ds = dataset()
    first = ipp.domains_using(ds, "93.184.215.14")
    first.loc[0, "Domain"] = "changed"
    assert ipp.domains_using(ds, "93.184.215.14").loc[0, "Domain"] == "evil.com"
    assert ("domains_using", "93.184.215.14") in ds._ip_profile_memo
