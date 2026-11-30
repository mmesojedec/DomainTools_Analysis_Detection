"""The shared look (views.ui): escaped, tone-coloured building blocks for result pages."""
from views import ui


def test_tones_accept_tone_names_streamlit_colours_and_status_words():
    assert ui.tone_of("bad") == "bad"
    assert ui.tone_of("green") == "good" and ui.tone_of("orange") == "warn" and ui.tone_of("violet") == "special"
    assert ui.tone_of("Unauthorized") == "bad" and ui.tone_of("Valid") == "good"
    assert ui.tone_of("something else") == "neutral" and ui.tone_of(None) == "neutral"


def test_text_is_escaped_but_built_html_is_kept():
    card = ui.card("<Title>", "src", [("Name", "<script>x</script>"), ("Tags", ui.chips(["a", "b"]))])
    assert "&lt;Title&gt;" in card and "&lt;script&gt;" in card and "<script>" not in card
    assert '<span class="chip">a</span>' in card


def test_card_leaves_out_empty_rows_and_says_why_when_nothing_is_left():
    card = ui.card("Hosting", "Iris", [("ASN", ""), ("ISP", None), ("Country", float("nan"))], empty="Not looked up")
    assert 'class="row"' not in card and "Not looked up" in card
    filled = ui.card("Hosting", "Iris", [("ASN", "AS1", "the origin"), ("ISP", "")], empty="Not looked up")
    assert filled.count('class="row"') == 1 and 'title="the origin"' in filled and "Not looked up" not in filled


def test_card_tone_and_status_pills():
    card = ui.card("BGP routing", "BGPDB", [("RIR", "ARIN")], tone="bad", status=[("Unauthorized", "bad")])
    assert card.count("--dt-tone:#dc2626") == 2 and "Unauthorized" in card


def test_hero_and_stats():
    hero = ui.hero("1.2.3.4", "Hosting · IPv4", [("Routing: Valid", "good")], "named by 2 alert(s)")
    assert "1.2.3.4" in hero and "Why it matters:" in hero and "Routing: Valid" in hero
    assert "Why it matters" not in ui.hero("1.2.3.4")
    tile = ui.stat("Domains", "3", "of 4", help="where from", share=0.75)
    assert "width:75%" in tile and 'title="where from"' in tile and "<i>of 4</i>" in tile
    assert "width:100%" in ui.stat("x", "1", share=4) and "meter" not in ui.stat("x", "1")


def test_block_carries_the_stylesheet_once():
    out = ui.block(ui.pill("a"), ui.pill("b"))
    assert out.count("<style>") == 1 and out.count('class="pill"') == 2


def test_plain_hero_title_is_not_monospace():
    assert "class=plain" in ui.hero("3 IP(s) in 2 prefix(es)", mono=False)
    assert "class=plain" not in ui.hero("1.2.3.4")


def test_vpndb_verdict_card():
    from views.ip_card import category_tone, verdict_card
    assert category_tone("Tor") == "special" and category_tone("VPN") == "warn"
    assert category_tone("Not anonymous") == "good" and category_tone("Not checked") == "neutral"
    card = verdict_card({"IP": "1.2.3.4", "Category": "Residential proxy", "Provider": "rayobyte",
                         "Confidence": "Low", "IOC Value": "LOW", "Tor Exit Current": False, "ASN": float("nan")})
    assert "Residential proxy" in card and "Confidence: Low" in card and "Shared exit" in card
    assert "--dt-tone:#ea580c" in card and "rayobyte" in card
    assert "Tor Exit Current" not in card and ">ASN<" not in card     # empty fields are left out
    assert "has no verdict" in verdict_card({"IP": "1.2.3.4"})


def test_bgp_finding_pills_worst_first():
    import pandas as pd

    from core import bgp
    from views.bgp_page import finding_pills
    assert finding_pills(pd.DataFrame()) == [("No routing finding", "good")]
    found = pd.DataFrame({"Finding": [bgp.FINDINGS[-1], bgp.FINDINGS[0], bgp.FINDINGS[0]],
                          "Severity": ["Low", "High", "Medium"]})
    pills = finding_pills(found)
    assert pills[0] == (f"2 {bgp.FINDINGS[0]}", "bad") and pills[1] == (f"1 {bgp.FINDINGS[-1]}", "info")


def test_score_and_severity_tones():
    assert ui.score_tone(85) == "bad" and ui.score_tone(40) == "warn" and ui.score_tone(12) == "good"
    assert ui.score_tone(None) is None and ui.score_tone(float("nan")) is None
    assert ui.severity_tone("High") == "bad" and ui.severity_tone("Medium") == "warn" and ui.severity_tone("Low") == "info"


def test_domain_profile_cards():
    import pandas as pd

    from core import bgp
    from views import profile_view as pv
    ranked = pd.DataFrame({"Severity": ["High", "Low"]})
    hero = pv.domain_hero("evil.com", {"registrar": "NameCheap", "create_date": "2026-11-01"}, 2,
                          {"Unified Risk": 91}, ranked, "Malicious", "young domain on bulletproof hosting")
    assert "NameCheap · created 2026-11-01 · 2 current IP(s)" in hero and "Verdict: Malicious" in hero
    assert "Unified risk 91" in hero and "2 alert(s) · High" in hero and "Why this score:" in hero
    tiles = pv.domain_tiles({"Unified Risk": 91, "Domain Risk Score": float("nan")}, ranked, ranked,
                            pd.DataFrame(), pd.DataFrame({"Hash": ["a", "a", "b"]}))
    assert "width:91%" in tiles[0] and "–" in tiles[1] and ">2<" in tiles[4]

    risk = pv.risk_parts({"Proximity": {"Score": 80}, "Malware": {"Score": 5},
                          "Threat profile": {"Score": 30, "Threats": "phishing", "Evidence": "registrant"}})
    assert "Threat profile" in risk[-1] and "registrant" in risk[-1] and "width:80%" in risk[0]

    vpn = pd.DataFrame({"Category": ["VPN", "Not anonymous", "Tor"], "Provider": ["nord", "", "tor"],
                        "IOC Value": ["LOW", "", ""], "Sharing": ["", "", ""]})
    card = pv.vpndb_card(vpn)
    assert "2 of 3 checked IP(s)" in card and "1 shared exit" in card and "1 Tor" in card and "nord" in card
    assert "1 checked IP(s) to a VPN" in pv.vpndb_card(vpn.iloc[[1]])

    origins = pd.DataFrame([{**dict.fromkeys(bgp.ORIGIN_COLUMNS, ""), "IP": "1.2.3.4", "Prefix": "1.2.3.0/24",
                             "Origin": "AS666", "AS Name": "BAD", "Status": bgp.UNAUTHORIZED, "Updates": 5,
                             "Collectors": 9}])
    asns = pd.DataFrame({"ASN": ["AS666"], "Registered": [pd.Timestamp("2026-10-01")], "RIR": ["RIPE"],
                         "RIR Country": ["NL"]})
    card = pv.bgp_card(origins, pd.DataFrame(), asns, "RIPEstat")
    assert "1 IP(s) in 1 prefix(es), 1 origin network(s)" in card and "registered 2026-10-01 (RIPE, NL)" in card
    assert "--dt-tone:#dc2626" in card and "No routing finding" in card

    reg = pv.registration_card({"registrar": "NameCheap", "create_date": "2026-11-01T00:00:00", "popularity_rank": None,
                                "email_domains": ["x.com"]})
    assert "2026-11-01<" in reg and "not ranked" in reg and '<span class="chip">x.com</span>' in reg


def test_long_stat_values_wrap_and_notes_show():
    assert 'class="long"' in ui.stat("Primary threat driver", "Domain Risk Score")
    assert 'class="long"' not in ui.stat("IPs", "1,234")
    tile = ui.stat("Weak keys", "2", note=ui.pill("Critical", "bad"))
    assert 'class="sub"' in tile and "Critical" in tile
    assert ">–<" in ui.stat("Key", None)


def test_summary_cards():
    import pandas as pd

    from views import summary_view as sv
    stats = {"Domains": 3, "IPs": 11, "Certificates": 74, "Hostnames": 27, "First event": pd.Timestamp("2026-09-30"),
             "Last event": pd.Timestamp("2026-11-20"),
             "Alerts": {"Critical": 0, "High": 21, "Medium-High": 0, "Medium": 4, "Low": 0}}
    overview = pd.DataFrame({"Domain": ["evil.cc"], "Unified Risk": [99], "Risk Drivers": ["+99 DomainTools"]})
    hero = sv.summary_hero(stats, overview)
    assert "3 domain(s) analyzed" in hero and "21 High" in hero and "Max risk 99" in hero
    assert "Riskiest:" in hero and "evil.cc (99/100): +99 DomainTools" in hero and "Low<" not in hero
    assert "No alerts" in sv.summary_hero({**stats, "Alerts": dict.fromkeys(stats["Alerts"], 0)}, None)

    card = sv.linked_card([{"Strength": "Strong", "Size": 3, "Text": "a, b, c share <cert>"}])
    assert "1 cluster(s)" in card and "Strong" in card and "&lt;cert&gt;" in card

    health = sv.health_card({"Lookups": 10, "OK": 7, "Partial": 2, "Failed": 1, "No data": 0, "Cached": 3,
                             "Oldest cached": None})
    assert "7 OK" in health and "2 partial" in health and "--dt-tone:#dc2626" in health and ">No data<" not in health
    life = sv.lifecycle_card({"Days": 30, "Newest domain": ("evil.cc", pd.Timestamp("2026-11-01")),
                              "Registered recently": [("evil.cc", pd.Timestamp("2026-11-01"))],
                              "Domains expiring": [], "Certificates expiring": []})
    assert "evil.cc, registered 2026-11-01" in life and "1 — evil.cc (2026-11-01)" in life


def test_certificate_profile_summary():
    import pandas as pd

    from views import cert_profile_view as cv
    cert = {"Common Name": "evil.cc", "Issuer Org": "ZeroSSL", "Status": "Valid", "Role": "Apex", "Served": True,
            "Domains": "evil.cc", "Not Before": "2026-11-01", "Not After": "2027-01-30",
            "Public Key Algo": "RSA", "Public Key Bits": 2048, "Validation Level": "dv"}
    found = pd.DataFrame({"Severity": ["High"], "Check": ["Certificate"], "Field": ["x"], "Finding": ["weak <key>"]})
    hero = cv.cert_hero(cert, found, pd.DataFrame())
    assert "evil.cc" in hero and "Served now" in hero and "1 flag(s) · High" in hero and "weak &lt;key&gt;" in hero
    tiles = cv.cert_tiles(cert, found)
    assert ">DV<" in tiles[1] and ">90<" in tiles[2] and "RSA 2048" in tiles[4] and "--dt-tone:#dc2626" in tiles[5]
    assert "No flag" in cv.cert_hero(cert, found.iloc[0:0], pd.DataFrame())


def test_bullets_keep_bold_and_escape_the_rest():
    out = ui.bullets(["**Origin conflict** (a.cc): <AS1>", "plain"])
    assert "<li><b>Origin conflict</b> (a.cc): &lt;AS1&gt;</li>" in out and out.count("<li>") == 2
    assert "<ul" in ui.card("In brief", body=out)
