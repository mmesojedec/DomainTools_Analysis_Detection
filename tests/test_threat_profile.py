from types import SimpleNamespace

import pandas as pd

from core import threat_profile as tp

JA4X = "a373a9f83c6b_000000000000_5b8439ea9ffa"
CERT = "ab" * 32


def dataset():
    pdns = pd.DataFrame({"Domain": ["evil.cc", "evil.cc", "evil.cc"], "RRName": ["evil.cc", "www.evil.cc", "evil.cc"],
                         "Field": ["A", "A", "NS"], "Value": ["45.1.1.1", "45.1.1.2", "ns1.host.net."],
                         "Source": "DNSDB", "First Seen": pd.to_datetime(["2026-10-01", "2026-10-05", "2026-09-01"]),
                         "Last Seen": pd.to_datetime(["2026-11-01", "2026-10-06", "2026-11-01"])})
    ssl = pd.DataFrame({"Domain": ["evil.cc", "other.cc"], "Hash": [CERT, "cd" * 32], "Common Name": ["evil.cc", "x"],
                        "Issuer Org": ["Let's Encrypt", "Let's Encrypt"], "JA4X": [JA4X, JA4X],
                        "Public Key SHA256": ["ee" * 32, ""], "SAN DNS": [["evil.cc", "mail.evil.cc"], []],
                        "Not Before Date": ["2026-10-02", "2026-10-03"], "Not After Date": ["2027-01-01", "2027-01-02"],
                        "Source": "Cert API"})
    origins = pd.DataFrame({"IP": ["45.1.1.1"], "Domains": ["evil.cc"], "Prefix": ["45.1.1.0/24"],
                            "Origin": ["AS201106"], "AS Name": ["Spartan Host"], "Status": ["Unauthorized"],
                            "First Seen": ["2026-10-01"], "Last Seen": ["2026-11-01"]})
    vpn = pd.DataFrame({"IP": ["45.1.1.2"], "Category": ["VPN"], "Provider": ["Acme VPN"]})
    return SimpleNamespace(selected_domains=["evil.cc", "other.cc"], pdns_utc=pdns, dh_utc=pd.DataFrame(),
                           ssl_utc=ssl, cert_hostnames=pd.DataFrame(), enrichment={}, bgp_origins=origins,
                           anonymizers=vpn, derived={})


def alerts():
    return pd.DataFrame({"Domain": ["evil.cc", "unrelated.cc", "zzz.cc"], "Severity": ["Medium", "High", "Low"],
                         "Threat Type": ["Fast-Flux", "C2 cert", "Other"], "Category": ["DNS", "Certificates", "X"],
                         "Triggering IOCs": ["", f"ja4x {JA4X}", ""]})


def test_links_cover_every_source_and_are_kept_with_the_dataset():
    ds = dataset()
    links, notes = tp.run_links(ds)
    pairs = set(zip(links["A"], links["B"]))
    assert ("Domain|evil.cc", "Hostname|www.evil.cc") in pairs
    assert ("Hostname|www.evil.cc", "IP|45.1.1.2") in pairs
    assert ("Domain|evil.cc", "Name server|ns1.host.net") in pairs
    assert ("Certificate|" + CERT, "JA4X|" + JA4X) in pairs
    assert ("Certificate|" + CERT, "Hostname|mail.evil.cc") in pairs
    assert ("IP|45.1.1.1", "Prefix|45.1.1.0/24") in pairs and ("Prefix|45.1.1.0/24", "Network|AS201106") in pairs
    assert notes["Network|AS201106"] == "Spartan Host" and notes["IP|45.1.1.2"] == "VPNDB: VPN · Acme VPN"
    assert tp.run_links(ds) is ds.derived["picture_links"]


def test_find_matches_any_kind_and_suggests_partial_values():
    links, notes = tp.build_links(dataset())
    table = tp.values(links, notes)
    assert tp.find(table, "45.1.1.1").centres == ["IP|45.1.1.1"]
    assert tp.find(table, "as201106").centres == ["Network|AS201106"]
    assert tp.find(table, JA4X.upper()).centres == ["JA4X|" + JA4X]
    assert tp.find(table, "EVIL.CC.").centres == ["Domain|evil.cc"]
    assert set(tp.find(table, "45.1.1.0/25").centres) == {"IP|45.1.1.1", "IP|45.1.1.2"}   # no such prefix: its IPs
    partial = tp.find(table, "spartan")
    assert partial.centres == [] and partial.similar.empty                # notes are not values
    assert list(tp.find(table, "host.n").similar["Value"]) == ["ns1.host.net"]
    assert tp.guess_kind("AS13335") == "Network" and tp.guess_kind(CERT) == "Hash" and tp.guess_kind("x y") == "Text"


def test_picture_walks_two_steps_and_finds_the_alerts():
    ds = dataset()
    links, notes = tp.build_links(ds)
    pic = tp.picture(links, notes, ["JA4X|" + JA4X], alerts(), ds.selected_domains, {"High": 1, "Medium": 3, "Low": 4})
    steps = dict(zip(pic.nodes["id"], pic.nodes["Step"]))
    assert steps["JA4X|" + JA4X] == 0 and steps["Certificate|" + CERT] == 1
    assert steps["Domain|evil.cc"] == 2 and steps["Domain|other.cc"] == 2
    assert "Issuer|Let's Encrypt" in steps and not any(k.startswith("IP|") for k in steps)   # the CA is not walked
    assert pic.domains == ["evil.cc", "other.cc"]
    assert list(pic.alerts["Domain"]) == ["unrelated.cc", "evil.cc"]       # it names the JA4X; most severe first
    assert list(pic.alerts["Names it"]) == [True, False]
    assert not pic.timeline.empty and set(pic.timeline.columns) == {"Link", "Relation", "Start", "End"}


def test_summary_lines_name_counts_vpndb_and_unauthorized_routes():
    links, notes = tp.build_links(dataset())
    pic = tp.picture(links, notes, ["Domain|evil.cc"], None, ["evil.cc"])
    lines = tp.summary_lines(pic)
    assert any(line.startswith("Linked within two steps:") and "2 IPs" in line for line in lines)
    assert "VPNDB on its addresses: VPN · Acme VPN (1)" in lines
    assert not any("authorization" in line for line in lines)      # the network is three steps from the domain
    from_ip = tp.picture(links, notes, ["IP|45.1.1.1"], None, ["evil.cc"])
    assert "1 route(s) announced without authorization (RPKI / IRR)" in tp.summary_lines(from_ip)
    assert tp.plural("IP", 1) == "IP" and tp.plural("Certificate", 2) == "certificates"
