import pandas as pd

from core import san_clusters as sc


def cert(h, *names, cn=None, nb="2026-11-01"):
    return {"Hash": h, "Common Name": cn or names[0], "SAN DNS": list(names), "Not Before": nb}


CERTS = pd.DataFrame([
    cert("c1", "a.com", "www.b.com", "c.net"),
    cert("c2", "c.net", "d.org", nb="2026-11-20"),
    cert("c3", "d.org", "e.io", "x.d.org"),
    cert("c4", "solo.com", "www.solo.com"),                         # one registered domain: links nothing
    cert("c5", "p.com", "q.com"),
    cert("c6", "p.com", "q.com"),                                   # p and q twice: no bridge between them
    cert("c7", "f.com", "g.com", "sni123.cloudflaressl.com"),       # shared CDN certificate: left out
    cert("c8", *[f"bulk{i}.com" for i in range(30)]),                # bulk certificate: left out
    cert("c9", "1.2.3.4", "h.com", "i.com"),                       # the IP is no domain
])


def test_transitive_clusters_and_filters():
    result = sc.build(CERTS)
    groups = [c.domains for c in result.clusters]
    assert ["a.com", "b.com", "c.net", "d.org", "e.io"] in groups
    assert ["p.com", "q.com"] in groups and ["h.com", "i.com"] in groups
    assert not any("solo.com" in g or "f.com" in g or "bulk0.com" in g for g in groups)
    assert (result.certificates, result.shared, result.bulk, result.linking) == (9, 1, 1, 6)


def test_bridges_and_ids():
    chain = next(c for c in sc.build(CERTS).clusters if "a.com" in c.domains)
    assert chain.bridges == ["c.net", "d.org"]
    assert chain.bridge_certificates == ["c1", "c2", "c3"]
    assert chain.certificates[0] == "c2"                            # newest first
    assert chain.id == next(c for c in sc.build(CERTS.iloc[::-1]).clusters if "a.com" in c.domains).id
    pair = next(c for c in sc.build(CERTS).clusters if "p.com" in c.domains)
    assert pair.bridges == [] and pair.bridge_certificates == []
    assert any("No single domain" in line for line in sc.describe(pair))


def test_flagged_risk_and_leads():
    result = sc.build(CERTS, flagged={"a.com", "b.com", "c.net"})
    top = result.clusters[0]
    assert top.flagged == ["a.com", "b.com", "c.net"] and top.risk == "High" and top.leads == ["d.org", "e.io"]
    frame = sc.table(result, analyzed={"d.org"})
    row = frame[frame["Cluster"] == top.id].iloc[0]
    assert (row["Flagged"], row["Flagged %"], row["Leads"], row["Risk"]) == (3, 60, 1, "High")
    assert sc.build(CERTS, flagged=lambda d: d == "e.io").clusters[0].risk == "Medium"
    assert frame[frame["Cluster"] != top.id]["Risk"].eq("").all()


def test_tables_and_figure():
    result = sc.build(CERTS)
    chain = next(c for c in result.clusters if "a.com" in c.domains)
    certs = sc.certificate_table(chain, CERTS)
    assert list(certs["Hash"]) == ["c2", "c1", "c3"] and certs["Bridge"].all()
    fig = sc.figure(chain, analyzed={"a.com"})
    assert {t.name for t in fig.data if t.name} == {"Domain", "Analyzed", "Certificate"}
    assert sc.build(pd.DataFrame()).clusters == [] and sc.table(sc.build([])).empty
