import pandas as pd

from visualizations.sankey import default_cert_nodes


def test_every_certificate_is_drawn_when_few():
    nodes = pd.Series(["Cert: b", "Cert: a", "Cert: b"])
    assert default_cert_nodes(nodes, limit=5) == ["Cert: b", "Cert: a"]


def test_only_the_certificates_seen_most_are_drawn_when_many():
    nodes = pd.Series(["Cert: x"] + ["Cert: y"] * 3 + ["Cert: z"] * 2 + ["Cert: w"])
    assert default_cert_nodes(nodes, limit=2) == ["Cert: y", "Cert: z"]
