from datetime import date
from types import SimpleNamespace

import pytest

from core import certsql
from integrations import certificates


def hit(sha, sans, issuer="Let's Encrypt", not_before="2026-10-10T05:48:16Z", ips=()):
    return {"sha256": sha, "san_dns": list(sans), "san_ip_v4": list(ips), "subject_common_name": sans[0] if sans else "",
            "issuer_organization": issuer, "validation_level": "dv", "validity_not_before": not_before,
            "validity_not_after": "2027-01-08T05:48:15Z", "validity_duration_days": 89, "public_key_algorithm": "rsa",
            "public_key_bits": 2048, "is_self_signed": False, "public_key_sha256": "k" + sha}


def check(body):
    return certsql.problems(certsql.normalize(body))


def test_normalize_adds_the_version_line():
    assert certsql.normalize('san_dns ends_with ".a.com"\n\n') == '# CertsQL-1.0\nsan_dns ends_with ".a.com"'
    assert certsql.normalize('# certsql-1.0\nis_self_signed equals true').startswith("# CertsQL-1.0\n")


def test_every_example_is_valid_and_dates_follow_today():
    for name, body in certsql.examples().items():
        assert check(body) == [], name
    assert '"2026-10-05"' in certsql.examples(date(2026, 11, 4))["Brand look-alikes on new certificates"]


def test_problems_catch_what_the_certificates_api_rejects():
    assert check("") and check('AND\nis_self_signed equals true') and check('is_self_signed equals true\nAND\nAND\nsan_count equals 1')
    assert "own line" in check('san_dns ends_with ".a.com" AND is_self_signed equals true')[0]
    assert check('subject_organization contains "pay and go"') == []          # AND inside a quoted value
    assert check('# comment\n// comment\nis_self_signed equals true') == []
    cases = {
        'sha256 contains "abcd"': "does not support `contains`",
        'is_self_signed in [true]': "does not support `in`",
        'basic_constraints equals true': "dotted name",
        'is_self_signed equals "true"': "true or false",
        'public_key_bits less_than "2048"': "a number",
        'san_dns ends_with example.com': "must be JSON",
        'san_dns contains "lo"': "3 to 63",
        'issuer_contry equals "US"': "did you mean `issuer_country`",
        'san_dns end_with ".a.com"': "did you mean `ends_with`",
        'is_self_signed exists false': "operand `true`",
        'validity_not_after between ["2026-11-01"]': "two values",
        'san_dns in []': "non-empty JSON array",
        'issuer_country equals "USA"': "two letters",
        'issuer_locality contains "Paris"': "does not support `contains`",
        'validity_not_after within "next 30 days"': "the next N unit",
        'public_key_bits within "the last 3 days"': "`within` is for dates",
        'name_constraints.permitted_ip_ranges within "10.0.0.0/8"': "does not support `within`",
        'certificate_policy.cps_uris in ["https://a.example/cps"]': "does not support `in`",
        'name_constraints.permitted_ip_ranges equals "10.0.0.0/8"': "IP range fields take",
        'name_constraints.permitted_ip_ranges in ["10.0.0.0/8"]': "does not support `in`",
        'name_constraints.permitted_ip_ranges contains_ip "10.0.0.0/8"': "one IP address",
        'name_constraints.excluded_ip_ranges overlaps_range "10.0.0"': "CIDR",
        'ja4x equals "2166164053C1_2166164053c1_30d204a01551"': "lowercase hex",
        'ja4x contains "2166164053c1"': "does not support `contains`",
        'extension_oids arc_begins_with "2.5.29"': "use the `.arc` part",   # removed: 400 operator_not_supported
        'extension_oids.arc begins_with "2.5.29."': "at least two whole arcs",
        'extension_oids.arc begins_with "2"': "at least two whole arcs",
        'extension_oids.arc begins_with "2.05.29"': "no leading zeros",
        'extension_oids.arc equals "2.5.29.19"': "use the field itself",
        'extension_oids begins_with "2.5.29"': "use the `.arc` part",
        'extended_key_usage_oids.arc begins_with "1.3.6"': "unknown field",
        'subject_email_address.domain ends_with ".example.com"': "does not support `ends_with`",
        'san_upn.local_part in ["admin"]': "does not support `in`",
        'certificate_policy.cps_uris.scheme equals "https"': "unknown field",
        'san_uri.port equals "443"': "unknown field `san_uri.port`",
        'name_constraints.permitted_uri.scheme equals "https"': "unknown field",
        'basic_constraints matches_element (\n is_ca equals true\n)': "does not support `matches_element`",
        'san_dns matches_element (\n  value begins_with "www."\nAND\n  value arc_begins_with "1.3"\n)':
            "use the `.arc` part",
        'certificate_policy matches_element "x"': "opens a block",
        'sha256 does_not_equal "00"': "at least one predicate that is not negated",
        'subject_organization does_not_exist true': "not negated",
    }
    for body, expected in cases.items():
        found = check(body)
        assert len(found) == 1 and expected in found[0], (body, found)
    block = 'certificate_policy matches_element (\n  policy_oid equals "2.23.140.1.2.1"\nAND\n  cps_uris.host equals ' \
            '"letsencrypt.org"\n)\nAND\nsan_dns contains "login"'
    assert check(block) == []   # AND inside the block stays in it; subfields are relative to the block's field
    assert check('san_uri does_not_match_element (\n  scheme equals "http"\nAND\n  host equals "corp.example"\n)\n'
                  'AND\nis_self_signed equals true') == []
    assert ["unknown field `policy_id` in certificate_policy (did you mean `policy_oid`?)" in i
            for i in check('certificate_policy matches_element (\n  policy_id equals "x"\n)')] == [True]
    assert "close the block" in check('certificate_policy matches_element (\n  policy_oid equals "x"')[0]
    assert "at least one predicate" in check('certificate_policy matches_element (\n)')[0]
    assert "not negated" in check('certificate_policy does_not_match_element (\n  policy_oid equals "x"\n)')[0]
    for ok in ('ja4x in ["000000000000_4f24da86fad6_bf0f0589fc03", "2166164053c1_2166164053c1_30d204a01551"]',
               'validity_not_after within "the next 30 days"', 'validity_not_before within "The last 1 Week"',
               'signed_certificate_timestamp.timestamp within "the last 6 months"',
               'name_constraints.permitted_ip_ranges contains_ip "2001:db8::1"',
               'name_constraints.excluded_ip_ranges overlaps_range "192.168.0.0/16"',
               'extension_oids.arc begins_with "1.3.6.1.4.1.11129"',
               'certificate_policy.policy_oid.arc begins_with "2.23.140"',
               'extension_oids.arc does_not_begin_with "2.5.29"\nAND\nis_self_signed equals true',
               'certificate_policy matches_element (\n  policy_oid.arc begins_with "2.23.140"\n)',
               'subject_email_address.domain equals "example.com"', 'san_upn.local_part equals "admin"',
               'san_uri.scheme equals "https"', 'name_constraints.permitted_uri.host equals "corp.example"',
               'name_constraints.permitted_email.domain equals "example.com"',
               'san_dns matches_element (\n  value begins_with "www."\nAND\n  value ends_with ".example.com"\n)',
               'subject_email_address matches_element (\n  local_part equals "admin"\nAND\n  domain equals "a.com"\n)',
               'sha256 does_not_equal "00"\nsan_dns ends_with ".a.com"'):   # one positive line is enough
        assert check(ok) == [], ok
    for ok in ('basic_constraints.max_path_len between [0, 1]', 'signed_certificate_timestamp exists true',
               'san_ip_v4 between ["1.2.3.0", "1.2.3.255"]', 'validity_not_before greater_than 1767225600000',
               'issuer_locality begins_with "Par"', 'name_constraints.permitted_dns ends_with ".corp"'):
        assert check(ok) == [], ok
    assert "32 clauses" in " ".join(check("\nAND\n".join(["is_self_signed equals true"] * 33)))


def test_error_hints():
    unknown = "HTTP 400: Failed to scan the query (error: CQLScanningErrorCode.UNKNOWN_KEYWORD)"
    assert "snake_case" in certsql.error_hint(unknown)
    hint = certsql.error_hint(unknown, '# CertsQL-1.0\nja4x equals "x"\nAND\nsan_uri.host ends_with ".a.com"')
    assert "`ja4x`, `.host`" in hint and "doesn't accept it yet" in hint
    assert "This query uses" not in certsql.error_hint(unknown, 'san_dns contains "withinbrand"')
    assert certsql.error_hint("HTTP 400: 'contains' operand must be between 3 and 63 characters")
    assert certsql.error_hint("timeout") == ""
    assert "`AND` between" in certsql.error_hint("Bad request (HTTP 400): implicit OR in block (ored_inner_clause)")
    assert "Sort by" in certsql.error_hint("HTTP 400: cannot sort on san_dns (invalid_sort_field)")
    assert "not answering" in certsql.error_hint("RetryError: too many 502 error responses")
    assert "not answering" in certsql.error_hint("Server error (HTTP 502): The upstream service is currently unavailable.")


def test_tables_follow_the_certificates_ticked_use():
    hits = [hit("a1", ["*.shop.example.com", "shop.example.com", "example.com"], ips=["8.8.8.8"]),
            hit("b2", ["login.example.com", "evil.net"]), hit("c3", ["sni123.cloudflaressl.com", "x.org"])]
    certs = certsql.certificate_frame(hits)
    assert list(certs.columns) == certsql.CERTIFICATE_COLUMNS and certs["Use"].all() and len(certs) == 3
    assert certs.iloc[0]["Key"] == "rsa 2048" and certs.iloc[0]["Not Before"] == "2026-10-10"
    domains, ips, hosts = certsql.target_frames(certsql.used_hits(hits, certs), preselect=1)
    assert list(domains["Target"])[0] == "example.com" and domains.iloc[0]["Certificates"] == 2
    assert "cloudflaressl.com" not in set(domains["Target"])                 # shared CDN names are left out
    assert certsql.selected(domains, "Target") == ["example.com"] and list(ips["Target"]) == ["8.8.8.8"]
    assert "*.shop.example.com" in set(hosts["Hostname"])
    certs.loc[certs["SHA-256"] == "b2", "Use"] = False
    domains, _, _ = certsql.target_frames(certsql.used_hits(hits, certs))
    assert "evil.net" not in set(domains["Target"]) and certsql.selected(domains, "Target") == []


def test_commands_carry_the_body_and_no_key_value():
    cmds = certsql.commands(certsql.normalize('is_self_signed equals true'), 100, certsql.sort_term("validity_not_after", "asc"))
    assert "${DT_CERT_API_KEY:-$DT_API_KEY}" in cmds["curl"] and '"limit": 100' in cmds["curl"]
    assert '"field": "validity_not_after"' in cmds["curl"] and "os.environ" in cmds["Python (no SDK)"]
    assert certsql.query_cost(1200, 500) == 3


def test_fetch_follows_the_cursor_and_keeps_pages_before_an_error(monkeypatch):
    pages = [({"hits": [hit("a1", ["a.com"]), hit("b2", ["b.com"])], "total": {"value": 10000, "relation": "gte"},
               "cursor": "c2"}, None),
             ({"hits": [hit("c3", ["c.com"])], "cursor": "c3"}, None)]
    calls = []
    monkeypatch.setattr(certificates, "load_cert_api_key", lambda: "k")
    monkeypatch.setattr(certificates, "_post", lambda path, body, key: (calls.append(body), pages[len(calls) - 1])[1])
    query = certsql.normalize('san_dns contains "login"')
    result = certificates.fetch_certsql(query, 3, ("validity_not_before", "desc"), page_size=2)
    assert [h["sha256"] for h in result.data] == ["a1", "b2", "c3"] and result.truncated
    assert result.extras == {"total": 10000, "relation": "gte", "pages": 2}
    assert calls[0] == {"query_string": query, "limit": 2, "sort": [{"field": "validity_not_before", "order": "desc"}]}
    assert calls[1]["cursor"] == "c2" and calls[1]["limit"] == 1
    assert certificates.fetch_certsql(query, 3, ("validity_not_before", "desc"), page_size=2).cached_at   # cached

    pages[1] = (None, "HTTP 400: bad cursor")
    calls.clear()
    failed = certificates.fetch_certsql(query, 5, (), page_size=2)
    assert failed.error and len(failed.data) == 2


def test_api_error_messages_are_kept():
    describe = certsql.describe_error
    # Search and Events answer one envelope; the code is kept, so the page can say what to do about it
    assert describe(400, {"error": {"code": "invalid_value", "message": "hostname must not be empty"}}) \
        == "Bad request (HTTP 400): hostname must not be empty (invalid_value)"
    assert describe(403, {"error": {"code": "invalid_request", "message": "Invalid API key"}}).startswith(
        "The API key is missing or invalid (HTTP 403)")
    assert describe(404, {"error": {"code": "not_found", "message": "Not Found"}}) == "Not found (HTTP 404): Not Found (not_found)"
    assert describe(504, {"error": {"code": "request_timeout", "message": ""}}) == "Server error (HTTP 504): (request_timeout)"
    assert describe(400, []) == "Bad request (HTTP 400)"
    assert describe(502, {"error": "The upstream service is currently unavailable."}) \
        == "Server error (HTTP 502): The upstream service is currently unavailable."
    assert certsql.api_error({"error": {"code": "invalid_cursor", "message": "stale"}}) == ("invalid_cursor", "stale")
    assert "narrow it" in certsql.error_hint(describe(504, {"error": {"code": "request_timeout", "message": "slow"}}))
    assert "never 401" in certsql.error_hint(describe(403, {"error": {"code": "invalid_request", "message": "no key"}}))
    assert "`.arc` part" in certsql.error_hint("Bad request (HTTP 400): arc_begins_with (operator_not_supported)")

    class Fake:
        status_code, ok = 400, False

        def json(self):
            return {"error": {"code": "invalid_value", "message": "hostname must not be empty"}}
    session = type("S", (), {"post": lambda self, *a, **k: Fake()})()
    import integrations.certificates as module
    original, module.get_session = module.get_session, lambda: session
    try:
        assert module._post("events/hostname", {}, "k") == (
            None, "Bad request (HTTP 400): hostname must not be empty (invalid_value)")
    finally:
        module.get_session = original


def test_a_certsql_search_becomes_its_own_lookup_queries_tool():
    from core.lookup_queries import TOOLS, build_lookup_queries, request_counts
    from integrations.http import FetchResult
    from views.certsql_view import search_status

    query = certsql.normalize('san_dns ends_with ".domaintools.com"')
    result = FetchResult("Certificate Search", "CertsQL", data=[hit("a1", ["a.com"])], record_count=1, truncated=True,
                         extras={"total": 10000, "relation": "gte", "pages": 3})
    row = search_status({"query": query, "max_results": 1500, "sort": "Newest first (not before)", "result": result})
    assert row["Source"] == "CertsQL" and row["Status"] == "OK" and row["Detail"].startswith("1 of 10,000+")
    queries = build_lookup_queries(SimpleNamespace(statuses=[row]))
    assert TOOLS[:2] == ["IrisQL", "CertsQL"] and list(queries["Tool"]) == ["CertsQL"]
    assert queries.iloc[0]["Query"] == query and "certificates/search" in queries.iloc[0]["Command"]
    assert list(request_counts(queries)) == [3]


def test_certsql_is_a_data_source_with_its_own_page():
    from views.navigation import SPECS
    from views.sidebar import CERTSQL_MODE, QUERY_MODES, STICKY_KEYS
    assert QUERY_MODES[CERTSQL_MODE] == "certsql" and "certsql" in SPECS and not SPECS["certsql"].analyst_only
    assert {"certsql_query", "certsql_max_results", "certsql_sort", "certsql_preselect"} <= set(STICKY_KEYS)


def test_sort_is_a_field_and_an_order():
    assert certsql.sort_term("validity_not_before", "desc") == {"field": "validity_not_before", "order": "desc"}
    assert certsql.sort_term("validity_not_after", "asc") == {"field": "validity_not_after", "order": "asc"}
    assert certsql.sort_term("sha256", "asc") is None   # the API default: no sort sent
    assert certsql.sort_term("sha256", "desc") == {"field": "sha256", "order": "desc"}
    with pytest.raises(ValueError):
        certsql.sort_term("san_dns", "asc")   # multi-value: not sortable
    assert certsql.order_label("validity_not_before", "desc") == "Newest first"
    assert certsql.order_label("validity_not_after", "asc") == "Soonest expiry first"
    assert certsql.order_label("public_key_bits", "asc") == "Smallest first"
    assert certsql.sort_text({"field": "validity_not_before", "order": "desc"}) == "issue date, newest first"
    assert certsql.sort_text(None) == "SHA-256, the API default"
    for field, (_label, words) in certsql.SORT_FIELDS.items():
        assert field in certsql.FIELD_TYPES and len(words) == 2, field   # a real top-level field, both directions worded
        assert certsql.FIELD_TYPES[field] in ("date", "integer", "keyword", "text"), field   # the guide's sortable fields


def test_email_and_uri_fields_take_the_text_operators():
    for line in ('san_uri contains "evil"', 'subject_email_address ends_with "@example.com"',
                 'san_upn begins_with "admin"', 'name_constraints.permitted_uri contains "corp"'):
        assert certsql.problems(f"{certsql.HEADER}\n{line}") == [], line
    block = 'certificate_policy matches_element (\n  cps_uris begins_with "http://"\n)'
    assert certsql.problems(f"{certsql.HEADER}\n{block}") == []
    assert certsql.problems(f'{certsql.HEADER}\nsan_uri.host contains "evil"')   # parts stay equals-only


def test_enum_values_are_checked_in_any_case():
    assert certsql.problems(f'{certsql.HEADER}\nsignature_algorithm equals "SHA256_WITH_RSA"') == []
    assert certsql.problems(f'{certsql.HEADER}\nvalidation_level in ["dv", "ov"]') == []
    found = certsql.problems(f'{certsql.HEADER}\nsignature_algorithm equals "sha256WithRSA"')
    assert found and "sha256_with_rsa" in found[0]
    assert certsql.problems(f'{certsql.HEADER}\nkey_usage in ["digital_signature", "cert_sign"]')


FIELD_HITS = [
    {"sha256": "a1", "subject_common_name": "a.example.com", "san_dns": ["a.example.com", "www.example.com"],
     "key_usage": ["digital_signature", "key_encipherment"], "issuer_country": "US",
     "certificate_policy": [{"policy_oid": "2.23.140.1.2.1"}], "basic_constraints": {"critical": True, "is_ca": False},
     "signed_certificate_timestamp": [{"version": 0, "log_id": "4c63dc98e59c", "timestamp": "2026-11-24T00:36:44Z"}]},
    {"sha256": "b2", "subject_common_name": "b.example.com", "san_dns": ["b.example.com"], "issuer_country": "GB",
     "san_ip_v4": ["8.8.8.8"]},
    {"sha256": "c3", "subject_common_name": "c.other.org", "san_dns": ["c.other.org"], "issuer_country": "US"},
]


def test_field_values_flatten_lists_and_nested_objects():
    hit = FIELD_HITS[0]
    assert certsql.field_values(hit, "key_usage") == ["digital_signature", "key_encipherment"]
    assert certsql.field_text(hit, "certificate_policy") == "2.23.140.1.2.1"
    assert certsql.field_text(hit, "basic_constraints") == "critical=true, is_ca=false"
    assert certsql.field_text(hit, "signed_certificate_timestamp") == "4c63dc98… 2026-11-24 00:36"
    assert certsql.field_values(FIELD_HITS[1], "key_usage") == []
    assert set(certsql.SELECT_FIELDS) == set(certsql.FIELD_TYPES) and len(certsql.SELECT_FIELDS) == 58
    assert "sha256" in certsql.SELECT_FIELDS and set(certsql.BASE_SELECT) <= set(certsql.SELECT_FIELDS)


def test_picked_fields_reach_every_table():
    certs = certsql.certificate_frame(FIELD_HITS, ["issuer_country", "key_usage"])
    assert list(certs.columns[-2:]) == ["issuer_country", "key_usage"]
    assert certs.set_index("SHA-256").loc["a1", "key_usage"] == "digital_signature, key_encipherment"
    domains, ips, hosts = certsql.target_frames(FIELD_HITS)
    domains = certsql.target_field_frame(FIELD_HITS, domains, ["issuer_country"]).set_index("Target")
    assert domains.loc["example.com", "issuer_country"] in ("US, GB", "GB, US")
    assert domains.loc["other.org", "issuer_country"] == "US"
    ips = certsql.target_field_frame(FIELD_HITS, ips, ["issuer_country"]).set_index("Target")
    assert ips.loc["8.8.8.8", "issuer_country"] == "GB"
    hosts = certsql.target_field_frame(FIELD_HITS, hosts, ["issuer_country"], column="Hostname", key="hostname")
    assert hosts.set_index("Hostname").loc["www.example.com", "issuer_country"] == "US"
    many = [{"sha256": str(i), "san_dns": ["x.example.com"], "issuer_country": c} for i, c in enumerate("ABCDE")]
    frame = certsql.target_field_frame(many, certsql.target_frames(many)[0], ["issuer_country"])
    assert frame["issuer_country"].iloc[0].endswith("+2 more")


def test_picked_fields_are_sent_as_select_in_the_commands():
    assert "select" not in certsql.payload("q", 10)
    body = certsql.payload("q", 10, fields=["issuer_country"])
    assert body["select"] == ["issuer_country"]
    query = certsql.normalize("is_self_signed equals true")
    for curl_format in certsql.CURL_FORMATS:
        cmds = certsql.commands(query, 100, None, curl_format, fields=["issuer_country"])
        assert all("issuer_country" in command for command in cmds.values())
        assert "--select issuer_country" in cmds["Python SDK CLI"] and "select=['issuer_country']" in cmds["Python SDK"]


def test_every_catalog_field_can_be_picked_and_select_has_no_repeats():
    assert certsql.select_list(["ja4x", "sha256", "ja4x"]) == ["ja4x", "sha256"]
    certs = certsql.certificate_frame(FIELD_HITS, ["sha256", "ja4x", "issuer_country"])
    assert "sha256" not in certs and "ja4x" not in certs and "issuer_country" in certs   # SHA-256 / JA4X shown already
    body = certsql.payload("q", 500, certsql.sort_term("validity_not_before", "desc"), ["sha256", "ja4x"])
    assert body == {"query_string": "q", "select": ["sha256", "ja4x"],
                    "sort": [{"field": "validity_not_before", "order": "desc"}], "limit": 500}
    domains = certsql.target_field_frame(FIELD_HITS, certsql.target_frames(FIELD_HITS)[0], ["sha256", "ja4x"])
    assert "sha256" not in domains and "ja4x" in domains        # Example Certificate is the sha256 already
    hosts = certsql.target_field_frame(FIELD_HITS, certsql.target_frames(FIELD_HITS)[2], ["sha256"], column="Hostname",
                                       key="hostname")
    assert hosts.set_index("Hostname").loc["www.example.com", "sha256"] == "a1"   # no certificate column there
    assert all(code in certsql.CODE_HINTS for code in ("contains_value_too_short", "contains_value_too_long",
                                                       "query_too_long"))


def test_gateway_timeouts_get_a_retry_hint_not_a_fetch_size_one():
    from core.certsql import error_hint
    hint = error_hint("Server error (HTTP 504)")
    assert "not answering" in hint and "at most 500" in hint


def test_fetch_count_is_a_number_or_every_match():
    from streamlit.testing.v1 import AppTest

    def page():
        import streamlit as st

        from views.query_layout import fetch_count
        st.session_state["got"] = fetch_count(st.container(), "certificates", "n", 500, 5000, 50000, 500,
                                              "Certificate Search request")
    at = AppTest.from_function(page).run()
    assert not at.exception and at.session_state["got"] == 500
    assert at.button_group(key="n_mode").options == ["Up to", "All matches"]
    at.number_input(key="n").set_value(200).run()
    assert at.session_state["got"] == 200
    at.button_group(key="n_mode").set_value("All matches").run()
    assert at.session_state["got"] == 50000 and not [n for n in at.number_input if n.key == "n"]


def test_queries_that_can_never_match_are_caught():
    def check(body):
        return certsql.problems(f"# CertsQL-1.0\n{body}")

    # contains on a DNS name matches within one label (API documentation of 2026-12-14)
    assert "never across a dot" in check('san_dns contains "paypal.co"')[0]
    assert "never across a dot" in check('san_dns matches_element (\nvalue contains "login.ex"\nAND\nvalue ends_with ".com"\n)')[0]
    assert check('san_dns contains "login"') == []
    assert check('subject_common_name contains "acme.com"') == []       # text fields may hold dots
    # `*` is literal; a leading wildcard label is the one form that means something
    assert "not a wildcard" in check('san_dns contains "*login*"')[0]
    assert "not a wildcard" in check('subject_common_name ends_with "*.example.com"')[0]
    assert check('san_dns begins_with "*."') == []
    assert check('san_dns equals "*.example.com"') == []


def test_new_error_codes_and_service_limits_have_hints():
    for code in ("too_many_clauses", "too_many_predicates", "list_too_long", "empty_clause", "upstream_error"):
        assert certsql.error_hint(f"Bad request (HTTP 400): x ({code})"), code
    quota = certsql.describe_error(503, {"error": {"code": 503, "message": "Requests per minute limit exceeded"}})
    assert quota.startswith("Service-level limit reached (HTTP 503)")
    assert "per-minute rate limit" in certsql.error_hint(quota)
    outage = certsql.describe_error(503, {"error": {"code": "upstream_error", "message": "unavailable"}})
    assert "temporarily unavailable" in certsql.error_hint(outage)
