"""
The Certificates API and IrisQL through the DomainTools Python SDK 1.x (core.cert_sdk, integrations), and the
commands the app shows (core.cert_commands): the SDK command line and script are run against a stand-in server and
must send exactly the request the app sends. Skipped without the SDK 1.x (domaintools_python_sdk).
"""
import json
import shlex

import pytest

from core import cert_commands, cert_sdk, certsql, irisql

httpx = pytest.importorskip("httpx")
if not cert_sdk.sdk_available():   # pragma: no cover - the Legacy SDK or no SDK
    pytest.skip("the DomainTools Python SDK 1.x is not installed", allow_module_level=True)
ORIGINAL_INIT = httpx.Client.__init__


class Server:
    """Answers every SDK request (httpx) with `answers[path]` (status, body) and records what was sent."""

    def __init__(self, monkeypatch, answers=None):
        self.sent, self.answers = [], answers or {}
        server = self

        def init(client, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(server.handle)
            ORIGINAL_INIT(client, *args, **kwargs)
        monkeypatch.setattr(httpx.Client, "__init__", init)
        cert_sdk._client.cache_clear()

    def handle(self, request):
        body = request.content.decode()
        self.sent.append({"path": request.url.path, "params": dict(request.url.params),
                          "headers": dict(request.headers), "body": body})
        status, answer = self.answers.get(request.url.path, (200, {"hits": [], "total": {"value": 0}, "cursor": None}))
        if callable(answer):
            answer = answer()
        return httpx.Response(status, json=answer)

    def json_bodies(self):
        return [json.loads(sent["body"]) for sent in self.sent]


@pytest.fixture
def sdk(monkeypatch):
    monkeypatch.delenv("DT_API_TRANSPORT", raising=False)   # tests/conftest.py makes the direct request the default
    return monkeypatch


def test_transport_follows_the_installed_sdk_and_the_switch(sdk):
    assert cert_sdk.transport() == cert_sdk.SDK and "Python SDK" in cert_sdk.transport_note()
    sdk.setenv("DT_API_TRANSPORT", "http")
    assert cert_sdk.transport() == cert_sdk.HTTP and "curl" in cert_sdk.transport_note()


def test_every_certificates_operation_goes_through_api_certs(sdk):
    server = Server(sdk)
    search = {"query_string": certsql.normalize("is_self_signed equals true"), "sort": [{"field": "sha256", "order": "desc"}],
              "limit": 5}
    assert cert_sdk.call("search", search, "KEY", "dt_analytics_detection")[0] == 200
    hostname = {"start_time": "2025-12-17T00:00:00", "hostname": "a.com", "include_subdomains": True, "limit": 10}
    ip = {"start_time": "2025-12-17T00:00:00", "ip": "1.2.3.4", "domain": "a.com", "limit": 10}
    sha = {"start_time": "2025-12-17T00:00:00", "sha256": "ab" * 32, "hostname": "www.a.com", "limit": 10}
    for path, body in (("events/hostname", hostname), ("events/ip", ip), ("events/sha256", sha),
                       ("events/ctl", {"sha256": "ab" * 32, "limit": 10})):
        cert_sdk.call(path, body, "KEY", "dt_analytics_detection")
    assert [s["path"] for s in server.sent] == ["/v1/certificates/search", "/v1/certificates/events/hostname",
                                                "/v1/certificates/events/ip", "/v1/certificates/events/sha256",
                                                "/v1/certificates/events/ctl"]
    assert server.json_bodies() == [search, hostname, ip, sha, {"sha256": "ab" * 32, "limit": 10}]
    assert all(s["headers"]["x-api-key"] == "KEY" and s["params"]["app_name"] == "dt_analytics_detection"
               for s in server.sent)


def test_errors_keep_the_status_and_the_api_answer(sdk):
    server = Server(sdk, {
        "/v1/certificates/events/ip": (400, {"error": {"code": "invalid_value", "message": "bad ip"}}),
        "/v1/certificates/events/ctl": (503, {"error": {"code": 503, "message": "requests per minute"}}),
    })
    assert cert_sdk.call("events/ip", {"ip": "x"}, "K", "app") == (
        400, {"error": {"code": "invalid_value", "message": "bad ip"}})
    status, body = cert_sdk.call("events/ctl", {"sha256": "ab", "limit": 1}, "K", "app")
    assert status == 503 and certsql.describe_error(status, body).startswith("Service-level limit reached")
    with pytest.raises(cert_sdk.NotSent):   # the SDK checks the version line before sending anything
        cert_sdk.call("search", {"query_string": "is_self_signed equals true"}, "K", "app")
    assert len(server.sent) == 2


def test_the_app_retries_an_outage_but_never_a_service_level_limit(sdk):
    from integrations import certificates
    calls = iter([(502, None), (200, {"hits": []})])
    sdk.setattr(cert_sdk, "call", lambda *args: next(calls))
    sdk.setattr(certificates.time, "sleep", lambda seconds: None)
    assert certificates._post("search", {"query_string": "q"}, "K") == ({"hits": []}, None)
    limit = {"error": {"code": 503, "message": "requests per month"}}
    seen = []
    sdk.setattr(cert_sdk, "call", lambda *args: seen.append(args) or (503, limit))
    data, error = certificates._post("search", {"query_string": "q"}, "K")
    assert data is None and "requests per month" in error and len(seen) == 1


def test_fetches_page_through_the_sdk(sdk):
    from integrations import certificates
    pages = iter([{"hits": [{"sha256": "a"}], "total": {"value": 2, "relation": "eq"}, "cursor": "C1"},
                  {"hits": [{"sha256": "b"}], "total": {"value": 2, "relation": "eq"}, "cursor": None}])
    server = Server(sdk, {"/v1/certificates/search": (200, lambda: next(pages))})
    sdk.setattr(certificates, "load_cert_api_key", lambda: "KEY")
    result = certificates.fetch_certsql(certsql.normalize("is_self_signed equals true"), 10, page_size=1)
    assert [h["sha256"] for h in result.data] == ["a", "b"] and result.queries == 2
    assert [b.get("cursor") for b in server.json_bodies()] == [None, "C1"]


def test_irisql_goes_through_api_iris_as_text_plain(sdk):
    from domaintools import API

    from integrations import credentials, enrichment
    server = Server(sdk, {"/v1/iris-investigate/": (200, {"response": {"results": [], "total_count": 0}}),
                          "/v1/account": (200, {"response": {"products": []}})})
    sdk.setattr(enrichment, "get_dt_api", lambda: API("user", "KEY", app_name="dt_analytics_detection"))
    query = irisql.normalize('domain contains "x"')
    assert enrichment.irisql_page(query, {"page_size": 5}, "KEY")["total_count"] == 0
    iris = [s for s in server.sent if s["path"] == "/v1/iris-investigate/"][0]
    assert iris["headers"]["content-type"] == "text/plain" and iris["body"] == query
    assert iris["params"]["page_size"] == "5" and iris["headers"]["x-api-key"] == "KEY"
    assert credentials is not None


def _run_cli(command, monkeypatch):
    """Runs a `domaintools ...` command line (without the credential flags) with the SDK's own CLI."""
    from domaintools.cli.main import dt_cli
    from typer.testing import CliRunner
    monkeypatch.setenv("DT_API_USERNAME", "user")
    args = shlex.split(command.split(" \\\n")[0])[1:] + ["-u", "user", "-k", "KEY"]
    return CliRunner().invoke(dt_cli, args)


def _run_script(script, monkeypatch):
    monkeypatch.setenv("DT_API_USERNAME", "user")
    monkeypatch.setenv("DT_CERT_API_KEY", "KEY")
    monkeypatch.setenv("DT_API_KEY", "KEY")
    exec(compile(script, "<script>", "exec"), {"__name__": "__main__"})


SEARCH = {"query_string": certsql.normalize('san_dns contains "login"\nAND\nissuer_organization in ["Let\'s Encrypt"]'),
          "select": ["sha256", "san_dns"], "sort": [{"field": "validity_not_before", "order": "desc"}], "limit": 500}
EVENTS = [
    ("hostname", {"start_time": "2025-12-17T00:00:00", "hostname": "a.com", "include_subdomains": True, "limit": 2500}),
    ("ip", {"start_time": "2025-12-17T00:00:00", "ip": "1.2.3.4", "domain": "a.com", "limit": 2500}),
    ("sha256", {"start_time": "2025-12-17T00:00:00", "sha256": "ab" * 32, "limit": 1000}),
    ("ctl", {"sha256": "ab" * 32, "limit": 500}),
]


@pytest.mark.parametrize("form", [cert_commands.SDK_CLI, cert_commands.SDK_PYTHON])
def test_the_shown_sdk_commands_send_the_apps_exact_request(sdk, form, capsys):
    for kind, body in [("search", SEARCH), *EVENTS]:
        server = Server(sdk)
        built = cert_commands.search(body) if kind == "search" else cert_commands.events(kind, body)
        if form == cert_commands.SDK_CLI:
            result = _run_cli(built[form], sdk)
            assert result.exit_code == 0, result.output
        else:
            _run_script(built[form], sdk)
        sent = [s for s in server.sent if s["path"].startswith("/v1/certificates/")]
        path = "search" if kind == "search" else f"events/{kind}"
        assert [s["path"] for s in sent] == [f"/v1/certificates/{path}"], kind
        assert json.loads(sent[0]["body"]) == body, kind
        assert sent[0]["headers"]["x-api-key"] == "KEY"
    capsys.readouterr()


def test_the_shown_curl_sends_the_same_body():
    for kind, body in [("search", SEARCH), *EVENTS]:
        curl = (cert_commands.search(body) if kind == "search" else cert_commands.events(kind, body))[cert_commands.CURL]
        sent = json.loads(curl.split("<<'EOF' | jq .\n", 1)[1].rsplit("\nEOF", 1)[0])
        assert sent == body and '"X-Api-Key: ${DT_CERT_API_KEY:-$DT_API_KEY}"' in curl
        assert "KEY" not in curl.replace("API_KEY", "").replace("Api-Key", "")


def test_the_irisql_sdk_commands_send_the_query_as_shown(sdk, capsys):
    query = irisql.normalize('DOMAIN CONTAINS "it\'s"\nAND\nRISK_SCORE GREATER_THAN 70')
    built = irisql.commands(query, 100, "risk_score")
    for form in (cert_commands.SDK_CLI, cert_commands.SDK_PYTHON):
        server = Server(sdk, {"/v1/iris-investigate/": (200, {"response": {"results": []}}),
                              "/v1/account": (200, {"response": {"products": []}})})
        if form == cert_commands.SDK_CLI:
            assert _run_cli(built[form], sdk).exit_code == 0
        else:
            _run_script(built[form], sdk)
        iris = [s for s in server.sent if s["path"] == "/v1/iris-investigate/"]
        assert len(iris) == 1 and iris[0]["body"] == query, form
        assert iris[0]["params"]["page_size"] == "100" and iris[0]["params"]["sort_by"] == "risk_score"
    capsys.readouterr()
