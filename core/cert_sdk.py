"""
Certificates API calls through the DomainTools Python SDK 1.x (`domaintools_python_sdk`, its `api.certs` client:
certificates_search / certificates_events), with the direct HTTPS request (the same request as the curl commands) as
the fallback: used when the SDK is not installed, when the Legacy SDK (`domaintools_api` 2.x, which has no
Certificates client) is, or when $DT_API_TRANSPORT is "http" (it also sends IrisQL searches directly).

`call()` returns (HTTP status, JSON body) like a plain request would, so the callers keep one way of reading answers,
errors ({"error": {"code", "message"}}) and the 503 service-level limit. The SDK client is built with rate_limit=False
and max_retries=0: no /v1/account call before the first request and no 60-second wait on a 503, so every request is
one the caller decided on (and counts). It sends the key in the X-Api-Key header (the SDK pins the Certificates client
to header authentication) and `app_name` / `app_version` as query parameters; its User-Agent is httpx's own.
"""
import functools
import json
import os

TRANSPORT_ENV = "DT_API_TRANSPORT"   # "http": the direct HTTPS request even with the SDK installed
SDK = "Python SDK"
HTTP = "HTTPS (curl fallback)"
SDK_PACKAGE = "domaintools_python_sdk"


class NotSent(ValueError):
    """The SDK refused the request before sending it (e.g. a query without the `# CertsQL-1.0` first line)."""


@functools.lru_cache(maxsize=1)
def _sdk():
    """(CertsAPI, DTAuth, ServiceException) of the installed SDK 1.x, or None."""
    try:
        from domaintools.auth.dt_auth import DTAuth
        from domaintools.clients.certs import CertsAPI
        from domaintools.exceptions import ServiceException
    except Exception:   # not installed, or the Legacy SDK (no clients package)
        return None
    return CertsAPI, DTAuth, ServiceException


@functools.lru_cache(maxsize=1)
def sdk_version():
    """The installed domaintools_python_sdk version, or ""."""
    try:
        from importlib.metadata import version
        return version(SDK_PACKAGE)
    except Exception:
        return ""


def sdk_available():
    return _sdk() is not None


def transport():
    """SDK or HTTP: how the next Certificates API request is sent."""
    forced = os.environ.get(TRANSPORT_ENV, "").strip().lower()
    if forced in ("http", "https", "curl", "requests"):
        return HTTP
    return SDK if sdk_available() else HTTP


def transport_note():
    """One line for the settings and help texts: how Certificates API calls go, and why."""
    if transport() == SDK:
        return f"Certificates API calls go through the DomainTools Python SDK {sdk_version()} (`api.certs`)."
    if sdk_available():
        return (f"Certificates API calls go over HTTPS directly (the curl request): ${TRANSPORT_ENV} asks for it; "
                f"the Python SDK {sdk_version()} is installed.")
    return (f"Certificates API calls go over HTTPS directly (the curl request): the DomainTools Python SDK 1.x "
            f"(`pip install \"{SDK_PACKAGE}>=1,<2\"`) is not installed.")


@functools.lru_cache(maxsize=4)
def _client(key, app_name, timeout):
    certs_api, dt_auth, _ = _sdk()
    return certs_api(dt_auth(None, key), app_name=app_name, rate_limit=False, max_retries=0, timeout=timeout)


def _error_body(reason):
    """The SDK keeps the error answer's JSON (a dict) or its text; as the API's error body."""
    if isinstance(reason, dict):
        return reason
    text = str(reason or "").strip()
    if text == "Unknown Exception":   # the SDK's placeholder for a status it has no class for (502, 504): no body
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"error": text[:300]}
    except ValueError:
        return {"error": text[:300]} if text else None


def call(path, payload, key, app_name, timeout=30):
    """
    One Certificates API request through the SDK: `path` is search or events/hostname, events/ip, events/sha256,
    events/ctl; `payload` the JSON body the direct request would send. Returns (status, body); body is None when a
    200 answer was not JSON. Raises NotSent when the SDK refused to send it, and httpx errors for the network.
    """
    _, _, service_exception = _sdk()
    client = _client(key, app_name, timeout)
    body = dict(payload)
    try:
        if path == "search":
            result = client.certificates_search(**body)
        elif path.startswith("events/") and path[7:] in ("hostname", "ip", "sha256"):
            kind = path[7:]
            result = client.certificates_events(**{kind: body.pop(kind)}, **body)
        elif path == "events/ctl":
            result = client.certificates_events(sha256=body.pop("sha256"), ctl=True, **body)
        else:
            raise NotSent(f"not a Certificates API path: {path}")
    except NotSent:
        raise
    except ValueError as exc:   # the SDK checks the CertsQL header line and the sort order before sending
        raise NotSent(str(exc)) from exc
    try:
        return 200, result.data()
    except service_exception as exc:   # 400, 403, 404, 500, 503 ...: the status and the API's error answer
        return int(exc.code) if isinstance(exc.code, int) else 0, _error_body(exc.reason)
    except ValueError:                 # a 200 whose body is not JSON
        return 200, None
