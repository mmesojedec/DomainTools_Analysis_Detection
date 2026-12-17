"""
The same Certificates API call outside the app, three ways, all built from the exact request body the app sends:

- **Python SDK CLI**: the `domaintools` command of the DomainTools Python SDK 1.x (`domaintools_python_sdk`):
  `domaintools certificates_search` / `domaintools certificates_events`.
- **Python SDK**: a Python script with the SDK's Certificates client, `api.certs.certificates_search()` /
  `api.certs.certificates_events()`.
- **curl**: the HTTPS request itself (the fallback: no SDK needed), JSON body from a heredoc, answer through jq.

The key is read from $DT_CERT_API_KEY, else $DT_API_KEY (the Certificates API takes the DomainTools API key in the
X-Api-Key header); the CLI also takes $DT_API_USERNAME and, without both set, reads ~/.dtapi. No credential value is
ever shown. IrisQL uses the same three names (core.irisql.commands).
"""
import json
import shlex

BASE_URL = "https://api.domaintools.com/v1/certificates"
SDK_PACKAGE = "domaintools_python_sdk"
SDK_INSTALL = f'python -m pip install --upgrade "{SDK_PACKAGE}>=1,<2"'
SDK_CLI = "Python SDK CLI"
SDK_PYTHON = "Python SDK"
CURL = "curl"
ORDER = (SDK_CLI, SDK_PYTHON, CURL)   # how the command tabs are ordered: the SDK first, curl as the fallback
KEY_ENV = "${DT_CERT_API_KEY:-$DT_API_KEY}"
EVENT_KINDS = ("hostname", "ip", "sha256", "ctl")


def _python_value(value):
    """`value` as Python source (True / False / None, strings and lists as Python literals)."""
    return repr(value)


def python_text(query):
    """A CertsQL / IrisQL query as a Python string: triple-quoted as written when that is safe, else a literal."""
    if '"""' in query or "\\" in query or query.endswith('"'):
        return repr(query)
    return f'"""{query}"""'


def _cli_credentials():
    return f'-u "$DT_API_USERNAME" -k "{KEY_ENV}"'


def _curl(endpoint, body):
    """The POST with its JSON body in a heredoc (no shell escaping of the query), the answer pretty-printed by jq."""
    return (f"curl -X POST '{BASE_URL}/{endpoint}' \\\n"
            f"  -H \"X-Api-Key: {KEY_ENV}\" -H 'Content-Type: application/json' \\\n"
            f"  --data-binary @- <<'EOF' | jq .\n{json.dumps(body, indent=2)}\nEOF")


def _script(call, comment):
    return ("import json, os\n\n"
            "from domaintools import API   # " + SDK_INSTALL + "\n\n"
            "api = API(os.environ.get(\"DT_API_USERNAME\") or None,\n"
            "          os.environ.get(\"DT_CERT_API_KEY\") or os.environ[\"DT_API_KEY\"], rate_limit=False)\n"
            f"results = {call}\n"
            "print(json.dumps(results.data(), indent=2))\n"
            f"# {comment}")


def _sort_option(sort):
    """`--sort` of the CLI: "field:order" items, comma-separated."""
    return ",".join(f"{term['field']}:{term.get('order', 'asc')}" for term in sort or [])


def search(body):
    """
    {name: command} for one Certificate Search request (POST /v1/certificates/search); `body` is the request body:
    query_string, and select / sort / limit / cursor when sent.
    """
    query = body["query_string"]
    cli = [f"domaintools certificates_search -q {shlex.quote(query)}"]
    if body.get("select"):
        cli.append(f"--select {shlex.quote(','.join(body['select']))}")
    if body.get("sort"):
        cli.append(f"--sort {shlex.quote(_sort_option(body['sort']))}")
    for option in ("limit", "cursor"):
        if body.get(option) is not None:
            cli.append(f"--{option} {shlex.quote(str(body[option]))}")
    args = [f"    query_string={python_text(query)}"]
    args += [f"    {name}={_python_value(body[name])}" for name in ("select", "sort", "limit", "cursor")
             if body.get(name) is not None]
    call = "api.certs.certificates_search(\n" + ",\n".join(args) + ",\n)"
    return {
        SDK_CLI: " ".join(cli) + " \\\n  " + _cli_credentials() + " -f json",
        SDK_PYTHON: _script(call, 'results["hits"], results["total"]; for the next page pass results["cursor"] back '
                                  "as cursor= with the same query and sort (None on the last page)"),
        CURL: _curl("search", body),
    }


def events(kind, body):
    """
    {name: command} for one Certificate Events request: `kind` is hostname, ip, sha256 (observations: start_time /
    end_time, limit, cursor, and the optional filters) or ctl (Certificate Transparency log entries: sha256 and limit);
    `body` is the request body as the app sends it.
    """
    if kind not in EVENT_KINDS:
        raise ValueError(f"not a Certificate Events kind: {kind!r}")
    primary = "sha256" if kind == "ctl" else kind
    rest = {name: value for name, value in body.items() if name != primary}
    cli = [f"domaintools certificates_events --{primary} {shlex.quote(str(body[primary]))}"]
    if kind == "ctl":
        cli.append("--ctl")
    for name, value in rest.items():   # options the CLI does not type go into the request body as given
        text = str(value).lower() if isinstance(value, bool) else str(value)
        cli.append(f"--{name.replace('_', '-')} {shlex.quote(text)}")
    args = [f"    {primary}={_python_value(body[primary])}"] + (["    ctl=True"] if kind == "ctl" else [])
    args += [f"    {name}={_python_value(value)}" for name, value in rest.items()]
    call = "api.certs.certificates_events(\n" + ",\n".join(args) + ",\n)"
    container = {"hostname": "events", "ip": "events", "sha256": "active_events", "ctl": "ctl_events"}[kind]
    comment = (f'results["{container}"]' + ("" if kind == "ctl" else
               '; while results["pagination"]["has_more"], pass results["pagination"]["next_cursor"] back as '
               'cursor= with start_time / end_time from results["time_window"]'))
    return {
        SDK_CLI: " ".join(cli) + " \\\n  " + _cli_credentials() + " -f json",
        SDK_PYTHON: _script(call, comment),
        CURL: _curl(f"events/{kind}", body),
    }


def one_block(commands, names=ORDER):
    """The commands named in `names` as one text: the SDK command line, then curl, each under a `#` heading."""
    return "\n".join(f"# {name}\n{commands[name]}" for name in names if name in commands)
