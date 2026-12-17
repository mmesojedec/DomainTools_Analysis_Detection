# Installation

How to install the app, configure API credentials and start it. For running an analysis, see the
[Usage guide](USAGE.md); for reading the results (alerts, severity and confidence, DIF fingerprints, risk scores,
ATT&CK mapping), see the [User Guide](USER_GUIDE.md).

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Credentials](#credentials)
- [Run the app](#run-the-app)
- [Development](#development)

## Requirements

- **Python 3.11 or newer.** The credentials file is read with the standard library `tomllib`. Tested with
  Python 3.14, Streamlit 1.66, pandas 3.0, Plotly 7.1 and `domaintools_python_sdk` 1.0.
- **DomainTools Python SDK 1.x** (`domaintools_python_sdk` in `requirements.txt`), for Iris Investigate and IrisQL,
  Domain History and the Certificates API (`api.certs`). It replaces the Legacy SDK, `domaintools_api` 2.x: see
  [Moving from the Legacy SDK](#moving-from-the-legacy-sdk).
- **Streamlit 1.66 or newer** (`requirements.txt`): the Export & report page builds its files only when you click
  Download, and the IrisQL / CertsQL query editor is a Streamlit custom component (`st.components.v2`). The
  editor's CodeMirror 5 library ships with the app in `views/assets/codemirror` (MIT license there): nothing extra
  to install, and no internet access needed for it.
- **DomainTools API access**, for Iris Investigate (which also gives the risk scores) and Domain History; the same
  API key is used for the Certificate API.
- **DNSDB Scout API key**, for passive DNS through DNSDB, CNAME chasing and IP pivots.

## Install

```bash
python3 -m venv ~/.venv/dt_analytics_detection
source ~/.venv/dt_analytics_detection/bin/activate
pip install -r requirements.txt
```

### Moving from the Legacy SDK

The app uses the DomainTools Python SDK 1.x, the package `domaintools_python_sdk`
([Python SDK docs](https://docs.domaintools.com/python-sdk/),
[migration guide](https://docs.domaintools.com/python-sdk/migration/)). It replaces `domaintools_api` 2.x. Both
packages install the `domaintools` Python module and the `domaintools` command, so they can't share an environment:
in an existing environment, remove the Legacy SDK first, then install the requirements again.

```bash
python -m pip uninstall -y domaintools_api
```

```bash
python -m pip install -r requirements.txt
```

If you installed the Python SDK before you removed the Legacy SDK, reinstall it:

```bash
python -m pip install --force-reinstall --no-deps "domaintools_python_sdk>=1,<2"
```

`python -c "import domaintools; print(domaintools.__version__)"` then reports 1.0.0 instead of 2.10.0. What the SDK
does in the app:

- **Certificates API** (Certificate Search and Certificate Events): through the SDK's Certificates client,
  `api.certs.certificates_search()` and `api.certs.certificates_events()`. The Legacy SDK has no Certificates client.
- **IrisQL**: through `api.iris.iris_investigate(irisql=...)`, which sends the query as `text/plain`, as the IrisQL
  documentation asks.
- **Iris Investigate** (domain lists and pivots), **Domain History** and **Account Information**: through the SDK as
  before; the SDK now sends the API key in the `X-Api-Key` header. Name server and mail server pivots use
  `nameserver_host` / `mailserver_host` (the Legacy `nameserver` parameter is gone).
- **Fallback**: without the SDK 1.x (not installed, or only the Legacy SDK), Certificates API and IrisQL requests go
  directly over HTTPS, the same request as the curl commands the app shows; `DT_API_TRANSPORT=http` asks for that
  with the SDK installed. Settings → API credentials says which way they go. Iris Investigate, Domain History and
  Account Information need the SDK.
- Every request names the app: `app_name=dt_analytics_detection` (and the SDK's `app_version`) as query parameters
  through the SDK, `User-Agent: dt_analytics_detection` on the direct requests.

## Credentials

The quickest way is to start the app. On the **first start** a dialog shows the disclaimer (this is not an official
DomainTools application, but an example of a custom-built one). After you accept it, the dialog asks for the API
credentials:
- the DomainTools API username and key;
- the DNSDB key;
- the VPNDB key;
- optionally, the BGPDB host (an internal DomainTools service; see below);
- optionally, a Certificate API key.

They are saved to `credentials.toml` outside the project folder (see
[Entering keys in the app](#entering-keys-in-the-app)). **Save and check the keys** saves them and then checks that
each one works (see [Checking the keys](#checking-the-keys)); **Start** closes the dialog. **Check the keys already
set** checks keys found in the environment or files without saving anything. **Skip for now** starts without them. Keys can be added or
changed any time under *Settings → API credentials → Enter API keys*. The acceptance is kept in `dt_settings.json`;
*Settings → API credentials → Show the welcome screen and disclaimer again* opens the dialog again.

**A service without a key is not queried.** A run skips its lookups: the collection checklist shows them as
*skipped* from the start (never *up next*) and *Data sources* says why (*Skipped: no DNSDB key*). The sidebar
names the services that have no key. Close that notice with its **×**: it stays closed until a service without a
key (or a credential warning) changes, and a grey line keeps the state in view. Skipped lookups by service:
- no DomainTools API key: Iris Investigate and Domain History;
- no Certificate API key: certificates, certificate events and CT logs. The Certificate API uses the DomainTools key
  when it has none of its own;
- no DNSDB key: passive DNS and the IP pivots;
- no VPNDB key: the VPN, proxy and Tor check;
- no BGPDB host: BGP routing comes from RIPEstat alone (RIPE NCC's public service, no key; with a host, from both;
  Settings → Collection options → BGP routing). Only the DNS resolution page's routing lookups need BGPDB.

Credentials can come from three sources. Each credential is taken from the **first** source that has it:

| Credential | 1. Environment | 2. `credentials.toml` | 3. Files |
| --- | --- | --- | --- |
| DomainTools API (Iris Investigate with risk scores, Domain History, Account) | `$DT_API_USERNAME` + `$DT_API_KEY`, or `$DOMAINTOOLS_USERNAME` + `$DOMAINTOOLS_API_KEY` | `[domaintools]` `username`, `api_key` | `~/.dtapi` (line 1 username, line 2 key) |
| DNSDB Scout | `$DNSDB_API_KEY` | `[dnsdb]` `api_key` | `~/.dtdnsdb` |
| Certificate API | `$DT_CERT_API_KEY` | `[cert_api]` `api_key` | `~/.dtcertapi` |
| VPNDB | `$VPNDB_API_KEY` | `[vpndb]` `api_key` | `~/.dtvpndb` |
| BGPDB | `$BGPDB_HOST` (+ `$BGPDB_API_KEY`) | `[bgpdb]` `host` (+ `api_key`) | `~/.bgpdbq.conf` (`api:` line) |

- The **Certificate API** uses the DomainTools API key unless one of its own options is set, so it usually needs
  no separate entry.
- **VPNDB** (VPN, residential proxy and Tor attribution of IPs, prefixes and ASNs, [vpndb.io](https://vpndb.io)):
  without a key the VPN / proxy / Tor check is skipped and the IP check use case cannot run. Create a key on
  vpndb.io under *Account → API keys* (it starts with `vpndb_`). For an on-premise installation, set its address in
  `$VPNDB_URL` or `[vpndb]` `url` (e.g. `http://localhost:3000/api/v1`); the hosted `https://vpndb.io/api/v1` is used
  otherwise.
- **BGPDB** (BGP routing history of the last ~30 days: announced prefixes, origin networks, RPKI / IRR, AS paths) is an
  internal DomainTools service, reachable on the DomainTools network or VPN. It needs its **host** (FQDN), e.g.
  `bgpdb-dt.dev.fsi.io`; a bare name such as `bgpdb-dt` becomes `bgpdb-dt.dev.fsi.io`, and `https://` and `/v1` are
  added, as the `bgpdbq` tool does. If you use `bgpdbq`, its config `~/.bgpdbq.conf` is read as it is (`api:` the host,
  `key:` an API key sent as `X-API-Key`, `user:` / `pass:` HTTP auth, `insecure:` to skip certificate checks), so
  nothing needs entering. A key is only needed if the host asks for one. Without a host the BGP lookups are skipped.
- Use whichever source suits you; different services can come from different sources.
- Credential values are never displayed, logged or saved with runs.

### Environment

| Variable | Used for |
| --- | --- |
| `DT_API_USERNAME` | DomainTools API username (needs `DT_API_KEY` too) |
| `DT_API_KEY` | DomainTools API key (needs `DT_API_USERNAME` too); also the Certificate API key |
| `DOMAINTOOLS_USERNAME` | Alternative name for the DomainTools API username (needs `DOMAINTOOLS_API_KEY` too) |
| `DOMAINTOOLS_API_KEY` | Alternative name for the DomainTools API key (needs `DOMAINTOOLS_USERNAME` too); also the Certificate API key |
| `DNSDB_API_KEY` | DNSDB Scout |
| `DT_CERT_API_KEY` | Certificate API, only if it needs its own key |
| `VPNDB_API_KEY` | VPNDB |
| `VPNDB_URL` | VPNDB address of an on-premise installation (optional) |
| `BGPDB_HOST` | BGPDB host (FQDN or URL), e.g. `bgpdb-dt.dev.fsi.io` |
| `BGPDB_API_KEY` | BGPDB API key, only if the host needs one |
| `DT_CREDENTIALS_FILE` | Another path for `credentials.toml` |
| `DT_API_TRANSPORT` | `http` sends Certificates API and IrisQL requests directly over HTTPS (the curl request) even with the Python SDK installed; unset, they go through the SDK |

- `DOMAINTOOLS_USERNAME` / `DOMAINTOOLS_API_KEY` are the names used in the
  [DomainTools Python SDK docs](https://docs.domaintools.com/python-sdk/). The SDK itself reads no environment
  variables: the app reads either pair and passes the values to the SDK. When both pairs are set,
  `DT_API_USERNAME` / `DT_API_KEY` win.
- The DomainTools username and key always come from the same pair or source; variables from different pairs are
  never combined. If only one variable of a pair is set, that pair is ignored, and the credentials panel names the
  variable and the source used instead.
- Variables are read when the app starts, so restart it after changing them.
- They work well with a password manager, so no key is stored in plain text, for example (1Password):

  ```bash
  op run --env-file=.env -- streamlit run app.py
  ```

### credentials.toml

One file for every service, at `~/.config/dt-analytics/credentials.toml` (or the path in `$DT_CREDENTIALS_FILE`):

```toml
[domaintools]          # DomainTools API: Iris Investigate (with risk scores), Domain History, Account
username = "API_USERNAME"
api_key  = "API_KEY"   # also used by the Certificate API

[dnsdb]
api_key = "DNSDB_API_KEY"

# [cert_api]           # optional: only if the Certificate API needs a different key
# api_key = "API_KEY"

[vpndb]                # VPN / residential proxy / Tor attribution
api_key = "vpndb_..."
# url = "http://localhost:3000/api/v1"   # only for an on-premise installation

[bgpdb]                # BGP routing (internal DomainTools service)
host = "bgpdb-dt.dev.fsi.io"
# api_key = "..."      # only if the host needs one
```

```bash
mkdir -p ~/.config/dt-analytics
touch ~/.config/dt-analytics/credentials.toml
chmod 600 ~/.config/dt-analytics/credentials.toml
```

If the file cannot be parsed, the credentials panel shows the error and the files below are used instead.

### Files

One file per service in your home directory:

| File | Contents |
| --- | --- |
| `~/.dtapi` | Line 1 DomainTools API username, line 2 API key (also the Certificate API key) |
| `~/.dtdnsdb` | DNSDB API key on line 1 |
| `~/.dtcertapi` | Optional: Certificate API key, only if it differs from the DomainTools API key |
| `~/.dtvpndb` | VPNDB API key on line 1 |
| `~/.bgpdbq.conf` | The `bgpdbq` tool's config: `api: <BGPDB host>`, optionally `key:`, `user:`, `pass:`, `insecure:` |

`~/.dtapi` uses the same format as the DomainTools SDK's own credential file. Restrict the files to your user:

```bash
chmod 600 ~/.dtapi ~/.dtdnsdb ~/.dtcertapi ~/.dtvpndb
```

### API Credentials panel

The sidebar shows one line saying how many services have credentials (a warning when one is missing, with a link to
enter the keys). The full **API credentials** panel is under *Settings → API credentials*, always open there: a table
with one row per service and one column per
source (**Env**, **TOML** = `credentials.toml`, **Files**). Hover a cell or name for the full name.

| Mark | Meaning |
| --- | --- |
| 🟢 | The source this service uses for queries |
| 🟡 | The source has an option for this service, but a source checked earlier wins |
| ⚪ | The source has nothing for this service |

Below the table the panel lists:

- services with no credentials;
- key files that other users on the machine can read (with the `chmod 600` fix);
- a `credentials.toml` that cannot be read;
- a half-set username / key pair.

**All options** opens a table of every environment variable, `credentials.toml` entry and file. Each row shows its
status: *In use* and by which service, *Set, not used* and why (for example "DNSDB Scout uses $DNSDB_API_KEY"), or
*Not set*. It also shows what the option is for and the expected format. **Reload** re-reads `credentials.toml` and
the files without restarting the app; changed environment variables still need a restart.

### Entering keys in the app

**Enter API keys**, below the panel, takes the DomainTools API username and key, the DNSDB API key, the VPNDB API key,
the BGPDB host (FQDN) with an optional BGPDB API key and, optionally, a Certificate API key. It opens by itself when a service has no credentials, and the sidebar links
to it. The VPNDB address of an on-premise installation is not part of the form: set `[vpndb]` `url` in the file or
`$VPNDB_URL`. **Save to credentials.toml** writes them
to [`credentials.toml`](#credentialstoml), so the order above does not change: environment variables still win, and
the `~/.dt*` files are used only when the file has no key.

- The file is outside the project folder, so keys cannot be committed by mistake. It is written in one step (a
  temporary file, then a rename) with `0600` permissions, in a folder created with `0700`.
- Keys are never shown again; the fields are password fields and are cleared after saving. Keys are not kept in the
  browser or in `dt_settings.json`.
- Leave a field empty to keep the saved value. The DomainTools username and key are needed together the first time.
- Other tables and keys in the file are kept, but saving rewrites the file without its comments. A file that cannot
  be parsed is never overwritten: fix or remove it first.
- **Remove** next to a service deletes its table from the file.
- If an environment variable already supplies the service, the confirmation says the variable still wins.

### Checking the keys

The welcome dialog checks the keys right after saving them, and *Settings → API credentials → Check API keys* checks
them again at any time. Each service is asked once, with its cheapest request, bypassing the lookup cache:

| Service | Request | Counts against |
| --- | --- | --- |
| DomainTools API (Iris Investigate, Domain History, Account) | Account Information (`GET /v1/account`) | The *Account information* product (one query), not Iris |
| DNSDB | The key's rate limit (`GET /dnsdb/v2/rate_limit`) | Nothing |
| VPNDB | The Tor overview (`GET /tor`) | Nothing (not metered) |
| BGPDB | `asn/AS13335` | Nothing (no quota); needs the DomainTools network or VPN |
| Certificate API | Not asked: it uses the DomainTools key, and each of its requests counts against its quota | - |

Each service gets one line: **works** (green), **works with a notice** (orange: a product missing from the account, a
quota used up or nearly, an expiry close), **not working** (red, with the reason: HTTP 401 / 403, no answer from the
host, ...) or **no key** (grey). The DomainTools line also names the account's products, and the DNSDB line how many
queries are left; both feed the quota banners and the Account page, so no extra query is needed there.

A key that does not work never blocks the app: it is a notification (a toast, and the red line), and the service is
skipped the same as one without a key until the key is corrected under *Enter API keys*. Starting from the welcome
dialog with a failing key names it once more after the dialog closes.

## Run the app

```bash
streamlit run app.py
```

Streamlit prints a local URL (usually `http://localhost:8501`) and opens it in your browser. Continue with the
[Usage guide](USAGE.md).

## Development

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
```

The project layout is described in the [README](../README.md#project-structure).
