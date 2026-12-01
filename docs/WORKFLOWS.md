# Workflows

A first-time overview of what happens after you click **Analyze**: which data sources are queried, in what order,
under which conditions, and what each one is used for. The investigations the tool supports, and where to look for
each, are in [Use Cases](USE_CASES.md).

For setup see [Installation](INSTALLATION.md), for every option see [Usage](USAGE.md), and for reading
alerts, scores and detections see the [User Guide](USER_GUIDE.md).

## Contents

- [The whole run at a glance](#the-whole-run-at-a-glance)
- [Step 0: reading the target box](#step-0-reading-the-target-box)
- [Certificate inputs: the two review steps](#certificate-inputs-the-two-review-steps)
- [IrisQL: finding the targets first](#irisql-finding-the-targets-first)
- [CertsQL: finding the targets by certificate](#certsql-finding-the-targets-by-certificate)
- [DNSDB: finding the targets in passive DNS](#dnsdb-finding-the-targets-in-passive-dns)
- [Collection order](#collection-order)
- [Passive DNS logic](#passive-dns-logic)
- [CNAME chasing](#cname-chasing)
- [DNS resolution logic](#dns-resolution-logic)
- [Certificate logic](#certificate-logic)
- [VPNDB logic](#vpndb-logic)
- [BGPDB logic](#bgpdb-logic)
- [After collection](#after-collection)
- [What each source feeds](#what-each-source-feeds)

## The whole run at a glance

```mermaid
flowchart TD
    A["Target box: domains, IPs, certificates, organization names"] --> B{"Any certificate inputs?"}
    B -- "No" --> E
    B -- "Yes" --> C["Step 1: review the recognized certificate searches (no API calls)"]
    C --> D["Step 2: searches run, pick the derived domains / IPs and optional hostname focus"]
    D --> E["Collection: two waves of stages run in parallel"]
    E --> F["Data sources: one row per lookup"]
    E --> G["Build the views: results toolbar (window, domains, network, hostnames, record types)"]
    G --> H["Score gate: below Min Risk Score only the standalone rules"]
    H --> I["Detection rules per domain / IP, then cross-domain clusters"]
    I --> J["Merge repeated alerts, apply suppressions"]
    J --> K["Unified Risk and DIF per domain"]
    K --> L["Summary (the Hunt map when the run continues a hunt; a single target's profile) and the other pages"]
    K --> M["Save the run to history, and optionally an offline copy"]
```

Collection talks to the APIs. Everything after it (filters, window, focus, thresholds, page choice) works on the
collected data and reruns instantly, without new lookups. An **offline dataset** skips collection altogether.

## Step 0: reading the target box

Each line or token of the target box is classified before anything is looked up:

| You type | Treated as | What happens |
| --- | --- | --- |
| `example.com`, `www.shop.example.com` | Domain | Reduced to its registered (apex) domain, e.g. `example.com`. Subdomains are still covered: the lookups include every subdomain. |
| `8.8.8.8`, `2001:db8::1` | IP address | Looked up as an IP: passive DNS by IP (the names on it), Iris (the domains whose current IPs include it), certificates naming the IP, certificate events on the IP, BGP routing (even on a CDN, since you entered it) and VPNDB (IPv4). |
| `104.21.59.0/24`, `2a00:1450::/32` | CIDR range | Looked up as a range: passive DNS (`rdata/ip/104.21.59.0,24`: every name that resolved into it), Iris (domains whose current IPs are in it, first to last address), certificates with a SAN IP in it, BGP (the announcement covering it and every prefix announced inside it) and VPNDB (providers inside it, and every address of an IPv4 range with known exits). Certificate events take single addresses only. `/32` and `/128` are plain IPs. |
| A 64 / 40 / 32-character hex value, `cn:`, `san:`, `org:`, `issuer:`, `serial:`, ... | Certificate input | Goes through the [two review steps](#certificate-inputs-the-two-review-steps) first. |
| `DomainTools LLC`, `DomainTools` (words without a dot) | Organization name | A certificate input: certificates whose subject organization contains the text. |

The full list of certificate prefixes is in [Certificate inputs](USAGE.md#certificate-inputs). To skip the lookup cache (*Cache lifetime*, default 1 day), use *Clear cache* on Settings → Storage & cache, or *Re-run with fresh lookups* on the Data sources page.

## Certificate inputs: the two review steps

Only used when the target box contains certificate inputs. Plain domains and IPs on the same list skip this and
join the run directly.

```mermaid
flowchart TD
    A["Certificate inputs"] --> B["Step 1: review table, edit or change 'search as' (no API calls)"]
    B --> C["Certificate Search per input, up to 200 certificates each"]
    C --> D{"64-character hash with no match?"}
    D -- "Yes" --> E["Retry as a public key hash"]
    D -- "No" --> F
    E --> F{"SHA-256 fingerprint?"}
    F -- "Yes" --> G["Certificate Events by SHA-256: where the certificate was seen"]
    F -- "No" --> H
    G --> H["Derived targets: every domain / IP the certificates name, most certificates first"]
    H --> I["Step 2: tick targets (first 10 pre-selected, at most 100) and optional hostname focus"]
    I --> J["Analyze selected: the found certificates are reused by the run"]
```

## IrisQL: finding the targets first

Used instead of the target box when the targets are not known yet (**IrisQL** in the menu, or *Find targets with
IrisQL* on the Start page).

```mermaid
flowchart TD
    A["IrisQL page: query (example or your own)"] --> B["Checked before sending: conditions, AND on its own line"]
    B --> C["Iris Investigate with the query as the body, 500 domains per page, until 'Domains to fetch'"]
    C --> D["Domain table (risk, dates, registrar, hosting) and IP table (result domains, Iris domains)"]
    D --> E["Tick domains and IPs (the 10 riskiest pre-selected, at most 100); choose domains, IPs or both"]
    E --> F["Pick a use case: its collection options and window"]
    F --> G["Analyze: domains, IPs or both; a normal run on them, noted via IrisQL on the Runs page"]
```

A query can also be watched (*Watch this query*): *Watched queries → Check now* runs it again later and ticks only
the domains that are new since the last check.

## CertsQL: finding the targets by certificate

Used when what you know is a certificate property rather than a domain (**CertsQL** in the menu, or *Find targets
with CertsQL* on the Start page): a JA4X, a public key, an issuer, a SAN pattern, a serial number.

```mermaid
flowchart TD
    A["CertsQL page: query (example or your own; the box starts with the version line only)"] --> B["Checked before sending: fields, operators, values, limits"]
    B --> C["Certificate Search, 500 certificates per page, until 'Certificates to fetch'"]
    C --> D["Fingerprint card for each known or code-generated JA4X among the results"]
    D --> E["Certificates (untick to leave out), the domains, IPs and hostnames they name"]
    E --> F["Tick domains and IPs, pick a use case"]
    F --> G["Analyze: a normal run on them; the ticked certificates naming them are added to it (Source: CertsQL search)"]
```

The certificates carried into the run matter when the search found them by what they are (e.g. `ja4x equals` the
Cobalt Strike fingerprint): a domain's own certificate lookup may not return them, so without this the JA4X that
picked the domain would be missing from its analysis.

## DNSDB: finding the targets in passive DNS

Used when what you have is a naming pattern or an address rather than a list of domains (**DNSDB** in the menu,
*Search DNSDB* on the Start page, *Search in DNSDB* on the Domain and IP profiles): every name under a domain, a
look-alike pattern, the names that resolved into a range.

```mermaid
flowchart TD
    A["DNSDB page: a domain, *.domain, www.example.*, an IP, CIDR or range, a regex or a glob"] --> B["Search type: Auto picks lookup (RRset / RData IP) or Flexible Search (regex / glob), or set it"]
    B --> C["Checked before sending; shown as the DNSDB request, curl, dnsdbq / dnsdbflex and a DNSDB Scout share link"]
    C --> D["Search: one DNSDB query (cached), up to 'Records'"]
    D --> E["Records, the domains (owner names, CNAME / NS / MX / PTR / SRV / SOA targets) and the public IPs (A / AAAA)"]
    E --> F["Tick domains and IPs, pick a use case"]
    F --> G["Analyze: a normal run on them (Source: DNSDB search)"]
```

The Scout share link is the same link Scout's *Share Link* makes: Scout's form fields as compact JSON, base64, in
`?share=`. Opening it fills the search in Scout, which runs it on the analyst's own Scout login.

## Collection order

Stages that do not need each other run at the same time. In the first wave, Domain History, Iris Investigate and
the certificates (search, then events) run in the background while passive DNS (DNSDB Scout) runs in front. In the second wave, the CT telemetry (it needs the certificates) runs while the IP pivots
and the VPNDB check run (they need passive DNS and Iris). Within a stage, lookups run in parallel (up to 8 at a time,
4 for the Certificate API). The Certificate API stages stay one after another, because that API
answers too many parallel calls with HTTP 503. Every lookup adds a row to the **Data sources** page; *Partial* means it
stopped at a limit or failed part-way.

Before the first wave, the app checks the DomainTools account's products (the Account Information answer, at most one
query an hour). A stage whose product the account does not have is skipped with a status row saying so, instead of
failing lookup by lookup. The same answer drives the quota banners on every page: yellow when a product the app uses
has used 95% of its monthly quota or expires within 30 days, red when it is used up or expired.

A service **without an API key is not queried**: its stages are skipped before anything is asked. The checklist
shows them as *skipped* from the start, and *Data sources* says *Skipped: no … key (Settings → API credentials)*.

| No key for | Skipped |
| --- | --- |
| DomainTools API | 1 Domain History, 3 Iris Investigate |
| Certificate API (uses the DomainTools key unless it has its own) | 2 Certificate Search, 7 Certificate Events, 8 CT / co-occurrence |
| DNSDB | 4 Passive DNS (with TXT / CAA / CNAME), 5 IP pivots, and the DNSDB lookups of 6b |
| VPNDB | 6, 6b, 6c |
| BGPDB (no host) | 6d BGP routing |

```mermaid
flowchart TD
    A["Account products checked (at most one query an hour)"] --> W1
    subgraph W1["Wave 1, at the same time"]
        S1["1. Domain History: change events per domain"]
        S4["3. Iris Investigate: current profile and risk score, 100 domains per call"]
        S2["2. Certificate Search, then 7. Certificate Events"]
        S5["4. Passive DNS: DNSDB Scout, with TXT / CAA / CNAME lookups"]
    end
    W1 --> W2
    subgraph W2["Wave 2, at the same time"]
        S9["8. CT log and SHA-256 events for the newest certificates (if on)"]
        S7["5. IP pivots (if on, DNSDB Scout)"]
        S7w["6-6c. VPNDB: verdicts, exits' history, neighbourhood, Tor overview (if on, with a key)"]
        S7b["6d. BGPDB: prefixes and origins, upstreams, networks, more-specific prefixes (if on, with a host)"]
    end
    W2 --> Z["Done"]
```

| # | Stage | Source | Runs for | What is asked | Limits | Condition / notes |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Domain History | DomainTools API (SDK) | Each domain | Every recorded change: IPs, name servers, registrar, MX, SSL, ... | Max changes: 1,000 change events per domain by default, 100 to 20,000, or no limit (100 per query, newest first) | Always. Also provides historical SSL certificates. With a *Domain History period* (the analysis window or a number of days; Monitor changes: 90 days), paging stops at the first older change. A domain that reaches Max changes is listed as having more changes. |
| 2 | Certificate Search | Certificate API | Each domain and IP | CertsQL: certificates naming the domain or any subdomain (`san_dns equals` / `ends_with`), or naming the IP | 2,500 certificates per target | Always. Certificates found through certificate inputs are merged in. [Hostname gap-fill](#certificate-logic) if capped. |
| 3 | Iris Investigate | DomainTools API (SDK) | All domains, 100 per call | Current registration, IPs and ASNs, name servers, MX, SPF, SSL, web trackers, website response, redirects, popularity rank, and the DomainTools risk score with its components (proximity, threat profile, ...) | 100 domains per call | Always. The risk score feeds the score gate; no separate Risk Evidence query is made. |
| 4 | Passive DNS | DNSDB Scout | Each domain and IP | DNS records ever seen for the domain and its subdomains, or names seen on the IP | Your DNSDB limit (default 5,000) per name | Always. TXT / CAA / CNAME lookups and hostname gap-fill as described in [Passive DNS logic](#passive-dns-logic). With *Incremental passive DNS*, only records seen since the last offline copy of the same targets. |
| 5 | IP pivots | DNSDB Scout | Up to 3 hosting IPs per domain, 10 in total (Settings) | Other names that resolved to the domain's IPs, and when | 2,000 records per IP | Only when *Pivot on hosting IPs* is on. IPs come from Iris (current) first, then the latest passive DNS; CDN and private IPs are skipped. |
| 6 | VPN / proxy / Tor | VPNDB | Public IPv4 hosting IPs: IP targets, current Iris IPs, then passive DNS (latest first); up to the use case's *VPNDB hosting IPs per run* (500 by default, 100 per domain at most); CIDR targets | Which VPN, residential proxy or Tor operator is behind each IP, with confidence, sharing and IOC value; per range its providers and every address | One bulk request; full verdict of up to *VPNDB full verdicts per run* exits (50 by default); per range one prefix query, up to 200 addresses and a bulk request for up to 1,024 addresses | Only with a VPNDB key and *Check hosting IPs for VPN, residential proxy and Tor* on (on in every use case). CDN, private and IPv6 addresses are skipped. |
| 6b | VPNDB context | VPNDB, DNSDB | The exits (weekly history, as many as the full verdicts), and with *VPNDB neighbourhood and leads*: the /24s around the other hosting IPs (30), current Iris ASNs (20), dedicated exits (DNSDB reverse IP, 10) | Was the IP an exit while the domain used it; hosted among exits; other domains on dedicated exits | 1 query each | Only with a VPNDB key and the VPNDB check on; the neighbourhood is off in the takeover, phishing and monitoring use cases; the DNSDB lookups need a DNSDB key. Feeds the exit rules, *Hosted Among Anonymizer Exits* and the VPNDB page. |
| 6c | Tor network | VPNDB | Once per run | The Tor overview (`/tor`): relays and each network's, country's and prefix's share of Tor exit traffic | One call, not counted against the quota | With the VPNDB check and in *Check IP addresses*. Feeds the Tor network page (Infrastructure) and each IP card. |
| 6d | BGP routing | BGPDB (internal) | Public hosting IPs (IPv4 and IPv6, no CDN except IP targets): IP targets, current Iris IPs, then passive DNS A / AAAA (latest first); up to *BGPDB hosting IPs per run* (200 by default, 50 per domain) | `ip` per /24 (IPv6 /48): each covering prefix and origin network, RPKI / IRR, RIR; then `route?hops=2` (the upstreams of the 30 busiest prefixes), `asn` (up to 40 origin and upstream networks) and, with *BGPDB more-specific prefixes*, `prefix` (what is announced inside up to 10 of the run's prefixes) | 1 query per /24 or /48; 100 paths per prefix, 200 prefixes per prefix asked | Only with a BGPDB host and *Look up BGP routing of the hosting IPs (BGPDB)* on (on in every use case). Stops after 3 lookups in a row the host does not answer (off the VPN). BGPDB keeps about 30 days. Feeds the BGP page, the BGP routing alerts, the BGP Routing risk vector, the Domain profile's BGP card, the Tor network page (every network BGP saw), the Summary's BGP block, the Hunt map, the toolbar's *Network* filter, *Evidence → Records* and *Lookup queries*. |
| 7 | Certificate Events | Certificate API | Each domain (with subdomains) and IP | Where certificates were observed on hostnames / IPs | 2,500 events per target, last 365 days | Always. Hostname gap-fill if capped. |
| 8 | CT / co-occurrence | Certificate API | The newest Certificate API certificates, taking turns between domains | CT log submissions (500 per certificate) and SHA-256 observations (1,000 per certificate) | Settings cap, default 10 certificates (two calls each) | Only when *CT log & co-occurrence telemetry* is on. |

Failed Certificate API lookups are retried once, one at a time, after a 5-second pause (bursts of parallel calls
can return HTTP 503). All HTTP lookups also retry on rate limits and server errors, and so do the DomainTools SDK
calls (Iris Investigate, Domain History, Account): after 2 s and 4 s on HTTP 429 / 5xx or a connection error. A
BGPDB or RIPEstat lookup that ran into its read timeout (30 s / 90 s) is not retried: it would only wait as long again. The SDK
also spaces its calls to each product's per-minute limit. Successful lookups are cached on disk, so re-running the
same targets, or a new run that repeats a domain, costs no API query for them: for the *Cache lifetime* (default
1 day), or a source's own lifetime (VPNDB and BGPDB 6 hours by default; Settings → Storage &
cache).

## Passive DNS logic

```mermaid
flowchart TD
    A["Domain target (DNSDB Scout)"] --> B["Lookup *.domain, type ANY: the domain's own records and every subdomain"]
    B --> C{"Hit the result limit?"}
    C -- "No" --> D["Complete: TXT, CAA and CNAME are already included, no extra lookups needed"]
    C -- "Yes" --> E["Also look up the domain itself, type ANY, so its own records are complete"]
    E --> F{"Record-type lookups enabled?"}
    F -- "TXT" --> G["*.domain TXT, keep the latest N per domain"]
    F -- "CAA" --> H["domain CAA, all records"]
    F -- "CNAME" --> CN{"Any CNAME in the capped result?"}
    CN -- "No" --> CN2["*.domain CNAME, all records"]
    CN -- "Yes" --> CN3["Not needed"]
    E --> K{"Hostname focus on this domain?"}
    K -- "Yes" --> L["Gap-fill: look up each focus hostname exactly"]
    IP["IP target"] --> IP2["Rdata lookup: names seen on the IP"]
```

- **Why the record-type lookups exist:** on busy domains the result limit fills with A / NS rows before any TXT, CAA or CNAME
  record appears. TXT records drive SPF, tunneling and SaaS fingerprint detections; CAA drives the CAA audit; CNAME
  records drive the CNAME chains and their detections. A capped result holds only some CNAMEs, so the CNAME
  lookup runs whenever the main lookup was capped; DNSDB returns it aggregated (one record per hostname and
  target), so 5,000 records cover thousands of hostnames instead of daily repeats of a few.
- **Why the limit matters:** a capped domain is marked *Partial* and the Hostname Inventory does not flag
  *Certificate, never resolved* for it, since the records may simply be missing. Raise **DNSDB Result Limit per
  Domain** when you need more.
- **Incremental passive DNS (DNSDB):** with *Incremental passive DNS* on (Monitor changes), and an offline copy of
  the same targets saved with the same DNSDB limit, the main lookup asks DNSDB only for records last
  seen since a day before that copy (`time_last_after`). The copy's older records are added; a record seen again
  replaces its earlier version. Each target is still one DNSDB query, but the result limit holds new records, not
  old ones, and the lookup is faster. Targets missing from the copy, and runs without one, are looked up in full.
  Save an offline copy of each run so the next one builds on it.

## CNAME chasing

Chains are chased on demand, from the **CNAME Chains** page: the selected hostnames, or every one shown. Each chain is
followed through the collected records first (free). Where it leaves the collected data, it is chased in DNSDB, the
same way **CNAME chasing** works in DNSDB Scout, up to 10 DNSDB queries per domain per click:

```mermaid
flowchart TD
    A["Chase CNAMEs: selected hostnames, or all shown"] --> B["Follow each name's latest CNAME through the collected records"]
    B --> C{"Ends at A / AAAA in the data?"}
    C -- "Yes" --> R["Resolves (no API call)"]
    C -- "No, leaves the data" --> D["Rank: dynamic DNS / tunnel, takeover-prone, free hosting, other external, CDN, internal"]
    D --> E["Per domain, in that order, until it has made 10 DNSDB queries (cached lookups are free)"]
    E --> F["Lookup name/CNAME (exact name)"]
    F --> G{"CNAME found?"}
    G -- "Yes, new name" --> H{"10 steps reached?"}
    H -- "No" --> F
    H -- "Yes" --> SL["Step limit"]
    G -- "Yes, a name already passed" --> LP["Loop"]
    G -- "No" --> I["Lookup name/A, then name/AAAA"]
    I --> J{"Addresses found?"}
    J -- "Yes" --> R2["Resolves: latest addresses"]
    J -- "No, a CDN name" --> IN["Incomplete: end unknown"]
    J -- "No" --> DE["Dead end: possible dangling CNAME"]
```

Each step follows the most recently seen CNAME, and each lookup is one record type of one exact name, so a busy
name's other records cannot push the CNAME out of a capped result. Every lookup adds a *DNSDB CNAME Chase (type)* row
to the Data sources page and to *Evidence → Lookup queries*. A chase stopped by the query limit keeps its path and continues from
there on the next click. Chase lookups use the lookup cache; *Re-chase (skip cache)* in the page repeats them fresh.

From the page, a **reverse CNAME** lookup (`rdata/name/{target}/CNAME`, up to 5,000 records, one *DNSDB CNAME RDATA*
row each) lists every name, of any domain, that points to a chain's target or a typed name. Analyzed domains found this way join the cross-domain links;
other domains are shown as related domains.

## DNS resolution logic

The **DNS resolution** page resolves the analyzed domains' DNS tree to IP addresses, like DomainTools' Super Resolver,
and finds the dangling records. It works on the collected passive DNS without any query; **Resolve the DNS tree**
adds DNSDB lookups (at most the chosen 25 to 500 queries per click; cached lookups are free) and, with a BGPDB host,
the routing of the addresses reached:

```mermaid
flowchart TD
    A["Resolve the DNS tree"] --> B["Discover each domain's current tree: *.domain, records of the last 90 days (1 query)"]
    B --> C{"Cut off at 10,000 records?"}
    C -- "Yes" --> C2["One lookup per type: A, AAAA, CNAME, MX, NS, TXT"]
    C -- "No" --> D
    C2 --> D["Each current record: A / AAAA, CNAME chain, MX and NS hosts, SPF includes"]
    D --> E{"A target outside the data?"}
    E -- "Yes" --> F["Look it up: exact name, every record type (1 query); then its domain if it is dead"]
    F --> D
    E -- "No" --> G{"Every target resolves?"}
    G -- "Yes" --> R["Resolves"]
    G -- "No, and it can be claimed" --> DG["Dangling: lapsed domain or takeover-prone service is Critical"]
    G -- "No, but nobody else can claim it" --> ST["Stale record: DCV leftover, missing own name"]
    R --> H["BGPDB ip lookup of each new address (up to 300): prefix, origin, RPKI / IRR, collectors"]
    DG --> H
```

- **Current** means seen within 90 days of the run's newest record. A busy domain's main passive DNS lookup is often
  cut off by old records and misses current names; the time-fenced discovery does not.
- A name counts as resolving nowhere only when it was looked up, or lies under a domain whose lookup was complete.
  Until then the record is *Not resolved yet*; click again while names are left.
- Every lookup adds a *DNSDB Resolve* row to the Data sources page; the BGPDB answers join the BGP page's
  *Responses* and *Evidence → BGPDB Responses*. Lookups and routing are saved with the run and in offline datasets,
  and a new run or a loaded dataset restores those still in the cache without a query. *Re-resolve (skip cache)*
  repeats them fresh.

## Certificate logic

```mermaid
flowchart TD
    A["Certificate Search: san_dns equals domain OR ends_with .domain"] --> B{"Stopped at 2,500?"}
    B -- "Yes, with focus hostnames" --> C["Gap-fill: search the focus hostnames and their covering wildcards"]
    B -- "No" --> D
    C --> D["Merge with certificates found through certificate inputs, remove duplicates"]
    D --> E["Certificate Events: hostname with subdomains, last 365 days"]
    E --> F{"Stopped at 2,500?"}
    F -- "Yes, with focus hostnames" --> G["Gap-fill: events for each focus hostname"]
    F -- "No" --> H
    G --> H{"CT / co-occurrence on?"}
    H -- "Yes" --> J["Newest certificates first, taking turns between domains, up to the cap"]
    J --> K["Per certificate: CT log submissions and SHA-256 observations"]
    H -- "No" --> L["Done"]
    K --> L
```

Domain History and Iris Investigate add their own certificate data (historical and currently served certificates),
so the SSL views combine all three sources.

## VPNDB logic

```mermaid
flowchart TD
    A["Targets"] --> B{"Only the VPNDB IP check?"}
    B -- "Yes" --> C["IP targets: bulk verdict, full verdict per IPv4"]
    B -- "Yes" --> D["CIDR ranges: providers, every address"]
    B -- "No" --> E["Iris, passive DNS, certificates, ..."]
    E --> D
    E --> F["Hosting IPs, up to the budget"]
    F --> G["Bulk verdict per IP"]
    G --> H["Exits: full verdict and weekly history"]
    H --> I{"VPNDB neighbourhood and leads?"}
    I -- "Yes" --> J["/24s, hosting ASNs, DNSDB on dedicated exits"]
    I -- "No" --> K["VPNDB rules"]
    J --> K
```

With *Only the VPNDB IP check* (*Check IP addresses*) domain targets are skipped and no other source runs. Otherwise
the hosting IPs are the IP targets, each domain's current Iris IPs and its passive DNS addresses, most recently seen
first (public IPv4, no CDN addresses). The rules then weigh whether each IP was an exit while the domain used it,
dedicated exits, hosting that moved onto or rotates across exits, new domains on an exit, exits several analyzed
domains share, and hosting next to exits.

Every VPNDB lookup is a row on the Data sources page with the request it made (*Evidence → Lookup queries → VPNDB*
rebuilds it as a curl command), and its answer is kept as received (*Evidence → Records → VPNDB Responses*, *Export &
report → VPNDB responses*). A
miss (`observed: false`) counts as *No data*, not an error; a quota or key problem is an error with VPNDB's own note.

## BGPDB logic

BGPDB is an internal DomainTools service with the BGP routing table history of about the last 30 days. It needs a
BGPDB host (Settings → API credentials, or the `bgpdbq` tool's `~/.bgpdbq.conf`) and the DomainTools network or VPN.
The stage makes the same four lookups as the `bgpdbq` tool's commands, each answer read as NDJSON:

```mermaid
flowchart TD
    A["Hosting IPs: IP targets, current Iris IPs, then passive DNS A / AAAA (latest first); public IPv4 and IPv6, no CDN"] --> B["Up to BGPDB hosting IPs per run (200), 50 per domain"]
    B --> C["ip/block: one lookup per /24 (IPv6 /48) for all its addresses: covering prefixes, origins, collectors, RPKI, IRR, RIR"]
    C --> D{"Host answering?"}
    D -- "No, 3 lookups in a row" --> X["Stop: the rest skipped, one row BGPDB stopped on Data sources"]
    D -- "Yes" --> E["route/prefix?hops=2: upstream and origin of the 30 busiest prefixes, every upstream kept"]
    E --> F["asn/number: up to 40 origin and upstream networks: RIR registration, visibility, neighbours"]
    F --> G{"BGPDB more-specific prefixes on?"}
    G -- "Yes" --> H["prefix/announced prefix: every more-specific inside up to 10 prefixes, and by whom"]
    G -- "No" --> R
    H --> R["Routing rules: origin conflict, unauthorized origin, new prefix, young network, thin route"]
    R --> V["With VPNDB: exits on unstable routing; with the Tor overview: unauthorized origin that is a Tor exit network"]
    V --> M["With an earlier saved run: Hosting Moved to a New Network"]
```

- **Who is authorized.** RPKI decides when it has an answer; IRR only when RPKI has none. *Not in RPKI / IRR* is common
  and not a finding by itself. Clouds and DDoS-protection networks that announce their customers' space
  (bring-your-own-IP) lower the severity instead of raising a hijack.
- **One lookup per /24.** All of the run's addresses in one /24 (IPv6 /48) share one `ip` lookup; each keeps the
  prefixes that hold it.
- **Every upstream.** `route` asks for the last two hops only (`?hops=2`), so most prefixes stay under the result
  limit and each row is one upstream in front of the origin; most prefixes have several, listed most-seen first.
  Prepending (`AS17318(x4)`) is dropped.
- **Inside the prefix.** `prefix` asks for the announced prefix itself (the /22 the `ip` answer named), so it lists
  what is announced *inside* it: a more-specific from another, unauthorized network is a more-specific hijack.
- **The usual origin** of an IP is the network with the most updates. A private AS seen by one or two route collectors
  is that collector's peer leaking its internal number: shown in orange, never a finding.
- **30 days.** A prefix first seen on the first days of BGPDB's window is *at least that old*, never new.
- **DNS resolution** adds the routing of the addresses its records reach beyond the hosting IPs (CNAME, MX and NS
  targets, SPF hosts), up to 300 per click, on the DNS resolution page; they show on BGP → *Resolved addresses*.
- **Slow answers.** Answers take a second or two. A lookup that gets no answer within 30 seconds fails (one *Error*
  row) and is not sent again, so the steps after it are not held up; 3 in a row count as the host not answering.
- **RIPEstat alongside.** RIPEstat is a separate service, so it runs at the same time as BGPDB rather than after it:
  all of it when *BGP routing source* is *Both*, the registration and abuse contact lookups otherwise. Only *Auto*'s
  RIPEstat routing waits, since it runs only when BGPDB gave no routing.
- **Cache.** BGPDB answers are kept 6 hours by default (Settings → Storage & cache), so re-running the same IPs costs
  no query within that time. Answers already in the cache are used even when the host does not answer.

Every lookup is a row on the Data sources page, and every answer is kept as received (BGP → *Responses*, *Evidence →
Records → BGPDB Responses*); *Evidence → Lookup queries → BGPDB* rebuilds each as a `bgpdbq` and a curl command. The
values the rules use (14 days, 7 days, 10 collectors, ...) are in the [Reference](REFERENCE.md#other-built-in-values),
and how each finding is decided is in the [User Guide](USER_GUIDE.md#bgp-routing-rules).

## After collection

| Step | What happens | Changes without new lookups? |
| --- | --- | --- |
| Open the run | The collection runs in the background (run bar with *Details* and *Stop* on every page); when it is done the run opens on the page it was started from, elsewhere the bar shows *Run ready* with *Open* | — |
| Analysis window | Records outside the chosen period are left out of detections and charts | Yes |
| Results toolbar | Window, domains, network (BGPDB origin network, VPNDB verdict), hostnames, Domain History and passive DNS record types, alert severities and confidences, common detection thresholds | Yes |
| Hostname focus | Passive DNS, certificates and certificate events of a domain narrowed to chosen hostnames | Yes |
| Score gate | Domains with a DomainTools risk score below **Min Risk Score** get only the rules that stand on their own (lookalikes, subdomain takeover, CAA breaches, known C2 JA4X, Phishing Kit Staging, Mail-Capable Lookalike, Lure Subdomain); domains without a score are fully checked | Yes |
| Detection | Every rule runs per domain / IP (including the lifecycle and compound rules), then cross-domain checks (clusters, shared trackers, shared CNAME targets, domain hopping, bulk-registration cohorts, campaign waves, links to a domain you marked Malicious). A domain among the 10,000 most popular in Iris, or on the DomainTools zerolist, has its Medium and Medium-High confidence alerts lowered one step, with the reason in the alert. Your allowlist and your verdicts on a rule can move the confidence too | Yes |
| Merge and suppress | Repeats become one alert per domain and rule; suppressed findings are hidden | Yes |
| Scoring | Unified Risk score and DIF fingerprint per domain | Yes |
| Profiles and comparisons | IP profile (each IP or CIDR range: hosting, BGP routing, VPNDB, domains and certificates on it, alerts; on-demand Iris and certificate-event lookups for hosting IPs), Certificate profile (each certificate field by field, flags, shape and issuer baseline, related certificates), Certificates → Families & anomalies, Field breakdown, Domain similarity (pairs, clusters, shared indicators) | Yes |
| Analysis report | The run as one HTML page: High level overview, Detailed or Complete report, the sections you pick | Yes |
| Save | Live runs go to run history (`dt_runs/`); **Save offline copy** (Start page Targets box, before Analyze; or after it on the status line) also stores the raw data (`dt_offline/`). Saved runs and datasets are what the **Runs** page lists (*Recent runs*) and searches (*Indicator Sightings*) | - |

## What each source feeds

| Source | Used for | Example detections and views |
| --- | --- | --- |
| Domain History | Timeline of changes, historical certificates | Parked-to-Weaponized, Parking Exit, Phishing/Spam Prep, domain story timeline |
| Certificate Search | Certificates naming the domain, its subdomains or IP | Mega-SAN, Certificate Churn, CAA breach, weak keys, validity, CT Log Evasion (missing SCTs), Pre-Certificate Staging, Cert-to-DNS gap (with passive DNS), Hostname Inventory, Subdomain Triage |
| Iris Investigate risk score | DomainTools risk score and components (from the Iris records) | Score gate, Unified Risk, KPI banner |
| Iris Investigate | Current registration, hosting, mail (MX, SPF), trackers, website, popularity rank | Newly Registered Domain, hosting watchlist, Shared Web Tracker, Cross-Domain Redirect, streaming panels, High-Risk Mail Provider and Highly Permissive SPF (+all) from the current MX / SPF, lower confidence on popular domains, *Hunt map → All pivots* (Iris pivot counts), cluster link strength, Domain profile |
| Passive DNS | Every DNS record and when it was seen | Fast-flux, DNS tunneling / TXT payloads, SPF, sinkholes, nested subdomains, origin IP exposure, CNAME chains and their detections |
| TXT / CAA / CNAME lookups | Complete TXT, CAA and CNAME records on busy domains | SPF and TXT detections, CAA audit, CNAME Chains page |
| CNAME chases | Where CNAMEs that leave the collected data end | Dangling CNAME (subdomain takeover), long chains and loops, final addresses in the CNAME Chains page |
| DNS resolution (DNSDB) | Each domain's current tree and the names its records point to | DNS resolution page (Dangling DNS, resolution tree, graph), Dangling NS / MX / SPF, CNAME to Lapsed Domain, Internal IP Address in Public DNS, *Needs attention*, the report's DNS resolution section |
| DNS resolution routing (BGPDB) | Prefix, origin, RPKI / IRR and visibility of the resolved addresses | DNS resolution *Origins* and routing warnings, BGP → *Resolved addresses* and *Responses*, Evidence → BGPDB Responses |
| IP pivots | Other names that used the domain's hosting IPs | Domain hopping, DNS & Hosting page |
| Certificate Events | Hostnames and IPs where certificates were observed | Potential Origin IP Exposure, hostname flow in the Certificates page, subdomains in the DNS & Hosting page, Hostname Inventory |
| VPNDB verdicts | VPN, residential proxy and Tor attribution of the hosting IPs and IP targets | Domain on Tor Relay / Exit Node, on Residential Proxy Exit, on VPN / Proxy Exit, on Dedicated Anonymizer Exit, Hosting Moved onto / Rotating Across Anonymizer Exits, Newly Registered Domain on Anonymizer Exit, Anonymizer Exit Shared by Analyzed Domains; VPNDB page, Summary, Domain profile, confirmed indicators (shared exits left out) |
| VPNDB history | The weeks each exit was one | Exit alerts only when the IP was an exit while the domain used it; exposure timeline |
| VPNDB ranges and networks | Known exits around the hosting IPs and on the Iris hosting ASNs; CIDR targets | Hosted Among Anonymizer Exits; Neighbourhood and CIDR ranges tabs |
| DNSDB on dedicated exits | Other names on an exit few customers share | Leads tab (*Analyze*) |
| VPNDB Tor overview | Where Tor exit traffic leaves: networks, countries, prefixes | Hosted Among Tor Exits; Tor network page, Tor share on each IP card |
| BGPDB | Who announces the hosting IPs, since when, whether RPKI / IRR allow it; upstreams, networks, more-specific prefixes | BGP routing alerts, *Unauthorized Origin Is a Tor Exit Network* (with the Tor overview), the BGP origin used by *Hosted Among Tor Exits*; BGP page, Domain profile, IP profile, Tor network page, BGP Routing risk vector, toolbar *Network* filter |
| CT / co-occurrence | CT log submissions, other hosts sharing a certificate | CT log panel in the Certificates page, certificate co-occurrence in *Evidence → Records* (context, not detections) |
