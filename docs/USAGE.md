# Usage

How to run an analysis, work with offline datasets, and fix common problems. Install the app and set up credentials
first ([Installation](INSTALLATION.md)); to read the results, see the [User Guide](USER_GUIDE.md). For an overview of what each run collects and in which
order, see [Workflows](WORKFLOWS.md); for the investigations it supports, see [Use Cases](USE_CASES.md).

All guides can also be read in the app: **Settings → Documentation** in the top menu, or the **Documentation** link at
the top of the sidebar (a new browser tab), with a topic tree on the left (every guide and its sections) and a search box that searches all guides at
once. Diagrams are drawn there; drawing them needs internet access (Mermaid is loaded from a CDN), and without it
their text is shown.

## Contents

- [The app at a glance](#the-app-at-a-glance)
- [Running an analysis](#running-an-analysis)
- [VPN, residential proxy and Tor (VPNDB)](#vpn-residential-proxy-and-tor-vpndb)
  - [CIDR ranges](#cidr-ranges)
- [BGP routing (BGPDB or RIPEstat)](#bgp-routing-bgpdb-or-ripestat)
- [Certificate inputs](#certificate-inputs)
- [IrisQL](#irisql)
- [CertsQL](#certsql)
- [DNSDB](#dnsdb)
- [Runs and Indicator Sightings](#runs-and-indicator-sightings)
- [Account](#account)
- [Offline datasets](#offline-datasets)
- [Where local data is stored](#where-local-data-is-stored)
- [Troubleshooting](#troubleshooting)

## The app at a glance

The **menu at the top** groups every page; the **sidebar** holds the **Analyst options** (the selected use case and
options, API credentials, display options). Targets are entered on the **Start** page. Once a run or dataset is loaded,
every results page has a **results toolbar** under its status line: the analysis window, domains, network (BGPDB
origin network, VPNDB verdict), hostnames, record types, alert severities and detection thresholds, applied at once to the loaded data with no new lookups (see
[5. Results toolbar](#5-results-toolbar)).

| Menu | Pages |
| --- | --- |
| **Start** | *Start*: enter targets and click **Analyze**, or pick a use case first (see below) |
| **IrisQL** | *IrisQL*: find domains with an IrisQL query, then analyze the ones you pick; watch a query for new domains |
| **CertsQL** | *CertsQL*: find certificates with a CertsQL query, then analyze the domains and IPs they name |
| **DNSDB** | *DNSDB*: search DNSDB by name, wildcard, IP, CIDR, regex or glob, with the query, dnsdbq and a DNSDB Scout link shown first; then analyze the domains and IPs in the records |
| **Runs** | Three tabs: *Recent runs* (the newest saved runs as a timeline, cards or a table), *Compare & trends* (run details, comparisons, trends, one domain across runs, watched lists, manage runs) and *Indicator Sightings* (every saved run and offline dataset where one indicator was observed); see [Runs and Indicator Sightings](#runs-and-indicator-sightings) |
| **Overview** | *Summary* · *Threat profile* · *Domain profile* · *Certificate profile* · *IP profile* · *Alerts* |
| **Infrastructure** | *DNS & Hosting* · *VPNDB* · *Tor network* · *BGP* · *CNAME Chains* · *DNS resolution* · *Certificates* |
| **Hunt** | *Hunt map* (tabs *This hunt*, *Combined hunts*, *All investigations*, *All pivots*) · *Hostname Inventory* · *Subdomain Triage* · *Domain similarity* |
| **Evidence** | Two tabs: *Records* (the raw records) and *Lookup queries* (every lookup as a query and command) |
| **Data** | *Saved datasets*: load, rename and delete offline datasets (see [Offline datasets](#offline-datasets)) · *Export & report*: analysis report, detections, IOCs, STIX, reports and data files · *Data sources*: the run in numbers (targets, lookups, share answered, records, API queries, cache hits, collection time), lookups per source by outcome, tabs *By source*, *By target*, *Needs attention*, *API queries* (with what each product has left) and *All lookups* (filters), the lookup cache, re-runs (also of the failed lookups only) |
| **Settings** | *Settings*: tabs *Collection options*, *Detection thresholds*, *Brands & allowlist*, *Storage & cache*, *API credentials* · *Account*: the DomainTools account of your API credentials and every product's limits, usage this month and today, and expiry (see [Account](#account)) · *Documentation*: these guides |

Start, IrisQL, CertsQL, DNSDB and Runs are plain links in the menu; the others open a dropdown (*Evidence*, right after *Hunt*, has one page).

Each page has its own address (e.g. `/cname`), so the browser's Back button and bookmarks work. What each page shows
is in [Pages](USER_GUIDE.md#pages).

- **Start** has the **Targets** box with **Analyze** (the only place to enter targets), three links: **Find targets
  with IrisQL**, **Find targets with CertsQL**, **Search DNSDB** and **Runs & Sightings** (see [Runs and Indicator
  Sightings](#runs-and-indicator-sightings)), the **Save offline copy** checkbox and **Clear** (empties the box). The last run is named below them. Then it asks *What do you want to do?*
  Eight use cases: *Triage a suspicious domain*, *Map related
  infrastructure*, *Hunt C2 infrastructure*, *Subdomain takeover check*, *Phishing & lookalikes*, *Monitor
  changes*, *Check IP addresses (VPN, proxy, Tor)*, *Report & export evidence*. Each card shows its title, a short description and the **Analysis window** it sets in the sidebar (it
  filters what the pages show, not what is looked up). Expand **See more details** on a card for:
  - **Lookups per domain, with their limits**: every lookup a run with this use case makes, by source, and how much
    each one fetches, as saved on Settings. When you changed the use case there, a changed lookup shows the use
    case's own limit as *(default: …)*, and a lookup you turned off shows *off*. Lookups marked *only when the main
    lookup hit its limit* run only for busy domains.
  - **After Analyze, work through**: the pages to read, in order. They appear on the Summary as links with a
    checkbox each, so you can tick them off as you go (the bar shows how many are done).

  **Use this** only changes settings (the collection options and the window); enter the targets and click
  **Analyze**. Your own saved profiles are listed below the use cases. See [Use cases and
  profiles](#use-cases-and-profiles).
- **IrisQL** (next to Start in the menu) finds the targets for you: an IrisQL query lists the matching domains from
  Iris Investigate, and the ones you tick (and their IPs) are analyzed with the use case you pick. The query is on
  the left, the same search as a DomainTools Python SDK command, a Python script with the SDK and curl on the right,
  and the results full width below. See [IrisQL](#irisql).
- **CertsQL** (after IrisQL) does the same from certificates: a CertsQL query lists the matching certificates, and
  the domains and IPs they name that you tick are analyzed, together with the matching certificates that name them.
  See [CertsQL](#certsql).
- **DNSDB** (after CertsQL) searches DNSDB passive DNS directly: a domain, `*.domain`, an IP, a CIDR, a regex or a
  glob. The DNSDB request, curl, dnsdbq and a DNSDB Scout share link are shown before anything is sent; the records'
  domains and IPs can then be analyzed. See [DNSDB](#dnsdb).
- **Summary** opens after every Analyze or dataset load. A run that continues a hunt (started from a lead) opens on
  *Hunt map → This hunt* instead, and a run on a **single target** opens on that target's profile: one IP address or
  CIDR range on the [IP profile](#ip-profile), one domain on the Domain profile, one certificate input that found one
  certificate on the Certificate profile (the Summary is one click away). From top to bottom:
  the analysis window message (what the window keeps), the **hunt trail** when this run was started from another
  run's lead (see [Hunting](USER_GUIDE.md#hunting-triage-status-leads-and-the-hunt-map)), then six groups, each under
  its own heading:
  - **Overview**: everything at a high level in one place.
    - A **summary bar**: how many domains were analyzed, their IPs, certificates and hostnames and the first-seen
      span of the records, with pills for the highest risk and the alerts per severity, and **Riskiest**: the riskiest
      domain and what drives its score.
    - The risk tiles: max digital risk (with a bar), high-risk domains, unique DIF fingerprints and the primary
      threat driver.
    - The analysis details as tiles: domains, IPs, ASNs, name servers, certificates, self-signed certificates,
      hostnames and passive DNS records, each with a link to the page that lists them (*Self-Signed tab* opens the
      Certificates page at that tab).
    - With VPNDB verdicts, **VPNDB** tiles: IPs checked, VPN / proxy exits, residential proxy exits and Tor relays /
      exits (coloured when not zero), with the exits listed (shared ones counted) and a link to the VPNDB page.
    - With BGP routing, **BGP routing** tiles: IPs routed, prefixes, origin networks and routing findings, with a
      pill per finding (worst first) and a link to the BGP page; what each finding means is at the top of the BGP
      page (see [BGP routing](#bgp-routing-bgpdb-or-ripestat)).
    - Every **domain** with its verdict, open alerts and **risk drivers** (select one to open its profile; a
      **Unicode** column is added for internationalized domains; with VPNDB verdicts a **VPNDB** column says how many
      of its checked IPs are VPN, proxy or Tor exits and whose, e.g. `1 of 58 IPs: Residential proxy birdproxies`).
    - With IP or CIDR targets, **IP and range targets**: one row per address or range with what each source
      returned, and *Open in IP profile* (see [IP and range targets](#ip-and-range-targets)), and VPNDB's **CIDR
      ranges**.
  - **Alerts**:
    - **Top alerts**: the ten most severe alerts with their triage status. Pick a row to open Alerts filtered to that
      finding.
    - Under it, on a window shorter than *All time*, the **detections outside the window** (*N older detection(s)*,
      with the list in an expander); it fills in last.
    - One row of links: *All N alert(s) with their evidence*, *BGP routing alerts with their evidence* (when there
      is a routing finding) and *VPNDB alerts with their evidence* (when a hosting IP is an exit).
    - **Alerts by category**, coloured by severity.
  - **Infrastructure**: **Linked domains** (the infrastructure clusters in one card, a row each with its strength),
    **Top shared infrastructure** (hosting networks, registrars, name servers and certificate issuers two or more
    domains share) and, when the certificates have one, **JA4X** values worth a look (a known tool or device, a
    code-generated layout, or one shared by your domains off public CAs; see
    [JA4X](USER_GUIDE.md#ja4x-how-certificates-were-generated)).
  - **Hunt**: *Where to go next*, one box with the open alerts to decide, the indicators to confirm first and the
    leads worth following, the first step, and **Open the Hunt map** (the hunting work itself, alert decisions,
    *What to check next*, the [Suggested hunt](USER_GUIDE.md#suggested-hunt) and more leads, is on the Hunt map,
    under the map); and the use-case plan, when the run was started from a use case.
  - **Activity**: **Activity per week** (registrations, name server and IP changes, new certificates and hostnames)
    and the **Lifecycle** card (newest domain, registered recently, domains and certificates expiring within 30
    days).
  - **This run**: **What's new since the last analysis** (new alerts, resolved, new IPs, name servers, MX,
    certificates, trackers and hostnames as tiles, with *Watch this list*), **Data health** (a card with the lookups
    OK, partial and failed as pills, no data, from cache, the oldest cached result) and **Lookups of the last
    Analyze** (see *Collection progress* below).
- **IP profile** shows one IP address or CIDR range on one screen (hosting, BGP routing, VPNDB, the domains and
  certificates seen on it, alerts; a range view for CIDR targets); see [IP profile](#ip-profile). IP and CIDR targets
  are there, not on the Domain profile.
- **Domain profile** shows one domain on one screen: risk, then the **DomainTools risk score** components as numbers
  (Proximity, Malware, Phishing, Spam, and last the Threat profile with the threats it predicts and the evidence it is
  based on; a note when Proximity is high while Malware, Phishing and Spam are low, see [Possible domain
  hijack](#possible-domain-hijack)), DIF, *Why this score*, your verdict on the domain, an
  action row, and one card per source: **Registration** and **Hosting** (Iris Investigate: registrar and dates, current IPs with ASN,
  ISP and country, name servers; under them, a collapsed **Past IPs** list: the addresses the domain or a name under
  it resolved to in passive DNS or Domain History that Iris no longer lists, each with its record type, the names,
  first and last seen, and whether it was *In the window* or *Before the window*; pick one and open its IP profile.
  They are the addresses the IP profile calls *Hosting* or *Past hosting*) and **VPNDB** (which VPN or proxy provider operates behind each IP: every checked IP of the domain with
  where it was seen, category, provider, confidence, sharing, IOC value, Tor role, network and country, exits first)
  and **BGP routing** (BGPDB: the domain's IPs with their prefix, usual origin network and its RPKI / IRR status,
  how many networks announced the prefix, RIR and Iris country, upstream; the origin networks' registration dates and
  the routing findings, with links to the alerts and the BGP page),
  its alerts, latest passive DNS records, CNAME chains, newest certificates (with their JA4X and the JA4X worth a look) and latest Domain History changes, with links to
  the full pages. The action row has:
  - **Where else seen**: *Runs → Indicator Sightings* for the domain (local files, no API query);
  - **Similar domains / IPs in IrisQL**: opens IrisQL with `DOMAIN CONTAINS "<name>"` for a domain, `ip matches
    "<IP>"` (the domains hosted on it) for an IP, or the range's first and last address for a CIDR range; edit it,
    then **Search** (one Iris Investigate query);
  - **Search in DNSDB**: opens the [DNSDB](#dnsdb) page with `*.<domain>` (every name under it), ready to edit and
    **Search** (one DNSDB query);
  - **Its certificates in CertsQL**: opens CertsQL with a query for certificates naming the domain or its
    subdomains, the IP (`san_ip_v4` / `san_ip_v6 equals`), or an address in the CIDR range; **Search** there runs it;
  - **Copy**: the domain name, ready to copy.
- A one-line **status** at the top of every data page names the data (live run or offline dataset), the targets, the
  window and how the lookups went (from cache, errors, partial), with a link to *Data sources*. On a live run it also has **Save offline copy** (see [Offline datasets](#offline-datasets)).
- **Settings → Documentation** opens these guides; each topic picked in the left tree (or with ← / →) opens at its top.
- **Analyst mode** (sidebar → **Analyst options**, on by default): off shows a simpler set of pages for a quick review (no
  Hunt group, no Evidence page) and hides the record type filters.

### A typical session

0. **First start only**: accept the disclaimer and enter your API keys in the dialog (or *Skip for now*). **Save and
   check the keys** asks each service whether its key works; a key that does not is a notice, not a block (see
   [Checking the keys](INSTALLATION.md#checking-the-keys)). A service without a working key is not queried until you
   correct it under *Settings → API credentials*.
1. **Start**: pick the use case that matches your question (optional), e.g. *Subdomain takeover check*.
2. **Targets**: enter the targets (domains, IPs or certificates) in the Targets box on the Start page, check the
   options line in the sidebar (change them under *Settings* if needed) and click **Analyze**: paste and click
   straight away, no need to click outside the box first. Or load a saved dataset on **Data →
   Saved datasets**. Don't have the targets yet? Open **IrisQL** or **CertsQL** from the menu, search, and analyze
   the domains you pick.
3. **Summary** opens (a single target: its profile): read the key numbers, then **Open the Hunt map** (Analyst mode)
   and work through **What to check next**; each button opens the page that shows it.
4. **Domain profile** for the domain that matters (the **IP profile** for an address or range, the **Certificate
   profile** for a certificate), then the detail pages it links to: **Alerts** for the evidence, **CNAME Chains** to
   chase chains, **Certificates**, **DNS & Hosting**, **BGP**.
5. Mark what you reviewed: a status per alert group on **Alerts**, a verdict per domain on its profile. Follow a lead
   with *Analyze* to start the next run of the hunt.
6. **Export & report** (and **Evidence → Lookup queries**) to hand the findings over, including the *Confirmed
   indicators* of what you marked Malicious. For a hunt, **Download hunt report (HTML)** on the Hunt map (or on
   *Data → Saved datasets*, without loading anything) gives the whole hunt in one page for other teams.
   **Runs → Compare & trends** next time, to see what changed.

### Use cases and profiles

- **Global defaults**: the collection options the app starts with. Each use case is the global defaults with a few
  changes that suit it.
- **Editing** (top of *Settings → Collection options*) picks what you change:
  - **The next Analyze (this session)**: the options the next Analyze uses. Changes last for the browser session;
    picking a use case on the Start page sets them.
  - **A use case or profile**: its saved options and window, used whenever it is picked.
- **Change a use case**: pick it under *Editing*, change its options or window, and **Save**. The Start page then
  applies your version until you click **Reset to default**. **Save and use now** also applies it to the next
  Analyze. **Discard changes** drops unsaved edits.
- **Custom profiles**: under *Editing*, the **Create a custom profile** expander takes a name and a description,
  starting from the current collection options or from a use case. Pick the new profile under *Editing*, change its
  options and **Save**. It appears on the Start page under *Your profiles*; **Delete profile** removes it.
- The tab shows, for the options you are editing, what a run looks up per domain and the limit of each lookup.
- Use case changes and profiles are saved in `dt_settings.json`. The sidebar names the selected use case and says
  *(changed)* when the options no longer match it.

What each use case sets, the global defaults and every fixed limit are in the [Reference](REFERENCE.md#use-cases-and-profiles).

Change the analysis window (results toolbar) or the display timezone (sidebar) at any point: every page is recalculated
from the data already collected, with no API calls.

## Running an analysis

Targets are entered in the **Targets** box on the **Start** page; the sidebar holds the **Analyst options**; the
results toolbar holds the view filters once a run is loaded; collection options are on the **Settings** page. There is no data source choice: **IrisQL** and **CertsQL** are pages in the menu, and a saved dataset is loaded with **Load offline
dataset** on *Data → Saved datasets*.

### 1. Lookups

| Control | What it does |
| --- | --- |
| **Targets: domains, IPs, or certificates** | The **Targets** box on the Start page. One target per line. Defanged input (`hxxp`, `[.]`) and URLs are cleaned. Subdomains are analyzed at their apex domain (`vpn.example.com` → `example.com`); lookups still cover the subdomains. International domains can be typed in Unicode or punycode ([International domains](#international-domains)). IPv4 and IPv6 addresses and CIDR ranges (`104.21.59.0/24`) go to every source that takes addresses ([CIDR ranges](#cidr-ranges)); the Summary shows them under *IP and range targets*. Certificate details (fingerprints, serials, and prefixed fields) are also accepted; see [Certificate inputs](#certificate-inputs). |
| **Save offline copy** | In the Start page Targets box, after the links *Find targets with IrisQL*, *Find targets with CertsQL* and *Runs & Sightings*. Also saves everything this run collects to `dt_offline/` for later re-analysis. Forgot to tick it? Click **Save offline copy** on the status line at the top of any page after the run. |
| **Clear** | After *Save offline copy*. Empties the Targets box; the loaded results stay until the next Analyze replaces them. The box stays empty when you come back to the Start page, until a new run (Analyze, IrisQL, CertsQL, a hunt lead) sets new targets. |
| **Analyze** | Collects data and runs the detection engine, then opens the Summary. With certificate inputs, it first shows [two review steps](#certificate-inputs): the searches, then the domains / IPs to analyze. |
| **Use case** / **Options** | Sidebar, *Analyst options → Selection*. The use case or profile picked on the Start page (*changed* when you changed its options afterwards), and one line naming the collection options of the next run, with *Change collection options* (the Settings page). |
| **API credentials** | Sidebar, *Analyst options → Selection*. One line saying how many services have credentials; the full matrix, and a form to enter keys, is under *Settings → API credentials* (see [API Credentials panel](INSTALLATION.md#api-credentials-panel)). |

**Runs in the background.** Analyze, *Run again*, *Analyze now* on a lead and a hunt step collect in the
background, so you keep using the app, and the run you had open, while the new one collects:

- The page scrolls to the top and shows the **run bar**: the targets, the share done, the time elapsed and the lookups
  running now (for example *Run of a.com, b.com +2 · 42% · 1:42 · DNSDB Scout 3/4*), with the full checklist under it
  (*Lookups of this run*).
- The bar stays pinned under the top menu while you scroll or open other pages. **Details** shows the checklist from
  anywhere; **Stop** ends the run once the lookup type in progress finishes. A stopped run loads nothing, but its
  lookups stay in the lookup cache, so running it again reuses them.
- When the run is done, it opens by itself if you are still on the page you started it from (its Summary, or the
  profile of a single target). Anywhere else the bar turns into **Run ready** with **Open**, so you are not pulled
  away from what you are reading; *Dismiss* closes it without opening.
- One run at a time: asking for another while one is going asks first (*Stop this run and start the new one* or
  *Keep this run*). Loading a saved dataset does not wait.
- Reloading or reopening the tab keeps the run: the new tab picks up the run nobody has opened yet.
- The certificate review steps come before the background part, and the short *Analyzing the collected data* step
  runs when the run opens.

**Collection progress.** While Analyze runs, the run bar's checklist shows a progress bar with the share done and the time
elapsed, and one line per lookup of the run (the lookups of the use case card). Finished lookups come first, in the
order they finished, then the running ones; the rest are listed under *Up next* until they start. Each line starts
with how much of it is done (**100%**, a running share such as **40%**, or **skipped**) and counts the lookups
done out of the total, how many are running right now, how many came from the lookup cache (with how old they are and when the first one expires), how many failed (after the
one retry), the records returned and how long it ran
(the certificate events, which run after the certificate search, do not count the wait in between). Domain History,
Iris Investigate and the certificates run at the same time as passive DNS, so several lines run at once. The TXT, CAA and CNAME lookups show how many domains needed them; when the
main passive DNS lookup already returned everything, they are skipped with *Not needed*. CT telemetry is skipped
when the certificate search found no certificates, IP pivots when there is no public, non-CDN hosting IP. Once
done, the Summary keeps the list in **Lookups of the last Analyze** (at the bottom), with a table of every result that
came from the cache: lookup, target, when it was fetched, its age and when it expires; the Data sources page still has
every single lookup's status. Between the end of the collection and the first page, *Analyzing the collected
data* shows the steps that turn the lookups into the pages: the tables, the detection rules, the comparison with
earlier runs and the risk profiles. Domain History is usually the slowest lookup: it pages through up to *Max changes* of
change events (1,000 by default), 100 per request, and the API allows a limited number of Domain History requests per minute (20 on
a standard service level, about one every 3 s), so a domain with 1,000 changes takes about 30 s. Asking for pages
in parallel does not help: requests over the limit fail with HTTP 503. A *Domain History period* stops the paging
at the first older change, a lower *Max changes* stops it sooner, and a cached run costs nothing. The DomainTools SDK spaces its requests to each
product's per-minute limit, and a request that still gets HTTP 429 or a server error is tried again after 2 s and
4 s.

**Collection options** (*Settings → Collection options*), grouped by data source. Picking a use case or profile on the
Start page sets them; changes here are kept for the browser session and apply to the next Analyze. Below the options,
the tab shows what the next Analyze looks up per domain and the limit of each lookup. The defaults below are the
global defaults:

| Section | Option | Default | What it does |
| --- | --- | --- | --- |
| Passive DNS | DNSDB result limit per domain | 5,000 | Maximum passive DNS records per queried name. Each domain is looked up as `*.domain`, which returns the domain's own records and its subdomains. Only when that lookup hits the limit is the domain itself also looked up on its own, so its own records stay complete. Very large limits slow charts and tables and produce large offline datasets. |
| Passive DNS | TXT lookup | On | One extra TXT-only pDNS query per domain (DNSDB `*.name/TXT`, plus `name/TXT` if that hits its limit). The main query's limit is often filled by A/NS/CNAME records before any TXT appears; this keeps TXT fingerprinting and the SPF / tunneling detections working. It only runs for domains whose main lookup hit its limit, since a complete main lookup already holds every TXT record. |
| Passive DNS | Latest TXT records per domain | 10 | How many TXT records the TXT lookup keeps (latest by last-seen time). |
| Passive DNS | CAA lookup | On | Queries each domain's CAA record directly, so the CAA verdict does not depend on the pDNS limit. It only runs for domains whose main lookup hit its limit; otherwise the main lookup already holds the CAA records. |
| Passive DNS | CNAME lookup | On | Queries CNAME records of the domain and its subdomains (DNSDB `*.name/CNAME`, up to 5,000 records, plus `name/CNAME` if that hits its limit) for domains whose main lookup hit its limit. Busy domains fill the limit with A / NS / SOA records and daily repeats, so the main lookup holds only a few of their CNAMEs (nytimes.com: 10 hostnames). DNSDB CNAME lookups, chases and reverse CNAME lookups are aggregated (`aggr=t`): one record per hostname and target with its first and last seen, as in the DNSDB Scout table, instead of one per time slice. The Data sources page lists the domains where it was not needed. |
| Passive DNS | Pivot on hosting IPs (domain hopping) | Off | DNSDB reverse lookups on each domain's current non-CDN IPs, to find other domains that used them. One extra query per IP. |
| Passive DNS | Max IPs to pivot on | 10 | Caps the pivots above. |
| Passive DNS | Incremental passive DNS (only new records) | Off (on in *Monitor changes*) | For target lists you analyze again and again. When an offline copy of the same targets exists (same DNSDB limit), DNSDB returns only the records seen since a day before that copy, and the copy's older records are added; a record seen again replaces its earlier version. Each target is still one DNSDB query, but the result limit holds new records instead of old ones, and the lookup is faster. Without a copy the lookup is complete, as usual; the status row of each incremental lookup names the copy. Save an offline copy of each run so the next one builds on it. DNSDB Scout only. |
| Domain History | Domain History period, Domain History days, Max changes per domain | Latest changes, Max changes 1,000 (custom, 90 days, in *Monitor changes*) | Which changes Domain History fetches for each domain. It is separate from the sidebar's analysis window, which only filters what the pages show. **Latest changes, up to Max changes** (default): the newest changes, up to *Max changes*; short histories come in full. **Analysis window, up to Max changes**: only the changes inside the window picked in the sidebar when you click Analyze (a custom range counts from its first day; *All time*: no period). **Custom number of days, up to Max changes**: the last N days (*Domain History days*, 365 by default), more or less than the window. **All time, no limit**: every change (stops at 50,000 as a safeguard); domains with long histories take many queries and longer to collect and process. **Max changes per domain**: 1,000 by default, 100 to 20,000; above 1,000 the Settings tab warns that collection and processing get slower. Domain History returns the newest changes first, 100 per query. A domain that reaches *Max changes* has more changes: the Summary (Data health), the Domain Profile and *Evidence → Records → Domain History Logs* name those domains (only the ones the view filters select). On the Domain Profile and *Evidence → Records*, **Fetch the rest** fetches their history again (all changes, or up to 5,000 or 10,000 per domain) and puts it in the loaded run in place of the shorter history; detections update. It uses Domain History quota, also with an offline dataset; save an offline copy to keep the result. Each use case and custom profile keeps its own period and *Max changes* (*Settings → Collection options*); the query plan table shows them, e.g. *Analysis window (30 days), up to 1,000 changes*. The sidebar's options line shows *history 30 d / 2,000* or *history no limit* when they differ from the default. |
| VPNDB | Check hosting IPs for VPN, residential proxy and Tor | On in every use case | Sends the run's public IPv4 hosting addresses (IP targets, current Iris IPs, passive DNS addresses most recently seen first; no CDN or private addresses) to VPNDB in one bulk request, then fetches the full verdict (sharing, Tor role, evidence) of the ones VPNDB attributes to a VPN, proxy or Tor, within the budget of the three options below. Each use case sets its own budget: *Map related infrastructure*, *Hunt C2* and *Report & export* 500 IPs / 50 verdicts with the neighbourhood; *Triage* 100 / 20 with it; *Subdomain takeover* 100 / 10, *Phishing* and *Monitor changes* 200 / 20 without it (see [Reference](REFERENCE.md)). Each IP is one VPNDB query (a demo account has 30,000 a day). Needs a VPNDB key ([Credentials](INSTALLATION.md#credentials)); without one the check is skipped. See [VPN, residential proxy and Tor](#vpn-residential-proxy-and-tor-vpndb). |
| VPNDB | VPNDB hosting IPs per run | 500 (the use case sets it) | Public IPv4 hosting addresses sent in the bulk request; each IP is one VPNDB query. |
| VPNDB | VPNDB full verdicts per run | 50 (the use case sets it) | Exits given the full verdict (sharing, IOC value, Tor role, evidence) and the weekly history (exit while the domain used it?); two queries each. With *Only the VPNDB IP check*: the IPv4 targets given the full verdict. |
| VPNDB | VPNDB neighbourhood and leads | On (the use case sets it) | The /24 around each non-exit hosting IP (up to 30) and the Iris hosting networks (up to 20) in VPNDB, and DNSDB reverse lookups on dedicated exits (up to 10). |
| VPNDB | Only the VPNDB IP check | Off | A different kind of run, for IP addresses and CIDR ranges only: they are looked up in VPNDB and **nothing else** is queried (no Iris, passive DNS, Domain History or certificates). Domain targets are skipped, and Data sources says so. Only the *Check IP addresses* use case turns it on; in a custom profile, turn it on only if the profile is meant for IP lists. |
| BGP routing | Look up BGP routing of the hosting IPs | On in every use case | Looks up each public hosting address (IP targets, current Iris IPs, passive DNS most recently seen first; IPv4 and IPv6, no CDN or private addresses) in BGPDB: the announced prefixes and origin networks with RPKI / IRR and RIR; then the AS paths of up to 30 prefixes and up to 40 origin and upstream networks. From BGPDB with a host ([Credentials](INSTALLATION.md#credentials)) and from RIPEstat (public, up to 50 IPs); without BGPDB, from RIPEstat alone (*Settings → Collection options → BGP routing*). Off in *Only the VPNDB IP check*. See [BGP routing](#bgp-routing-bgpdb-or-ripestat). |
| BGP routing | BGP hosting IPs per run | 200 | Public hosting addresses looked up: in BGPDB one query per /24 (IPv6 /48) they fall in; in RIPEstat at most 50 of them, three calls each. |
| BGP routing | BGP more-specific prefixes | On | Every prefix announced inside up to 10 of the run's prefixes (the busiest), and by whom; one query each. |
| BGP routing | BGP routing source | Both | Where the routing comes from, for every run (saved; not per use case): **Both** (BGPDB and RIPEstat, with a switch on the BGP page; RIPEstat alone when BGPDB is not available), **RIPEstat only when BGPDB is not available**, **BGPDB only** or **RIPEstat only**. The line under it says what the next run will use. See [BGP routing](#bgp-routing-bgpdb-or-ripestat). |
| BGP routing | Registration and abuse contact of each hosting IP (RIPEstat) | On | Each hosting IP's registry network object and abuse contact from RIPEstat (up to 50 IPs, two calls each), whichever source the routing comes from. Saved for every run. |
| Certificate API | CT log & co-occurrence telemetry | On | Two extra API calls per Certificate API certificate. Turn off for faster runs on large targets. |
| Certificate API | Max certificates for CT lookups | 10 | Caps the per-certificate lookups above. The newest certificates are looked up first, taking turns between domains so one busy domain does not use the whole budget. Each certificate costs two calls, so large values make runs on busy domains take minutes. |
| Certificate API | Certificate inputs: pre-selected targets | 10 | How many domains / IPs found through certificate inputs are pre-selected (most certificates first). At most 100 can be analyzed per run. |
| Iris Investigate | — | — | No options: current hosting, registration, the DomainTools risk score, website and trackers are fetched for every domain. |
| All sources | Cache lifetime | 1 day | How long a successful lookup is reused: Off, 30 minutes, 6 hours, 1 day, 7 days or 30 days. The same domain, name, record type and limit looked up again, in this or a later run and also after an app restart, costs no API query: passive DNS (DNSDB) and its TXT / CAA / CNAME lookups, CNAME chases and reverse lookups, IP pivots, certificate searches and events, Domain History, Iris Investigate (per batch of domains, with the risk scores) and VPNDB. Results are kept in `dt_cache/` (local, git-ignored); *Settings → Storage & cache* shows how many and their size. The Data sources page notes *From cache (age old)* with its **Cached At** time, and *Evidence → Lookup queries* lists them with their query and command, counts them as reused from the cache (no API request) and shows **Cached at**. Failed lookups are never cached. Saved in `dt_settings.json`. |
| All sources | Per source | VPNDB and BGPDB 6 hours, the others (Domain History included) *Same as cache lifetime* | *Settings → Storage & cache*: each source group (passive DNS, Iris Investigate, Domain History, certificates, VPNDB, BGPDB) can keep its results for its own lifetime: longer for data that changes rarely, shorter for data that changes often. The collection progress names each source's lifetime (*this source keeps results 1 d*). Domain History changes rarely: setting it to 7 days there saves Domain History quota. With the cache lifetime *Off*, every source is off. The run's checklist and *Cached details* count each result's expiry with its source's lifetime. Saved in `dt_settings.json`. |
| All sources | Clear cache | – | *Settings → Storage & cache*: deletes every cached lookup now, without running anything, so the next Analyze queries every source again. It also applies with an offline dataset (CNAME chases and reverse lookups use the cache). To refresh one run only, use **Re-run with fresh lookups** on the Data sources page (below). |
| All sources | Cached details (*Data sources* page) | – | How much of the run came from the lookup cache: cache lifetime, lookups from the cache vs queried live, age of the oldest cached result, when the first result expires, and the cache size on disk, plus one row per source (lookups, from cache, queried live, oldest / newest *Cached at*, first expiry, time left). **Re-run with fresh lookups** analyzes the same targets again with that run's collection settings, querying every source and refreshing their cache entries (other targets' cache is kept); **Re-run (use cache)** does the same but reuses what is still cached, like **Analyze**. **Retry N failed lookup(s)** re-runs the same way: the lookups that worked come from the cache, so only the failed ones query the APIs (it needs the cache on). Offline datasets re-run with their recorded settings. Certificate inputs are not searched again; their derived domains and IPs are re-run. |

### 2. Analysis Window

**Show activity from** limits alerts, IOCs, risk scores, DIF fingerprints, charts and exports to records active in
the window. Before a run it is in the sidebar (*Analyst options → Config options*), where a use case sets it; on a
results page it is the first control of the [results toolbar](#5-results-toolbar). It is one setting: changing it in
either place changes both. Presets: 7 / 14 / 30 (default) / 60 / 90 / 180 / 365 days, *All time*, or a custom range. See
[Analysis window](USER_GUIDE.md#analysis-window) in the User Guide for exactly what "active" means.

### 3. Analyst options

The sidebar starts with **Analyst options**, shown expanded, in two sections:

- **Selection**: the active use case and the collection options line, the *Change collection options* link
  (Settings) and the API credentials line (see [1. Lookups](#1-lookups)).
- **Config options**, in this order: **Analyst mode**, **Show international domains in Unicode**, **Show activity
  from** (the analysis window, with a date range for *Custom*; see [2. Analysis Window](#2-analysis-window); on a
  results page it moves to the results toolbar) and **Display timezone**.

The display options change how the pages look, not what is looked up:

| Option | What it does |
| --- | --- |
| **Analyst mode** | On by default. Off shows a simpler set of pages for a quick review (no Hunt group, no Evidence page) and hides the toolbar's *Record types*. |
| **Show international domains in Unicode** | Shows punycode names (`xn--bcher-kva.de`) as Unicode (`bücher.de`) in every table, text and chart, on every page; also for a loaded offline dataset. Display only: see [International domains](#international-domains). |
| **Display timezone** | Changes how timestamps are **displayed**: timelines and tempo charts shift to this timezone. All detection runs on UTC. |

### 4. Detection thresholds

*Settings → Detection thresholds* holds every detection threshold, grouped by the data it applies to (DomainTools
Risk; Passive DNS & Domain History; Iris Investigate & Domain Name; Certificate API) (dormancy periods, fast-flux counts, entropy,
certificate limits, ...). Changes re-run the engine on the data already collected, with no new API calls. The
full list with defaults is in [Detection thresholds](USER_GUIDE.md#detection-thresholds).

#### Possible domain hijack

The DomainTools risk score has two kinds of components. **Proximity** says how close the domain is to known bad
domains (shared IPs, name servers, registrant). **Malware**, **Phishing** and **Spam** (the threat profile) say how bad
the domain looks from its own traits. A high Proximity with a low threat profile means a harmless-looking domain next
to bad infrastructure. Two rules read that pattern (Proximity 90 or more, Malware, Phishing and Spam all 30 or less):

- **Possible Domain Hijack** (High): the domain is at least a year old and, in the last 90 days, moved to an IP
  network (a /24, CDN addresses not counted), name server provider, registrar or registrant it did not have before.
  Domain History changes compare their Before and After; passive DNS records compare with the domain's earlier records
  in the analysis window, so a longer window sees more moves. Only the domain and `www` count, not other subdomains.
- **Benign-Looking Domain in Malicious Neighborhood** (Medium): the same scores without the age or the move; the
  alert says which is missing. Shared hosting, or a new domain an actor gave a harmless name, are the usual reasons.

Both drop to Low confidence when every current IP is shared by 1,000 or more domains (shared hosting), and both run
below the Min Risk Score. The four **Hijack:** thresholds (*DomainTools Risk* group) set the scores, the age and the
change window. An unknown Malware, Phishing or Spam score never counts as low. The Domain profile shows every component's score under
*DomainTools risk score*, the threat profile's threats and evidence, and notes the pattern when it applies.

**Brand watchlist** (*Settings → Brands & allowlist*): the brands you protect, one per line or comma-separated. A domain
entry (`acme.com`) also marks that domain as the brand's own. The *Lookalike / Brand* detections (typosquats,
homoglyphs, combosquats, the brand on another TLD) need it; without it only punycode domains are flagged. Saving re-runs
the detections, with no new lookups. Saved in `dt_settings.json`. Details and examples: [Brand
watchlist](REFERENCE.md#brand-watchlist).

**Hunt lookalikes in IrisQL** (under the brand watchlist, once it lists a brand) writes an IrisQL query,
`DOMAIN EXACTLY_IN [...]`, of the candidate names of your brands: typos, look-alike characters, the brand on other
TLDs, and the brand plus a phishing word. The button shows how many candidates there are. It opens the query on the
IrisQL page; nothing runs until you click **Search** there (one Iris Investigate query).

**Infrastructure allowlist** (same tab): your own or otherwise known-good infrastructure: IP addresses and ranges,
`AS` numbers, `ns:` name servers, `org:` certificate organizations, `tracker:` web tracker IDs and `registrar:`
registrars, one per line. Allowlisted values never link domains into clusters, and alerts whose evidence names one
drop to Low confidence, saying why. Saving re-runs the detections, with no new lookups. See
[Allowlist](USER_GUIDE.md#allowlist).

### 5. Results toolbar

Once a run or dataset is loaded, every results page (Overview, Infrastructure, Hunt, Evidence and Data pages) shows a
row of controls under its status line. Each change re-runs the detection rules on the data already collected and
updates every page at once: **no API query is made**. The choices stay set while you move between pages, and apply to
the loaded run only; *Settings* keeps the defaults of the next run.

| Control | What it does |
| --- | --- |
| **Show activity from** | The [analysis window](#2-analysis-window), with a date range for *Custom* |
| **Domains** | Only these domains (and IP or CIDR targets) on every page. Empty: all of them |
| **Network** (with BGPDB or VPNDB data) | Only the domains whose hosting IPs are announced by the picked **origin network** (BGPDB) and / or have the picked **VPNDB verdict** (VPN, Tor, Residential proxy, Not anonymous, Not observed, ...). Any picked value in a group matches; with both groups picked a domain must match each. Useful in a large run to isolate one hosting cluster, or the domains behind anonymizers, on every page. When no selected domain matches, the filter says so and is not applied |
| **Hostnames** | A [hostname focus](#hostname-focus). Empty: every hostname |
| **Record types** (Analyst mode) | Passive DNS and Domain History record types kept for the detection rules, risk scores, charts and Evidence records. Empty: every type |
| **Alerts** | The severities and confidences shown on Summary, Alerts, Domain profile, the Hunt map and exports. Unified Risk still counts every alert |
| **Detection** | The most used [detection thresholds](#4-detection-thresholds): *Min Risk Score*, *High-Risk Score Cutoff*, *Newly Registered Domain Age*, *Rapid IP Rotation Event Count*, *DGA Entropy Score*; **Reset to defaults**, and **Every threshold** opens *Settings → Detection thresholds* |
| **BGP focus** (VPNDB page) | Shown when the BGP page's *Open VPNDB filtered to these* set it: the networks and exit IPs every VPNDB tab is narrowed to, with **Clear BGP focus** |

Once something is narrowed, a **Filters applied** line under the toolbar shows each filter in force as a chip (e.g.
*× Window: Last 90 days*, *× Domains: 1 of 5: example.com*, *× Network: AS13335*, *× Filtered from BGP: 2
network(s)*). **Click a chip to remove that filter only.** **Reset filters** removes them all: every domain, network,
hostname, record type, severity and confidence, the default thresholds, the BGP focus and the Alerts page's own
filters (the analysis window stays; its chip sets it back to the default). On the **Alerts** page the line also lists
that page's filters (*Alert status*, *Threat type*, *Alert search*, *First detected only*, *Heatmap cells* selected
on the heatmap), including a threat type set by a link from Summary, BGP or VPNDB; on the **Certificates** page it
lists a *Certificate focus* set from an indicator's details. So a filter never stays in force unseen, and Reset
filters clears these too.

Each popover has a clear button when it narrows anything (*Show every domain*, *Every hostname*, *Every record type*,
*Every network*, *Every alert*). Opening a popover, or a list inside it, changes nothing until you pick a value, and a
removed filter stays removed when you move between pages.

Each control's label says what it holds, e.g. *Domains · 2 of 5*, *Alerts · filtered* or *Detection · 1 changed*.

A change takes about a second on a large run: the pages update from the analysis kept in memory, and the count of
detections outside the window (it runs the rules on the full history) fills in last: under the window banner
of Alerts, and under *Top alerts* on the Summary.

**Window wider than the fetched history.** Domain History is the one source fetched for a period (*Domain History
period* on Settings). When the window starts before the history this live run fetched, a note under the toolbar says
so, e.g. *This run fetched Domain History for the last 30 days only*, with **Run again with this window**: a new live
run of the same targets that fetches Domain History for the window (it uses API queries). The other sources already
cover the window.

#### Hostname focus

**Hostnames** in the results toolbar narrows the views to chosen hostnames, e.g. `api.domaintools.com` and `iris.domaintools.com`.
It starts with the hostnames ticked in the certificate preview and can be changed at any time. **No new lookups are
made**: the data was already collected for the whole domain.

| Data | With a hostname focus (focused domains only) |
| --- | --- |
| Passive DNS | Records of the hostname and names under it (`_acme-challenge.api.domaintools.com`); a wildcard focus `*.domaintools.com` keeps every subdomain |
| Certificates | Certificates naming the hostname or a name under it, or carrying the wildcard that covers it (`*.domaintools.com` for `api.domaintools.com`) |
| Certificate Events | Observations of the hostname and names under it |
| Domain History, Domain Risk, Iris Investigate | Unchanged: these describe the registered domain |

Hostnames can also be added from **Subdomain Triage** (*Focus on hostnames* button).

Other domains are not affected. Alerts, the risk profile and the DIF are recalculated from the focused data, and a
banner above the results lists the focus. A saved run records the focus that was active when it was saved.

**Gap-fill:** passive DNS, certificate search and certificate events cover every subdomain, but stop at their result
limits (DNSDB limit, 2,500 certificates, 2,500 events). When a domain with focus hostnames hits a limit, each focus
hostname is looked up on its own as well, so records the capped lookup missed are added. The Data sources page lists these
as *Hostname Gap-Fill* rows. Passive DNS gap-fill needs DNSDB Scout.

#### Hostname Inventory

The **Hostname Inventory** page lists every hostname under the selected domains that the run's certificates, passive
DNS or certificate events mention, over the full collected history. Service names such as `_dmarc` are left out. Per
hostname: certificates naming it (first, latest with its hash, expiry), passive DNS first and last seen, record types, current A /
AAAA / CNAME values, certificate event count, whether it is in the focus, and flags:

| Flag | Meaning |
| --- | --- |
| Certificate, never resolved | Named in a certificate but never seen in passive DNS: possibly prepared for later use. Not flagged for a domain whose passive DNS hit its result limit. |
| Resolves, no certificate | Seen resolving (A / AAAA / CNAME) but no collected certificate names or covers it |
| New | First seen (certificate or passive DNS) within the last 30 days |
| Sensitive name | A label below the registered domain contains a word often used for phishing or remote access (login, secure, vpn, sso, account, ...) |
| Wildcard | A wildcard certificate name |

Filter by flag, search by name, or show only focus hostnames. The inventory is not affected by the focus or the
analysis window.

**Certificates by hostname**, under the inventory, links each hostname to its certificates: one row per hostname and
certificate, with the certificate hash (SHA-256 from the Certificate API, SHA-1 from Domain History), hash type,
common name, issuer, validity and source. *Named* means the certificate lists the hostname; *Wildcard* means it covers
the hostname through `*.parent`. Select rows in the inventory to show only those hostnames' certificates; with nothing
selected it lists the certificates of every hostname shown. The hashes can be copied in one block for a lookup in
another tool, and the links are exported as *Certificate hashes by hostname* (see [Export & report](#export--report)).

#### Domain similarity

**Hunt → Domain similarity** scores how alike every pair of the run's domains is built (hosting, DNS, certificates,
registration, naming, DIF parts, risk shape), weighting each shared value by how rare it is; no API query. How the
score works is in the [User Guide](USER_GUIDE.md#domain-similarity).

1. Set **Match at least (%)** (default 60) and **Rare shared values, at least** (default 1). **Group weights** changes
   how much each group counts (*Defaults*, *Save as default*).
2. **Pairs**: the pairs that pass, with *Similarity*, *Rare shared*, the groups that *Matched* (60 %+) and *Differs*
   (below 30 %), the *Shared values* (rarest first) and each group's %.
3. **Matrix**: a domain × domain heatmap, clusters first (60 domains at most).
4. **Clusters**: groups that are alike on average above the threshold. Each shows a graph of its domains and the
   indicators they share (IPs, ranges, prefixes, upstreams and route status from BGPDB, VPNDB exits and providers, name
   servers, MX, certificates, registrar, dates, naming, DIF), each with the % of the cluster holding it; *Pair
   similarity* switches to the domain-to-domain graph with the pair %. *Shared indicators* lists every shared value with
   its source, share, rarity and a tick per domain (filter by category); *Shared between each pair* lists all the values
   each pair shares.
5. **Earlier runs**: pick a domain for the domains of your saved runs that look like it (40 % by default), with the run.
6. **Learn weights**: with 10+ pairs of two Malicious domains and 10+ pairs of a Malicious and a Benign domain (your
   verdicts), learned weights next to the current ones; **Use the learned weights** applies them for the session.

The **Domain profile** has a *Similar domains* card (this run's look-alikes above the threshold, and those in earlier
runs), and the Alerts page's DIF table a **Closest DIF** column. Runs of more than 300 domains compare the 300
riskiest.

#### Subdomain Triage

The **Subdomain Triage** page ranks the subdomains of the Hostname Inventory (the domains themselves and wildcard names
are left out) by signals phishing and malware subdomains tend to show. It is built for shared platforms such as
`pages.dev`, `workers.dev` or free subdomain services like `eu.cc`, where thousands of strangers' subdomains sit under
one domain and the domain's risk score says nothing about them; a banner names the shared platforms found.

| Signal | Weight | Meaning |
| --- | --- | --- |
| Phishing word | 3 | A label contains a word used for credential phishing or remote access (login, verify, wallet, vpn, ...) |
| Brand name | 3 | A label contains a commonly impersonated brand (paypal, microsoft, zoom, dhl, roblox, ...) and the domain itself is not that brand |
| Embedded domain | 3 | Another domain is written into the name: `support.zoom.us.vip1.example.eu.cc`, `paypal-com-verify.pages.dev` |
| Punycode | 3 | A label is internationalized (`xn--`): may imitate another name with look-alike characters |
| Random-looking | 2 | A name part of 8+ characters that mixes letters and digits or has long consonant runs (generated names; also some deploy previews) |
| New | 1 | First seen within the last 30 days |
| Burst | 1 | First seen in the same hour as at least 4 other hostnames of the same domain |
| Never resolved | 1 | Named in a certificate but never seen in passive DNS |
| Long or deep name | 1 | Three or more labels below the domain, or 40+ characters before it |

The score is the sum of the weights. **High**: score 6 or more with at least one of the four name signals (phishing
word, brand, embedded domain, punycode). **Medium**: one of those name signals, or a score of 4 or more. **Low**: any
other signal. Lifecycle signals alone (new, burst, never resolved) never make a name High, since whole platforms issue
certificates for new names every hour.

The table shows High and Medium by default, highest score first, then newest; filter by level, signal, domain or text.
Select rows and click **Focus on N hostname(s)** to add them to the toolbar's *Hostnames* focus, so every page shows only their
passive DNS, certificates and certificate events (no new lookups); or copy the hostnames in one block. The brand and
platform lists are in `core/intel_data.py` (`IMPERSONATED_BRANDS`, `SHARED_PLATFORMS`), the weights in
`core/subdomain_triage.py`, and the burst size in `config.py` (`TRIAGE_BURST_MIN`).

#### CNAME Chains

The **CNAME Chains** page maps where each hostname's CNAME redirects lead, as in DNSDB Scout's CNAME chasing. It lists
every CNAME of the analysis window (and the hostname focus): hostname, target, whether it is the hostname's current
target, the target's **service type** (dynamic DNS / tunnel, takeover-prone, free hosting, CDN), the full **chain**,
the number of hops, the **outcome** and the final addresses.

| Outcome | Meaning |
| --- | --- |
| Resolves | The chain ends at A / AAAA records (in the collected data or in DNSDB) |
| Dead end | A name in the chain has no CNAME, A or AAAA record in DNSDB: possible dangling CNAME (subdomain takeover) |
| Incomplete | The chain ends at a CDN name DNSDB has no address for (DNSDB Scout: *Chasing incomplete*). CDN edges answer per client and passive DNS often misses them; not a dangling sign |
| Loop / Step limit | The chain comes back to a name it passed, or is longer than 10 steps |
| Lookup failed | A DNSDB lookup of the chase failed |
| Not chased | The chain leaves the collected data and has not been chased yet |

Metric tiles count hostnames with a CNAME, current external CNAMEs, dead ends, takeover-prone and dynamic DNS / tunnel
targets. Filter by domain, service type, outcome or text. Every CNAME a hostname ever had is shown;
*Current only* hides the earlier ones (a hostname that moved from `line.cdn-line.xyz` to `line.txcdnline.com` shows
both, the earlier one unticked in **Current**). The table has one row per hostname and target. **Count** is how often
DNSDB saw that CNAME record; **Order rows by** sorts by *Domain, then count* (default: grouped by domain in the order
of the target list, most seen CNAMEs first), *Count* (across every domain) or *Last seen*.

Four columns show how fresh a chase is: **From cache** (every DNSDB lookup of the chase came from the lookup cache),
**Cached at** (for those, when the cached lookups were made), **Chased at** (when its DNSDB lookups were made; for cached ones, when they were first fetched) and **Chase age**
(how long ago). They are empty for chains that resolved in the collected passive DNS. Use them to decide whether to
re-chase.

Chases are not lost between runs: when a run finishes or a dataset (offline or from run history) is loaded, every
chase whose DNSDB lookups are still in the lookup cache is replayed from it, with no query, so those rows come back
chased with **From cache** ticked and their original **Chased at**. The Data sources page gets one *DNSDB CNAME Chase*
row saying how many were restored. Chases older than the *Cache lifetime*, or deleted with *Clear cache*, are not
restored; chase them again.

Chains are filled in only once you chase them (**Chased** ticked). **Chain** then reads from the analyzed domain to
the end: `designsolu.xyz → line.designsolu.xyz → line.cdn-line.xyz → 103.176.90.137`, or the outcome in brackets when
the chain does not reach an address (`(Dead end)`, `(Not chased)`). Rows a DNSDB chase already reached (another
hostname with the same target was chased) are filled in too.

**Service Type** says what kind of service the target runs on, from the lists in `core/intel_data.py`: *Dynamic DNS
/ tunnel*, *Takeover-prone*, *Free hosting*, *CDN* or *Parking*. **Other** means the target is on none of them: an ordinary
domain, often the operator's own or a parking or hosting provider not on the lists; **Service** (the provider name)
is then empty.

- **Chase CNAMEs of N selected hostname(s) – up to 10 queries per domain** (or *of all N hostname(s) shown* with
  nothing selected) fills in the chains of those hostnames. Where the collected passive DNS already knows the rest of
  a chain it is shown with no query. Elsewhere each chain is followed in DNSDB from where it stops, one exact-name
  lookup per step (`name/CNAME`, at the end `name/A` and `name/AAAA`, at most 10 steps), until the domain has made
  **10 DNSDB queries** in this click. Within a domain, dynamic DNS / tunnel, takeover-prone and free hosting targets
  go first, then other external targets, CDN and parking, then names inside the domain, current before earlier
  targets, and the name most hostnames share first. Lookups from the cache are free and do not count. A chase cut off
  by the limit keeps its path and continues from there on the next click; names not reached wait for the next click
  (the toast says how many). The caption under the button says how many names need DNSDB. Turn on **Re-chase (skip
  cache)** to chase already chased rows again with fresh DNSDB lookups; the new results replace the old ones. Domains are chased in
  parallel. The detections are re-run with the results, and the lookups appear on the Data sources page and in
  *Evidence → Lookup queries*. Uses DNSDB quota, also when an offline dataset is loaded; chases made here are not written back into the
  offline dataset.
- **Chase results** groups the chased rows like the chain map: one row per domain and chain, with how many hostnames
  lead into it and some of them, their summed **Count**, the chain from the target to its final addresses, outcome,
  whether it came from the cache and when it was chased, and when the addresses and the CNAMEs were last seen. Chains
  most hostnames share come first, then the largest count.
- **Chain map** is drawn open as soon as any of the rows shown (or selected) is chased; before that it only offers
  *Show the map anyway*. *How to read the chain map* explains the colors and arrows. It draws the chains (the selected ones, or the first 40 shown, every domain's first chains before any
  domain's later ones) in a compact diagram, one dashed box per analyzed domain: the domain (dark blue) → its
  hostnames, grouped per target (e.g. `catalog.hyperiptv.net +155 more`) → targets colored by service type →
  addresses (green) or a dead end / loop / incomplete chase (red). Not chased rows stop at their target.
  **Every hostname in the map** draws each hostname as its own node instead of `+N more`; to open one group only,
  select its hostnames in the table, and the map draws just the selected rows (Graphviz maps in Streamlit cannot be
  clicked).
  - **Solid arrow** from a hostname: its current CNAME, the target it pointed to most recently (seen within a day of
    its latest CNAME record) and not replaced by A / AAAA records since. Current is the latest in the data, not
    necessarily still live: check **Last Seen**.
  - **Dashed grey arrow labelled *until YYYY-MM-DD***: an earlier CNAME, replaced by a newer target or by A / AAAA
    records more than a day later; the date is when passive DNS last saw it (display timezone).
  - **Solid arrows after the target**: the rest of the chain, each name's most recent CNAME.
  - **Dotted arrow** into the end: the last name's latest addresses, or how the chain stopped.

  Current and earlier are judged within the analysis window: with *Last 30 days* only CNAMEs seen in that window are
  drawn and the latest of them is current; *All time* shows the full history.
- **Copy chains** gives every chain as text, from the analyzed domain, e.g.
  `example.com → www.example.com → example.map.fastly.net → 151.101.1.1`.
- **Cross-domain links** compares every name and final address in the chains across the analyzed domains: a
  hostname of one analyzed domain aliasing into another (*CNAME into analyzed domain*), a name outside them all
  that several reach (*Shared CNAME*), or the same final IP (*Shared final address*). Reverse CNAME results add
  analyzed domains the collected passive DNS missed. Links through a CDN are marked and listed last. **Link map**
  (drawn open whenever there is a link outside CDN and parking services) draws the analyzed domains and what connects
  them. A link needs two analyzed domains on the same name or address, so with few domains, a short analysis window
  or unchased chains there may be none.
- **Related domains (reverse CNAME)** runs **reverse CNAME** lookups in DNSDB (`rdata/name/{target}/CNAME`, up to
  5,000 records each, 10 names per click). In **Names to look up**, pick chain targets or type any name (e.g.
  `line.txcdnline.com`, also one outside the analysis window); with none picked, *Look up suggested targets* takes the
  external names of the chains, one per domain first and without CDN and parking targets (their reverse lookups only
  list unrelated customers). The results show:
  - counts: other domains, names, targets looked up, and analyzed domains pointing to them (in DNSDB or in their own
    chains);
  - one row per target looked up, with its number of other domains and names, and **Truncated** when DNSDB stopped at
    5,000 records (the target is widely shared and the lists are incomplete);
  - the domain list: other domains first, those pointing to several of the targets first, then those on the most
    dedicated target (**Target shared by**: how many domains share it), with a copyable list of the other domains and
    every name found (one row per name).

  Other domains on a dedicated target are candidates for the same operator; on a parking or hosting service they are
  usually just other customers.

The detections built on the chains (dangling CNAME, takeover-prone service, dynamic DNS / tunnel, free hosting,
retargeted CNAME, long chain / loop, CNAME target shared by several analyzed domains) are explained in
[CNAME chains](USER_GUIDE.md#cname-chains) in the User Guide. The service lists are in `core/intel_data.py`.

#### Threat profile

The **Threat profile** page (*Overview*, after Summary) answers *what do we know about this one value?* on one screen, from
the loaded run only (no lookup). Type the value in **Profile of**, or in the search box at the right end of the status
line of every data page (next to *Targets* and *Data sources*); Enter opens the page on it.

- **Switching**: **Switch to** (next to *Profile of*) lists every value of the run: type part of one and pick it, and
  its profile opens at once, with no need to clear the box first. The profiles opened before are *Recent* chips, one
  click away. **Clear** empties the box and lists the run's values to start from. Loading another run or dataset
  starts the page afresh (no profile, no recent values); a *Threat profile* button on another page opens its value.

- **What you can type**: a domain or hostname, an IP, a prefix (`45.150.167.0/24`: a prefix the run has, else the
  run's IPs inside it), a network (`AS201106` or `201106`), a certificate SHA-1 / SHA-256, a JA4X, a public key hash,
  a name server or mail server, a tracker code (`GA4: G-…`), a registrar or a registration email domain. Case does not
  matter. Part of a value (`namesilo`) lists the values that contain it; pick one. A value the run does not have
  offers *Search in DNSDB*, *Search in CertsQL* (`ja4x` / `sha256 equals …`) or *Analyze it (new run)*: nothing is
  sent until you press Search or Analyze there.
- **The verdict strip**: the value, what it is and its note (a network's name, an IP's VPNDB verdict, a certificate's
  CN), the alerts in the profile per severity, how many name the value itself, the worst finding; then tiles (highest
  Iris risk score of the analyzed domains in the profile, analyzed domains, domains and names, IPs, certificates, first
  and last seen) and a few plain lines (what is linked, when, VPNDB verdicts, routes announced without authorization).
- **What is linked**: a graph with the value in the centre, what the run links to it on the inner ring (grouped by
  kind) and what those link to on the outer ring. Links come from passive DNS (names, A / AAAA, NS, MX, CNAME), Domain
  History (hosting IPs, name servers, redirects, tracker codes), certificates (the domains and hosts they name or are
  served on, JA4X, public key, issuer), Iris Investigate (IPs and networks, name and mail servers, registrar,
  registration email domains, trackers, redirects), BGP (IP → prefix → origin network, with its RPKI / IRR status) and
  VPNDB (verdicts as notes). A CA or registrar, and a value linked to more than 40 others (a CDN address, a big DNS
  host), is shown but not followed further. Analyzed domains have a ring in the colour of their worst alert. **Click a
  node** to put it in the centre; earlier values stay as *Recent* chips above.
- **Threat themes**: the alerts on the analyzed domains in the profile (and any alert whose triggering IOCs name the
  value) grouped by category, with the worst severity and the findings.
- **Next moves**: IP profile, Domain profile, Certificate profile, BGP, Certificates (JA4X) or Alerts, whichever fits
  the value, and the searches outside the run.
- **Linked values**: one card per kind (IPs, certificates, hostnames, networks...), with the values linked to the
  centre (*Linked*) and those one step further (*Further*), each with its note (a certificate's CN, a network's name,
  an IP's VPNDB verdict). Pick one to put it in the centre.

**Threat profile** buttons open it from the other pages: the Domain and IP profiles' action rows, the Certificate
profile (the certificate and its JA4X), Certificates → *JA4X & C2*, every IP card (BGP, VPNDB, DNS & Hosting), the
BGP page's address tables, the Alerts page (the Triage inspector, and *Threat profile of* under a group's indicators).

The page follows the results toolbar (analysis window, domains, record types), so a value outside the window has
fewer links.

#### IP profile

The **IP profile** page (*Overview*) shows one IP address or CIDR range of the run, the way the Domain profile shows a
domain and the Certificate profile a certificate. Everything on it comes from the loaded data, with no request; the
lookups a hosting IP did not get in the run can be made from it, one click each.

**Which addresses.** The picker lists every address the run reached, each with its **kind** (how it ties to the
analyzed domains), **which domains** it came from, and what stands out (alerts, VPNDB verdict, an unauthorized route).
The kinds, in the picker's order:

| Kind | Means |
| --- | --- |
| IP target / Range target | Entered as a target |
| Current hosting | A current IP of an analyzed domain (Iris Investigate) |
| Hosting | An analyzed domain, or a name under it, resolved to it inside the analysis window (passive DNS) |
| Name server / Mail server | The address of an analyzed domain's current name or mail server (Iris Investigate) |
| Resolved | Reached by the [DNS resolution](#dns-resolution) of the domains' records |
| Past hosting | Resolved to it only before the analysis window, with the year in the picker: an old IP, not a current one |
| Certificate | A certificate of the run was served on it or names it |
| Lookup context | Only asked about by the VPNDB or BGP lookups around a hosting IP |

Within a kind, the addresses with the most to see come first. **From** narrows the picker to one analyzed domain's
addresses; *All N addresses* lists them as a table with the kind, the domains and the last sighting. A range's own
addresses are not in the picker: they are on its range view.

**Why it's in this run** sits under the header: one sentence on the strongest tie (for example *ignorelist.com
resolved to it (A record) on 2019-11-05, before the analysis window: a past IP, not a current one*), then each tie:
the domain, how (target, current IP, name or mail server, an A / AAAA record and the name that had it, DNS resolution,
a certificate served on it or naming it), the source, first and last seen, and whether it is **current**, **in the
window** or **past**. Several certificates or records of one kind fold into one row; *All N ties* lists them all.

**The header** names the address, its kind and IP version (a range: how many addresses), and badges: routing status
(Valid / Unauthorized / Not in RPKI / IRR), the VPNDB verdict and provider, a Tor role, *CDN* or *Private / reserved*,
and the number of alerts naming it. *Why it matters* says in one sentence what stands out, and the tiles count the
domains seen on it (and how many are the run's), the alerts naming it, the certificates served on it or naming it, and
the upstreams in front of its origin.

**The action row:** *Where else seen* (Runs → Indicator Sightings, local files), *Domains on it in IrisQL* (the domains
whose current IPs are the address, or in the range), *Search in DNSDB* (the [DNSDB](#dnsdb) page with the address or
range: the names that resolved into it), *Certificates in CertsQL* (certificates naming it), **Analyze N
domain(s)** (the domains seen on it that are not in the run yet, the riskiest Iris domains first, as a new run linked to
this one) and *Copy* (the address, the BGPDB and DNSDB lookups as curl commands, and for an address its Certificate
Events lookup as a `domaintools certificates_events` command and the same request as curl).

**One address** has these cards:

| Card | From | What it shows |
| --- | --- | --- |
| Hosting | Iris Investigate | ASN, ISP, country, how many domains Iris has on the IP (a strong, useful or weak pivot), the run's domains on it now. When it is not a current IP of the run's domains, a one-line note replaces the card: which domain last pointed to it and when, that domain's current IPs, and *Domains on it in Iris* to find who uses it now (the same as IrisQL `ip matches`); BGP routing moves up (beside Registration when there is one) |
| BGP routing | BGPDB or RIPEstat | The announced prefix, the origin network and its status, RIR, announced since, route collectors (RIPEstat: RIS peers seeing it), other origins seen, every upstream, the more-specific prefixes inside it; a link to the BGP page |
| Registration | RIPEstat | The address's registry network object (range, net name, organisation, type, country, registration date) and abuse contact, when the run looked them up |
| VPN, proxy and Tor | VPNDB | The IP card: verdict, the full answer, weekly history, where the run saw it, its place in the Tor network. An IP the run did not check fetches its full verdict from the *Full VPNDB answer* tab (2 VPNDB queries). IPv6: not collected by VPNDB |
| Domains seen on it | Passive DNS, Domain History, Iris | Each domain whose names resolved to it (an IP target: every name DNSDB saw on it), with the names, records and first / last seen; *Analyzed* marks the run's own. Select one of the run's for its Domain profile |
| Domains on it in Iris | Iris Investigate | The IP and CIDR targets' reverse lookup (up to 500, riskiest first). For a hosting IP: **Find the domains on it in Iris** (1 Iris Investigate query), kept with the run |
| Certificates served on it | Certificate events | Where the Certificate API saw each certificate served, with its hostname, issuer and JA4X. For a hosting IP the run did not ask about: **Look up the certificate events on this IP** (Certificate API, last 365 days). Select one for its Certificate profile |
| Certificates naming it | Certificate Search | Certificates with the address among their SAN IPs |
| Alerts naming it | Detections | Every active alert whose evidence names the address, or raised on the target itself |

**A range** (a CIDR target) has a range view: its BGP routing (the announcement covering it and the prefixes announced
inside it), VPNDB's verdict on the range, **Addresses in the range with data** (each address the run has names, a VPNDB
verdict or alerts on; select one to open its own profile), the names passive DNS saw in it, the domains Iris has in it,
the certificates served in it or naming an address in it, and the alerts.

**Getting there.** The menu (*Overview → IP profile*); *Open in IP profile* on the Summary's IP and range targets, on
each IP card (VPNDB page, IP check Summary), on the BGP page's IP detail and *Resolved addresses*, on the Domain
profile's hosting IPs, on the Certificate profile's *where seen* addresses and in an IP indicator's dialog. An analysis
of a **single** IP address or CIDR range opens straight on its IP profile (a single domain on its Domain profile, a
single certificate input that found one certificate on its Certificate profile); with more targets it opens on the
Summary. The Domain profile lists domains only: IP and CIDR targets are on the IP profile.

#### Certificate profile

The **Certificate profile** page (*Overview*) shows one certificate field by field. **Certificates from** picks the
set it lists:

- **This run**: the certificates of the loaded analysis.
- **CertsQL search**: every certificate the CertsQL page fetched, whether or not it names a domain or IP. A C2
  server's self-signed certificate (subject and issuer *AsyncRAT Server*) names neither, so it would never reach a
  run; here it gets the full profile.
- **Looked up by SHA-256**: certificates fetched with **Look up a certificate by SHA-256** at the top of the page
  (one Certificate API request each).

The last two need no run: the page opens without an analysis when either has certificates. Then pick a domain, an
order and a certificate. Each certificate in the picker is tagged with how it covers the domain, whether it is valid
now and whether the website serves it now, for example *[Apex + Wildcard · Valid · served now]*:

- **Apex**: names the analyzed domain itself. **Wildcard**: names `*.domain`. **Subdomain**: names a host under it.
  A certificate can be several (a `*.domain` certificate that also names the domain is *Apex + Wildcard*).
- **Valid**, **Not valid yet** or **Expired**, at the time you look.
- **served now**: Iris Investigate lists it among the certificates on the domain's website today, or the Certificate
  Events API saw a host serving it in the 14 days before its serving hosts were looked up (*Where seen*).

The **Order** is one of:

- **Most relevant** (the default): valid certificates first. Among them, the domain's own (Apex), then a wildcard
  over it, then subdomain certificates. Served now goes first, then the newest. The first entry is the domain's
  certificate to look at first.
- **Newest issued**: by Not Before.
- **Expiring soonest**: valid ones closest to expiry, then the most recently expired.
- **Most severe flag**: what stands out most first.

Three filters narrow the list, each answering one question:

- **Validity**: *Any*, *Valid now* or *Expired*.
- **Served now only**: on the domain's website today.
- **Covers the domain as (any of)**: *Apex* (names the domain itself), *Wildcard* (names \*.domain), *Subdomain*
  (names a host under the domain, such as www.domain). A certificate can cover the domain in several ways: a
  \*.domain certificate that also names the domain is tagged *Apex + Wildcard* and shows under either. Picking several
  shows a certificate that is any of them; picking none shows all.

The filters narrow each other, and a line under them says what is shown (*Showing 3 of 12 certificates: valid now ·
Apex or Wildcard*). When nothing matches, the page says so and counts what each picked filter keeps. Changing the domain,
order or filter opens the list's first certificate. The page reads certificate dates in every form the sources give
them: ISO text from the Certificate API, and YYYYMMDD text or numbers from Iris Investigate and Domain History. When
several sources list the same certificate, it keeps the richest row.

**Why it's in this run** sits under the summary, as on the IP profile: one sentence on the certificate's strongest tie
to an analyzed domain (for example *Served on example.com's website now (Iris Investigate); it names example.com
itself.*), then each tie: the domain, how (*Served on its website* now in Iris, *Served on a host* with the hostname
and addresses the Certificate API saw it on, *Found by certificate search* in the Certificate API or CertsQL, *In its
Domain History*, *Cited by an alert*), how it covers the domain (names it itself, covers `*.domain`, names names under
it, or none of them), the source, the dates and whether that is **current**, **in the window** or **past**.

Other places open a certificate here: *Domain's certificate in Certificate profile* on the Domain profile (the most
relevant one), the Certificates page's *Families & anomalies* and *Field breakdown* tabs and the related certificates
below.

- **Summary**: issuer, validation level (DV / OV / EV), how long it is valid, days to expiry, key, the most severe
  flag, its domains and sources.
- **Flags**: what stands out, most severe first. The checks cover:
  - JA4X on a built-in C2 list, or a code-generated layout;
  - a C2 tool's default subject: common name or issuer *AsyncRAT Server* or *EASport Games* (Coyote), or PupyRAT's
    subject (unit *CONTROL* with a random 10-letter organization) (Reference → Built-in lists);
  - self-signed;
  - weak key (RSA under 2048, EC under 256), SHA-1 or MD5 signature;
  - CA:TRUE on a host certificate;
  - expired, expiring within 14 days, or not valid yet;
  - longer than the CA/Browser Forum limit for publicly trusted certificates on its issue date (398 days from
    2020-09-01, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15), or very short;
  - publicly trusted without embedded SCTs;
  - code-signing or "any" extended key usage;
  - key usage without digital signature on a certificate that is not a CA: modern TLS needs the server to sign, and
    public CAs always allow it, so this points to a tool-made certificate;
  - still valid on 2027-03-15, when Chrome stops trusting CA keys using ECDSA P-256 and shows a full-page warning:
    *Medium* when the issuer is known to have a P-256 key (Google Trust Services *WE1*, CAs named "ECDSA 256"),
    *Low* when the ECDSA SHA-256 signature is the only hint (P-384 CAs, such as Let's Encrypt's E5–E9, sign with
    SHA-384). The site's own key is not part of Chrome's rule, and a chain through a P-256 root or cross-certificate
    (Amazon Root CA 3, GlobalSign ECC Root CA – R4, e-Szigno Root CA 2017) doesn't show in the certificate's fields;
    the alert *Chrome P-256 CA Distrust* says the same, for context only (not scored);
  - *Medium*: issued by a CA a browser distrusts while the certificate is still valid: Entrust (logged after
    2024-11-11), Chunghwa Telecom and Netlock (after 2025-07-31), Firmaprofesional (after 2026-09-30), eMudhra emSign
    G1 (after 2026-11-16), or the removed emSign ECC Root CA – G3 (every certificate). The log date is the earliest
    SCT, else Not Before; an ECDSA signature counts as the ECC hierarchy, and certificates never publicly trusted (no
    embedded SCTs) are left out. The alert *Distrusted CA Certificate* says the same, for context only (not scored); the
    actions, with dates and sources, are `DISTRUSTED_CAS` in `core/intel_data.py`;
  - wildcard, more than 50 SANs, or IP addresses in the SANs;
  - a public key reused by other certificates.

  The same list holds the certificate's **anomalies** against the run's other certificates (the *Check* column says
  which kind; see [Certificate families and anomalies](#certificate-families-and-anomalies)).
- **Anatomy**: every field of the certificate in one view, from top to bottom:
  - **Trust flow and verdict**: the issuer that signs it, the certificate, how many names it covers; the most severe
    flag; and the tags (Apex, Valid, served now, how many of the 40 fields are filled).
  - **Field fingerprint**: one cell per X.509 field, section by section: filled, empty, or in the colour of its most
    severe flag. Each flagged cell is numbered, and the list under the strip names it (section and field), its
    severity and the finding, worst first; a key says what each colour means (Critical: a known attack tool; High: no
    public CA issues it, or breakable crypto; Medium: breaks a rule or unusual; Low: worth knowing).
    Hover a cell for its value. Two certificates from the same tool or CA look alike here.
  - **Shape and issuer baseline**: the certificate's family ID and shape (for example *S-079e19 · YE2 · ecdsa 256 ·
    48–100 d · 9 ext + CT · 2 names, wildcard*), how many certificates of the run share it and across how many
    analyzed domains. Under it, each trait next to what its issuer usually has in the run: *usual*, *differs*, *rare*
    (flagged) or *too few* (fewer than 5 of the issuer's certificates know it).
  - **Validity**: a timeline from issuance to expiry with *now* on it, the days left and how much of its life is
    used. A certificate valid longer than the limit of its issue date (200 days for one issued from 2026-03-15) shows where the limit falls.
  - **Key strength**: the key as security bits (RSA 2048 ≈ 112, EC 256 ≈ 128), from broken to strong.
  - **One card per section** (subject, issuer, validity, public key, extensions, subject alternative names,
    signature and fingerprints), with how many of its fields are filled and a coloured edge when one is flagged.
    The flags sit right under their field. Values are drawn for their kind:
    - distinguished names as their parts;
    - SANs as chips, the analyzed domains first and highlighted (the other names are leads to related
      infrastructure);
    - extension, key usage and policy OIDs with their names, the extensions numbered in the certificate's order;
    - basic constraints as *CA: yes / no*;
    - SCTs as the logs that signed it and when, against Not Before;
    - fingerprints and JA4X in groups of four (the JA4X card below explains its parts);
    - dates with how long ago.

  *Only filled fields* (on by default) hides empty fields. Off, they show dimmed, so you see what the certificate lacks
  (no organization on a DV certificate, no SCTs, no policy). *Explain fields* adds a line under each field saying
  what it is (hover a field name for the same). **Find a field or value** keeps the fields whose name, value, shown
  name (*ocsp* finds Authority info access) or explanation matches. The JA4X card explains how it was generated, and
  *As a table* lists the fields to sort and copy.
- **Related certificates**: the run's certificates with the same public key, the same notable or rare JA4X (a CA's
  usual layout is not a relation), the exact SAN set, the common name, the **same shape**, or a **near shape** (85%
  or more of the weighted traits agree; the relation names what differs, for example *validity 6 d vs 89 d*). Open
  any of them. **Search CertsQL for this shape** opens CertsQL with a query for certificates of the same issuer, key,
  validity band, SAN count and policy from the last 90 days; it runs only when you press Search there. A popular
  shape (a Let's Encrypt or Google certificate) matches a great many certificates, so keep *Certificates to fetch*
  low (500 is one request) or add a condition, such as a SAN or subject value, before searching.
- **Where seen**: the certificate's CT log entries, observations and hostname events, and the alerts that cite it.

#### Certificate families and anomalies

A certificate's **shape** is how it was made, leaving out who it is for. It has eleven traits, each normalised so
routine noise does not split certificates that belong together:

| Trait | Compared as |
|---|---|
| Issuer | common name and organization |
| Key | algorithm and size |
| Validity | bands: ≤7, 8–47, 48–100, 101–200, 201–398, over 398 days (Let's Encrypt's 89 and 90 days land together) |
| Extension layout | the extension OIDs in order; the CT parts (a precertificate's poison, a final certificate's SCT list) count as one, so the two share a shape |
| Extended key usage, policy | the sets of OIDs |
| Serial length | in bytes, leading zeros left out (DER's sign byte makes ZeroSSL serials 32 or 34 hex characters, both 16 bytes) |
| SAN profile | count band (1, 2, 3–10, 11–50, over 50) and wildcard |
| Self-signed, signature algorithm | as given |
| Subject layout | which subject attributes are present (in the near-shape score only: the Certificate API leaves some subjects empty) |

Certificates with every shared trait equal are one **family**, with an ID such as *S-079e19* that stays the same in
every run, so a family seen in an earlier run is recognised. A certificate needs 5 or more known traits for a shape:
Certificate API records have them, Domain History and Iris Investigate rows mostly don't. A Domain History row that is
the same certificate as a Certificate API row (its hash is that row's SHA-1) is counted once.

The Certificates page's **Families & anomalies** tab lists the families, largest first, with the analyzed domains they
cover, first and last issue time and their anomalies. A family across several analyzed domains points to one issuing
pipeline or tool, often one operator; a family of one or two next to large ones is an outlier. Pick a family to list
its certificates, open one in the Certificate profile, or *Search CertsQL for this shape*.

Below, **Anomalies across the run** lists what each certificate does differently, filtered by check:

- **Issuer baseline**: the run's own certificates of an issuer set what is normal for it, counted once per issuance
  (a precertificate and its final certificate together). The signing key and validity are compared across the
  issuer; the other traits within its validity profile, since a CA's 6-day and 90-day certificates differ by design.
  A value is flagged when at most 10% of 5 or more issuances have it, against one value on 70% or more:
  - a different **signing key** (Authority Key ID) under one issuer name (High): a CA impersonated by name or made by
    hand, unless the CA rotated or cross-signed its key;
  - an unusual key, validity, serial length, signature algorithm or policy (Medium), extension layout or extended key
    usage (Low; Medium when its JA4X is also the only one of its kind);
  - a round issue time from an issuer that otherwise times certificates to the second (Low).

  Where the run has too few, built-in norms fill in: Let's Encrypt issues 6-day and 90-day certificates and never
  longer than 100 days; Let's Encrypt, ZeroSSL and Google Trust Services issue domain-validated certificates only.
  An organization on a domain-validated certificate is flagged for any CA (DV certificates carry none).
- **Certificate Transparency**: first logged (embedded SCTs, its precertificate's or final certificate's, or the
  run's CT log entries) more than 48 hours after its Not Before: backdated or logged late (CAs backdate by an hour or
  so); SCTs from fewer logs than Chrome's and Apple's policy asks (2 up to 180 days, 3 beyond); a publicly trusted
  certificate with no embedded SCTs, no precertificate and no CT log entry; a precertificate whose final certificate
  is not in the run. CT log entries are collected for the newest certificates only.
- **Other**: an issuance burst (5 or more certificates of one issuer within 10 minutes for 2 or more analyzed
  domains); a self-signed or non-public certificate valid exactly 365, 730 … days (the number tools are given); names
  that follow one template shared by 3 or more names of the run (*aaaaaa9999*), or look random. The analyzed domains'
  own names are left out (the DGA rules judge them).

Three anomalies raise alerts: *Issuer Key Mismatch (Impersonated CA)*, *Backdated Certificate* (also from CT log
entries and the precertificate) and *Insufficient SCTs (CT Policy)*. The others are context on the Certificate profile
and this tab. The analysis report's *Certificate profiles* section starts with the families and anomalies, and the
data export has *Certificate families* and each certificate's shape and anomalies in *Certificate profiles*.

Shapes, families and anomalies are worked out once for the run's certificates and reused by the Certificate profile,
this tab, the alerts, the report and the export, so clicking around does not redo them. They are worked out again
only when the certificates change (another run, other selected domains or another analysis window). The first time
on a run with thousands of certificates takes a few seconds; after that a click takes well under a second.

#### Shared-certificate clusters

A certificate authority checks control of every name on a certificate before it issues it, so the registered domains
(eTLD+1) on one certificate were in one requester's hands. The Certificates page's **Shared certificates** tab links
every certificate's registered domains and follows the links across certificates: certificates {a, b} and {b, c} put
a, b and c in one **cluster**, with an ID such as *K-4e7880ee* that stays the same for the same domains. This is the
method of Infoblox's *Connecting dots with SSL certificates* (2026).

Left out, because they link unrelated customers rather than one operator:

- certificates naming a shared CDN or platform host (the same list certificate inputs skip: Cloudflare, Fastly,
  Akamai, Azure CDN, CloudFront, Heroku, Google user content);
- certificates naming more than 20 registered domains (bulk and shared-hosting certificates; change the number above
  the table);
- IP addresses in the names.

The table lists each cluster with its **risk**, domains, certificates, flagged domains, leads, bridges and first and
last issue time, the most flagged first:

- **Flagged**: analyzed domains whose Unified Risk Score is at least the High-Risk Score Cutoff (Settings → Detection
  thresholds, 70 by default). **Risk** follows the flagged share: High from 50%, Medium from 20%, Low below.
- **Leads**: domains in a cluster with flagged ones that are neither flagged nor analyzed in this run. They share
  certificates with risky domains ("guilt by association"): leads to check, not verdicts. *Analyze the leads* starts a
  run on up to 100 of them, linked to this one (Hunt → Hunt map).
- **Bridges**: a domain or certificate whose removal splits the cluster. A reseller's or hosting provider's
  certificate often shows up as one, so check the bridges before trusting a large cluster. A cluster without bridges
  is held together by redundant links, which makes one operator more likely.

Pick a cluster to read a short description, see it as a graph (circles: registered domains, red when flagged and green
when analyzed; triangles: the certificates linking them; bridges larger), list its certificates and open one in the
Certificate profile. The clusters use the run's certificates, the ones found for the analyzed domains; search CertsQL
for a cluster's domains to grow it further.

The Certificates page's **Field breakdown** tab looks at every certificate field by field. For each field it shows how
often it is filled, how many distinct values it has, the most common one, and the **rare values** only one
certificate has: an odd issuer unit, subject country or extension OID. Hashes and serial numbers are unique by
design and left out. The analysis report has a *Certificate profiles* section (Overview): 3 certificates in the High
level overview, 10 in the Detailed report and all in the Complete report, the ones that stand out most first, each
with its anatomy and flags (the Complete report with the empty fields too). The Detailed and Complete reports' Certificates section adds the field breakdown, and
the data export has *Certificate profiles* (every certificate once, every field, its shape, flags and anomalies).

#### DNS resolution

The **DNS resolution** page works like DomainTools' Super Resolver, from DNSDB. It takes the analyzed domains' DNS
tree, meaning every current name passive DNS knows. It resolves each current A, AAAA, CNAME, MX, NS and SPF record
down to IP addresses: CNAME chains, mail and name server hosts, and SPF `include:` / `redirect=` domains. It then
flags the **dangling** records, the ones that point to a name that resolves nowhere.

1. The page first resolves what the collected passive DNS already knows (no query). Records that reach names outside
   it are *Not resolved yet*.
2. **Resolve the DNS tree** first discovers each domain's **current tree**. It runs one DNSDB `*.domain` lookup that
   keeps only records seen in the last 90 days, and one lookup per record type when that one is still cut off at
   10,000 records. A busy domain's main passive DNS lookup fills its record limit with old records and misses current
   names: domaintools.com's stopped at 5,000 and left out most subdomains and A records. Then it looks the names the
   tree reaches up in DNSDB, one exact name at a time, round after round. It also looks up the domain of every dead
   target, to see whether that domain still exists. Until then, records that reach unknown names are *Not resolved
   yet*, and the Dangling DNS tab says so: they may well be dangling. One click spends at most the queries
   chosen under *DNSDB queries* (25 to 500). Cached lookups are free, and runs and loaded datasets restore them.
   *Re-resolve (skip cache)* repeats every lookup.
3. When a BGPDB host is set, the same click then looks up the **routing** of the addresses the lookups reached: one
   BGPDB `ip` lookup each (up to 300 per click; no DomainTools API quota, but BGPDB is only reachable on the
   DomainTools network). *Look up the routing of N resolved address(es)* does it on its own. The run's hosting IPs
   already have theirs from the BGP stage.
4. Read the tabs:
   - **Dangling DNS**: *Dangling DNS records point to resources that don't exist or are unclaimed. Attackers could
     claim these resources to serve malicious content under your domain.* Each dangling record has its severity,
     the dead target, the service and why it matters. Critical: the target's domain has no current DNS record (anyone
     may register it), or the target is on a takeover-prone service. Below them, the **stale records**: targets that
     don't exist either but nobody else can claim, to clean up.
   - **Resolution tree**: every record with its status, targets, addresses and path. Filter it by record type,
     status or text, and download it as CSV.
   - **Graph**: domain → records → targets → addresses, dangling in red.
   - **Origins**: the networks announcing the addresses, like the Super Resolver's origins. Per network: the names,
     IPs and prefixes that reach it, its addresses by RPKI / IRR status (valid, unauthorized, not registered) and its
     least visible route. Below it, every address with its prefix, origin, RPKI, IRR, other origins seen and route
     collectors.

   Each record also shows its addresses' origins and routing. A warning is added when an address is announced by an
   origin RPKI or the IRR does not authorize, by more than one origin, or by a route fewer than 5 route collectors see
   (the Super Resolver's reachability). Internal addresses and **bogons** (reserved space not routable on the
   internet, a private or reserved origin AS, a reserved prefix) are flagged too.

**Certificate validation records**: a CNAME left behind after a certificate was issued, such as
`<hash>.admin.domaintools.com → <hash>.comodoca.com` (Sectigo), points to a name that never resolves. The Super
Resolver lists it as dangling; the app lists it as a **Stale record**: the target is on the certificate authority's
own domain, so nobody else can claim it. Remove it. Sectigo / Comodo, AWS ACM and DigiCert validation targets are
recognized. A missing name of the analyzed domain itself is a stale record too.

Dangling NS, MX and SPF records, CNAMEs to lapsed domains and internal IPs in public DNS raise alerts (DNS resolution
rules). They also show in *Needs attention* and in the report's *DNS resolution* section; the data export has the whole
tree. Passive DNS shows what was seen, not what answers now: confirm a dangling record with a live lookup before acting.

#### All pivots

The **All pivots** tab of the **Hunt map** (Hunt menu) lists every value in the run's Iris Investigate records that other domains can share, with
the number of domains in Iris that share it (the Iris pivot count). Rare values usually lead to the same operator;
values shared by millions are infrastructure everyone uses.

| Types | Iris Investigate fields |
| --- | --- |
| Hosting | IP address, name server and its IPs, mail server and its IPs, redirect domain |
| Registration | Registrant name and organization, contact emails, phones and streets, WHOIS and SOA emails, email domains |
| Certificates | SSL certificate SHA-1, subject, organization and email |
| Web trackers | Google Analytics (UA and GA4), Tag Manager, AdSense, Facebook Pixel, Yandex Metrica, Baidu, Hotjar, Matomo, StatCounter |

| Signal | Domains sharing the value in Iris |
| --- | --- |
| Strong | 2 to 500: few enough to review every domain, often one operator |
| Useful | 501 to 10,000: combine with another pivot or filter (create date, TLD, risk) |
| Weak | More than 10,000: CDN, large hosting provider or registrar; rarely useful alone |
| This domain only | No other domain shares it |
| Count unknown | Iris returned no count for it |

Rows are sorted by signal, then by how many of the run's domains share the value (*Run Domains*, *Shared With*), then
by the Iris count, smallest first. A strong value that two or more of your targets share is the best lead: they are
probably run by the same actor. The table shows Strong and Useful by default; filter by signal or type, search by value
or domain, or keep only values shared within the run. The limits are `PIVOT_STRONG_MAX` and `PIVOT_USEFUL_MAX` in
`config.py`.

Select rows to pivot:

- **Analyze now (N)** analyzes the selected IPs, certificates (`sha1:`, `cn:`, `org:` lines) and redirect domains
  as a new run, linked to this one. Emails, name servers, registrant
  details and trackers cannot be targets; use *Find in Iris*.
- **Find in Iris** runs one Iris Investigate search per selected value (up to 5 per click, first 500 domains
  each) and lists the domains found with their Iris risk score, create date, first seen, registrar and IPs, highest
  risk first. **Analyze now (N domains)** analyzes the highest-risk ones as a new run, linked to this one; **Copy
  domains** copies them. These searches use API quota,
  also when an offline dataset is loaded, and need the DomainTools API credentials.
- *Iris searches for the selected values* shows the search parameters (`email=actor@example.com`) and the same
  searches as a Python script with the DomainTools Python SDK (`api.iris.iris_investigate(email=..., page_size=...)`)
  and as `curl` calls to the Iris Investigate API.

#### Lookup queries

The **Lookup queries** tab of the **Evidence** page lists every lookup the run made, rebuilt as a query you can run again by hand, e.g. to
check a finding or to widen a search past the app's limits. It works for live runs, saved runs and offline datasets.

Each tool button shows how many lookups the run made with it, and the *Queries to copy* and *Commands* boxes name how
many lookups they hold (all shown, or the selected rows). A lookup reused from the cache still counts and still has its
query and command; the line under the table says how many API requests the lookups made and how many came from the
cache (no request).

| Tool | Query | Command |
| --- | --- | --- |
| IrisQL | The IrisQL query the run's targets were picked from (only for a run started from the IrisQL page); Requests counts one per page of results | `domaintools iris_investigate --irisql …` and the `curl` request with the query as the `text/plain` body; *Commands as* also gives the Python SDK script |
| CertsQL | The CertsQL query the run's targets were picked from (only for a run started from the CertsQL page); Requests counts one per page | `domaintools certificates_search -q …` and the same Certificate Search request as `curl` (`$DT_CERT_API_KEY`, else `$DT_API_KEY`); *Commands as* also gives the Python SDK script (`api.certs.certificates_search`) |
| DNSDB Scout (DNSDB search) | The DNSDB page search the run's targets were picked from (only for a run started there), with its type | Its `curl` request and, as a comment, its `dnsdbq` / `dnsdbflex` command |
| Iris Investigate | Domain list to paste into the search box | `domaintools iris_investigate --domains …` and the same request as `curl`; *Commands as* also gives the Python SDK script |
| DomainTools API | Domain (Domain History; Risk Evidence in offline datasets saved before the risk scores came from Iris Investigate) | `domaintools domain_history --query …` / `domaintools risk_evidence --domain …` and the same requests as `curl`; *Commands as* also gives the Python SDK script |
| DomainTools Certificates | CertsQL for certificate search; JSON body for Certificate Events (hostname, IP, SHA-256, CT log), the request as the app sent it (`start_time`, `limit`) | `domaintools certificates_search` / `domaintools certificates_events …` and the same request as `curl` (`$DT_CERT_API_KEY`, else `$DT_API_KEY`); *Commands as* also gives the Python SDK script (`api.certs`) |
| DNSDB Scout | Names and record type, e.g. `*.example.com`, type ANY (plus `example.com` when that lookup hit its limit); TXT / CAA / CNAME lookups with their type; CNAME chase steps as the exact name with type CNAME, A or AAAA; IPs as Rdata IP | `curl` to the DNSDB v2 API (one request per name) using `$DNSDB_API_KEY` |
| VPNDB | Endpoint (`POST /bulk`, `GET /ip/{ip}`, `GET /ip/{ip}/history`, `GET /prefix/{cidr}`, `GET /prefix/{cidr}/addresses`, `GET /asn/{asn}`, `GET /tor`) and the path, or for a bulk request the IPs it sent, one per line | `curl` to the VPNDB API using `$VPNDB_API_KEY` |
| BGPDB | The `bgpdbq` command, e.g. `bgpdbq ip 1.1.1.0/24` (one lookup per /24 or IPv6 /48 of the hosting IPs), `bgpdbq route 1.1.1.0/24 --limit=100` (the curl adds `?hops=2`, which the app sends), `bgpdbq asn AS13335`, `bgpdbq prefix 1.1.1.0/24 --limit=200` (the limit the run used) | The same request as `curl` to the BGPDB host, or as `bgpdbq … \| jq .` with *Commands as: bgpdbq* (one form per lookup, so a copied list runs each lookup once; curl by default, since it needs no tool and shows every parameter the app sent) (an API key from `$BGPDB_API_KEY`, HTTP auth from `$BGPDB_USER` / `$BGPDB_PASS`, when set up); DomainTools network or VPN needed |

The `domaintools` commands use the command line of the DomainTools Python SDK 1.x (`domaintools_python_sdk` in
`requirements.txt`). They pass `$DT_API_USERNAME` / `$DT_API_KEY` (the Certificates commands the key from
`$DT_CERT_API_KEY`, else `$DT_API_KEY`); when those are not set, the CLI reads `~/.dtapi`. For the DomainTools
tools (IrisQL, CertsQL, Iris Investigate, DomainTools API, DomainTools Certificates) the *Commands* block has
**Commands as**: *Python SDK CLI* (the `domaintools` command), *Python SDK* (a Python script with the SDK, one per
lookup) or *curl* (the same request without the SDK). Each is the request the app sent, so the Certificates
commands carry the run's `start_time` and `limit`; the downloaded CSV and the report's *All lookups* keep the SDK
command line followed by the curl request. The DNSDB curl commands are the requests the app sends, including the
result limit used in the run.

**Lookups by tool** shows one tool at a time: pick Iris Investigate, DomainTools API, DomainTools Certificates,
DNSDB Scout, VPNDB or BGPDB (each shows its number of requests). Each lookup is one table row with its search type, target,
query on one line (Certificate Events bodies as `key=value` pairs), the number of requests, and the status and record
count from the Data sources page. A DNSDB lookup that hit its limit counts 2 requests: after `*.example.com` the app also
looked up `example.com`, so the row holds both names and both curl commands. The table can be filtered by source and text. Select rows to copy only their queries and commands under
*Queries to copy* and *Commands*; with nothing selected these hold every row shown, in the tool's own layout (grouped
by search type). **Download all lookups (CSV)** saves every tool's lookups with the full queries and commands. Paging is
left out of the commands. Gap-fill and certificate-input searches are included; lookups run once per certificate
(SHA-256 events, CT logs) get one row each.

#### Analysis report

The **Export & report** page (*Data* menu) starts with the **Analysis report**: the whole run as one HTML page to hand
to a manager or a customer, attach to a ticket or send with a takedown request. For a PDF, open the file in a browser
and print it (*Save as PDF*).

**Report type.** Pick it first. Every type offers every section; the type sets how much each one writes:

| Type | For | What it writes |
| --- | --- | --- |
| High level overview | Managers and customers | The critical and high findings and what needs attention, the key charts (secondary ones left out), 10 domain cards, tables cut at 15 rows, the critical and high alerts with their evidence, and only the IOCs behind critical and high alerts (50 by default) |
| Detailed report | Analysts | Every severity and every chart, 60 domain cards, tables up to 300 rows, every detection with up to 2,000 evidence records, and as many IOCs as you choose (500 by default), most severe first |
| Complete report | The full record | Every row of every table, every domain card, every alert with all its evidence, every IOC; choosing it ticks every section |

*Alerts listed* sets how many alerts the Alerts section lists (in the High level overview also the detections under
Supporting evidence) and *IOCs listed* how many IOCs the IOCs appendix lists.

**IOC severity.** Each IOC takes the most severe alert behind it: an alert that cites the value in its evidence or
triggering IOCs (*Alert evidence*), or else an alert on one of its domains (*Domain alert*). IOCs are listed most
severe first, cited ones before inherited ones, with the number of alerts behind them; IOCs with no alert come last.

**Header.** Give it a title, the analyst, the organisation or case and a **description / summary** (what was
investigated, what you concluded, what you recommend). The report adds the run time, the analysis window and the time
span of the records, the targets, the data sources (lookups per source, how many came from the cache and how many
failed) and when it was generated.

**Sections.** Tick the sections to include; **Select all** and **Select none** tick or clear them all. They follow the
app's menu:

| Part | Sections |
| --- | --- |
| High level | At a glance: key numbers (alerts per severity, highest risk, high-risk domains, distinct DIFs, primary threat driver, verdicts), the most severe findings, VPNDB and BGP highlights, linked domains · Needs attention: the critical and high alerts per domain, then everything else to act on, most severe first (domains marked Malicious or Suspicious, high-risk domains, new alerts, BGP findings, VPN / proxy / Tor exits, takeover-prone and dead-end CNAMEs, self-signed certificates, new or expiring domains and certificates, suspicious subdomains, strongly linked domains, failed lookups), each linking to its section |
| Overview | Summary (domains with risk drivers, analysis details, top alerts, alerts by category, shared infrastructure, activity per week, lifecycle and data health, new since the last analysis) · Certificate profiles (certificate families and anomalies across the run; the certificates that stand out most: anatomy with the flags under their fields, shape and issuer baseline, related certificates) · Domain profiles (risk radar, DIF ledger with the closest DIF, a card per domain: registration, hosting IPs, VPNDB, BGP routing, latest DNS records, alerts) · Alerts (heatmap, ATT&CK treemap and techniques, DomainTools risk components, alerts by severity, alert types) |
| Infrastructure | DNS & hosting (hosting map and Domain → ASN → IP flow, change events, IP map, query volume, infrastructure graph and clusters, domain hopping, TXT apps) · VPNDB · Tor network · BGP (findings, hosting IPs, routing map, origin timeline, AS paths, networks, VPNDB match, neighbours) · CNAME chains · DNS resolution (dangling records, graph, warnings, resolution tree, origins) · Certificates |
| Hunt | Hunt map (when the run belongs to a saved hunt) · Hostname inventory · Subdomain triage · Domain similarity (pairs, matrix, clusters with their shared indicators) |
| Supporting evidence | Every active detection with its threat logic, triggering IOCs and evidence records · Data sources |
| Appendices | IOCs ranked by severity, as many as the type and *IOCs listed* allow · All lookups (as queries, CLI and curl commands; off by default) |

Raw data is limited to the facts behind the detections; other raw records are in the data export below, to share as
needed. A table that is cut says how many rows it left out.

**The page.** A sidebar lists every part and section: click one to jump there, or type in *Find a section* to narrow
the list; the section you are reading is highlighted. Each section is a card that folds on a click on its title;
*Expand* and *Collapse* fold or open them all and *Print* opens them all and prints. Click a column header to sort a
table; tables over 12 rows have a filter box. On a phone the sidebar opens from *Contents*. Printing hides the sidebar
and starts each part on a new page.

**Charts** are the app's own, interactive: *embedded* (works offline, about 5 MB), *loaded from the internet* (small
file) or *no charts* (tables only). Graphs (AS paths, CNAME chains, similarity clusters) are drawn by viz.js from the
internet; offline their tables are still there. A section without data says so in one line, and a section that fails
to build says so without losing the rest of the report.

#### Export & report

The **Export & report** page (*Data* menu) holds every export of the run. The Alerts page links to it with
**Export detections, IOCs and reports**. Besides the analysis report and the *Confirmed indicators*, it has the
detections (CSV), IOCs (CSV / JSON), a STIX 2.1 bundle and the evidence report (HTML / Markdown); see [Suppressions
and exports](USER_GUIDE.md#suppressions-and-exports).

It also downloads the run's data for sharing with other teams, without charts. Tick what to export (**Select all** /
**Select none** tick or clear every item):

| Group | Items |
| --- | --- |
| IOCs | Indicators (domains, IPs, name servers, certificate hashes), Certificate hashes by hostname |
| Tables | Detections (with structured evidence), Risk profiles, Hostname inventory, CNAME chains, Reverse CNAME, VPN / proxy / Tor (VPNDB), CIDR ranges, CIDR addresses and CIDR IPs (VPNDB), Exit history, Neighbouring ranges and Hosting networks (VPNDB), Other domains on dedicated exits, Data source status, Lookup queries |
| Raw data | Passive DNS records, Domain History changes, Certificates, Certificate events, CT log events, Certificate co-occurrence, Iris Investigate responses, VPNDB responses |

Choose **CSV** (opens in a spreadsheet; lists and nested values are written as JSON text) or **NDJSON** (one JSON object
per line, nested values kept; loads into SIEMs and `jq`). Iris Investigate and VPNDB responses are nested, so they are always
NDJSON. One item downloads as a single file; several download as a ZIP with one file per item plus `manifest.json`
(targets, selected domains, analysis window, row counts). Items without rows are left out.

Timestamps are UTC. Raw data follows the analysis window and the toolbar filters; the hostname inventory and its
certificate links cover the full collected history; detections leave out suppressed alerts. Offline datasets
(*Save offline copy*, see [Offline datasets](#offline-datasets)) are a different thing: they hold everything a run collected, in the app's own format, so the run
can be re-analyzed later.

### International domains

DNS, passive DNS (DNSDB), certificates (Certificate API and Iris), Iris Investigate and Domain History all store
internationalized names in their ASCII **punycode** form: `bücher.de` is `xn--bcher-kva.de`, and a certificate for it
lists `xn--bcher-kva.de` and `*.xn--bcher-kva.de`. So every lookup uses that form.

- **Input:** type a name either way. A Unicode name (`bücher.de`, `shop.münchen.de`, `*.bücher.de`, or after `cn:` /
  `san:`) is converted to punycode before the lookups; the sidebar lists each conversion
  (`bücher.de` → `xn--bcher-kva.de`). Look-alike characters are converted too: `аpple.com` with a Cyrillic `а` becomes
  `xn--pple-43d.com`, which the lookalike rules then flag.
- **Reading:** the Summary's domain table adds a **Unicode** column whenever a domain is internationalized, and the
  Domain profile's domain list shows both forms (`xn--bcher-kva.de (bücher.de)`). Turn on **Show international
  domains in Unicode** (sidebar → **Analyst options**) to show every `xn--` name in Unicode on every page: tables,
  raw records, text, chart labels, legends and the domain filter.
- **What stays ASCII:** the data itself. Filters and searches match the ASCII form (type `xn--` to find every
  internationalized name), and exports, downloads, the copyable queries and commands (*Lookup queries*, Iris searches)
  and editable tables keep the punycode the APIs and other tools need. The documentation shows its examples as written.


## VPN, residential proxy and Tor (VPNDB)

VPNDB answers which VPN or proxy provider operates behind an IP, prefix or ASN. With a VPNDB key ([Credentials](INSTALLATION.md#credentials)) every live run asks VPNDB which VPN, residential
proxy or Tor operator is behind the IPs the analyzed domains use: the IP targets, then each domain's current Iris IPs
and its passive DNS addresses, most recently seen first (public IPv4 only, no CDN addresses). It runs in one bulk
request after passive DNS, then fetches the full verdict and weekly history of the exits it finds. The verdicts are
saved with the run and with *Save offline copy*, so offline datasets keep them.

The check is on in every use case, each with its own budget (Settings → Collection options → VPNDB, and per use case
on Settings → Collection options):

| Use case | VPNDB hosting IPs per run | VPNDB full verdicts per run | VPNDB neighbourhood and leads |
| --- | --- | --- | --- |
| Map related infrastructure, Hunt C2 infrastructure, Report & export evidence | 500 | 50 | on |
| Triage a suspicious domain | 100 | 20 | on |
| Phishing & lookalikes, Monitor changes | 200 | 20 | off |
| Subdomain takeover check | 100 | 10 | off |
| Check IP addresses (VPN, proxy, Tor) | IP targets | 100 | (VPNDB only) |

Each hosting IP is one VPNDB query, each full verdict two (verdict and history), each neighbouring range or network
one; a demo account allows 30,000 queries a day. The sidebar shows the budget of the next run, e.g. *VPNDB 500/50*.

After the verdicts the run combines VPNDB with the other sources (same VPNDB key, small extra quota):

| Combination | What is looked up | What it answers | Cost per run |
| --- | --- | --- | --- |
| Passive DNS × VPNDB history | The weekly history of each anonymizer exit (`/ip/{ip}/history`) | Was the address an exit *while* the domain resolved to it? An address that became an exit after the domain left it is reused hosting: it is shown, but raises no exit alert | 1 query per exit, up to 50 |
| Iris × VPNDB | Nothing extra: Iris already reports how many domains sit on each IP | *Iris cross-check*: a dedicated exit with few Iris domains is a **strong pivot**, a shared one with thousands is noise; network or country disagreements between Iris and VPNDB | none |
| Iris / passive DNS × VPNDB ranges | The /24 around each hosting IP that is not an exit, and each current Iris hosting network (ASN) | Is the domain hosted among VPN or proxy exits, or on a VPN provider's own network? | 1 query per /24 (up to 30) and per ASN (up to 20) |
| VPNDB × passive DNS (DNSDB) | DNSDB reverse lookup (`rdata/ip`) on each **dedicated** exit | Other domains on the same customer's exit: leads to analyze. Shared exits are skipped | 1 DNSDB query per dedicated exit, up to 10 |
| Tor network (VPNDB `/tor`) | The Tor overview: relays, exit addresses and each network's, country's and prefix's share of Tor exit traffic | Do the run's hosting networks carry Tor exit traffic? Where does an IP sit in the Tor network? | one call, not counted against the quota |

The Tor overview is network-wide context, fetched once per run whether or not an IP is in Tor. A Tor IP needs no
extra lookup: the bulk request marks it Tor, and its full verdict (`/ip/{ip}`, fetched for every exit within the
budget) carries its Tor data from the Tor Project's lists: exit first and last seen and whether it exits now, each
relay at the address (nickname, role, flags, first seen, share of Tor exit traffic, operator family size), and the VPNs
whose Tor feature leaves through it. These are columns of the verdict table and lines of the IP card. The app does not
page through the whole relay list (`/tor/relays`).

- **VPNDB** (Infrastructure menu) is the page for all of it, in tabs. Each tab starts with **How to read this**: a
  few plain-language points on what the tab shows and what to look for.
  - *Overview*: counts per category, a **domain → provider → exit** flow, a **domain × category** heatmap, exits per
    provider, a map of exit countries, and the exits table (select a row for the IP in full, see below), with *VPNDB
    alerts* and *Download the verdicts*; *Show every checked IP* lists all of them.
  - *Exposure timeline*: answers *was the IP already a VPN / proxy exit while the domain used it?* One bar per
    domain and exit IP for the time the domain pointed to it (passive DNS, whole history); yellow diamonds are the
    weeks VPNDB saw the IP working as an exit. A **red** bar: yes, used while it was an exit (what the exit alerts are
    based on). A **green** bar: no, the IP was an exit only before or after (the address was reused), so no exit
    alert. **Grey**: unknown, no weekly history.
  - *Iris cross-check*: the IPs the domains use today that VPNDB also knows. *Iris domains* is how many domains share
    the IP: few on an exit means one owner, so its other domains are worth checking (**strong pivot**); thousands
    means a busy shared VPN exit whose other domains belong to strangers (**noise**). *Disagreement*: Iris and VPNDB
    put the IP in a different network or country, usually because the VPN shows a fake location or the IP changed
    owner.
  - *Neighbourhood*: the /24 ranges around the hosting IPs and the hosting networks, with their known exits.
  - *Leads*: the other domains on dedicated exits, each with *Analyze*.
  - *CIDR ranges*: one grid per range (one cell per address: measured exit, interpolated, none), then the range cards.
- **Tor network** (its own page under *Infrastructure*, provided through VPNDB's `/tor` overview): network-wide
  statistics, not verdicts on your IPs. Relays, exit relays and addresses, exit networks, new exits in 30 days, how
  concentrated Tor exit traffic is, the run's hosting networks that carry Tor exit traffic, and the largest exit
  networks, countries and prefixes. Whether one of your IPs is a Tor relay or exit is on the VPNDB page and its IP card.
- **One IP in full.** Selecting a row in any VPNDB table (VPNDB page, Summary, Domain profile, the IP check cards)
  opens a card with five tabs:
  - *Verdict*: category, provider, every provider with its share, confidence and how it was reached, Tor role,
    sharing, IOC value, infrastructure, network, ASN, country, location mismatch, last seen, method, public lists,
    and a *Profile of …* button for each domain on it;
  - *Full VPNDB answer*: VPNDB's whole `/ip` answer as tables (fields, attribution, evidence, tunnel, Tor relays,
    feeds ...) and as JSON. An IP the run only has the bulk summary of has **Fetch the full verdict and weekly
    history** (2 VPNDB queries, shown for the session);
  - *Weekly history*: first and last week, the weeks with exit evidence (probe, scan, interpolated) as a chart, and
    the providers seen on the address;
  - *In this run*: the domains that resolved to it with names and first / last seen (full history), Iris
    Investigate (domains on the IP, ASN, ISP, country), its /24 and network with their known exits, and the CIDR
    targets it is in;
  - *Tor network*: its network's, prefix's and country's share of Tor exit traffic.
- **DNS & Hosting** opens with a small VPNDB card (IPs checked, a pill per exit category) and a link to the VPNDB
  page, above its tabs (*Timeline*,
  *Subdomains & IPs*, *Web & TXT*, *Campaign & hosting*; only the open tab is drawn).
- **Summary**: a *VPNDB* column in the Domains table and *VPNDB* tiles in the Overview
  (see the Summary walkthrough above).
- **Domain profile**: its own *VPNDB* card, apart from the Iris Investigate cards:
  every checked IP of the domain, exits first, with **Seen in** (*Iris (now)*, *passive DNS* in the window, or
  *passive DNS (before the window)*) and VPNDB's category, provider, confidence, sharing, IOC value, Tor role,
  network, country, last seen, location mismatch and how the confidence was reached.
- **Alerts** (category *Hosting & DNS Providers*), for IPs the domain resolved to in the analysis window or resolves
  to now (Iris); an IP only seen before the window is listed but does not alert:
  - *Domain on Tor Relay / Exit Node*: High for a Tor exit, Medium-High for a guard or middle relay that does not
    exit traffic; always High confidence (Tor Project data). It counts only when the Tor exit lists date the address
    as an exit while the domain used it, and calls out exits that started in the last 30 days. The IOCs list the
    relays, the exit dates, the share of Tor exit traffic, the operator's family size and the VPNs whose Tor feature
    exits there.
  - *Domain on Residential Proxy Exit* (High) and *Domain on VPN / Proxy Exit* (Medium-High): the domain resolves to
    that kind of exit. Confidence is VPNDB's for the IP.
  - *Domain on Dedicated Anonymizer Exit* (High): an exit few customers share (VPNDB sharing LOW or IOC value HIGH),
    such as a dedicated VPN IP: unlike a shared exit it points to one customer, so it is worth pivoting on.
  - *Hosting Moved onto Anonymizer Exit* (Medium-High): the domain used ordinary hosting first and its newest
    addresses are exits.
  - *Domain Rotates Across Anonymizer Exits* (Medium-High): three or more exits, or exits of two or more providers.
  - *Newly Registered Domain on Anonymizer Exit* (High): a Newly Registered Domain already on an exit.
  - *Anonymizer Exit Shared by Analyzed Domains* (Medium-High): two or more of your domains on the same exit, one
    that is not a shared exit (shared exits are left out: unrelated customers use them too).
  - *Hosted Among Anonymizer Exits* (Medium): the domain's own IPs are not exits, but their /24 holds known exits, or
    the hosting network is one VPN provider's (single tenant with 25 or more known exits).
  - *Hosted Among Tor Exits* (Medium): the domain's own IPs are not Tor relays, but sit in a Tor exit prefix (Medium
    confidence) or on a network carrying 0.5 % or more of Tor exit traffic or 10+ exit addresses (Low), by the Tor
    overview.

  With VPNDB's weekly history of an exit, these alerts only count it when it was an exit while the domain used it.

  All of them count towards the *App & C2 Footprint* risk vector. See [How the VPNDB rules
  work](USER_GUIDE.md#vpndb-anonymizer-rules).
- **Confirmed indicators** show each IP's VPNDB verdict. A **shared exit** (VPNDB rates its IOC value LOW or its
  sharing HIGH: many people leave through it) identifies the service, not the actor, so it is left out of the CSV, MISP
  and STIX downloads unless you tick *Include shared VPN / proxy exits*; included, MISP marks it `to_ids: false`.
- **Evidence → Records** ends with *VPNDB Responses*: every VPNDB answer of the run as received, one row per lookup
  (endpoint, target, status, records, cached at). Select one to see it as tables: its fields flattened
  (`asn.number`, `sharing.level`), then each list it holds (the bulk `results`, a range's `addresses`, an exit's
  weekly history, the attribution), the JSON as received, and a JSON download.
- **Evidence → Lookup queries** has a *VPNDB* tab (and an *IrisQL* or *CertsQL* tab for a run started from those pages): each VPNDB request with its endpoint, the path or the IPs sent, and the curl
  command to send it again.
- **Export & report** has the VPNDB table, *Exit history*, *Neighbouring ranges*, *Hosting networks* and *Other domains on
  dedicated exits*, and **Data sources** lists every VPNDB and DNSDB lookup.

### Checking IP addresses only

**Check IP addresses (VPN, proxy, Tor)** (Start page) turns on *Only the VPNDB IP check*: VPNDB is the only source,
for IP addresses and CIDR ranges. Enter IPv4 or IPv6 addresses (and ranges, see below) and click **Analyze**; domain
targets on the list are skipped and Data sources says so. The run makes one bulk request for every IP target, then
fetches the full verdict of each IPv4 target (up to 100).

- **Summary** shows one card per IP: category and provider, every provider VPNDB attributes it to with its share,
  VPNDB's confidence and how it was reached, Tor role, sharing and IOC value, network, ASN, country and a
  claimed-vs-real location mismatch, with a button to its alerts and to Export & report.
- **VPNDB** has the same verdicts as charts and tables, and *CIDR ranges* the range grids.
- **Alerts**: the VPN / proxy / Tor alerts are raised on the IPs themselves (there is no domain to weigh, so the
  compound rules and the exit history do not apply).
- **Evidence** (*Records* and *Lookup queries*) lists every VPNDB answer and request.

IPv6 addresses are answered *not collected* (VPNDB gathers IPv4 only). This use case asks VPNDB only, and its Summary
says so. In any other use case, IP and CIDR targets are looked up in every source that takes addresses (see [CIDR
ranges](#cidr-ranges) and [IP and range targets](#ip-and-range-targets)).

### CIDR ranges

A target in CIDR notation (`104.21.59.0/24`, `2a00:1450::/32`, also defanged or not aligned: `104.21.59.7/24` is read
as `104.21.59.0/24`) is a range, not an address. In every use case but *Check IP addresses* it goes to each source
that takes a range:

| Source | Asked | What comes back |
| --- | --- | --- |
| Passive DNS (DNSDB) | `rdata/ip/104.21.59.0,24` (your DNSDB limit) | Every name that resolved into the range, and when |
| Iris Investigate | IrisQL `ip greater_than_or_equal` the first address `AND ip less_than_or_equal_to` the last, riskiest first (500 per target) | The domains whose current IPs are in the range. Iris refuses a range matching more than 10,000 domains: Data sources says so; search a smaller range, or open it in IrisQL and narrow it |
| Certificate Search | `san_ip_v4 between ["104.21.59.0", "104.21.59.255"]` | Certificates naming an address in the range |
| BGPDB | `ip` of the first address, then `prefix/104.21.59.0/24` | The announcement covering the range (prefix, origin, RPKI / IRR), and every prefix announced inside it, by whom |
| VPNDB | As below | VPN / proxy providers in the range, and its addresses |

Certificate events and Domain History take single addresses or domains, so they skip ranges. IP targets go to the
same sources one address at a time (plus certificate events), and an address you enter is looked up in BGPDB and
VPNDB even on a CDN, which the run otherwise leaves out for a domain's hosting.

In VPNDB (with the VPNDB check on, or in *Check IP addresses*) a range gets:

- **the range's verdict** (one query): which VPN or proxy providers have exits in it and their share, how many exits
  VPNDB knows there and what share of the range that is, whether one provider holds it (single tenant), the announced
  prefix around it, ASN, countries and the public lists that name it;
- **the addresses VPNDB exited through in it** in the last 30 days (observed only: VPNDB can also fill the rest of a
  range in from its prefix, which would only repeat the range's providers), up to 200 per range (each row counts as a
  query, and a demo account allows 2,000 list rows a day): each with its providers, pool (residential / datacenter),
  tunnel protocol, first and last seen. VPNDB lists addresses for IPv4 ranges of /12 or smaller;
- **every address of the range, one row per IP**, for IPv4 ranges VPNDB knows exits in, up to 1,024 addresses per
  range (a /22) and 4,096 per run, in one bulk request: category, provider, confidence, method, ASN, country, the
  lists that name it, plus pool, tunnel and probes for the addresses VPNDB's probing exited through. VPNDB marks
  the addresses it did not see itself *interpolated*: attributed from the range's measured share (e.g. 46 of 256
  measured gives the other 210 medium confidence); the card counts measured and interpolated exits apart and lists
  the measured ones first. Each address
  counts as one VPNDB query (a /24 is 256). Ranges VPNDB knows no exit in are not expanded, and neither are IPv6
  ranges (VPNDB does not collect IPv6).

The bulk answer is a summary per IP; sharing, IOC value and Tor role come from the full single-IP verdict, so enter an
address on its own for those.

At most 20 ranges are looked up per run. The Summary and the VPNDB page (*CIDR ranges*) show a **CIDR ranges** table with one card per
range holding its per-IP table (exits first), and Export & report has *CIDR ranges*, *CIDR addresses* and *CIDR IPs*. A single-address range (`/32`, `/128`) is a plain IP.

### IP and range targets

With an IP or CIDR target, the Summary has an **IP and range targets** table after the domains: one row per address or
range with the names passive DNS saw on it (and when last), the domains Iris has on it (and how many are high-risk),
the certificates naming it, its prefix, origin network and RPKI / IRR status, the prefixes announced inside a range,
and its VPNDB verdict. Select a row for its names and Iris domains, **Open in IP profile** for everything on it (see
[IP profile](#ip-profile)), and **Analyze N domain(s)** to run the riskiest Iris
domains and the passive DNS names as a new run linked to this one (Hunt map). The BGP page has the routing, and the
CIDR's inside prefixes are on *More-specific prefixes* (Covering Range = the range). A run with only IP or CIDR targets
gets no domain alerts: the domain rules need domains, so analyze the domains found on them.

*Not observed* is not an all-clear: VPNDB only knows the exits it measured or that public lists name, and it does not
collect IPv6, so IPv6 addresses are not sent.

## BGP routing (BGPDB or RIPEstat)

BGP routing comes from BGPDB, RIPEstat or both, picked under **Settings → Collection options → BGP routing**:

| Choice | Routing from |
| --- | --- |
| **Both** (default) | BGPDB and RIPEstat. With a BGPDB host that answers, the alerts use BGPDB; when BGPDB is not available (no host, or off the DomainTools network or VPN), RIPEstat |
| **RIPEstat only when BGPDB is not available** | BGPDB; RIPEstat only when BGPDB gives no routing (no host, or no answer) |
| **BGPDB only** | BGPDB; without a host, no routing |
| **RIPEstat only** | RIPEstat, even with a BGPDB host |

When a run has routing from both, the BGP page and the IP profile's *BGP routing* card show a **BGPDB | RIPEstat**
switch. It changes what the tables and charts show; the choice is kept from one page to the other. The alerts and the
*BGP Routing* risk vector always use the first source (BGPDB when it answered); the page says so when the switch
shows the other one (*The alerts use BGPDB*). With one source, the page names it (*Routing from BGPDB* / *Routing
from RIPEstat*). The tables and findings are built the same way for both.

### BGPDB

BGPDB is an internal DomainTools service holding the BGP routing table history of about the last 30 days. With its
host entered under Settings → API credentials (or the `bgpdbq` tool's `~/.bgpdbq.conf` in place), every live run looks
up the hosting IPs there (see the collection option above; it needs the DomainTools network or VPN). Four lookups,
the same as the `bgpdbq` tool's commands:

| Lookup | For | What comes back |
| --- | --- | --- |
| `ip/<a /24>` | Each /24 (IPv6 /48) the hosting IPs fall in, one query for all of its addresses | Every prefix covering them and each network (origin AS) that announced it: first / last seen, updates, route collectors, RPKI and IRR validity, RIR allocation (registry, date, country), score. Each IP keeps the prefixes that hold it |
| `route/<prefix>?hops=2` | The 30 busiest prefixes | The AS paths towards it cut to their last two hops, upstream → origin (100 kept), with collectors and peers: one row per **upstream**, and a prefix usually has several. Prepending (`AS17318(x4)`) is dropped and the paths it split are merged |
| `asn/<asn>` | Up to 40 origin and upstream networks (origins first) | RIR registration date and country, name, visibility, upstream and downstream neighbour counts |
| `prefix/<prefix>` | Up to 10 of the run's announced prefixes (the busiest; e.g. the /22 the `ip` answer named) and the CIDR targets | Every more-specific prefix announced inside it, and by whom |

### RIPEstat

[RIPEstat](https://stat.ripe.net/) is RIPE NCC's public data service: the BGP routing seen by the RIPE RIS route
collectors, years back, and registry data from all five RIRs. It needs no key or account. The addresses and networks
looked up are sent to RIPE NCC, which asks for a reasonable request rate, so a run looks up at most 50 hosting IPs
there, and the answers are cached for 6 hours (*Settings → Storage & cache → RIPEstat*).

| Data call | For | What comes back |
| --- | --- | --- |
| `routing-history` | Each hosting IP | Every prefix covering it and each network that announced it in the last 90 days, with when RIS first saw that announcement (years back) and how many RIS full-feed peers see it |
| `routing-status`, `rpki-validation` | Each prefix in use, and each of its origins | IRR route objects of each origin, RPKI validity (the ROAs deciding it), the more-specific prefixes announced inside it |
| `whois`, `rir-stats-country` | Each prefix and network | The RIR, the registration date of the registry object, the country |
| `looking-glass` | Up to 15 of the busiest prefixes | The AS paths the RIS peers see now, cut to upstream → origin |
| `as-overview`, `asn-neighbours` | Up to 20 origin and upstream networks | The network's name; for origins, how many upstream (left) and downstream (right) neighbours it has |

How it differs from BGPDB:
- **First Seen is the real age.** BGPDB keeps about 30 days, so an older announcement starts on the window's first
  day. RIPEstat goes back years: *Announced since 2009* is what it says, and *Newly Announced Prefix* is only
  raised for a prefix that is really new.
- **Updates** of an origin is the number of periods RIS saw the announcement. **Collectors** is the number of RIS
  full-feed peers that see it (a well-routed prefix: about 300).
- **AS paths** are RIS's view now. Their First Seen is the oldest path change among the peers.
- **More-specific prefixes** have no dates and no RPKI / IRR check.
- **Resolved addresses** (the DNS resolution page's *Look up the routing*) still need BGPDB.

If RIPEstat does not answer 3 requests in a row (no internet connection), the run skips the rest, with one row on
Data sources (*RIPEstat stopped*).

### Registration and abuse contact

With **Registration and abuse contact of each hosting IP (RIPEstat)** on (Settings → Collection options → BGP
routing; on by default), a run also looks up each hosting IP (up to 50) in RIPEstat, whichever source the routing came
from:
- `whois`: the network object in its RIR's database: range, net name, organisation, description, type (*ASSIGNED
  PA*, *Direct Allocation*, …), country, registration date. People, phone numbers and postal addresses in the answer
  are not taken.
- `abuse-contact-finder`: where to report abuse of the address.

They are shown on the BGP page's **Registration** tab and the IP profile's **Registration** card, and exported as
*IP registration (RIPEstat)*.

### The BGP page

**The BGP page** (Infrastructure → BGP) opens with a summary bar (how many IPs, prefixes and origin networks, the
source and a pill per finding) and an **In brief** card: who announces the hosting (the top networks and their IP
counts), how many usual announcements RPKI or IRR authorize, and the three worst findings in a sentence each. Then
nine tabs, each with *How to read this*:

1. **Overview**: the routing findings (also alerts) and one row per hosting IP with its prefix, usual origin, status
   (*Valid*, *Unauthorized*, *Not in RPKI / IRR*), how many networks announced it, RIR and Iris country, and its
   upstreams (up to 4, the most route collectors first).
   Select an IP for every origin, AS path and network BGPDB knows for it, with the lookups as curl commands.
2. **Routing map**: domain → prefix → origin network → each of its upstreams as a Sankey (unauthorized flows in red),
   and the upstream → origin paths towards one prefix as a graph (prefixes with an unauthorized origin listed first; thicker arrows: more
   collectors).
3. **Origin timeline**: one row per prefix and network, from first to last seen; green authorized, red unauthorized.
   A short red bar under a long green one is a hijack or a route leak.
4. **Networks**: the origin and upstream networks, their RIR registration (age), visibility and neighbours, with a
   chart of age against visibility (the last year shaded).
5. **More-specific prefixes**: every prefix announced inside the run's prefixes and CIDR targets: carved out by the
   same origin (traffic engineering, or the operator's other space: leads), by another origin (a customer's
   sub-allocation) and unauthorized ones (a more-specific hijack: the more specific route draws the traffic). Nothing
   listed for a prefix means nothing smaller is announced inside it.
6. **VPNDB match**: the run's VPN / proxy / Tor exits with their routing, and the origin networks that carry exits
   (with VPNDB's known exits on them). **Open VPNDB filtered to these** opens the VPNDB page with every tab narrowed
   to those networks and exit IPs: the toolbar shows a **BGP focus** control and *Filters applied* says *Filtered from
   BGP*; **Clear BGP focus** or **Reset filters** shows everything again. **VPNDB page (everything)** opens it
   unfiltered.
7. **Resolved addresses**: the addresses the [DNS resolution](#dns-resolution) reached beyond the hosting IPs (CNAME,
   MX and NS targets, SPF hosts), with the records that reach them and their prefix, origin, RPKI, IRR, other origins
   and route collectors; unauthorized and barely visible first, as CSV. They are looked up on the DNS resolution page.
8. **Registration**: each hosting IP's registry network object and abuse contact (RIPEstat), with how many
   organisations, how many have an abuse contact and how many ranges were registered in the last year; select an IP
   to open it in the IP profile, or download the table as CSV.
9. **Responses**: every BGPDB or RIPEstat answer as received with its URL, the DNS resolution's included (their Detail
   starts with *DNS resolution*); select one for its curl command. *Evidence → BGPDB Responses* has the same answers.

When the BGPDB host does not answer (off the DomainTools network or VPN), the stage stops after 3 lookups in a row
without an answer: the rest are skipped with one row on Data sources (*BGPDB stopped*), so the run loses seconds, not
minutes. Lookups already in the cache still count.

The **Overview** tab ends with **Other domains in Iris on**: pick one of the run's origin networks or prefixes and
**Open in IrisQL** for the domains Iris sees there (`asn matches "13335"`, or the prefix's first and last address);
edit, then **Search**. **Narrow to** adds conditions first, *Created in the last 30 days* by default: a CDN or cloud
network matches far more than the 10,000 domains Iris accepts per query. Clear it for a small prefix or network.

Elsewhere in the app:
- **Domain profile**: a *BGP routing* card per domain (its IPs, prefixes, origin networks and their age, routing
  findings).
- **Tor network**: every network the run saw (hosting from VPNDB and Iris; from BGPDB the origins, unauthorized
  origins, upstreams on the AS paths and origins of more-specific prefixes) matched against the Tor exit networks, with *Seen as*.
  *Hosted Among Tor Exits* takes the hosting network from BGPDB's origin when there is one, and a Tor-exit network that
  announced a hosting prefix without authorization raises *Unauthorized Origin Is a Tor Exit Network*.
- **Alerts → MITRE ATT&CK**: the BGP alerts map to T1557 (Adversary-in-the-Middle, Credential Access), T1583 and
  T1090; the technique table names each technique and the rule categories it was detected from (*BGP Routing*).
- **Risk**: the *BGP Routing* risk vector (radar and Unified Risk) for domains BGPDB answered for.
- **Evidence → Records → BGPDB Responses**: every answer as a table of records, as received, and as a download;
  **Evidence → Lookup queries → BGPDB**: each lookup as a `bgpdbq` and a curl command; **→ RIPEstat**: each data
  call as its URL and a curl command.
- **Results toolbar → Network**: keep only the domains on chosen origin networks.
- **Exports**: the IOCs hold each domain's origin networks (`autonomous-system`) and announced prefixes
  (`ipv4-prefix` / `ipv6-prefix`, source *BGPDB*) as context, with the routing findings that name them. MISP gets them
  as `AS` and `ip-dst` attributes with `to_ids: false`; the STIX bundle only carries a network or prefix that a routing
  finding names (an unauthorized origin, for one), as `anomalous-activity`, never as malicious on its own.
- **Runs**: *Hosting Moved to a New Network* compares each domain's routing with its latest earlier saved run.

The Summary's Overview has **BGP routing** tiles (IPs routed, prefixes, origin networks, routing findings) with a pill
per finding, DNS & Hosting a small BGP card with the same pills, and each Hunt map box a BGP line. The few sentences
on who announces the hosting and the worst findings are the **In brief** card at the top of the BGP page. Export & report has *BGP routing per IP*, *BGP routing findings*, *BGP origins*, *AS paths*, *BGP
networks* and *More-specific prefixes*. How the findings are decided is in the
[User Guide](USER_GUIDE.md#bgp-routing-rules).

Reading it right:
- **RPKI decides**, IRR only when RPKI has nothing. *Not in RPKI / IRR* is common and not a finding on its own.
- **30 days**: a prefix first seen on the first days of BGPDB's window is *at least that old*, never new.
- **`/24+`** in a prefix means the more-specific announcements inside that block.
- **Orange = private AS at one collector.** A private or reserved AS number (AS0, AS23456, 64496–65535,
  4200000000+) seen by one or two route collectors is that collector's peer leaking its internal AS, not a hijack:
  shown in orange, never a finding.
- **Bring-your-own-IP.** Clouds and DDoS-protection networks (Cloudflare, AWS, Google, Microsoft, Akamai, Fastly,
  Imperva, Oracle) announce their customers' space while the registry often still names the customer: such an
  "unauthorized" origin is Low or Medium, with *likely bring-your-own-IP or DDoS protection* in the detail. The list
  and the other values the routing rules use are in the [Reference](REFERENCE.md#other-built-in-values).
- **Colours on the Routing map.** A flow takes the colour of its usual origin; a prefix box takes the colour of the
  worst origin ever seen for it. A green flow into a red box means the usual origin is authorized but another network
  announced the prefix at some point (the thin red link to it).
- **CDN addresses are not looked up**: their routing is the CDN's, the same for every customer.

## Certificate inputs

Besides domains and IPs, the target box accepts certificates. They are looked up first, and the domains and IPs their
certificates cover can then be analyzed like any other target.

| Input | Recognized as | Looked up with |
| --- | --- | --- |
| 64 hexadecimal characters (colons allowed, e.g. `AB:CD:…`) | Certificate SHA-256 | Certificate Search (`sha256`) and Certificate Events for the fingerprint. If no certificate matches, it is retried as a public key SHA-256. |
| 40 / 32 hexadecimal characters | Certificate SHA-1 / MD5 **or** serial number: a 20- or 16-byte serial has the same length | One Certificate Search matching either field (`sha1` / `md5` or `serial_number`); the results note when it matched as a serial |
| Other hexadecimal values of 8–42 characters (`0x` and colons allowed) | Serial number | Certificate Search (`serial_number`) |
| `sha256:` / `sha1:` / `md5:` + value | The same, stated explicitly | As above |
| `spki:` + 64 hex | Public key SHA-256 | Certificate Search (`public_key_sha256`): every certificate reusing the key |
| `serial:` + value | Serial number (colons and spaces ignored) | Certificate Search (`serial_number`) |
| `cn:` + text | Subject common name, exact | Certificate Search (`subject_common_name equals`) |
| `cn~:` + text (3–63 characters) | Subject common name containing the text | Certificate Search (`subject_common_name contains`) |
| `san:` + hostname, wildcard or IP; or a bare `*.example.com` | Subject Alternative Name | Certificate Search (`san_dns` / `san_ip_v4` / `san_ip_v6`) |
| Text that is not a domain, IP or hash, e.g. `DomainTools LLC` | Subject organization containing the text (exact when shorter than 3 or longer than 63 characters) | Certificate Search (`subject_organization contains`) |
| `org:` + text | Subject organization, exact | Certificate Search (`subject_organization equals`) |
| `org~:` + text (3–63 characters) | Subject organization containing the text | Certificate Search (`subject_organization contains`) |
| `issuer:` + text | Issuer common name or organization, exact | Certificate Search (`issuer_common_name` or `issuer_organization`) |

A prefixed line is read whole, so values may contain spaces (`cn: Kubernetes Ingress Controller Fake Certificate`).
Without a prefix, words that are not domains (no dot), IPs or hashes are kept together as one organization search:
`DomainTools LLC` finds certificates issued to *DomainTools LLC*, and `DomainTools` also finds *DomainTools LLC*.
Text matching is case-insensitive; fingerprints, keys and serials are queried in lower and upper case. How each
value is searched can be changed before any API call (see step 1 below), so prefixes are optional. Plain domains already
search certificates by SAN, including subdomains, so `san:` is only needed for an exact hostname, a wildcard or an IP.

**How it runs**

1. **Review the searches** (no API calls yet). **Analyze** shows each recognized certificate detail with a
   **Search as** choice, e.g. a 32-character value defaults to *MD5 or serial* and can be switched to *Serial* or
   *MD5*, and a company name defaults to *Organization contains* and can be switched to *Organization* (exact),
   *CN contains* or *Issuer*. Values can be edited (e.g. shorten `DomainTools LLC` to `DomainTools`). Untick rows to skip them; the CertsQL for each search is shown under *CertsQL for N search(es)*. Values
   that don't fit the chosen field (e.g. a 64-character value searched as MD5) are flagged and block the search.
   Domains and IPs entered alongside are kept as entered. Click **Search certificates**.
2. **Choose the targets.** The searches run (up to 200 certificates per input). A table shows, per input, how many
   certificates and observations were found and how many targets they lead to. **Certificates found** lists each
   certificate (common name, organization, issuer, validation level, validity, SANs, SHA-256). **Derived targets** lists
   every domain and IP found:

   | Column | Meaning |
   | --- | --- |
   | Analyze | Tick to include the target; the first 10 (by default) are pre-selected, most certificates first |
   | Via | *SAN DNS* / *SAN IP*: named in a certificate's SANs. *CN*: the common name of a certificate without SANs. *Observed domain / hostname / IP*: where Certificate Events saw the fingerprint. |
   | Hostnames | How many full hostnames under the domain the certificates name (listed under **Hostnames**) |
   | Certificates | How many of the found certificates name the target |
   | Seeds | The certificate inputs that led to it |

   Targets are registrable domains. Shared CDN certificate names (e.g. Cloudflare's `sni.cloudflaressl.com`), private
   IPs and non-hostname common names are never offered.

   **Hostnames** (optional) lists every full hostname the certificates name, including wildcards, with its apex.
   Ticking **Focus** sets the run's starting [hostname focus](#hostname-focus), and analyzes the hostname's domain
   even if it is not ticked above. Domains are always looked up in full (every subdomain), so the focus loses no data
   and can be changed after the run.
3. **Analyze selected** runs the normal analysis on the entered and selected targets (at most 100 derived targets).
   **Cancel** at either step discards the certificate inputs; so does opening another page from the top menu.

The certificate records found in step 2 are complete (every field), and they are reused: they are added to the run's
certificate data, so a seed certificate is analyzed even when a domain's own certificate search would not return it.
Lookups repeated with identical parameters within the *Cache lifetime* (for example the SHA-256 events of a seed
certificate) come from the cache, not the API. Each analyzed domain still gets its own certificate search, because that answers a
different question: every certificate naming the domain.

Domains that share a found certificate are linked by the cluster logic as a **Strong** cluster, so *Group by:
Campaign Cluster* shows them as one incident. After the run, **Certificate inputs** (on the Data sources page) lists
each input with what it found and which analyzed targets came from it. Runs and offline datasets store their
certificate inputs and hostname focus: run history shows them as `cn:Acme VPN → a.com, b.com`, and a run with certificate inputs is
compared only with earlier runs of the same inputs and targets.

## IrisQL

**IrisQL** starts from a question instead of a target list: which domains match these registration,
hosting, certificate or web details? It runs an [IrisQL](https://docs.domaintools.com/api/iris/investigate/irisql/)
query on Iris Investigate (the same search as `domaintools iris_investigate --irisql ...`), lists what matches, and
analyzes the domains and IPs you pick. Open it with **IrisQL** in the top menu (next to Start), or **Find targets
with IrisQL** on the Start page. The query, its options and the last results are kept when you leave the page and
come back.

**Autocomplete in the query editor**

The query box suggests what can come next as you type (or press Ctrl+Space):

| Where the cursor is | Suggested |
|---|---|
| Start of a line | The fields, with their kind (text, date, number, ...); `AND` after a condition |
| After a field | Only the operators that field accepts (e.g. `NAMESERVER_DOMAIN` offers `MATCHES`, not `EXACTLY_MATCH`) |
| After an operator | What the value goes in, with the cursor inside and nothing to delete: `""` for text and dates, `[""]` for lists, nothing for a number. Where there are only a few values it opens a list to pick from instead: `true` / `false`, or `"The last 7 days"` / `"The last 30 days"` for `WITHIN`. CertsQL `exists` / `does_not_exist` take only `true`, so that one is written for you |

The box starts empty, with only the version line (`# IrisQL-1.0` / `# CertsQL-1.0`); *Start from an example* loads an
example into it. The version line stays first: if you delete it, or the whole query, it is put back. In a list
(`[""]`), type a comma after the last value to get the quotes for the next one: `["a",` or `["a,` inside the quotes
becomes `["a", ""]` with the cursor in the new quotes.

Enter or a click picks a suggestion, Esc closes the list, and Tab jumps past the closing quote or bracket. Fields, operators,
values, `AND` and comments are colour-coded; an operator the field doesn't accept is underlined in red. A line that a
warning below the box is about gets a marker in the margin (hover it for the warning). The query is taken when you
click outside the box (Search included) or press Ctrl+Enter (⌘+Enter on a Mac). The editor is bundled with the app, so it works without internet access.

**Step 1: search**

1. Write the query in **IrisQL query**, or pick one under **Start from an example** (it replaces the query). One condition per line,
   `FIELD OPERATOR value`, with `AND` on its own line between conditions; conditions on the same field without `AND`
   are OR'ed. Values are JSON: `"text"`, numbers, `true` / `false`, `["a", "b"]`. The `# IrisQL-1.0` line is added
   when missing.

   ```text
   # IrisQL-1.0
   domain contains "domaintools"
   ```

   ```text
   # IrisQL-1.0
   DOMAIN CONTAINS "bank"
   DOMAIN CONTAINS "finance"
   AND
   CREATE_DATE WITHIN "The last 30 days"
   AND
   RISK_SCORE GREATER_THAN 75
   ```

   Each field takes its own operators, and Iris answers *HTTP 400: Operator "…" is not supported for this field* for any
   other. The page checks this before you search and names the allowed ones. The common catches:

   | Field | Exact match | Not accepted |
   | --- | --- | --- |
   | `ACTIVE`, `NAMESERVER_DOMAIN`, `NAMESERVER_HOST`, `MAILSERVER_*`, `TLD`, `EMAIL*`, `IP`, trackers (`GA4`, `GOOGLE_ANALYTICS`, …) | `MATCHES` | `EXACTLY_MATCH`; `CONTAINS` (except `TLD IN`) |
   | `ISP_NAME` | `EXACTLY_MATCH` | `MATCHES` |
   | `DOMAIN`, `REGISTRANT_ORG`, `REGISTRAR`, `WEBSITE_TITLE`, `SSL_ORG` | `EXACTLY_MATCH` or `MATCHES` | — |
   | `TAGS` | `CONTAINS ["tag"]` | `MATCHES`, `EXACTLY_MATCH` |

   Absence is `FIELD EXISTS false`. Iris doesn't take CIDR ranges: list the IPs (`IP IN ["1.2.3.4", "1.2.3.5"]`) or
   use `IP GREATER_THAN_OR_EQUAL "1.2.3.0"` and `IP LESS_THAN_OR_EQUAL_TO "1.2.3.255"` on two lines with `AND` between them.
   A query that matches more than 10,000 domains returns nothing (HTTP 413, *Maximum 10000 returned*), whatever
   *Domains to fetch* or curl's `page_size` ask for: Iris never hands back the first 500 of a larger match. Narrow it,
   for example with `CREATE_DATE WITHIN "The last 30 days"` or `RISK_SCORE GREATER_THAN 75`. After that answer the
   results area offers **Add: Created in the last 30 days / 7 days**, **First seen in the last 30 days** and **Risk
   score above 70 / 90**: each adds the condition to the query (nothing is searched until you click Search).

   Common mistakes are flagged before anything is sent: no condition, `AND` at the start or end, two conditions
   on one line, or a `WITHIN` value that isn't `"The last N days"` (or weeks, months, years); Iris answers those with
   an error. Comment lines (`#`, `//`) stay in the box but aren't sent: the IrisQL reference has no comments besides
   the version line. `SSL_DURATION` takes its value in quotes (`SSL_DURATION GREATER_THAN "365"`). `MISC_EMAIL`,
   `HISTORICAL_EMAIL` and `HISTORICAL_FREE_TEXT` are suggested, but their operators aren't checked: Iris decides.
2. Set **Domains to fetch**: **Up to** a number (default 500, at most 5,000) or **All matches** (every page until the
   last match, stopping at 50,000). Pages of 500 are requested until that many, one Iris Investigate query each, so
   up to 500 is one request; the search never waits for more than it asked for. It limits what is fetched from a query Iris accepts (up to 10,000 matches), not how many
   may match. Set **Sort by** (Iris sorts before paging, so it decides which domains you get when more
   match), and **Pre-select the riskiest** (default 10).
3. Click **Search**. It works on the first click right after typing (the click takes the query), and a query with
   a warning is not sent. The same search within the cache lifetime costs no query. **Clear** empties the query and
   removes the last search's results from the page; otherwise both stay when you go to other pages and come back.
   The page is split in two: the query and its options on the left, and on the right *The same search outside the
   app*, which follows the query as you type (no request). Its tabs give the search as a *Python SDK CLI* command
   (`domaintools iris_investigate --irisql …`), a *Python SDK* script (`api.iris.iris_investigate(irisql=...)`) and
   *curl* (the same request without the SDK, the query as a `text/plain` body), without credential values (taken
   from `$DT_API_USERNAME` / `$DT_API_KEY`). The curl answer is piped to `jq .` and the Python prints it indented;
   without `jq`, drop ` | jq .` from the curl line. Each block has a **Copy** button.

**Step 2: pick and analyze**

After a search, *Last search* on the right sums it up (matching, fetched, cached or the queries used) with the query
it ran; when the query has been edited since, it says the results below are still from the earlier query.

The results, full width below, show how many domains match in Iris, how many were fetched, their hosting IPs and the queries used, and
say so when Iris has more matches than were fetched.

| Tab | Shows |
| --- | --- |
| Domains | Each domain with its risk score, active flag, create / first seen / expiration dates, registrar, registrant organization, TLD, IPs, ASNs, countries, name servers, website title and tags. Tick **Analyze** on the rows to look into; *Tick: 10 riskiest*, *All* (the first 100) and *None* set the ticks; with *Sort by* left on the Iris default the riskiest come first |
| IPs | The domains' current hosting IPs: how many listed domains use each (*Result Domains*), how many domains Iris has on it in total (*Iris Domains*; a large number is shared hosting), ASN, ISP, country and the domains. Tick the IPs to analyze as IP targets |
| Breakdown | Tiles: median risk score, domains at or above the high-risk cutoff (Settings), created in the last 30 days, expiring in the next 30 days, active / inactive, and how many registrars, ASNs and countries. Charts: risk score histogram, risk bands (0–39, 40–69, 70–89, 90–100), domains created per month by risk band, the share of domains on the top 5 IPs and on the top name server (a high share points to one operator or one shared host), and the top registrars, TLDs, ASNs, countries, name servers, registrant organizations and tags |
| Raw JSON | The Iris answer as received, with a download |

Under **Analyze the selection**, choose **What to analyze**: **Domains**, **IPs** or **Domains & IPs** (each shows
how many are ticked). Only the ticks of the chosen tab(s) are used, so IPs pre-selected on the IPs tab stay out of a
domain run unless you choose them; the other tab keeps its ticks. Then pick the **Use case** (as on the Start page: it
sets the collection options and the analysis window) and click the Analyze button, which says what the run takes
(e.g. *Analyze 10 domains*). The chosen targets (at most 100) are analyzed right away as a new run, which opens on the Summary; *Runs → Compare & trends* notes it as *via IrisQL: …* with the query's
first condition.

The analysis looks the domains up again (Iris Investigate in batches of 100, plus the use case's other lookups), so
the run has the same data as one started from the Start page.

**Watched queries**

A hunt query can be watched, so that checking it later shows only the domains that are new (an actor's new
registrations, a lookalike wave):

- **Watch this query** (on the results) saves the query, with a name, and today's domains as already seen.
- **Watched queries** (an expander above the results, once you watch one) lists each watch with how many domains it
  has seen and when it was last checked.
  - **Check now** runs the query again (an ordinary IrisQL search, counted as usual) and ticks only the domains that
    are new since the last check; those are then marked seen.
  - **Stop watching** removes the watch.

Watches are saved in `dt_settings.json`.

## CertsQL

**CertsQL** works like [IrisQL](#irisql) but starts from certificates. It runs a CertsQL query through the
DomainTools Certificate Search API, lists the matching certificates and the domains, IPs and
hostnames they name, and analyzes the ones you pick with a use case. It uses the certificate key
(`DT_CERT_API_KEY` / `[cert_api]`), and falls back to the DomainTools API key. Open it with **CertsQL** in the top
menu (after IrisQL), or **Find targets with CertsQL** on the Start page.

**Step 1: search**

1. Write the query in **CertsQL query** (with the same [autocomplete](#irisql) as IrisQL: fields and dotted subfields, each field's operators, then `["", ""]` for `between` on a date, to fill in as `"YYYY-MM-DD"`), or pick one under **Start from an example**. One predicate per line,
   `field operator value`, all lowercase. Lines in one clause are OR'ed, and a line with only `AND` starts the next
   clause. Values are single-line JSON: `"text"`, numbers, `true` / `false`, `["a", "b"]`, and dates as
   `"YYYY-MM-DD"` (UTC). Comments start with `#` or `//`. The `# CertsQL-1.0` line is added when it's missing.

   ```text
   # CertsQL-1.0
   san_dns contains "login"
   AND
   issuer_organization in ["Let's Encrypt", "ZeroSSL", "Google Trust Services"]
   AND
   validity_not_before greater_than "2026-10-05"
   ```

   The examples include a domain and its subdomains, brand look-alikes on new certificates, login hostnames from free
   CAs, certificates expiring in the next 30 days, key reuse (same public key), self-signed certificates, weak RSA
   keys, long validity, non-CA certificates with critical basic constraints, brand names not issued to the brand,
   DV policy without a subject organization, two JA4X hunts (Sliver / Havoc C2 certificates and the Cobalt Strike
   default certificate) and three C2 default certificates by subject: AsyncRAT (*AsyncRAT Server* as subject and
   issuer), the Coyote banking trojan (*EASport Games*) and PupyRAT (self-signed, unit *CONTROL*; check its
   organization is 10 random letters), and two for Chrome's P-256 CA cutoff of 2027-03-15 (certificates still valid
   then that are signed with ECDSA SHA-256, or issued by Google Trust Services *WE1*). Their dates are counted from
   today.

2. The page checks the query against the CertsQL field catalog before you search, and names the problem and the
   allowed operators. The API would answer each of these with *HTTP 400*:

   | Rule | Example of what is caught |
   | --- | --- |
   | Every field takes `equals`, `does_not_equal`, `in`, `not_in`, `exists`, `does_not_exist` | `issuer_contry equals "US"`: unknown field (did you mean `issuer_country`?) |
   | Booleans (`is_self_signed`, `is_precertificate`, `has_wildcard_san`, `has_embedded_scts`) take no `in` / `not_in`, and `true` / `false` without quotes | `is_self_signed equals "true"` |
   | Text operators (`begins_with`, `ends_with`, `contains`, and their `does_not_` forms) only on names, organizations, emails and URIs: `san_dns`, common names, organizations, organizational units, Kerberos / permanent identifier / XMPP SANs, email fields (`subject_email_address`, `san_upn`, `san_smtp_utf8_mailbox`, the name-constraint emails), `san_uri` and the name-constraint URIs; locality, state and DC take only `begins_with` / `ends_with`; `certificate_policy.cps_uris` takes `begins_with`, `ends_with`, `contains` | `sha256 contains "ab12"` |
   | `contains` takes 3 to 63 characters, and matches within one DNS label | `san_dns contains "lo"` |
   | Range operators (`greater_than`, `less_than`, `…_or_equal`, `between [min, max]`) only on dates, `validity_duration_days`, `public_key_bits`, `san_count`, `san_ip_v4`, `san_ip_v6` | `public_key_bits less_than "2048"` (a number goes without quotes) |
   | Nested objects (`basic_constraints`, `certificate_policy`, `name_constraints`, `signed_certificate_timestamp`) take only `exists true` / `does_not_exist true` (and a `matches_element` block on `certificate_policy` / `signed_certificate_timestamp`); query a subfield with a dotted name | `basic_constraints equals true` |
   | `exists` / `does_not_exist` take `true`; negative operators only match a field that is present | `subject_organization does_not_exist true` finds certificates without one |
   | Every query needs at least one predicate that isn't negated (negated: `does_not_…`, `not_in`, `does_not_match_element`), so a query can't match almost every certificate | `sha256 does_not_equal "…"` on its own |
   | `ja4x` (the certificate's JA4X fingerprint) takes `equals`, `does_not_equal`, `in`, `not_in`, `exists`, `does_not_exist`, with three 12-character lowercase hex parts joined by `_` | `ja4x contains "2166"` |
   | Part fields take only `equals` / `does_not_equal`: `.local_part` and `.domain` on email fields (`subject_email_address`, `san_upn`, `san_smtp_utf8_mailbox`, the name-constraint emails); `.host` on `san_uri`, `certificate_policy.cps_uris` and the name-constraint URIs; `.scheme` only on `san_uri` | `subject_email_address.domain ends_with ".com"`, `san_uri.port equals "443"` |
   | IP range fields (`name_constraints.permitted_ip_ranges`, `…excluded_ip_ranges`) take `overlaps_range` with a CIDR, `contains_ip` with an address, and `exists` / `does_not_exist` | `name_constraints.permitted_ip_ranges equals "10.0.0.0/8"` |
   | `within` matches a date window relative to now, `"the last N unit"` or `"the next N unit"` (seconds to years), on `validity_not_before`, `validity_not_after` and `signed_certificate_timestamp.timestamp` | `validity_not_after within "next 30 days"` |
   | The `.arc` part of `extension_oids` and `certificate_policy.policy_oid` takes `begins_with` / `does_not_begin_with` and matches whole arcs: `"2.5.29"` matches `2.5.29.19`, not `2.5.2`. The value is a canonical OID of at least two arcs. `.arc` takes no `equals`: for an exact OID use the field itself. The old operator `arc_begins_with` was removed (the API answers 400 `operator_not_supported`) | `extension_oids arc_begins_with "2.5.29"`, `extension_oids.arc equals "2.5.29.19"`, `extension_oids.arc begins_with "2"` |
   | `matches_element` / `does_not_match_element` bind predicates to the same element: on `certificate_policy` and `signed_certificate_timestamp` (predicates name subfields) and on the multi-value SAN and email fields (predicates name `value`, or a part such as `domain`). End the line with `(`, put the predicates on the next lines with `AND` between them, close with `)` on its own line | `certificate_policy matches_element "x"` |
   | Enum fields take only their listed values (any case): `public_key_algorithm`, `public_key_curve`, `signature_algorithm`, `validation_level`, `key_usage`, `extended_key_usage`. After `equals` the editor offers the values | `signature_algorithm equals "sha256WithRSA"` (did you mean `"sha256_with_rsa"`?) |
   | Limits: 32 clauses, 256 lines in a clause, 1,024 lines, 1,000 values in an `in` array, 64 KB | |

   Two more are caught although the API accepts them, because they can never match (DomainTools Certificates API
   documentation, 2026-12-14):

   | Rule | Example of what is caught |
   | --- | --- |
   | On a DNS name (`san_dns`, the name-constraint DNS names), `contains` matches within one label, never across a dot | `san_dns contains "paypal.co"`: use `ends_with ".paypal.com"` or `contains "paypal"` |
   | `*` is an ordinary character, not a wildcard; only `san_dns begins_with "*."` (and `equals "*.example.com"`) means something | `san_dns contains "*login*"` |

   A rate limit or the monthly quota is answered with HTTP 503 and the integer code 503; the page says which limit
   was reached. HTTP 503 with `upstream_error` means the API is briefly unavailable.

   A `matches_element` block: one policy entry must have both the DV OID and a CPS on Let's Encrypt's host.

   ```text
   # CertsQL-1.0
   certificate_policy matches_element (
     policy_oid equals "2.23.140.1.2.1"
   AND
     cps_uris.host equals "cps.letsencrypt.org"
   )
   AND
   san_dns ends_with ".example.com"
   ```

   `ja4x`, part fields, `within`, `contains_ip`, `overlaps_range`, the `.arc` part and the `matches_element` blocks
   come from the latest CertsQL release. Until the Certificates API you reach has that release, it answers them with
   *UNKNOWN_KEYWORD*; the hint under the error names which of them the query used. In the meantime, query
   subfields with dotted names, one per clause.

   A block on a multi-value field: one SAN must both start with `www.` and end with `.example.com`.

   ```text
   # CertsQL-1.0
   san_dns matches_element (
     value begins_with "www."
   AND
     value ends_with ".example.com"
   )
   ```

   *Sort by* offers only fields the API accepts for sorting (issue date, expiry date, validity length, key size,
   issuer and subject organization, common name, locality and state or province, SHA-256): the API rejects a sort on any other field
   (`invalid_sort_field`). When the API rejects a query, the error shows its code (`unknown_field`,
   `operator_not_supported`, `invalid_value`, `ored_inner_clause`, …) and a hint on what to change.

   Certificate Search and Certificate Events errors all have one shape, `{"error": {"code": …, "message": …}}`, and
   the app shows the message followed by the code in parentheses, e.g. *Bad request (HTTP 400): hostname must not be
   empty (invalid_value)*. The Events codes are `invalid_request`, `invalid_cursor`, `invalid_value`, `not_found`,
   `method_not_allowed`, `request_timeout` and `internal_error`. A bad request is always HTTP 400 (never 422); a
   missing or invalid Certificates API key is HTTP 403 (never 401).

3. Set **Certificates to fetch**: **Up to** a number (pages of 500, at most 5,000; up to 500 is one request, like a
   curl with `limit`) or **All matches** (every page until the last match, stopping at 50,000). Then **Sort by** and
   **Order**, and **Pre-select the most
   named**. Then click **Search**: as on the IrisQL page, it works on the first click right after typing, a query
   with a warning is not sent, and **Clear** empties the query and the last results. The
   total is exact up to 10,000; *10,000+* means at least that many match. As on the IrisQL page, the query is on the
   left and *The same search outside the app* on the right, with *Last search* under it after a search. It gives
   the request as a *Python SDK CLI* command (`domaintools certificates_search -q …`), a *Python SDK* script
   (`api.certs.certificates_search(...)`), *curl* and *Python (no SDK)* (the request with `requests`), without the
   key value (taken from `$DT_CERT_API_KEY`, else `$DT_API_KEY`). As on the IrisQL page, the curl answer is piped to
   `jq .` and the Python prints it indented.
   **Query in the curl command** picks how the curl command carries the query; both send the same request:

   | Option | The query in the command | Needs |
   | --- | --- | --- |
   | **JSON** (default) | Escaped into the JSON body: newlines as `\n`, quotes as `\"` | curl, jq for the output |
   | **Text** | As written, one condition per line; `jq -n --rawfile` builds the JSON body from it and `curl --json` sends it. Easiest to edit by hand | jq 1.6+, curl 7.82+ |

   The IrisQL curl command has no such choice: Iris Investigate takes the query itself as the request body, already
   as plain lines.

   **Sort by** is a field of each certificate, not a date in your query: the API orders every matching certificate by
   it before paging, so when more match than you fetch it decides which ones you get. **Order** is the direction, worded
   for the field (sent as `"order": "desc"` or `"asc"`):

   | Sort by (`field`) | Descending (`desc`) | Ascending (`asc`) |
   | --- | --- | --- |
   | Issue date (`validity_not_before`) | Newest first: the most recently issued (default) | Oldest first |
   | Expiry date (`validity_not_after`) | Latest expiry first | Soonest expiry first: expiring or expired soonest |
   | Validity length (`validity_duration_days`) | Longest first | Shortest first |
   | Key size (`public_key_bits`) | Largest first | Smallest first: weak keys |
   | SHA-256 (`sha256`) | f → 0 | 0 → f (API default): the API’s own order, sent as no `sort` |

   **Fields** adds certificate fields to the results, like the API's `select`: any of the 58 top-level fields of the
   CertsQL field catalog, by name (`sha256`, `sha1`, `md5`, `serial_number`, `ja4x` …). A table that already shows
   a picked field gets no second column for it (Certificates: `sha256` is *SHA-256*, `ja4x` *JA4X*, the SANs, key,
   dates and common name have theirs; Domains and IPs: `sha256` is *Example Certificate*); Hostnames, which has no certificate column, still lists the `sha256` of the certificates naming each hostname.
   Nested objects (`certificate_policy`, `signed_certificate_timestamp`,
   `basic_constraints`, `name_constraints`) are picked whole: `select` takes top-level fields only. The app's search asks for every field of
   each certificate, because the run needs whole certificates, so picking fields changes the tables at once, before
   or after a search, without a new request. The picks are remembered like *Sort by*. *The same search outside the
   app* sends exactly the picked fields as `"select"`, in the order picked, with the sort and limit set on the
   page (no field picked: no `select`, so every field comes back):

   ```json
   {"query_string": "…", "select": ["sha256", "ja4x"], "sort": [{"field": "validity_not_before", "order": "desc"}], "limit": 500}
   ```

   Lists are shown comma-separated; a policy as its OID, an SCT as its log ID's start and time, and other nested
   values as `name=value` pairs (`critical=true, is_ca=false`).

**Step 2: pick and analyze**

| Tab | Shows |
| --- | --- |
| Domains | Registered domains the certificates name (SAN DNS, or the common name when a certificate has no SANs), with how many certificates name each and how many hostnames they have. Shared CDN names (Cloudflare SNI, Akamai, Fastly, …) are left out. The most named are ticked; *Tick* buttons change that |
| IPs | Public IPs in the certificates' SANs, to analyze as IP targets. **Find the IPs serving them** looks up the hosts the Certificate Events API saw serving the used certificates (one request per certificate, 10 per click) and adds their public IPs with *Via: Served* |
| Hostnames | Every hostname, wildcards included, with its registered domain. Analyzing a domain covers all of its subdomains |
| Certificates | Each certificate: common name, SANs, issuer, validation level, validity dates and days, key, self-signed flag, SHA-256, public key SHA-256 and JA4X (empty until the API returns it). Untick **Use** to leave a certificate's names out of the Domains, IPs and Hostnames tabs. **Look at one certificate** → **Open in Certificate profile** opens any of them there (Certificates from: CertsQL search), no run needed |
| Breakdown | Tiles over the certificates ticked Use: how many, issuers, median validity, DV / OV / EV split, self-signed, expired, expiring in 30 days and short-lived (10 days or less). Charts: certificates issued per month, expiring per month, validity length classes, names (SANs) per certificate with the wildcard count, the top IPs named in SANs, and the top issuers, validation levels, keys and domains; with **Fields** picked, a chart of each field's most common values under *Selected fields* |
| Collection | Every fetched certificate in the Certificates page's views, without a run: overview, validity and keys, JA4X and C2, self-signed, issuers and policies, key reuse, families and anomalies, shared certificates, field breakdown |
| Raw JSON | The certificate records as received, with a download |

**Certificates that name no domain or IP.** A search such as AsyncRAT's default certificate
(`subject_common_name equals "AsyncRAT Server"`) finds certificates whose names are a tool's, not a host's, so the
Domains and IPs tabs stay empty. A box above the tabs says so and offers two ways on: open one in the Certificate
profile (Certificates tab) for every field, its flags, connections and related certificates; or **Find the IPs
serving them**, which adds the IPs seen serving the certificates to the IPs tab, to analyze like any other IP.

With **Fields** picked, each picked field is a column in every tab. On Certificates it holds that certificate's
values. On Domains, IPs and Hostnames it holds the values of the certificates (ticked *Use*) that name the row, most
common first: three, then *+N more*. A domain whose certificates come from issuers in several countries, or that
mixes key usages, stands out there.

Under **Analyze the selection**, choose **Domains**, **IPs** or **Domains & IPs**, pick the **Use case** and click
the Analyze button, as on the IrisQL page. *Runs → Compare & trends* notes the run as *via CertsQL: …*, and **Evidence → Lookup queries → CertsQL**
shows the query and its curl request.

## DNSDB

**DNSDB** searches DNSDB passive DNS directly, the way DNSDB Scout does: you type what to look for, the page shows the
DNSDB query it makes before anything is sent, and **Search** runs it (one DNSDB query, on the DNSDB key). The records
come back with the domains and IPs they name, to tick and analyze as a new run. Open it with **DNSDB** in the top menu
(after CertsQL), **Search DNSDB** on the Start page, or **Search in DNSDB** on the Domain profile (`*.domain`) and the
IP profile (the address or range).

**Step 1: search**

1. Type into **Search for**. **Search type** follows what you type (*Auto*; the caption under it names the search picked), or set it
   yourself:

   | You type | Auto picks | DNSDB request |
   | --- | --- | --- |
   | `example.com` (defanged `example[.]com` works too) | RRset: name | `lookup/rrset/name/example.com`: the name's own records |
   | `*.example.com` | RRset: name | `lookup/rrset/name/*.example.com`: every name under it (and itself) |
   | `www.example.*` | RRset: name | `lookup/rrset/name/www.example.*`: every name starting with it, any TLD |
   | `203.0.113.7`, `2001:db8::1` | RData: IP | `lookup/rdata/ip/203.0.113.7`: names that resolved to it |
   | `203.0.113.0/24`, `2001:db8::/48` | RData: IP | `lookup/rdata/ip/203.0.113.0,24` (DNSDB writes a CIDR as address,length; IPv6 colons as `%3A`) |
   | `203.0.113.1-203.0.113.50` | RData: IP | `lookup/rdata/ip/203.0.113.1-203.0.113.50`: an address range |
   | `^login[0-9]*\.paypal\.` (regex signs `^ $ \ ( ) \| + ? { }`) | Flexible: regex | `regex/rrnames/…` (Flexible Search, egrep-style, no back-references) |
   | `*paypal*.`, `ex[a-c]mple.com.` (any other `*` or `[`) | Flexible: glob | `glob/rrnames/…` |

   Also by hand: **RData: name** (records whose value is the name: who points to it by CNAME, NS, MX, …), **RRset:
   raw (hex)** and **RData: raw (hex)** (wire-format values).
2. The options:

   | Option | What it does |
   | --- | --- |
   | **Record type** | ANY (every type but DNSSEC), a single type, or ANY-DNSSEC. An IP search returns A and AAAA only (the type is not sent). Flexible Search on record values covers SOA, CNAME, HINFO, MX, NS, NAPTR, PTR, RP, SRV, SPF and TXT |
   | **Search in** (Flexible) | *Owner names* (`rrnames`) or *Record values* (`rdata`) |
   | **Exclude** (Flexible) | Results matching it (a regex or glob, like the search) are left out (`exclude=`) |
   | **Bailiwick** (RRset name) | Only records from that zone's servers, e.g. `com` for the delegation NS records |
   | **Records** | DNSDB's `limit` (10 to 1,000,000; Flexible Search counts names or values). One search is one query whatever the limit |
   | **Seen after / Seen before** (UTC) | Time fencing: records seen at any time in the window (`time_last_after`, `time_first_before`); with **Strict Mode**, first and last seen inside it (`time_first_after`, `time_last_before`) |
   | **Aggregated** (lookups) | On: one record per name, type and value over all time. Off: one per time slice (`aggr=f`, dnsdbq `-g`) |
   | **Pre-select the most seen** | Domains and IPs ticked right after the search |

   The page checks the search before it is sent and says what DNSDB would refuse: a `*` a lookup cannot take (use
   glob), a regex that does not parse or uses a back-reference, a DNSSEC type in Flexible Search, a type Flexible
   Search does not index on record values, raw values that are not hex, a window that ends before it starts, and:
   - **IP addresses**: a value written like an address (digits and dots, or hex and colons) is an *RData: IP* search
     even when mistyped, and the page says what is wrong: an empty part (`5.5.5..5`), a part over 255 (`256.1.1.1`),
     3 parts instead of 4 (`1.2.3`), a leading zero, a prefix length out of range (`/33`), a range end that is not an
     address, an invalid IPv6 address. An address typed as an *RRset: name* search says to use *RData: IP*;
   - **Names** (RRset and RData name lookups): an empty label (`bad..com`), a label over 63 characters, a name over
     253, a character a DNS name cannot have (a space, `@`, …), a name ending in a number (`example.123`).

   Tips appear under it: whether the name is an **apex** domain (its own records only: `*.name` adds every name under
   it) or a **subdomain** (and of which domain, to look that up instead); a public suffix (`co.uk`), a name with no dot,
   a name with no known top-level domain (a typo?), a label starting or ending with a hyphen; an address that is not
   public (private, loopback, reserved: few records expected); a glob that does not end with `.` or `*` (DNSDB names
   end with a dot); a regex with no `^` or `$` (it matches anywhere in a name).
3. On the right, **The same search outside the app** says in one sentence what the search asks, and shows it as:
   - **curl**: the DNSDB v2 request, the key read from `$DNSDB_API_KEY` (`-g` so curl leaves `[ ]` in a glob alone);
   - **dnsdbq**: the `dnsdbq` command for a lookup (`-r`, `-n`, `-i`, `-R`, `-N`, with `-b`, `-t`, `-l`, `-A`, `-B`,
     `-c`, `-g`), as Scout writes it. dnsdbq has no regex or glob search: for a Flexible Search it is the documented
     chain `dnsdbflex … -F | dnsdbq -f -j` (dnsdbflex finds the names, dnsdbq fetches their records, one query each);
   - **dnsdbflex**: the [dnsdbflex](https://docs.domaintools.com/api/dnsdb/cli-tools/dnsdbq-flex/) command
     (`--regex` / `--glob`, `--exclude`, `-s rrnames|rdata`, `-t`, `-l`, `-A`, `-B`, `-c`). It returns the matching
     names or values, not their records. A name lookup is written as the same glob, ending with a dot as DNSDB names
     do (`example.com` → `--glob example.com.`, `*.example.com` → `--glob '*.example.com.'`); an RData name lookup as
     a glob on `rdata`. An IP, a raw value, or a type Flexible Search does not index has no dnsdbflex form;
   - **Scout share link**: the link Scout's own *Share Link* makes (`https://scout.dnsdb.info/dashboard?share=…`, the
     search's Scout form as base64 JSON). **Open in DNSDB Scout** opens it: Scout fills in the search and runs it with
     your Scout login. There is no link (and no button) while the search has a problem, for a raw RRset search (Scout
     has no form for it), or over 1,800 characters.
4. Click **Search**. The same search again within the cache lifetime (passive DNS group) costs no query. **Clear**
   empties the search and its results.

**Several values at once.** Paste one value per line (domains, defanged domains, IPs, CIDRs, wildcards, up to 1,000
lines; blank lines, repeats and trailing commas are dropped):

```text
83.228.209.234
xwfa3ak[.]cc
spr7tsc.cc
```

The caption under *Search type* then reads *Auto per line* with how many lines get which search (e.g. *RRset: name ×2, RData: IP ×1*),
or applies the type you pick to every line. **Every name under each domain (`*.domain`)** looks each plain domain up
with its subdomains. The form's options (record type, limit, time window, aggregation) apply to every line; the
bailiwick only to RRset lines, *Search in* and *Exclude* only to Flexible Search lines. **Search** is off (it runs one
value at a time); the right side shows **N searches** as a table: each line's value as sent, its search type, its
**Kind** (*Apex*, *Subdomain of example.com*, *Every name under example.com*, *Public suffix*, *IPv4*, *IPv4 (not
public)*, *Range /24 (256 addresses)*, …) and its own **Open in DNSDB Scout** link. A line DNSDB would refuse (or one
Scout has no form for) has an empty cell there, and a *Problem* column next to its search type says why (the column
only appears when a line has one); the left side lists the lines to fix. Under the table, **All commands and links**
(open) has the same switch as for one value: all the **curl**, **dnsdbq** or **dnsdbflex** commands, or all the
**Scout share links**, ready to copy. Lines with a problem (such as `5.5.5..5`) are left out and counted.

**Why IPs are missing from the dnsdbflex list.** dnsdbflex runs DNSDB *Flexible Search*, which matches names or record
values by regex or glob. It has no IP address search and no raw (hex) search, so an *RData: IP* line has a curl
command (`lookup/rdata/ip/…`) and a dnsdbq command (`dnsdbq -i …`) but no dnsdbflex command. This is by design, not
an error. With dnsdbflex selected, a note names the lines not in the list, and with *Label each line* on they are
listed at the end as `#` comments (a shell ignores them, so the list still pastes safely):

```text
# domain.co.uk · RRset: name
dnsdbflex --glob domain.co.uk. -s rrnames -l 5000

# Not in dnsdbflex: use curl or dnsdbq for these 2 line(s)
#   1.1.1.1 · RData: IP: dnsdbflex has no IP search (Flexible Search does not index addresses)
#   2.2.2.2 · RData: IP: dnsdbflex has no IP search (Flexible Search does not index addresses)
```

An *RData: name* line with a record type Flexible Search does not index on values (A, AAAA, …) is left out the same
way.
With **Label each line** (on) each entry sits under a `# value · search type` line, a blank line apart:

```text
# nytimes.com · RRset: name
https://scout.dnsdb.info/dashboard?share=…

# 83.228.209.234 · RData: IP
https://scout.dnsdb.info/dashboard?share=…
```

Off, the list is one bare entry per line, to paste into a script or another tool. **Download the searches (CSV)** saves every line with its
type, Scout link, curl, dnsdbq and dnsdbflex.
To analyze the values themselves, paste them on **Start**.

**Step 2: results and analysis**

The tiles count the records (`+` when DNSDB stopped at the limit: narrow the search or raise *Records*), the domains,
the IPs and the queries. The tabs:

| Tab | What it shows |
| --- | --- |
| Records | Each record as DNSDB returned it: owner name, type, value(s), bailiwick, count, first and last seen (Flexible Search: names or values and their type) |
| Domains | The registered domains of the owner names (*Via* Owner name) and of the names in CNAME, NS, MX, PTR, SRV and SOA values (*Via* the type), records naming each, distinct names behind it, last seen; the searched domain itself is left out. Tick to analyze |
| IPs | The public addresses in A and AAAA records (the searched address itself is left out). Tick to analyze |
| Breakdown | Record types, first and last seen, records per type, top domains, first seen per month |
| Raw JSON | The first 20 records, and the download of all of them |

**Analyze the selection** works as on IrisQL and CertsQL: domains, IPs or both, a use case, **Analyze**. The run lists
the search on *Data sources* (Source *DNSDB search*), and *Evidence → Lookup queries* shows it under DNSDB Scout as
its curl and dnsdbq commands.

## Runs and Indicator Sightings

**Runs** in the top menu has three tabs:

- **Recent runs**: your saved runs (`dt_runs/`);
- **Compare & trends**: one target list's runs in detail, compared and over time;
- **Indicator Sightings**: where an indicator was observed across those runs and the offline datasets
  (`dt_offline/`).

They are linked: an indicator a run shares with other investigations opens its sightings in one click, and a
sighting opens its run. Local files only: no API query. The Start page's **Runs & Sightings** link opens this page.

### Recent runs tab

Pick a view and narrow the list:

| Control | Does |
| --- | --- |
| View | **Timeline** (default): one lane per target list, one dot per run over time; size is the number of alerts, color the highest severity. Hover for targets, use case, window, risk and API cost; click a dot to pick the run. **Cards**: one card per target list, four per row (below): its newest run with the number of runs; *Show all runs* on a card opens the Table with every run of that list (*Show every list* clears it). **Table**: one row per target list (its newest run) by default; turn on **Show all runs** for every run, newest first, one row each. Columns: time, targets, alerts per severity, total alerts, *New* and *Resolved* since the list's previous run, *Change* (repeat, changed or first run), highest Unified Risk, use case, window, API queries, *Started by* (Run again, Same targets again, or the lead it came from), offline copy, *Shares* and the runs of the list; click a row to pick the run |
| Filter | Only runs whose targets, seeds or name contain the text |
| Runs | How many of the newest matching runs (10, 25, 50 or 100; in Cards and the Table without *Show all runs*, how many target lists). A run picked from Indicator Sightings stays in view even when it is older |
| Show all runs | Table only: off (default) shows one row per target list, on shows every run |
| With alerts | Only runs that raised alerts |
| New alerts | Only runs with alerts the previous run of the same targets did not have (a first run counts when it has alerts) |

Each card is one target list, shown by its newest run: the targets, time, use case and window; **N runs** since the
first one (and how many of them changed the alerts, or *same alerts*); severity badges and *+N new* / *−N resolved*
alerts since the previous run of the same list (*first run* for a new list); *Risk*, the highest Unified Risk with its
change and a small trend line of the list's last 8 runs. The **?** has the details. Under it, *Select* picks the run,
*Show all runs* opens the Table with every run of the list, and
**Shares N** (when the run found an IP, name server, certificate, JA4X, tracker or email that other target lists
have on different domains) opens the list of those indicators: click one to see its sightings.

For the picked run:

- **Run again** (a new live run with the same use case, analysis window and collection options), **Load offline
  copy** (the newest offline dataset saved from that run, no API calls) or **Compare & trends** (that tab, on the
  run's target list).
- **Shared with other target lists**: every indicator the run shares, how many other lists have it and which. Click
  a row, then **Where else was … seen?** to open it on the Indicator Sightings tab.
- **Any indicator of this run**: pick a kind (IP, Name Server, Certificate, JA4X, Hostname, …) and a value the run
  recorded, then **Show its sightings**.
- **Runs and detections per day**: over 2, 6 or 12 weeks, runs per day (hunt runs started from a lead in purple)
  above the new detections (a domain and threat type no earlier run had found) or all alerts found, per day by
  severity. Days are dated and grouped by week number (W46 …).

CDN IPs, large DNS providers, loopback and private addresses, and values found in more than 5 target lists never
count as shared, and two lists that both analyzed the same domain do not share that domain's artifacts.

### Compare & trends tab

Pick a **Target list**: its runs are listed in a table (alerts per severity, highest Unified Risk). The sub-tabs:

| Tab | Shows |
| --- | --- |
| Run Details | One run's alerts, risk and DIF |
| Compare Runs | Any two runs: new, resolved and persisting alerts, infrastructure changes, risk and DIF changes |
| Trends | Detections per run by severity, Unified Risk per domain with DIF-change markers, infrastructure counts per run |
| Domain across runs | One domain across every saved run that included it, from any target list, with its detection lifecycle |
| Watched Lists | The target lists you watch, each with *Run now* (see [Watched target lists](USER_GUIDE.md#watched-target-lists)) |
| Manage Runs | Name and annotate runs, export them as JSON, delete them (with confirmation) |

How many runs are kept per target list is set under *Settings → Storage & cache → Retention* (see [Offline
datasets](#offline-datasets)). More in [Run history](USER_GUIDE.md#run-history-alert-lifecycle-and-trends).

### Indicator Sightings tab

Shows every saved run and offline dataset where one indicator was observed, so you can tell which earlier
investigation it came up in, when, and with which domains.

- Enter an IP, domain or hostname, name server, MX host, certificate SHA-256, web tracker code (`G-…`, `UA-…`,
  `GTM-…`) or email address. Defanged input works (`a[.]com`, `hxxps://a[.]com/login`).
- **Partial match** also finds values containing it (3 characters at least): `dynect.net` finds every name server
  there. **Offline datasets** includes the saved datasets; the first search reads each one (a second or two), later
  searches are instant.
- The result: in how many runs, offline datasets and target lists it appears, with how many domains, and when it was
  first and last seen. The table has one row per sighting: where (run or offline dataset), when, the target list, the
  domain it was seen with, what kind of value it is and, for runs, how many alerts that domain had.
- **Sightings over time** (two or more runs or datasets): each sighting as a dot, one lane per target list, colored
  by kind.
- Click a row, then **Pick in Recent runs** (a run: shows it on the Recent runs tab with its actions and shared
  indicators), **Compare & trends** (a run), **Load offline dataset** (a dataset, no API calls) or
  **Analyze … now** (IPs, domains, hostnames, name servers and MX hosts; live lookups).
- With no indicator entered, **Shared across your target lists** lists the indicators that link two or more of your
  target lists (the same links as the cards' *Shares* and the Hunt map's *All investigations* dashed lines), most widely shared
  first. Click a row and **Show sightings of …**.

Runs record email addresses (registration contacts, SOA, certificates) from now on; older runs match emails through
their offline datasets.

## Account

The **Account** page asks the DomainTools Account Information API about the account of the configured API
credentials. The answer is kept for an hour and shared with the Data sources page (what each product has left) and with **Analyze** (which
uses it to skip products the account does not have), so together they cost at most one query an hour; **Refresh**
asks again. The query counts against the *account-information* product, not against any lookup product.

- The first line: API username, whether the account is active, how many products it has and the earliest expiry date.
- **Products this app uses**: those of Iris Investigate (which also gives the risk scores), Domain History,
  Certificate search, Certificate events and Account information that your account has (the products the app's
  lookups count against), with what in the app uses each, what is left this month, the share used, this month's and
  today's queries and the rate limit per minute.
- A note lists what the app needs but the account lacks (Iris Investigate, either plan; Domain History; Certificate
  search; Certificate events) and which lookups fail or are skipped without it. **Analyze** skips those sources
  with a status row saying why, instead of failing lookup by lookup.
- **Quota and expiry banners** (also at the top of every page): red when a product this app uses has used up its
  monthly quota or expired (its lookups fail), yellow from 95% of the quota used or 30 days before it expires. The
  DNSDB key gets the same banners after *Check DNSDB quota*, and a VPNDB demo account when VPNDB sends a quota
  notice. They come from the last Account Information answer (kept for an hour, also refreshed by **Analyze**), so
  they cost no query and show up once the app has that answer.
- A warning names the account's other products with 80% or more of their monthly limit used.
- **Products**: every product with today's and this month's queries, the monthly limit, what is left, the share used,
  the hour and minute rate limits and the expiry date. *Show* → *Used this month* narrows it to the products with
  queries this month. An empty monthly limit means the product only has hour or minute limits (e.g. Iris Detect).
- Both tables list only the products in the API response, so they follow each account's subscription.
- **Other services**: **Check DNSDB quota** asks DNSDB for the key's limit, what is left, when it resets and when the
  key expires (the check does not count against the quota). Only VPNDB demo accounts have a quota, reported with
  every answer; the last one of the session is shown (what is left, today and in total). A customer account has no
  quota: after its first VPNDB lookup of the session (one that reaches the API, not the lookup cache) the page says
  so, with its only limit, 600 requests per 5 minutes shared by all keys of the account.
- **Endpoints of file downloads** lists the feed files your account can download; **Raw response** has the full JSON.

Usage is counted by DomainTools across every client of the account (other scripts, the Iris UI, the MCP server), not
only this app. Lookups served from the cache cost no query and so do not show here. What each run cost is on the
Data sources page (**API queries**) and on *Runs → Compare & trends* (**API queries** column).

## Offline datasets

1. Save a live run, either way:
   - before it: tick **Save offline copy** in the Targets box on the Start page, then click **Analyze**;
   - after it: click **Save offline copy** on the status line at the top of any page. It saves the run on screen
     with the lookups made since (CNAME chases ...), with no new API calls, and links it to the run in *Runs →
     Compare & trends*. The status line then reads *Offline copy saved*. Give it a name on *Data → Saved datasets*.
2. Later, open **Data → Saved datasets**. Pick the dataset (its targets, passive DNS source and record counts are
   shown under it) and click **Load offline dataset**. The analysis opens on the Summary.
3. Change the window, thresholds or filters to re-analyze it. **No API calls are made** and no new run is saved.

Every copy is named automatically when it is saved: `dt_analysis` with the date and time, e.g. `dt_analysis
2026-11-04 09:30 UTC`. Change it with **Name** and **Save name**.

Under the selected dataset, **What's in this dataset** lists every part with:

| Column | Meaning |
| --- | --- |
| Data / Source / Holds | The part (e.g. *Passive DNS*, *VPNDB verdicts*), the service it came from and what it contains |
| Records | Rows, domains or answers it holds (0: looked up, nothing found) |
| Size | Compressed size on disk; the largest parts come first |
| Limit applied | The limit its lookups ran with, from the run's collection options, e.g. *Up to 5,000 records per domain; TXT lookup: latest 10 per domain*; *Off* when that lookup was not on |

**Download hunt report (HTML)** builds the report of the hunt the dataset's run belongs to (its whole hunt, from the
starting run) straight from the saved runs, without loading the dataset and with no API query. It is the same report
as on the Hunt map: hunt map, every run and the values it followed, indicators by domain, every alert with its
evidence, open next steps. It is greyed out for a dataset not linked to a saved run.

**Lookups that stopped at a limit** lists the lookups that returned as many records as their limit allows, so there
may be more: raise the limit under *Settings → Collection options* and analyze again to fetch them.

Datasets are gzipped JSON (never pickle), stored with owner-only permissions and linked to the run they came from.
Manage them under **Data → Saved datasets**: rename and delete (with confirmation).

**Retention** (*Settings → Storage & cache*) sets how many runs are kept per target list (default 10) and how many
offline datasets are kept (default 20). **Save retention & apply now** saves both and deletes the oldest runs and
datasets beyond them at once.

## Where local data is stored

Everything below lives in the project folder and is git-ignored.

| Path | Contents |
| --- | --- |
| `dt_runs/` | Saved runs per target list: alerts, risk, DIF and infrastructure (default: last 10 per list) |
| `dt_offline/` | Offline datasets (default: last 20) |
| `dt_suppressions.json` | Alert suppressions |
| `dt_triage.json` | Triage status of alerts and domain verdicts, with notes |
| `dt_cache/` | Lookup cache (see *Settings → Storage & cache*) |
| `dt_settings.json` | Saved settings: custom profiles, use case changes, the brand watchlist, the infrastructure allowlist, cache lifetime, watched target lists, watched IrisQL queries and retention limits |

Credentials are not stored in the project folder: keys entered in the app go to
`~/.config/dt-analytics/credentials.toml` ([Credentials](INSTALLATION.md#credentials)).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| A data source returns nothing | Open the **Data sources** page. Each lookup shows OK / Partial / No data / Error with the reason: authentication failure, rate limit, timeout or truncated results. *Skipped: the DomainTools account has no … product* means the account lacks it (see the Account page). Once the cause is fixed, **Retry N failed lookup(s)** under *Cached details* on the Data sources page queries only those again. |
| A red or yellow quota banner at the top of the page | A product this app uses has used up (red) or 95% of (yellow) its monthly quota, or expires within 30 days or has expired. Open the **Account** page for the numbers. To use less: fewer targets, a shorter *Domain History period* or lower *Max changes*, fewer CT certificates or VPNDB verdicts, or turning a source off; lookups still in the lookup cache cost nothing. |
| "Credentials not found" errors | Open *Settings → API credentials* and **All options**: every option shows whether it is set and used, and why not. Missing keys can be entered there under **Enter API keys**. |
| A source shows *Skipped: no … key* | That service has no API key, so the run made no query to it (on purpose). Add the key under *Settings → API credentials → Enter API keys*; the next run uses it. |
| A known JA4X (e.g. Cobalt Strike) found with CertsQL is missing from the run | Runs analyzed from CertsQL now carry the matching certificates. A run made before this change doesn't: search again on CertsQL and analyze the domains again. Older certificates appear on the JA4X blocks with *In Window* unticked. |
| Environment variable changes are ignored | Restart the app; variables are read at start. |
| A domain has few alerts and an info box says it was skipped | Its known DomainTools risk score is below **Min Risk Score**, so it gets only the rules that stand on their own (lookalikes, subdomain takeover, CAA breaches, known C2 JA4X, Phishing Kit Staging, Mail-Capable Lookalike, Lure Subdomain). Lower the threshold to evaluate it fully. |
| An alert's confidence is lower or higher than the rule's default | Read its *Threat Logic*: a popular or zerolisted domain, an [allowlisted](USER_GUIDE.md#allowlist) value in the evidence, or your own verdicts on the rule ([Your verdicts](USER_GUIDE.md#your-verdicts-move-the-confidence)) move it. |
| "N older detection(s) fall outside this window" | Choose a longer analysis window or *All time*, or expand **Detections outside the window**. |
| A key saved in the app is not used | An environment variable for that service wins over `credentials.toml`; the save message and the API credentials panel say which source is in use. Unset the variable and restart the app. |
| The page dims for a moment after a change | Streamlit reruns the page after each change. Page switches reuse the data already prepared, and filters inside Hostname Inventory, Subdomain Triage, *All pivots*, CNAME Chains, *Lookup queries* and Export & report rerun only that section. Changing the domains, record types, analysis window, timezone or hostname focus rebuilds the data, which takes longer for runs with many domains or records. Export & report builds its files only when you click **Download**. |
| Results marked *Partial* | The source hit its result limit (DNSDB: your limit). Raise the DNSDB limit or rely on the TXT / CAA / CNAME lookups. |
| CNAME Chains shows *Not chased* everywhere | Chains are filled in on demand. Select hostnames (or none for all shown) and click **Chase CNAMEs**; click again when the toast says names wait for the next click. A DNSDB key is needed for chains that leave the collected data. |
| No or few CNAME records for a busy domain | The main passive DNS lookup hit its limit with A / NS records. Keep *CNAME lookup* on and re-run, and pick a longer analysis window (*All time*) to see older CNAMEs. A domain with thousands of CNAME hostnames can still fill the 5,000-record CNAME lookup. |
| *Skipped: no BGPDB host* | Enter the BGPDB host (e.g. `bgpdb-dt.dev.fsi.io`) under Settings → API credentials, set `$BGPDB_HOST`, or set up the `bgpdbq` tool's `~/.bgpdbq.conf` (`api: <host>`). |
| BGPDB lookups fail with a connection error | BGPDB is internal: connect to the DomainTools network or VPN. A host that only has an IPv6 address (e.g. `bgpdb.dev.fsi.io`) can be unreachable on IPv4-only networks; use the host your `bgpdbq` config names. |
| A well-known site gets *Unauthorized BGP Origin* or *Low-Visibility or Single-Upstream Route* | Check the BGP page's Overview row: some large networks announce space whose registry records lag behind, and a provider's sub-network often has a single upstream (its parent). These are Low or Medium findings for a reason: weigh them with the other alerts. |
