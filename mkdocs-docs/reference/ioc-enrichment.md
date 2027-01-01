# IOC Enrichment

## How It Works

The IOC panel's enrichment system checks indicators against external and internal threat-intel services.

!!! warning "OPSEC: nothing is sent externally until you opt in"
    Go to **Settings → Enrichment** and enable sources for this case. The list starts empty — local-only providers (MISP, YETI, OpenCTI) are enabled by default; external SaaS providers require explicit per-case opt-in.

**Internal names stay inside.** The name of one of your own machines or domains is never sent to an external
provider; its row says *not looked up outside: internal name*. A name counts as internal when it has no dot, ends in
`.local`, `.lan`, `.corp`, `.internal` or similar, is a machine of the case, or sits in the same domain as one
(a shared hosting domain such as `azurewebsites.net` does not count). Your own MISP, YETI and OpenCTI are still asked.

---

## Available Enrichment Providers

### External (opt-in per case)

| Provider | What it checks | Key required |
|----------|----------------|--------------|
| VirusTotal | Hashes, IPs, domains, URLs | Yes (`DFIR_VT_KEY`) |
| AbuseIPDB | IP addresses | Yes (`DFIR_ABUSEIPDB_KEY`) |
| Hunting.ch (abuse.ch) | MalwareBazaar + ThreatFox + URLhaus + YARAify | Yes (`DFIR_HUNTINGCH_KEY`) |
| CrowdStrike Falcon Intel | Hashes, IPs, domains, URLs via Indicators + MalQuery | Yes (`DFIR_CROWDSTRIKE_CLIENT_ID` / `_SECRET`) |
| Shodan | IP host lookup (open ports, services, CVEs) | Yes (`DFIR_SHODAN_KEY`) |
| CIRCL hashlookup | File hashes (NSRL-derived, free) | No |
| NetAPI | IPs and domains, against NetAPI's compromised-host lists | No (`DFIR_NETAPI_KEY` optional, raises the limits) |
| VPNDetection | IP addresses: VPN, Tor or privacy relay | Yes (`DFIR_VPNDETECTION_KEY`; a [free key](https://app.vpndetection.io/auth/signup) works) |

**NetAPI** — an IP hit is context only: the address attacked NetAPI's sensors in the last 48 hours or the
last 30 days. A domain is `malicious` only when that exact name is listed now; a listed parent domain or
a past listing is context. Without a key, NetAPI allows 30 lookups a minute and 1,000 a day.

**VPNDetection** — context only, never a verdict. The badge names what was found and the day of the
lookup, for example *VPNDetection reports: VPN (checked 2026-12-23)*. It describes the address on that
day, not at the time of the incident. An address that is none of the three reads *checked, no intel*; an
incomplete answer is an error, never a clean result. VPNDetection keeps each looked-up address with its
time, key and organization for 13 months ([privacy policy](https://vpndetection.io/privacy)).

For both:

- **Hits age out.** A hit is valid for 24 hours. After that, the next enrichment run checks the IOC
  again, and the earlier answer stays in its history. For NetAPI, `DFIR_NETAPI_VALIDITY_HOURS` changes
  this (1–168).
- **A used quota pauses the provider.** The IOCs it skipped say *not checked*, and the other providers
  keep running. Waiting cases resume when the quota resets: at 00:00 UTC for NetAPI, at the end of the
  quota period for VPNDetection. While VPNDetection is paused, the companion asks it at most once an hour
  whether the quota has reset; that request carries your key but no IOC.

### Local (no OPSEC concern by default)

| Provider | What it checks | Setup |
|----------|----------------|-------|
| MISP | All IOC types | Self-hosted instance + key (`DFIR_MISP_URL` / `_KEY`) |
| YETI | All IOC types | Self-hosted instance + key (`DFIR_YETI_URL` / `_KEY`) |
| OpenCTI | All IOC types | Self-hosted instance + key (`DFIR_OPENCTI_URL` / `_KEY`) |
| RockyRaccoon | Parent→child chain validation | Self-hosted (`DFIR_ROCKYRACCOON_URL`) |

### IP Infrastructure (Informational — no reputation verdict)

| Provider | Information | Key required |
|----------|-------------|--------------|
| Reverse DNS | PTR hostnames for IPs | No |
| WHOIS/RDAP | Netblock, ASN, country, abuse contact | No |
| GeoIP | Country, city, ASN, org (ipinfo.io by default; also `https://api.ip2location.io/` via `DFIR_GEOIP_URL`) | No (IP2Location.io: `DFIR_GEOIP_KEY` optional; keyless 1,000 lookups/day, free key from [ip2location.io](https://www.ip2location.io/sign-up) 50,000/month) |
| Shodan | Hosted domains, ports, CVEs | Yes (reuses Shodan key) |

Using `https://api.ip2location.io/` as the GeoIP backend sends the case's IP addresses to IP2Location.

### Service fingerprints from Shodan data (Athar rules)

When Shodan returns a host record, the same lookup also tests the bundled
[Athar](https://github.com/Athar-HQ/Athar) rules against every service in it: page title, body,
favicon hash, server and other headers, certificate names and fingerprints, raw banners. Each match
shows as one line under a second row, **Athar (via Shodan)**, next to the Shodan row: the product or
family (and any value the rule reads, such as a brand), its category and confidence, the port, the
date Shodan saw that service, the rule title, the rule's author, a link to the rule, and the
Detection Rule License 1.1.

- **Nothing is sent to the host.** The rules run only on the record Shodan already holds; no other
  request is made. A match says what Shodan's crawler saw on that date, not what runs there now.
- **Verdict.** A `high` or `certain` confidence match in the categories `c2`, `malware-panel` or
  `phishing-kit` makes the row `suspicious`. Every other match — offensive tools (also used by
  legitimate pentest teams), web servers, databases and the rest — is context only.
- **What cannot be checked.** Shodan does not publish body or favicon SHA-256/MD5 hashes, so a
  rule that needs them cannot match from Shodan data, and a filter on them never
  lets a rule match by accident. Rules that need an active request (custom probes) are left out.
  The full subject and issuer names of a certificate, and whether it is self-signed, are read from the
  certificate in Shodan's record. If that record
  holds no usable certificate, a rule that needs it, such as the one for public Cobalt Strike profile
  certificates, reports nothing.
  A page title longer than 4,096 characters is checked on its first 4,096 only; a title rule that
  cannot be proven on that part reports nothing for it. Real titles are far shorter.
- **Events linked to a suspicious IP are raised.** When the row is `suspicious`, the events linked to
  the IP — through the importer's link from the IP to its events, an event whose source or destination
  address is the IP, or a decoded command that names it; never a mention in a description — are
  raised: forensic-timeline events below High become High, and Info rows still only in the
  super-timeline are promoted at Medium, at most 50 per IP, newest first. The row then says
  "Linked events: N raised to High; 50 of M raw events promoted at Medium". Each event shows the reason
  `[Athar: <family> (<rule title>, by <author>)]`. A severity is never lowered, the case's own hosts and
  internal addresses never trigger it, a repeat check with the same result changes nothing, and a
  later check that drops the match undoes nothing. The conclusions are marked out of date; no
  synthesis starts on its own. Events from importers that record no link from the IP are not raised.
- **IPs enriched before this feature, or before an update of the rules,** get the row, or the new
  matches, on their next Shodan re-check (force re-check);
  nothing re-queries Shodan on its own, because each lookup costs query credits.
- **Your own rules.** `DFIR_ATHAR_RULES_DIR` points at a folder of Athar rules that replaces the
  bundled set when it holds at least one valid rule. A missing or empty folder logs a warning and the
  bundled rules are used; a rule that fails to load is skipped and named in the server log. Set it in
  `.env` and restart.

---

## When a verdict applies

A provider's verdict is **current reputation**: what the provider says today, measured when it
last looked. It is not evidence about the time of the case — an address is reassigned, a domain
changes hands, a certificate is reused. So every verdict now carries the provider's own dated
facts, each of its kind, against the case time:

- **VirusTotal** — the latest scan the verdict comes from (*verdict measured by the latest scan
  on 2026-04-30 — 1,827 days after the case time (2021-04-29)*); for a file or URL, the date it
  was first submitted to VirusTotal (*a submission date, not when the file or URL came to
  exist*); for an IP or domain, when its record was last updated (*not an observation*).
- **AbuseIPDB** — the report window the lookup covered (`maxAgeInDays`, 90 by default), where
  the case time falls relative to it, the latest report and the count. A clean answer over the
  window *says nothing about earlier dates*.
- **MISP** — one assertion per attribute (its uuid is the record): `first_seen` / `last_seen`
  as *observed by the provider 2026-01-01 → 2026-01-15* (an observation interval, kept per
  attribute, never one span across attributes), the record's `timestamp` as *record created or
  last edited … (not an observation)*, the event's `date` as *the event's stated date … (as
  recorded, not an observation)*, and `publish_timestamp` as *published …*. The lookup asks for
  deleted attributes too and reads every page (up to 6,400 attributes; a read cut at the bound is
  **incomplete** and concludes nothing about absence); every fetched attribute is its own
  assertion.
- **OpenCTI** — one assertion per linked **indicator** (its id is the record): `valid_from` /
  `valid_until` as *valid from … until …* (STIX validity — *the assertion's validity ended* when
  it has), `revoked`, its score, and `created` as *object created … (creation, not publication,
  not an observation)*. The observable search is paged until the exact value is found, and the
  observable's indicators are paged too; a bound reached first is an incomplete search, never a
  miss.
- **Hunting.ch** — per backend: ThreatFox `first_seen` / `last_seen` (*observed by the
  provider*) with the rule *ThreatFox removes IOCs older than six months from its API; a miss is
  not a withdrawal*; URLhaus `date_added` as *added to the provider's dataset on … (a dataset
  date, not when the infrastructure came to exist)* and `last_online` only when reported; a
  host's `firstseen`; a payload's `firstseen` / `lastseen`; a nested URL list cut by the API's
  own limit is said as *truncated*. Every backend reports its own outcome — a backend that errors
  is neither "no hit" nor cached as checked.
- **NetAPI** — `first_seen` / `last_seen` as *observed by the provider*, when the listing gives them.
- Every other provider is **undated**: *the provider reports no dates; the lookup ran on …, N
  days after the case time*.

The **case time** is the earliest dated timeline event the indicator was extracted from
(authoritative when the importer linked it; *the approximately matching event* when it was
matched by value). An indicator with no dated event says so — its "first seen" is the import
time, never a sighting. The words appear on the AI's threat-intel verdict lines, in the IOC CSV
`enrichment` column, in the risk factors (*current reputation, measured …*), and on the dashboard
badge as a visible chip (`scan 2026-04-30`, `window 2026-01-31→2026-05-01`) with the full facts
on hover. The risk score itself is unchanged. Nothing says "was malicious at the time".

## Assertions over time

A provider's answer is an **assertion** with a stable identity — the provider, the source and
the provider's own record id (a MISP attribute uuid, an OpenCTI indicator id, a ThreatFox ioc
id, a URLhaus url id; the indicator value under that source when the provider names none).
A re-check used to replace the previous hit, and a miss dropped it; now:

- A fresh assertion supersedes the one with the **same identity** — never one with the same
  verdict. A successful check that does not return a known assertion marks it *not returned on
  the check at …; kept as history — a miss is not a withdrawal*. A provider (or one backend of a
  fan-out provider) that **errors** keeps its last-known assertions (*last known; the provider
  errored on the last check*) and is retried on the next run, even when it never had a hit. A
  check that read an **incomplete** result (a pagination bound) concludes nothing about absence.
- **Expired and revoked are marked, never erased.** An OpenCTI indicator past `valid_until` reads
  *validity ended 2026-06-02 (before now); kept as history*; an OpenCTI `revoked` indicator or a
  MISP `deleted` attribute reads *revoked by the provider; kept as history*. Expiry is judged at
  the moment of use — an export a week after the check sees the week.
- **History** — every material change (verdict, score, tags, dates, validity, revocation, status)
  appends a dated record to the IOC's assertion history; identical consecutive checks coalesce
  into first / last checked and a count; 256 records are kept per assertion (the first, the newest
  32 and a compacted count past that). A reassigned address whose reputation flipped keeps both
  states.
- **Three views.** *Latest*: the newest state of each assertion from a successful check.
  *Actionable*: the latest, and live now — what the **block-list**, the **STIX bundle** and
  **finding corroboration** read; a revoked, expired, not-returned, errored or pre-tracking
  assertion never reaches a blocked address, a STIX verdict or a "corroborated by intel" mark.
  *Last known*: every assertion whatever its state, labelled — what the **report** and the IOC
  CSV print. An IOC whose intel assertions are all non-actionable asserts no indicator →
  attack-pattern relationship in the STIX bundle (a finding's own techniques stay in the report).
- **Hits recorded before assertion tracking** read as *recorded before assertion tracking;
  re-check to make it actionable*: last-known and labelled, never actionable. A case enriched
  before this version loses its intel corroboration until its IOCs are re-checked — run a forced
  re-check once.
- A provider's **provenance is not established** by any of this: the envelope of facts is the
  provider's statement, read and dated, never verified.

## Intel retirement review

The **Intel Retirement Review** panel (and the report section of the same name, off by default in
existing templates) lists every finding whose intel corroboration rested on assertions that are
now all expired, revoked, not returned, errored or pre-tracking — each with the assertions
named, the labels above, and what else corroborates the finding (tools, hosts, graph, KEV). Two
parsers that read the same log record (Hayabusa and Chainsaw over one Security.evtx) count as one
observation, not two tools: the finding shows "2 tools (1 independent)" and that alone does not
stand. The same rule decides the single-source confidence cap and the finding's "2 tools
(1 record)" label. A row merged before this rule existed keeps its old two-tool count. It is
a list to **review**, never an action: **Keep** and **Retire** record the analyst's decision (with
a note) in the case and on the investigation log, and change nothing else — no severity, no
status, no deployed detection, and no erasure of the evidence a rule produced. A recorded
*retire* additionally stops the STIX bundle asserting that finding's intel-derived relationships,
leaves the finding's own IOCs out of the block-lists (an IOC another, non-retired finding relates
stays), and labels it in the report; it applies only while the finding is in the review — an IOC
that regains a live assertion takes the finding out of the review and the decision stops
applying. A decision on a finding that is not in the review is refused. The finding itself is
closed or dismissed only through its own controls. `GET /cases/:id/intel-retirement` returns the review; `POST
/cases/:id/intel-retirement/:findingId` with `{ "decision": "retire" | "keep", "note": "…" }`
records it.

## IOC Whitelist

Add known-good patterns in **Settings → IOC Whitelist**:

- **CIDR** — for internal IP ranges (e.g. `10.0.0.0/8`)
- **Exact** — specific hashes or values
- **Regex** — patterns (length-bounded to prevent ReDoS)

Any IOC matching a whitelist rule is **automatically marked false-positive on import** and excluded from enrichment and synthesis.

!!! tip
    Add your internal CIDR ranges to the whitelist early. It cuts false-positive IOC noise significantly.

---

## NSRL Known-Good Hashes

Upload or point to an NSRL (NIST National Software Reference Library) hash list in **Settings → NSRL**. File hashes in the NSRL are automatically marked as known-good software on import.

For large NSRL RDS databases (hundreds of millions of hashes), point to the SQLite `.db` file instead of importing — it queries on demand without loading into memory. Requires Node 22.5+.

!!! note
    NSRL is "known software", not strictly "known-good" — some RDS sets include hacktools. A known hash can still be malicious in context. Treat the auto-false-positive marking as noise reduction, not a verdict.
