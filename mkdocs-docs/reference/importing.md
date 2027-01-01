# Importing Evidence

## The Import Button

Toolbar → **Import** button. Drag or select any file. The server **auto-detects the format** and routes it to the correct importer. You do not need to tell it what kind of file it is.

After import completes, a banner shows `📥 last import N ago / +N new events / +N new IOCs`. New items are highlighted `NEW` in the timeline and IOC panel for easy review.

## Optional Severity Floor

Before importing, you can set a **minimum severity** filter. Events below the floor are dropped during import, reducing noise. Leave it blank to import everything.

!!! note
    Events with no built-in severity (plain host-triage artifacts like KAPE or Plaso) are always imported in full, regardless of the floor.

!!! tip "Remember this choice"
    Check **Remember this choice — don't ask again** on the prompt to skip it on future imports and reuse the saved floor. Manage or clear the saved choice in **Settings → General → Import severity**. Per-browser, no server round-trip.

### The floor, the event limit and the content tagger

When a file is read whole, the floor and the event limit (`DFIR_MAX_EVENTS`, 2,000 grouped rows by
default) both look at an event's grade **after** the content tagger's severity rules have graded it. A
row that a tagger rule grades High, for example PowerShell started by Word, is therefore kept even when
the importer gave it Low, it sits after thousands of other rows, or the floor is Medium. The tagger
records the grade the importer gave, so a later re-import of the same file cannot lower the row again.

This happens only when automatic tagging is on (`TAGGER_AUTO`) and the tagger scope is not
super-timeline only. It does not apply to Watson chat pastes, where the tagger's raises wait for your
approval. Large cloud audit exports that are read in a stream grade their batches the same way, and so
do THOR reports and Azure DNS query logs, which apply their own limit. Large files read from disk
(SIEM JSON Lines, EVTX XML, Hayabusa, Azure traffic analytics and Azure DNS) are graded the same way.
Plaso and large Velociraptor files are not yet. A rule hit does not
make an ungraded file (for example KAPE) count as graded, so the floor still imports such a file in full. A SIEM
DNS lookup that returns more distinct answer sets than the import keeps for one query is graded before
the extra sets fold into one summary row, so an answer a rule grades higher stays its own row.
Zeek and Suricata DNS lookups are graded the same way before the importer's 8,192-lookup limit and
its share of the event limit, so a lookup of a name a rule grades higher is kept even when it comes
last in a large capture. If more than 8,192 such lookups are graded higher, the rest fold into the
summary row, and that row keeps the highest grade. Zeek and Suricata flow, TLS, web and SMB rows
are graded the same way before each importer's own limits (flows by size, the 8,192 TLS and web
shapes, SMB operations in file order) and its share of the event limit. A late PsExec copy to
`ADMIN$` among thousands of ordinary SMB operations, or a small flow to a known-bad address among
bigger ones, keeps its grade. Flow rows the bundled RDP rule grades Low (port 3389) now outrank
ungraded telemetry at the event limit, so a capture with many RDP flows can fill the network share
of the limit with them. One upload grades at most 100,000 distinct flows, and at most 100,000
distinct TLS certificates and sessions past the first 65,536. TLS relationship (graph) rows are
graded before their 8,192-per-kind limit, so a rule-matched name or certificate is kept first.

DNS, web and SMB records past the first 65,536 of each kind in one upload are still not joined,
but each is checked against the rules as it is read. A record a rule grades higher is kept and
shown as its own row, with its joins worked out like the others; up to 8,192 such record shapes
are kept per kind, worst grade first, and the rest are counted in the summary row, which keeps the
highest grade. Repeats of a kept record are counted in the summary row. One upload checks at most
100,000 distinct shapes past the limit per kind. The import note (Network and SO-CRATES imports)
says how many flows, TLS records, TLS graph nodes, and DNS, web and SMB records it did not check.

When a file has more rows than the event limit, the limit keeps the highest grades first, then the
busiest rows. Between rows of the same grade and count it keeps the ones **closest in time to the
file's own High and Critical rows**, so the activity around an attack is kept even when the attack is
at the end of a long export. Info rows are kept newest first. A file with no High or Critical row
keeps its earliest rows.

Rows that the event limit still cuts are not in either timeline. The **last import** line on the
dashboard and the activity log say how many were cut, and the import note repeats it. Raise
`DFIR_MAX_EVENTS` and import the file again, split the file by time, or search the raw file. A
Velociraptor hunt collected as a whole, a batch of small cloud files and a CrowdStrike NG-SIEM search
do not show the count on the last import line yet.

**To keep those rows too**, set *Super-timeline event cap* (`DFIR_SUPERTIMELINE_MAX`) to `0`. The rows that
the event limit cuts then go to the super-timeline, where you can search and promote them. The forensic
timeline does not change, so the AI does not read them. The import note says how many there are, by
severity. Look at the High and Critical ones, or raise `DFIR_MAX_EVENTS` and import the file again to put
them in the forensic timeline.

## Which host did this file come from?

A Windows log export downloaded from the Velociraptor GUI, a notebook or a triage ZIP names no
collector inside it — only the `Computer` each record was written under. A machine that was renamed
(every Vagrant-built lab, most re-imaged hosts) then shows up as two or three hosts, and its own
provisioning reads as lateral movement between them.

When the Import button reads such a file, it asks once **for that file**: *Which host did this file
come from?* The prompt lists the machine names it saw inside the records.

- **Import as this host** — every record lands on the host you name. A record written under an
  older name keeps a `[logged under former hostname …]` note, and the case remembers the rename,
  so later files from the same machine fold on their own. Rows imported earlier under the older
  name are re-homed at the next import, in the forensic timeline and in the super-timeline alike.
- **Import as-is** — the records keep the names inside them (the previous behaviour).
- **Skip this file** — the file is not imported.

A record that names its own collector (`Fqdn` / `Hostname` — a companion-launched hunt) is never
overridden. Large files imported by path and binary uploads are not asked. A host name must be a
valid computer name or FQDN; anything else is refused with the reason. The declaration is
recorded on the import's analysis run and in the case's rename ledger as an **analyst** assertion,
kept apart from what a collector or the machine itself wrote.

### KAPE / EZ Tools CSVs

Most EZ Tools CSVs name no machine at all (only Prefetch rows can carry a `ComputerName`). A
webshell write seen only in a USN journal is still graded, but with no host it cannot appear in
anything that works per host: the Hosts list, the host graph and **Possible Entry Points (KEV)**.
A KAPE file gets its host in one of two ways, and every row it gives a host to says which:

- **The host you declare.** When the Import button reads KAPE CSVs that name no host, it asks
  once **for the whole import**: one answer covers every such KAPE file you picked, large files
  included. **Import as this host** puts the host on every row; **Import as-is** leaves the rows
  with no host; **Skip** skips those KAPE files. In the drop folder, `asset=<HOST>/` does the same.
  The row's description ends `[host source: … declared for this import]`.
- **The KAPE output folder's name, only when the case already knows that machine.** KAPE writes
  module output to `<destination>\<machine>\<category>\` (for example `SP-01\FileSystem\`) and a
  collection to `<destination>\<machine>\C\…`. A file imported from such a folder (from the drop
  folder, by path, or as an external tool's output from a raw `$J`) takes that folder's name as its
  host **only** if the case already has a host by that name from other evidence (its event logs,
  for example). A name the case has never seen — a case name, a mistyped `%m`, the workstation KAPE
  ran on — is not used, and the rows keep no host. The row's description ends
  `[host source: … from the KAPE output folder name, a host in the case]`.

A declared host wins over the folder. A file whose own rows name a host is left as it is. The
format's own **Import KAPE/EZ** button does not ask; use the Import button or the drop folder.

To place rows of a KAPE file you imported before this version, import it again with the host: the
new rows carry the host and appear beside the old ones, which you can remove by undoing the earlier
import.

## Supported Formats

| Category | Formats |
|----------|---------|
| **Windows detection** | Chainsaw hunt JSON/JSONL, EVTX dump (evtx_dump), Hayabusa JSON/CSV timeline — see [Generic Sysmon registry alerts](#generic-sysmon-registry-alerts) |
| **Windows Event Log XML** | Event Viewer "Save As XML", `wevtutil qe /f:xml`, PowerShell `Get-WinEvent … ToXml()` (Security, Sysmon, System, any channel) — same per-EID Windows/Sysmon mapping as the SIEM/EVTX-JSON paths. An explicit-credential logon (4648) is recorded on the machine that used the credentials; its network address belongs to the target, so it is stored as the event's destination, never as its source. Its target server name (TargetServerName) is stored as the destination host and shown in the event description; a 4648 to `localhost` or to its own computer has no destination host. Cases imported before these changes keep the old reading until the logs are imported again |
| **Windows crash reports** | Windows Error Reporting `Report.wer` — the faulting application, its loaded modules and the crash signature |
| **Windows host triage** | KAPE/EZ Tools CSVs (Prefetch, Amcache, ShimCache, LNK, JumpLists, USN Journal, MFT, SRUM, Recycle Bin, Shellbags), Cyber Triage JSONL/JSON/CSV |
| **EDR / SIEM** | Velociraptor native JSON/JSONL/artifact-map, Velociraptor **upload-only artifacts** (e.g. THOR) — paste the GUI's "Uploaded Files" tab URL to import just the uploaded report, skipping rows entirely; also reads `.csv`/`.txt`/`.log`/`.jsonl` uploads, not just `.json`, SIEM/EDR JSON (Elastic, Splunk, Kibana, winlogbeat, Microsoft Sentinel / Log Analytics exports — dated from `TimeGenerated` when the row has no native event time, never the collector's `TimeCollected`; a Sysmon row whose `UtcTime` is more than an hour from the record's own zoned time is dated by the record time instead, keeps `UtcTime` as its observed time, says so in its description, and the import summary counts it), Wazuh JSON, THOR Nextron JSONL (see [THOR file hits](#thor-file-hits-content-versus-name)), ECAR (EDR Common Activity Record) NDJSON, CrowdStrike Falcon sensor events (Event Search / LogScale / FDR / Next-Gen SIEM exports as JSON, NDJSON or CSV — dated by the event time, host from `ComputerName`, remote IPs, domains and hashes as IOCs, raw telemetry kept at Info for the tagger, detection rows keep Falcon's own severity), CrowdStrike Falcon API alerts and legacy detects (`composite_id` / `detection_id`, alone, as an array or in the API `resources` envelope — Falcon's severity, MITRE technique and action taken), and Next-Gen SIEM / LogScale exports of third-party data (the raw log in `@rawstring` or the parsed record under `Vendor` / `Vendor.…`) — each wrapped row goes to the importer for its real tool (Okta, Google Cloud, Microsoft 365, …) and keeps that tool's label; a row no importer reads goes to the SIEM importer, dated by `@timestamp`. Each of these rows gives its record's place in the uploaded export, and the hash of that export, not of the part one tool's importer read. Rows already in a case keep their old record number, and importing the same file again skips its records: undo that import first, or use a new case. The same importer reads the rows of a CrowdStrike Next-Gen SIEM search run from a CQL hunt card ([Run in Falcon](threat-hunting.md#run-crowdstrike-cql-hunts-on-next-gen-siem)) |
| **Network** | Suricata eve.json, Zeek JSON (combined or per-stream conn/dns/http/ssl/x509/files), Zeek classic TSV logs (the default `#separator`/`#fields` writer, e.g. `conn.log`), Security Onion events |
| **Firewall / IDS / web logs** | Cisco ASA syslog (Built/Teardown/Deny), FortiGate and PAN-OS / GlobalProtect firewall and VPN logs (see [FortiGate and PAN-OS firewall and VPN logs](#fortigate-and-pan-os-firewall-and-vpn-logs)), Snort/Suricata `alert_fast` IDS alerts, Apache/Nginx/Squid combined access logs, IIS W3C logs (see [IIS logs](#iis-logs)), plain syslog (RFC 5424 / RFC 3164, Linux/Unix hosts) |
| **Memory forensics** | Volatility 3 JSON + default text output, Rekall JSON, MemProcFS timeline CSV, MemProcFS findevil, Intact (trimmed VolWeb) `memory_payload.json` + `yarascan_results.jsonl` |
| **Cloud IR** | AWS CloudTrail JSON, M365 Unified Audit Log (including Sentinel `OfficeActivity` exports, dated from `TimeGenerated` when `CreationTime` is absent), Entra ID sign-in/audit logs, GCP Cloud Audit Logs and other [Google Cloud logs](#google-cloud-logs-other-than-audit-logs), Azure Activity Log — which file each cloud tool writes, and where it goes, is in [Cloud tools](#cloud-tools); **cloud flow logs** — AWS VPC Flow Logs (default v2 text), Azure virtual network flow logs (`flowLogVersion` 4 JSON), GCP VPC Flow Logs (Cloud Logging export) — see [Cloud flow logs](#cloud-flow-logs-aws-vpc-azure-vnet-gcp-vpc); **Azure traffic analytics** (NTANetAnalytics, NTAIpDetails, NTATopologyDetails JSON Lines) — see [Azure traffic analytics](#azure-traffic-analytics-ntanetanalytics-ntaipdetails); **Azure DNS query logs** — Sentinel `ASimDnsActivityLogs` and `DNSQueryLogs` (Azure DNS Private Resolver / DNS security policy) — see [Azure DNS query logs](#azure-dns-query-logs) |
| **Identity provider** | Okta System Log, Google Workspace admin/login audit — severity comes from the event type, not the vendor's own operational grade, so IdP account-takeover tradecraft (MFA/2SV disabled, admin role granted, API token minted, OAuth grant consented, session impersonated, Workspace mail monitor added) grades above Info. An Okta row stores the result of its record: `SUCCESS` and `ALLOW` as success, `FAILURE` as failed, `DENY` as denied, `UNKNOWN` as unknown. A skipped or challenged step stores no outcome, so a hunt for failed events does not find it, even when its text says `[FAILED]`. Okta rows already in a case do not change, and importing the same file again skips its records: undo that import first, or use a new case. Google Workspace activities are read as the API's list, as one record per line, or as a single record, and the same inside a CrowdStrike Next-Gen SIEM export. Older versions read the last two forms, and wrapped records, as generic SIEM rows: those rows do not change, and importing the file again adds the Workspace rows beside them, so undo the old import first, or use a new case. Several API result pages saved one after another in one file are read as one list, and a page with no activities is skipped. Older versions imported no events from such a file: import it again, there is nothing to undo. If its first page was empty, an older version read the file as generic SIEM rows: undo that import first, or use a new case |
| **Microsoft Defender XDR** | Microsoft 365 Defender / Defender XDR advanced-hunting exports (JSON, NDJSON or the portal's CSV Export — a CSV needs its `Timestamp` in ISO UTC form, as the export writes it; a display-formatted time such as `Jan 5, 2026 10:00 AM` is kept as written and named in the import note; a time that is not a time at all (free text such as `yesterday-ish`, in any format) leaves the row **undated** and is counted in the import note; `DeviceEvents`, `IdentityDirectoryEvents` and `CloudAppEvents` rows may be mixed in one file, Log Analytics `_string`/`_long` column suffixes accepted) — rows default Low; directory replication requested from a device other than the destination (DCSync), LDAP reads of the AD FS DKM container, Domain Admins membership enumeration and delegated permission grants are graded up. A process creation (`ProcessCreated`, or `ProcessCreatedUsingWmiQuery` for a process started through WMI — shown with the WMI host as its parent) has its command line graded by the same command rules as Sysmon and CrowdStrike process rows: shadow-copy or backup deletion and other recovery inhibition grade High (T1490), encoded or hidden PowerShell grades Medium. A process started from a temp or other user-writable folder, or from an uncommon LOLBin such as `mshta.exe`, now grades Medium instead of Low, as it already does for Sysmon. File, registry and network rows are not graded by the command line of the process that made them. A `PowerShellCommand` row shows the command it recorded as `[ran: …]`, with the full command in its message; square brackets in the command show as round ones, and a long command is cut. Such a row grades High when the command adds a Defender exclusion (T1562.001) or deletes shadow copies (T1490); installers, deployment tools and backup products do both too, so check who ran it. Another command does not raise the row at import, but tag rules read the shown text. An export imported by an older version and imported again adds its PowerShell command rows a second time, because their text is new. The remote port of an outgoing connection is kept on its row, and many ports tested on one address become one [port scan row](advanced.md#detection-passes). Tables without an `ActionType` column are read too, by table name or column set: the sign-in tables (`AADSignInEventsBeta` / `EntraIdSignInEvents`, `AADSpnSignInEventsBeta` / `EntraIdSpnSignInEvents`) read and grade like Entra sign-ins — a sign-in exported under both the old and the new table name counts once. User sign-ins also feed password-spray detection (within the upload and across uploads) and MFA-fatigue detection, together with Entra sign-in exports of the same tenant; a sign-in that is in both an Entra export and an advanced-hunting export counts once. An advanced-hunting sign-in row does not say whether an MFA prompt was denied or timed out, so an advanced-hunting export alone never produces an MFA-fatigue finding: its successful sign-ins can complete a sequence whose denied prompts came from an Entra sign-in export; `EmailEvents` rows name sender, recipient, subject, delivery and threat verdict (Phish/Malware delivered High, blocked Medium), with `EmailUrlInfo` URLs and `EmailAttachmentInfo` attachments folded into their message when it is in the same upload and kept as their own rows otherwise (URLs and attachment SHA256 become IOCs); the inventory tables (`DeviceInfo`, `DeviceNetworkInfo`, `DeviceFileCertificateInfo`, `DeviceTvm*`, `IdentityInfo`, `IdentityAccountInfo`) become Info rows — searchable in the super-timeline, never in the forensic timeline |
| **Browser artifacts** | Hindsight JSON or CSV — Chrome/Edge/Brave history, downloads and interpretations. Every row is Info: browser artifacts are evidence, not verdicts, so they land in the super-timeline |
| **macOS** | Unified log (`log show --style json`), LSQuarantine download provenance — quarantine rows carry both the data URL and the referring origin URL; **persistence artifacts** — LaunchAgent/LaunchDaemon plists, cron and shell profiles (see [Collecting macOS persistence artifacts](#collecting-macos-persistence-artifacts)) |
| **Mobile** | iLEAPP / ALEAPP TSV exports (iOS and Android extractions), one artifact per import. Generic by design: LEAPP artifacts share no schema, so the parser finds each row's time column and renders the rest. A table with no time column (installed apps, permissions, accounts) is imported **undated** — see below |
| **Exfiltration tooling** | rclone configuration (`rclone.conf`), rclone transfer log, MEGAsync/megacmd log — recovers remote destinations, file names, outcomes and the byte total. **Credentials are redacted in the parser**, so no token or secret key is ever stored, displayed, exported or sent to an AI |
| **Malware analysis** | CAPEv2 report.json, CrowdStrike Falcon Sandbox summary JSON, sandbox report arrays, YARA CLI scan output (`yara -s -m`) |
| **PowerShell transcripts** | Transcript `.txt` files (`PowerShell_transcript.<host>.<random>.<time>.txt`) and Log Analytics transcript tables (`PSTranscript_CL` or any custom table name; JSON or JSON Lines rows with `RawData` + `FilePath`) — one event per command, graded like a logged script block — see [PowerShell transcripts](#powershell-transcripts) |
| **Vulnerability scans** | Nuclei results — JSON Lines (`-jsonl` / `-je`) or the JSON-array export; each finding is an exposure, not attacker activity — see [Nuclei scan results](#nuclei-scan-results) |
| **Super-timeline** | Plaso/log2timeline psort CSV (dynamic and l2tcsv) — files over 200 MB are streamed line-by-line automatically; filter your `psort` output first to reduce size |
| **Linux** | shell history (`.bash_history` / `.zsh_history`, with or without timestamps; for rows from Velociraptor see [Linux shell history collected with Velociraptor](#linux-shell-history-collected-with-velociraptor); for PowerShell see [PowerShell console history](#powershell-console-history)), auditd logs (raw/ausearch/aureport, also the [readable form](#linux-audit-and-proxy-logs-shipped-through-elastic) of `ausearch -i`, or [shipped through Elastic](#linux-audit-and-proxy-logs-shipped-through-elastic)), journald JSON (`journalctl -o json`), **persistence artifacts** — SSH authorized keys, cron, systemd units, shell profiles, SUID listings and PATH (see [Collecting Linux persistence artifacts](#collecting-linux-persistence-artifacts)) |
| **Windows logs via Azure Log Analytics** | Exports of the `Event` table (JSON or JSON Lines): Sysmon, PowerShell, System, Defender and other Windows logs are read as the Windows events they are, with the fields from `EventData`, the log name from `EventLog` and the time from the row. The Security log is in the `SecurityEvent` table and is read the same way. A row whose `EventData` is missing or damaged stays a generic Low line. A CSV export of this table is not decoded. If a case already holds this table from an older version, import it into a new case: the old generic lines are not replaced. The table can be very large, and routine agent activity fills much of it: raise `DFIR_MAX_EVENTS`, or export only the hours you need |
| **Linux via Microsoft Sentinel** | Log Analytics `Syslog` table exports (JSON or NDJSON): Sysmon for Linux XML is unwrapped and read as Sysmon events, AUOMS (Azure Monitor auditd) records are read as auditd with their full command line (stored and graded whole, also when the command holds quotes and `name=value` words, which are never read as fields of the record), and any other message is read as syslog — each at the row's host and time. An AUOMS record with no command shows the whole process title in its place, graded like a command; when a program failed to start, that is the program that made the attempt, and the row says "Program failed to start another program". Linux itself keeps only the first 128 bytes of a title. A failed start also shows the program that could not be started (`target=/opt/a/tool`; only the name when the folder is a system program folder such as `/usr/bin`, so a search through those folders is one counted row); raw audit logs show it too. The command of a `sudo` record is stored and graded whole as well, and its row names the account when the record holds the name, not only the number. A rule with several keys shows each one (`key=a,b`), in raw audit logs too. A system call that hit a watch rule with a key is Low, as in a raw audit log; the collector's own key `auoms` does not count. `VMConnection` (VM insights) rows become Low network-flow events naming the process, both endpoints and the bytes sent and received |
| **Container/syscall** | Falco alert JSON, sysdig JSON, Kubernetes API-server audit log (`audit.k8s.io` JSON-lines / EventList) |
| **Host telemetry** | osquery scheduled-query result log (differential + snapshot) |
| **Case management** | TheHive 5 case/alert/observable export |
| **Email** | .eml (full fidelity), .msg (Outlook OLE, best-effort) |
| **SO-CRATES** | SO-CRATES event exports (Suricata, YARA, Sigma overlays) |
| **Generic** | CSV (AI-assisted field detection), log files (AI-assisted triage), DFIR-IRIS import |
| **Custom** | Analyst-defined declarative importer specs (JSON) |

All of the above except CSV/log/DFIR-IRIS are **fully deterministic — no AI call** — they map the tool's own verdict/fields, not re-detect threats.

### Cisco ASA time and host

Companion reads these ASA headers:

| Header in front of `%ASA-` | Where it comes from |
|---|---|
| `May 14 12:05:00 fw01` | the classic syslog header, with no year |
| `May 14 2026 12:05:00 fw01 :` or `May 14 2026 12:05:00:` | `logging timestamp`, with or without `logging device-id` |
| `May 14 12:05:00 UTC fw01 :` | a UTC or GMT marker |
| `2026-05-14T12:05:00Z fw01 :` | `logging timestamp rfc5424` |

Each of them is also read behind one header that a syslog relay added.

- **Year.** A year in the ASA header is kept. With no year, Companion assumes one and can move it later to the
  year of the case's other evidence. The relay's year is not used, because a relay can replay old lines.
- **Firewall name.** It is the name in the ASA header. If that header has none, it is the relay header's name.
  If neither has one, the event names no firewall.
- **Lines that are not read.** Another time zone (for example `CST`), a line with no time, and the EMBLEM
  format (`%ASA-session-6-302013`) are not read. The case note for the import says
  `N line(s) could not be read`. A date that does not exist keeps the event without a time, and the note says
  `N line(s) have no readable date`. A file with only EMBLEM lines is not detected as ASA.

### FortiGate and PAN-OS firewall and VPN logs

These logs are read without an AI call. The import button detects each format by the device's own fields, so the
file does not go to the generic syslog importer or the AI-assisted CSV or log triage.

| Device | What is read |
|--------|--------------|
| **FortiGate (FortiOS)** | `key=value` log lines from a syslog server or a FortiAnalyzer / disk export. The lines can be bare, or start with a `<PRI>`, an RFC 3164 header or an RFC 5424 header |
| **Palo Alto PAN-OS** | The syslog CSV that a firewall or Panorama forwards (bare or after a syslog header), and the CSV export from the web interface or Panorama with a header row. Log types TRAFFIC, THREAT and GLOBALPROTECT are mapped. Other log types are kept as Info rows |

What you see:

- **VPN log-ins become logon events.** The user, the remote address and the gateway are each a field on the
  event. The gateway is the FortiGate device name, or the GlobalProtect gateway (or the portal for a portal
  log-in). This applies to FortiGate SSL VPN log-in failures, tunnel-up events and administrator log-ins, and to
  GlobalProtect `portal-auth` and `gateway-auth` events. The Login Graph, session view and GeoIP map use them
  like Windows logons. A public remote address becomes an IP IOC. The other GlobalProtect steps of one
  connection (prelogin, getconfig, connected, logout) are kept as Info rows, so one log-in is not counted
  several times. Both failed and successful log-ins are graded Low, so they reach the forensic timeline.
- **A success after a burst of failures is flagged.** Five or more failed log-ins from one address within an
  hour, then a success from that address, is the brute-force-then-success rule that SSH logs use. The success
  is graded Medium and tagged T1110.001. The limits are `DFIR_SSH_BRUTEFORCE_MIN_FAILS` and
  `DFIR_SSH_BRUTEFORCE_WINDOW_MIN`. The rule only counts attempts in one file. Attempts split across two
  imports are not added together.
- **Traffic rows become network events.** Each event has the source and destination addresses and ports, the
  application or service, the action, the rule or policy, and the bytes sent and received. Allowed traffic is
  Info, so it goes to the super-timeline. Denied, dropped or reset traffic is Low. Repeated identical
  connections are folded into one counted row.
- **Threat and IPS rows keep the device's severity.** This is PAN-OS `severity` or FortiGate IPS `severity`,
  otherwise the FortiGate `level`.
- **Time.** FortiGate's `eventtime` is used first (it is UTC). Otherwise `date` and `time` are used with `tz`.
  PAN-OS times have no offset and are read as UTC. The exception is GlobalProtect's high-resolution timestamp,
  which carries its own offset.
- **Re-importing the same file adds nothing.** Large exports are read one line at a time.

A PAN-OS record with the wrong layout is kept as a plain Info row, and no address is read from the wrong
column. An example is a record whose address or port columns do not hold addresses or ports. Check Point and
Ivanti logs are not read yet. They still go to the AI-assisted triage.

### A record time that is not a time

When a record's own time is free text rather than a time (`yesterday-ish`, `N/A`, `Not a time`),
or a date-shaped value that is not a real date (the SQL zero date `0000-00-00 00:00:00`, or a
month 13), the record is still imported, but its event is left **undated** instead of taking the text as its
time. The text it carried stays in the event's evidence. The import note counts these records:
`N record(s) with an unreadable time, kept undated`. This applies to Microsoft 365 audit records
and Entra sign-ins (not yet to the Exchange mailbox and Entra directory changes, which still keep
the text), Defender XDR advanced-hunting exports (every table), Azure Activity, AWS
CloudTrail, GuardDuty, Google Workspace, Microsoft Graph activity, Azure Storage logs, Security
Onion, TheHive, DFIR-IRIS, Plaso (dynamic CSV), Chainsaw, SIEM / EDR JSON exports and Windows
Event Log XML, including a large or gzipped export read in batches. In Security Onion and TheHive
exports, a time written as digits only (epoch seconds or milliseconds) is read as a time, not as
text; in a SIEM / EDR JSON export it is not yet, and that record is kept undated. In a Defender
XDR advanced-hunting export, a row whose `Timestamp` cell is present but blank (or null) is also
kept undated and counted, and a blank time on the first row no longer stops the file being
recognised as Defender XDR.

### Sign-in logs and Unusual Sign-ins

Successful sign-ins of people from these imports feed the
[Unusual Sign-ins](dashboard.md#unusual-sign-ins) panel: Entra sign-in logs, the Microsoft 365 audit
log, Defender hunting sign-in tables, Okta System Log, Google Workspace login activity and AWS
CloudTrail console sign-ins. Every success is kept, however old, and Undo of an import removes what
only that import brought. For a case imported before the panel existed, import the logs again.

### Overlapping exports of the same log

You often import two exports of one log that share a time window: two firewall exports that share an
hour, or two Zeek `conn` logs pulled at different times. For **FortiGate, PAN-OS, Cisco ASA, plain syslog
and Zeek `conn`**, the case remembers a fingerprint of every record one of these imports kept. A later
import adds only the records the case does not already have, and its import result says
`N duplicate record(s) skipped`.

- **Two adjacent groups.** These importers fold the matching records of one file into one counted event
  (first time, last time, count). If file A covers 10:00–12:00 and file B covers 11:00–13:00, the case holds
  A's event exactly as before (10:00–11:59) and a second event for B's new part only (12:00–12:59). A later
  import never changes an event that is already in the case.
- **The same file twice adds nothing.** Undo of an import forgets its records, so importing the file again
  after Undo adds them again. Redo remembers them again.
- **Brute force still sees every line.** A successful VPN or SSH log-in in file B that follows failed
  attempts known only from file A is still graded Medium with T1110.001.
- **Zeek bytes count once.** Each Zeek connection is identified by its `uid` and time. Its bytes are added
  to the [Data Leaving the Network](dashboard.md) panel once, whichever file it came in. A record with the same
  `uid` and time but different counters is kept, counted, and flagged as a conflict
  (`N conflicting record(s) kept and flagged`).
- **A record the severity floor or the event cap dropped is not remembered**, so a later import can still add
  it.
- **Flow logs that skip records already imported:** AWS VPC Flow Logs, Azure virtual network flow logs, Azure
  traffic analytics. A flow record is its exact line (AWS), its tuple with its NIC and rule (Azure), or one
  observed address pair of a traffic analytics row, so the bytes an export adds to the
  [Data Leaving the Network](dashboard.md) panel count once when two exports overlap.
- **Cloud and EDR logs that skip records already imported:** Okta, Google Workspace, Kubernetes audit, Azure
  Storage logs, CrowdStrike Falcon sensor events. A record is the provider's own id (Okta `uuid`, Workspace
  `id.uniqueQualifier`, Kubernetes `auditID` and stage, the Azure Storage request id, the Falcon event `id`); a
  record without one is its exact content. CrowdStrike alerts from the Falcon API are not checked.
- **Kubernetes audit rows are kept apart by caller address.** The same request from two machines is two rows,
  each with its own count and times. Above 10 addresses for one request, a single row says how many
  (`from 12 different addresses`) and covers the whole time span. A case imported before this release keeps its
  joined rows, and importing the file again into that case does not split them: use a new case.
- **Impersonated Kubernetes calls name both accounts.** A `kubectl --as` call reads
  `by <caller> ... impersonating <account> (groups ...)`, and each impersonated account has its own row. The grade
  is that of the real caller. Rows imported before this change keep their old text: use a new case.
- **Each Kubernetes audit row records who did what.** The account, the verb and resource, and the result are
  kept as fields, so the [AI synthesis](advanced.md#synthesis-grouping--budget) can tell one account's action
  from another's. Rows imported before this change do not have these fields, and importing the file again into
  that case does not add them: use a new case.
- **A refused Kubernetes call is shown as an attempt.** When the API server answers 401 or 403, the row ends with
  `[DENIED: 403 Forbidden]` and is **Low**, whatever the call would have done. A refused attempt to grant
  `cluster-admin` is **Medium**, when the log records which role was asked for. A call that worked, or whose
  result the log does not hold, keeps its grade. Rows imported before this release keep their old grade: import
  the file into a new case.
- **Host access counts in a workload too.** A pod that can reach its host (privileged, a host namespace, a `hostPath`
  volume or a strong capability) is **High**. So is a DaemonSet, Deployment, StatefulSet, ReplicaSet,
  ReplicationController, Job or CronJob whose pods can. The row says what gives the access, for example
  `with host access: hostPID, privileged container`. `allowPrivilegeEscalation` alone does not count: it gives no
  way to the host. A change is read from the object it results in when the log
  holds it, so a new image on a workload that already had host access is High as well. A change outside the pod
  definition, such as labels, a schedule or the number of copies, is not. A log without request bodies cannot show host access.
  A debug container added to a running pod (`kubectl debug`) is **High** when it has such access itself, shares a host
  namespace of its pod or mounts its `hostPath` volume. The row is about the container this call adds, not about
  earlier ones or the pod's other containers.
  Changes the cluster's own controllers and add-on manager make in a system namespace stay **Info**. This applies
  to Kubernetes audit logs and to GKE calls in Google Cloud audit logs. Such a row for a workload with host access
  still names the object and says what gives the access, so two different workloads are two rows. Rows imported
  before this change keep their old grade and text: import the file into a new case.
- **Security Onion Sigma alerts are kept apart by machine.** Each alert shows the machine and the addresses of
  the event its rule matched, and alerts of one rule from different machines are separate rows. The row has the
  time of that event, not the time the alert was written, and shows its process, command, user, file, DNS name
  or web address. Different commands are separate rows, and the event's file hashes, DNS names and web addresses
  become indicators. A case imported before this release keeps its joined rows, and importing the same alerts
  again into that case does not split them: use a new case.
- **Linux audit rows are kept apart by result.** When the same command, file access or sign-in fails and
  later works, you see two rows, each with its own result, count and times. A sign-in that works after many
  refused ones is therefore a row of its own. A record that states no result is counted with the ones that did
  not fail. A case imported before this release keeps its joined rows: use a new case.
- **Linux audit rows are kept apart by account, address, port and other numbers.** The same command against
  two addresses or ports, or by two accounts with number ids, is two rows. Only numbers that change on each
  run are ignored when repeated commands are counted on one row: process ids, temporary file numbers and
  epoch times. In an `aureport` table only the event number is ignored. A raw audit log imported before this
  release keeps its joined rows: use a new case.
- **Linux audit rows are kept apart by caller address.** Sign-ins, and other audit records that state the
  address of the caller, are one row for each address, with its own count and times. A good sign-in from an
  unknown address is therefore not counted with the usual ones. Above 10 addresses for one account, machine,
  program and result, one row says how many and lists the first five (`from 60 different addresses (…, +55
  more)`), and shows no single source address. In a very large attack this starts at fewer addresses, so that
  the refused sign-ins do not push other rows out of the import. A case imported before this release keeps
  its joined rows: use a new case.
- **SSH and PAM sign-in lines are kept apart by caller address** in syslog and journald imports, the Azure
  `Syslog` table, and other hosts' lines in a firewall log. Refused and good sign-ins from two addresses are two
  rows, each with its own count and times. Above 10 addresses, or fewer in a very large attack, one row says how
  many and lists the first five (`from 60 different addresses (…, +55 more)`). Good sign-ins are counted apart
  from refused ones, so an attack does not hide them. journald rows are also kept apart by machine. A case
  imported before this release keeps its joined rows: use a new case.
- **SSH and PAM sign-in lines are also kept apart by account and by caller host name**, in the same imports.
  Sign-ins as `ops1` and `ops2`, or from `host-17.example.net` and `host-23.example.net`, are two rows, and so are
  `su` attempts by two accounts. The limit is also 10. Above it, or at fewer in a very large attack, one row says
  how many (`Failed password for invalid user 3000 different accounts (user0, …, +2995 more) from …`). A name
  longer than 40 characters is counted but not listed.
- **Lines about local accounts are also kept apart by account**, in the same imports: new accounts and groups,
  group and password changes, `sudo` commands, sessions opened by an account, and `su`. Two new accounts `svc-01`
  and `svc-02` are two rows. So are more refused SSH and PAM lines: a closed connection of an invalid user, a user
  that is not allowed, and a refusal that PAM reports. Above the limit of 10, or fewer in a very large import, one
  row says how many (`new user: name=12 different accounts (svc-0, …, +7 more), UID=1000, …`). The rest of that
  row, such as the user number and the home folder, is of the first account only. A case imported before this
  release keeps its joined rows: use a new case.
- **`sudo` commands are kept apart too.** `ssh 10.0.0.1` and `ssh 10.0.0.2` by one account are two rows. The
  limit is 10 for each command form (commands that differ only in their numbers), or fewer in a very large
  import. Above it, one row says how many (`COMMAND=5000 different commands (…)`), so a scheduled job does not
  fill the timeline. A command longer than 40 characters is counted but not listed. A case imported before this
  release keeps its joined rows: use a new case.
- **Watched Linux connections are kept apart by address.** One program that connects to two addresses is two
  rows. Above 10 addresses, one row says how many (`3000 different addresses (…)`), so a scan does not fill
  the import. An outgoing connection or a UDP send shows the remote address as its destination, not as its
  source. A program that opens a port shows `bound to <address>:<port>` and no remote address. Logs in the
  enriched format, the usual one on current systems, get the same rows as raw logs: the remote address is shown,
  and a system call with no audit key and no suspicious command is Info, so it is not in the forensic timeline.
  Account and program names that the audit system wrote as hex are shown as text, such as `(invalid user)`. A failed
  sign-in in an `aureport` table is **Medium** (T1110), like the same sign-in in the raw log, also for an
  account that does not exist (`(invalid user)`), and follows the same rule for its caller addresses. Other
  refused rows, such as a denied file open, have no password-guessing technique. For a raw audit log imported
  before this release, use a new case.
- **osquery rows are kept apart by machine, address, account and port.** Only process ids, temporary file
  numbers and epoch times are ignored when repeated rows are counted on one row. Two long commands or paths
  that differ only near the end are two rows. A row shows the first 120 characters of a long value and a short
  mark, and the row's details show the full command. The command of the shell history, crontab and container
  tables is shown, compared and graded like the command of the other tables. For a log imported before this
  release, use a new case.
- **osquery shell history rows stand at the time the command was typed**, when the shell kept that time. Rows
  without it, and rows that say a line was removed from the history, stand at the time of the query. These rows
  get the grade the same line gets from a shell history file, so a read of `/etc/shadow` is **High**. Commands in
  process, crontab and container rows do not get the history grading, because it would also raise the system's
  own jobs. For a log imported before this release, use a new case.
- **A remote shell in an osquery command row is High** (T1059.004), in process, crontab, container and history
  rows alike: `bash -i` sent to `/dev/tcp`, `nc` or `ncat` that runs a shell, `socat`, a named pipe, and Python or
  Perl forms. An imported shell history file grades these forms **High** too, so `ncat --exec` has one grade.
  A port health check that only opens `/dev/tcp` is not raised. A process events row has no
  redirection in its arguments, so a redirect typed at a prompt shows only `bash -i` there.
- **osquery event and sign-in rows stand at their own time**: `process_events`, `socket_events`, `user_events` and
  `process_file_events` rows (they have `time` and `auid` or `uptime`), and `last` and `logged_in_users` rows
  (`time`, `tty` and a user name, and no command line). A sign-in row shows the user, terminal and remote address.
  A query that selects only a few columns stays at the query time, as do rows marked removed. For a log imported
  before this release, use a new case.
- **Two long shell history commands that differ only near the end are two rows**, each with its own grade. A row
  longer than 600 characters ends in a short mark, and the row's details show the full command. If a history file
  with such commands was imported before this release, use a new case.
- **SIEM and host logs that skip records already imported:** Wazuh, Security Onion, Hayabusa, Chainsaw,
  journald, auditd. A record is its own id: the Wazuh alert id, the Security Onion document id, the journald
  cursor, the auditd `audit(time:serial)` stamp, or for Hayabusa and Chainsaw the rule and the Windows record
  it fired on. A record without an id is identified by its content. The same record in two export formats
  (for example a Wazuh `alerts.json` and an API export) is still one record. The exception is auditd: the raw
  log and the readable form of `ausearch -i` are not matched, so importing both counts the events twice.
- **Snort, web access logs, sysdig/Falco and SRUM network usage skip records already imported.** A Snort alert
  or access-log request is its exact line; a sysdig or Falco record, or a SRUM row (KAPE), is its full content.
  A SRUM total still describes the whole file it came from.

Limits:

- **Exact lines only.** For FortiGate, PAN-OS, Cisco ASA and syslog, a record is its exact line, with only a
  trailing carriage return and surrounding spaces ignored. The same record exported with different text — a
  different relay header or field order — is a different record. Two identical lines in one file (the same
  message in the same second) stay two records; an identical line more than 10 minutes out of file order may
  be taken for an earlier copy of itself. A Zeek `conn` record with no `uid` is identified by its line (TSV) or,
  in a JSON export, by its JSON content.
- **Imports made before this release** left no fingerprints. When a new import overlaps one of them for the
  same importer and device, the import result says `overlaps an import made before duplicate tracking (<window>);
  counts in that window may be doubled`. A Cisco ASA event records no device, so ASA events match on that alone.
- **Other importers** are not covered yet.

### Chat pastes (Watson)

Text you paste into the [Watson](watson.md) chat is stored in the case as evidence and logged in the import list, so it is part of the chain of custody. When the text is in a format a built-in importer reads, it is parsed into rows and graded like a normal import, with these differences:

- The content tagger's promotions out of Info wait as a held-rows proposal in the chat. You choose Apply or Reject. Other grading is the same as in a normal import; for example, an account-creation row that resembles a case account is raised to High.
- The paste starts no synthesis and sends no import notification, and it adds no step to the import undo list. It marks the conclusions out of date.
- A generic CSV or log (for example a Defender CSV export) is not parsed. It stays searchable text that Watson can search and cite. Import the file with the Import button when you want rows.

### Packet captures (.pcap / .pcapng)

No importer reads a raw capture directly. Run it through the built-in **Suricata** tool instead:
install Suricata yourself (ideally with the free ET Open ruleset), set its binary path under
**Settings → Tools** (`DFIR_TOOL_SURICATA_BINARY`; blank = off), then import or drop the
`.pcap`/`.pcapng`. The Companion runs `suricata -r <capture> -l <run folder>` and sends the
`eve.json` it writes through the network importer. The Import dialog offers the run in a banner; set
`DFIR_TOOL_SURICATA_AUTO_RUN=on` to run it on drop without asking. See [Tools](settings.md#tools).

The result is the same rows a Suricata `eve.json` import gives: flows, DNS, HTTP requests, file
transfers and TLS sessions, plus Suricata's rule **alerts**.

- **Raw traffic stays in the super-timeline.** Flows, DNS, TLS and web requests and transfers are
  graded **Info**, so they are searchable and promotable but the AI does not see them. A web
  request is raised to Medium only when it carries an attack pattern or an exposed secret.
- **Only detections reach the forensic timeline.** Suricata alerts are graded by signature priority
  (1 High, 2 Medium, 3 Low), and Zeek notices are Medium. Without a ruleset that fires, a capture
  adds nothing the AI analyses — load rules before you rely on it.
- **Zeek logs produced elsewhere import directly** — Zeek JSON or the classic tab-separated
  `conn.log`/`dns.log`/`http.log`/… format. The Companion does not run Zeek for you.
- **Nothing is bundled.** The Docker image ships no Suricata, Zeek or tshark; the tool must be
  installed where the Companion runs.

### Large Velociraptor exports are imported in batches

A Velociraptor export at or above 8 MB (`DFIR_IMPORT_BULK_MIN_MB`) — a full `$MFT`, a USN journal, a
big Amcache — is imported one batch of rows at a time (`DFIR_IMPORT_BATCH_ROWS`, default 5000) instead
of being expanded whole in memory. Each batch is mapped, run through the deterministic content
tagger, gated, and written: rows the tagger raised above Info (or that arrived graded) go to the
forensic timeline; every row goes to the super-timeline. The session log gets one line per batch —
which rows, how many events, how many landed where, how long it took, and the process memory — so a
crash mid-import always says how far it got. The import's timeline note names the path ("bulk path:
N batches") and the counts.

Addresses labelled *attacker* are read again for every batch, so a label you set while the import runs
grades the next batches. Rows of earlier batches that are in the forensic timeline are raised too. A row
that is already in the super-timeline only — below the case minimum, or over the import's size limits —
is not brought back by a later label.

Two things differ from a small import, on purpose: repeat collapsing and PowerShell script-block
re-joining work within a batch, not across the file. A repeat that straddles a batch boundary shows as
two counted rows; script-block fragments more than a batch apart are not re-joined. Neither affects what
the tagger sees. Set `DFIR_IMPORT_BULK_MIN_MB=0` to batch every Velociraptor import.

A Velociraptor **JSON Lines** export (one row per line — a notebook download, for example) larger than
`DFIR_MAX_IMPORT_FILE_MB` or 256 MB, whichever is smaller, is read from disk a row at a time instead of
being refused, so a file of any size up to the upload limit imports — from the Import button,
Import-from-path or the drop folder. A top-level JSON array or artifact map that large is still refused;
export it as JSON Lines, or split it. A UTF-16 file that large is refused too: convert it to UTF-8 first.

Deterministic imports also retain a [versioned canonical event envelope](canonical-events.md) with
structured identities and field-level provenance. This lets graphs and cross-source correlation use
the source facts rather than parsing the displayed description back into data.

### How much memory a large case needs

Every import loads the whole case, so an import's memory grows mainly with the number of events in
the case. Before each import the **import memory guard** estimates the peak. If the server does not
have that much memory, the guard refuses the import (the file stays saved in the case) instead of
letting the machine kill the server. It estimates two limits, and both must fit:

- **RAM: about 8,000 events per GB** that the server can use (128 KB per event). A machine with 16 GB,
  of which the server can use about 13 GB, holds a case of about 100,000 events. 32 GB holds about
  200,000.
- **JavaScript heap: about 29,000 events per GB of heap limit** (36 KB per event). `npm run dev` sets
  the heap to half the machine's memory (or its container cap), between 2 and 8 GB, and keeps a
  `--max-old-space-size` already in `NODE_OPTIONS`. An 8 GB heap (a 16 GB+ machine) caps a case near
  230,000 events. The Docker image and the desktop builds use Node's default heap, which depends on
  the machine's memory and is often about 4 GB. A 4 GB heap caps a case near 115,000 events. Start the server with `node --max-old-space-size=<MB>` to raise it.

Both figures come from measured imports (bulk and whole-file Velociraptor, SIEM JSON, EVTX XML) on
synthetic data. Small cases cost the most per event, and a real case of about 145,000 events needed
more than 11 GB. To size a VM for a large hunt, count the events you expect in the forensic timeline.
Rows graded Info go only to the super-timeline and do not count. Allow 128 KB of free RAM per event.

**Large SIEM, EDR and Windows Event XML exports are read in parts.** A SIEM / EDR export in JSON
Lines form (one record per line — a winlogbeat or filebeat dump) and a Windows Event XML export of
32 MB or more are read from the saved copy a piece at a time, not as one block of text — from the
Import button, Import-from-path, the drop folder and a resumed import alike. The events, IOCs, counts
and the "over the cap" note are the same as before. Memory now follows the grouped rows the import
builds rather than the size of the file: parsing a synthetic 100 MB SIEM export (about 190,000
records, 2,000 kept) peaked at about 0.3 GB instead of 1.7 GB.

A file of those kinds that cannot be read in parts is still read whole: a SIEM export that is one
JSON document (an array, or an Elastic `hits` / `data` wrapper), a UTF-16 file, or a file under
32 MB. For those the guard also counts the file itself — about 10 bytes of RAM and 7 bytes of heap per
byte of file — so a 100 MB single-document export is estimated at about 1 GB. Under about 25 MB this
changes nothing. Export SIEM data as JSON Lines (NDJSON) to avoid the cost.
`DFIR_IMPORT_MEMORY_GUARD=off` turns the guard off. Do that only if you know the machine has the
memory.

### PowerShell rows carry their session

A PowerShell log row records which PowerShell session it ran in. The session is the PowerShell
process ID that Windows wrote into the record, and a script cannot change it. This covers script
blocks (4104), pipeline rows (4103) and the other PowerShell-channel events, imported through the
SIEM/Winlogbeat/NXLog JSON, EVTX XML, Chainsaw or Velociraptor EVTX paths.

Once any row of a session is graded High, AI synthesis also sends that session's other Low and
Medium rows to the model. This shows the AI what the attacker did next in the same session. These
rows count against the same `DFIR_AI_SYNTH_MAX_EVENTS` cap. At most 10% of that cap (up to 50 rows)
goes to session rows, and one session can take at most 25. Info rows are never sent.

Hayabusa output does not include the process ID, so Hayabusa rows get no session. **Existing cases
do not have the session** — re-import the PowerShell logs to add it. Until you do, synthesis selects
rows for those cases exactly as before.

### PowerShell rows carry their account

A script block (4104) or pipeline row (4103) from the same import paths also records the account that
ran it. The same script run by two accounts stays two rows, not one row with a count of two. Most logs
hold only the account's SID, so the recorded account is the SID. It is a name when the log collector
wrote one, or when a pipeline row's own context names the user. The row's text and severity do not change.

Pipeline rows (event 800) of the older **Windows PowerShell** log hold no SID, so their account is the name
in the record's own context. A record whose context cannot be read with certainty, for example because the
command has more than one line, names no account. The start and stop records of that log name no account.

These event 800 rows also show their command line and the details of what it ran. Each different command
is its own row, and it gets the severity, techniques and indicators that the same command gets in a script
block. A Defender setting that such a row only read stays Info. A record that holds only the rendered
message, and not its separate parts, shows only the start of the message.

A row shows only the start of a long command or script. Two script blocks (4104) or pipeline rows (4103,
800) from these import paths whose long text differs only near the end are still two rows.

Hayabusa output does not include the SID, so its rows have no account. **Existing cases keep their joined
rows** — re-import the PowerShell logs to split them.

### THOR file hits: content versus name

If a THOR file hit's content does not match its name (for example, an executable named
`invoice.pdf`), the row gets a note such as `[content: PE executable, name says .pdf]` and goes up
one severity level. The check uses THOR's own file type, then the first bytes of the file. Info rows
are not raised, and hits in detection-tool folders still drop to Info.

### Generic Sysmon registry alerts

Hayabusa and Velociraptor's `Windows.Sigma.Base` pack both include generic rules, "Reg Key Value
Set (Sysmon Alert)" and "Reg Key Create/Delete (Sysmon Alert)". They fire at medium on every Sysmon
registry write that the Sysmon configuration tags. On import, such a row goes to Info when it names
an ordinary registry key and nothing more specific fired. It stays searchable in the super-timeline,
with the note `[generic Sysmon alert — no specific rule matched this registry write]`.

The row keeps its grade when any of these is true:

- It sits on a persistence or defence-evasion key: Run keys, IFEO, Winlogon, LSA, Defender
  settings, or a service `ImagePath`.
- A specific rule fired on it, or it names a technique other than T1112.
- It is High or Critical, or an analyst promoted it.
- Its registry key is missing or cut short.

Cases imported before this change do not change. Re-import the evidence to apply it.

### Account look-alikes

When a new account (EID 4720) or a group member (EID 4728/4732/4756) has a name close to a built-in
account, such as Administrator, krbtgt or Guest, the event is graded High. The description ends with
`[look-alike of built-in account "<name>"]`. Localized built-in names, numbered copies such as
`admin2`, and names shorter than five characters are not flagged. A member logged only by its SID is
not checked. Two-letter shapes that read as one letter are also caught: `rn` as `m`, `vv` as `w` and
`cl` as `d`, so `adrnin` is flagged as a look-alike of `admin`.

An import also compares each new account and new group member with the accounts already in the case.
A name one character away from an existing case account is graded High, with a note such as
`[look-alike account: "svc-backupl" is one edit from case account "svc-backup"]`. A name that is the
same as a case account once `rn`, `vv` or `cl` is read as `m`, `w` or `d` is also graded High, with a
note such as `[look-alike account: "jsrnith" looks like case account "jsmith"]`. Numbered accounts
(`user1`/`user2`), names that differ only in the first letter (`asmith`/`bsmith`), names that differ
only in a two-letter shape at the start (`rnjones`/`mjones`, an initial and a surname), machine
accounts and names shorter than five characters are not flagged. Rarely, two real names read the same
(`jclayton`/`jdayton`). The note names both accounts so you can dismiss it. The check looks back only: a real account
that first appears in a later import does not re-check an earlier look-alike.

Microsoft 365 and Entra ID imports check the names of the accounts and apps that are created or
granted access: Add user, Add application, Add service principal, consent to an application, and a
role or permission grant. A name that imitates a Microsoft brand (Microsoft, Office, Outlook, Azure,
Exchange, SharePoint, OneDrive, Teams), the tenant's own name, or the admin account is graded High,
with a note such as `[look-alike account: "rnicrosoft-support" looks like the Microsoft brand name
"microsoft"]`. The tenant's name comes from the most common sign-in domain in the upload. Each word
of the name is checked on its own. A short name is flagged only when a homoglyph or a two-letter
shape makes it read exactly as the target, so names like Arnold, Stearns or Armin are not flagged.
Exact brand words ("Microsoft Graph"), Microsoft first-party apps (matched by app id) and failed
operations are not flagged.

An imported name (an account, app, inbox rule or file) cannot pass itself off as a note from an
analysis rule. If the name contains text shaped like a note that DFIR Companion adds after a rule
fires (such as `[look-alike account: …]` or `[hides mail; …]`), the brackets in the name are shown
as `⟦ ⟧`. For example, an app named `evil [look-alike account: "a" looks like "b"]` shows as
`evil ⟦look-alike account: "a" looks like "b"⟧`. That text is part of the name. It is not a note,
it does not change the grade, and it does not stop the real note from being added.

### Right-to-left override file names

A file name with a hidden bidirectional-text control character can show a different extension from
the real one. For example, `<RLO>cod.3aka3.scr` shows as `rcs.3aka3.doc` (MITRE T1036.002). On
import, these events are graded High and tagged T1036.002: a process start whose image or command
line has such a character, a child process whose parent image has one, and a file created with such
a name. The description ends with a note naming the trick and how the name shows, such as
`[bidi masquerade: right-to-left override in a file name — <RLO>cod.3aka3.scr displays as
rcs.3aka3.doc (T1036.002)]`.

Two forms are recognised: the real characters (U+202A–U+202E, U+2066–U+2069) and the form that
appears when a log was decoded with the wrong character set, such as `â€®` in place of U+202E.
Descriptions never contain the raw character. Each one is shown as a visible marker such as `<RLO>`,
on every imported row. Every report format shows the same markers, the interactive HTML report
included, in host names, sources and finding titles as well as descriptions. Later activity of the disguised program, such as its DLL loads or
connections, gets the marker but keeps its grade. A name where the character was already replaced
by `?` before the log was written cannot be recognised.

### Linux audit and proxy logs shipped through Elastic

A SIEM export from Elastic (filebeat or Elastic Agent) can hold Linux audit records and proxy or firewall
lines. Import the file as it is; each record is read by its own reader.

- **Audit records** (the `auditd.log` layout): the records of one audit event are joined by machine, time
  and sequence number into one row with the command, program, account and result. Wording and grades are
  the same as for a raw `audit.log`. An argument the kernel wrote as hex is decoded only when the result
  is readable text, so a port number or a hash stays as it is.
  Sign-ins from different addresses are separate rows here too. A second import of the same file does not
  remove the joined rows of an earlier release, so use a new case for that.
- **Proxy and firewall records** (a record with both a source and a destination address): the row keeps the
  client, the destination address, the port and the requested name, and rows that differ in one of them
  stay apart. The row states the answer only when the log gives it.
- **Ordinary system work is Low** in every audit source: cron running its own hourly or daily folders
  (the Debian and the Red Hat form, with the small programs the Red Hat script starts for each job),
  `systemctl start` without `enable`, a loaded AppArmor profile, and a container's own network interface.
  Records of the Azure Linux collector, which keep the shell quotes around the command, get the same grade.
- **The readable form (`ausearch -i`)** gets the same rows and grades as the raw log. Its times are the local
  clock of the computer that printed it, with no zone: they are read as UTC, and the row and the import note
  say so. A date such as `05/03/26` can be two days. The order comes from another date in the file that can
  be only one day; when no date shows it, the rows are kept without a time and the import note counts them.
  Such a row shows the date as printed (`[date 03/04/26, time not read]`), and two dates stay two rows.
  `audit.log` or `ausearch --raw` has exact times, so use it when you can. Import one form of a log, not both.
- **The file of an audit row** is the program that was run, not its loader library, and the watched file, not
  the folder that holds it.
- **A file named without its folder** (`rm notes.txt`) is shown with the folder (`folder=/srv/work`)
  when the record proves it: the audit record holds the working folder, and the system call reads the name
  against that folder. A call that names the file inside an open folder (`rm -r`, `find -delete`, `tar`),
  or an event without the folder or the system call, keeps the bare name. The same command in two folders
  is two rows. File names inside a command's arguments are not read. A second import does not change rows
  that an earlier release made: undo that import first, or use a new case.
- **`aureport` tables** are recognised by their heading at the start of the file (`… Report`, a line of
  `=`, `# date time …`, a line of `=`, then numbered rows). Rows with the heading cut off (for example
  through `grep`), a summary report and a report with no events are read as a generic log. The tables
  print dates and times the same way: local, with no zone, read as UTC. A date such as `25/12/26` or
  `12/25/26` is read in its only order. A date such as `03/04/26` is read by another date of the same
  file; when none shows the order, the row is kept without a time, shows the date as printed, and the
  import note counts it. An English (US) report where every date is the 12th of the month or earlier
  gets no times. Import the `audit.log` for exact times.

Many port tests by one account become one row; see
[Detection Passes](advanced.md#detection-passes). To correct a case that was imported before, import the
file again.

### Collecting Linux persistence artifacts

The Companion reads the files that decide what a Linux host runs on its own: SSH authorized keys,
cron, systemd units, shell profiles, a SUID listing and PATH.

**Upload one file.** Either a single artifact, named for what it is — `authorized_keys`,
`something.service`, `crontab`, `.bashrc` — or several files concatenated under a header line each.
Any of these header spellings works, and the path must be absolute:

```
==> /root/.ssh/authorized_keys <==
=== /etc/crontab ===
##### /home/alice/.bashrc #####
# FILE: /etc/systemd/system/telemetry.service
```

`head -n -0` writes the first form, so the simplest collection is one command:

```bash
head -n -0 /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /etc/crontab /etc/cron.d/*   /var/spool/cron/crontabs/* /etc/systemd/system/*.service /home/*/.bashrc /etc/profile   /etc/environment > linux-persistence.txt
```

Add a SUID listing to the same file — `find / -perm -4000 -type f -ls` — under its own header.

**Add modification times if you can.** Most collections carry none, and without them the Companion
cannot tell a file changed during the incident from one that has been there for years. It says so on
every finding rather than assuming. To supply them, put a `# mtime:` line directly under a header:

```
==> /etc/systemd/system/telemetry.service <==
# mtime: 2026-01-02T09:00:00Z
# owner: root
```

**What it reports.** Not the artifacts themselves — a host is meant to have cron jobs and authorized
keys. It reports payloads that run from world-writable directories, commands that download and
execute in one line, reverse shells, root running files a user can rewrite, setuid interpreters,
SUID binaries no distribution installs, PATH resolving out of the working directory, and one SSH key
that opens two accounts. Where your environment legitimately does one of those, the finding names the
file and the line so you can rule it out.

### Collecting macOS persistence artifacts

Same shape as the Linux collection above — one upload, headers per file — and macOS cron and shell
profiles are read by the same rules. What this adds is **launchd**.

```bash
head -n -0 /Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist \
  /Users/*/Library/LaunchAgents/*.plist /usr/lib/cron/tabs/* /Users/*/.zshrc > mac-persistence.txt
```

**Convert binary plists first.** Most plists on disk are `bplist00`, which is not text. A binary
plist sent to the text import on its own is refused with that reason — nothing is read, no row is
written, and the file is never labelled as a launchd job or any other artifact. Only the four
login-item containers below are read as bytes. Convert everything else before you upload it:

```bash
plutil -convert xml1 -o - /Library/LaunchDaemons/com.example.plist
```

**Two extra facts are worth collecting**, because neither can be recovered from the plist. Put them
under the plist's header:

```
==> /Library/LaunchDaemons/com.example.plist <==
# mtime: 2026-01-02T09:00:00Z
# codesign: unsigned
# quarantine: 0083;5f3a1b2c;Safari;550E8400-E29B-41D4-A716-446655440000
```

`codesign -dv --verbose=2 <program>` gives the first; `xattr -p com.apple.quarantine <program>` gives
the second — paste its value verbatim. The Companion decodes it by its documented form: the flags
(`download`, `sandbox`, `hard`, `user-approved` — any other bit shown as hex), the time it was
marked (a Unix epoch in hex — not the database's Cocoa epoch), the agent, and the event identifier
that joins the file to its row in the quarantine database. An older collection that put a bare URL
here is still read as before.

**Neither one is a finding on its own, by design.** Homebrew formulas, internal builds and much
commercial software are unsigned, and almost every Mac application installs a LaunchAgent. Signing
status and a quarantine record raise and explain a job that is already suspicious for a reason of its
own: a program in a directory anything can write, a label that claims to be Apple's on something
Apple did not ship, or a command that downloads and executes in one line.

**A plist is a configuration, not a run.** Every launchd finding says what the file *asks for* —
"configured to run as root at boot", "asks launchd to start it when loaded" — and never that the
job loaded or ran, because nothing in a plist shows that. Two more header lines let the collector
say what the plist cannot:

```
==> /Library/LaunchDaemons/com.example.plist <==
# target: path=/usr/local/bin/helper owner=alice mode=0755 group=staff mtime=2026-01-02T09:00:00Z
# launchctl: system 412 0 com.example
```

- `# target:` is what `stat` found at **one path**, and it is applied only when that path is the
  program the plist names (an absolute path, or a relative one joined to `WorkingDirectory` — a
  bare name or a `~` names no file, and the row says so). `path=` is required; `missing` instead
  of the other pairs records that nothing was there. On a job configured for root, a program owned
  by another account or writable by every account raises the finding: that is a write path to
  what root runs. Group-write is shown and not raised — who is in the group was not recorded — and
  the row says ACLs, flags and parent directories were not read.
  `stat -f 'path=%N owner=%Su group=%Sg mode=%Lp mtime=%Sm' -t '%Y-%m-%dT%H:%M:%SZ' <program>`
  produces the line (set `TZ=UTC` first).
- `# launchctl:` is the `launchctl list` line for the label, **prefixed with the domain you
  queried** — `system` (run as root) for a daemon; `gui/<uid>` for an agent — or `<domain> not
  loaded`. Labels are unique only within a domain, so a line without one is not applied, and a
  domain that does not load the plist's directory (a `gui/` view of a LaunchDaemon) is not
  applied either. A PID means the job was loaded and running at collection time; a non-zero last
  status means it has run at least once; status `0` with no PID is also the value of a job that
  has never run, so it says nothing. `sudo launchctl list | grep <label>` for a daemon;
  `launchctl list | grep <label>` as the user for an agent.

Where the plist sits decides who it is configured for. `UserName` is honoured only on a
LaunchDaemon; on an agent launchd ignores it and the row says so. A `LimitLoadToSessionType` of
`LoginWindow` configures an agent for root, before anyone logs in. A plist outside the launchd
directories is loaded by nothing on its own, and the row says the file alone does not establish
that it was ever loaded.

**Login items are read from the binary containers themselves**, never from a text or XML
conversion. Four files are decoded, each recognized by its exact name plus the real `bplist00`
magic — a file merely named like one is refused, never coerced:

| File | Where it usually is | Target format |
|---|---|---|
| `BackgroundItems-v*.btm` (macOS 13+) | `/private/var/db/com.apple.backgroundtaskmanagement/` | CFURL bookmark |
| `backgrounditems.btm` (macOS 10.13–12) | `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/` | CFURL bookmark |
| `com.apple.LSSharedFileList.SessionLoginItems.sfl2` | `~/Library/Application Support/com.apple.sharedfilelist/` | CFURL bookmark |
| `com.apple.loginitems.plist` (pre-10.13) | `~/Library/Preferences/` | classic Alias record (v2/v3), or a bookmark on later systems |

Pick the file in the Import dialog — it is sent as bytes, not text — or name a server-side path
via `POST /cases/:id/import-mac-login-item` (administrator only, because the server reads the
path); a file dropped into the case evidence folder imports on its own. Every row is a decoded
**configuration** record: the path, volume and file id the item's bookmark or Alias stored when it
was written, plus the list's own item name where the container has one. It never says the target
ran, and never resolves the target against a live filesystem. A bookmark or Alias that does not
decode is kept and marked malformed. Only the `SessionLoginItems` list is accepted among the
`.sfl2` files — the other shared file lists (recent documents, favorite volumes) use the same
container but are not persistence records. The older `.sfl` (v1) list is not decoded. A
`SessionLoginItems.sfl` (v1, macOS 10.11–10.12) picked in the Import dialog or sent to `/import` is
refused by name with that reason — it is never read as text or labelled as some other artifact.

### rclone and MEGAsync evidence

Three artifacts, all plain text, all detected by content — the filename is never needed:

| Artifact | Where it usually is | What it answers |
|---|---|---|
| `rclone.conf` | `%APPDATA%\rclone\rclone.conf`, `~/.config/rclone/rclone.conf` | Where data COULD go, and under whose account |
| rclone log | wherever `--log-file` pointed | What actually moved, and how many bytes |
| `MEGAsync.log` | `%LOCALAPPDATA%\Mega Limited\MEGAsync\logs\` | Which files finished uploading to MEGA |

**A configuration is not proof of exfiltration.** Every finding from `rclone.conf` says so in as
many words. It establishes capability and intent — someone set this host up to move data to that
destination. The transfer log is what shows data moving; the config file cannot.

**Credentials never reach the tool.** An `rclone.conf` holds live OAuth refresh tokens, S3 secret
keys and service-account JSON — often the victim's own, because operators frequently configure the
remote using the victim's cloud account. Redaction happens inside the parser, so the value never
exists in the imported data at all. What you get instead is which credential keys were present and
how long each value was, plus a reminder to rotate them. Treat every credential in a collected
config as live.

**The byte total is real.** An rclone run summary carries the number of bytes transferred. No cloud
provider's audit log records that, so where you have both, the rclone log is the stronger evidence
of volume.

**Version**: neither artifact is required to declare one. Where a version appears the import note
records it; where it does not, the note says the format could not be confirmed against the tool that
wrote it.

### What a memory export establishes

A Volatility export establishes three things, and the Companion reads each on its own:

- **The rows** — the process list, the connections, the injected regions, as before.
- **The export's shape.** An export that holds **zero rows** — a text export with only a header, a
  `[]`, an empty array under a plugin key — used to be refused ("no parseable memory output"). It
  now imports as one Low row: *Memory export holds zero rows [label: windows.malfind (claimed by the
  export name)] — completion of the search and the pages it covered are not established by this
  export.* That is all the export establishes. Volatility writes the header before the plugin
  runs, `[]` is an empty tree, and the filename is a name you chose — none of them shows that the
  plugin completed, or that it found nothing. "Malfind was clean" needs the run's exit status and
  its stderr, which the export does not carry; treat the row as "this search was attempted" and
  keep the result outside the case notes until you have both.
- **The image**, when the upload holds `windows.info` or `windows.crashinfo`. Those used to be
  twenty generic rows. They are now one Low row that says only what the table says: the **kernel
  SystemTime recovered from the image** (the clock value the plugin reads out of the kernel —
  never "captured at", because a snapshot may be smeared), the OS version, bitness, the symbol
  table used, the **layer stack** with the dump kind for the layer classes Volatility names
  (crash dump, LiME, AVML, VMware, ELF core, QEMU suspend; a bare file layer establishes no
  format), and for a crash dump its **type as Volatility renders it** — a `Bitmap Dump (0x5)`
  holds only the pages its bitmap lists, and which pages were excluded is not in the record. Every
  row from the same upload carries those facts, and rows of Medium or above say the kernel
  SystemTime in their text. **Do not clear user-space behaviour from a bitmap dump**: an empty
  user-space plugin over it says nothing about pages the dump never held.

- **A socket object.** `netscan` / `netstat` rows say what the record holds and how the plugin
  reported it: the stored **state** verbatim with Volatility's own reading (a listening endpoint,
  stored state ESTABLISHED, a connection setup state, a TCP teardown state, a closed-state object,
  a UDP endpoint with no state), whether the object was **reported by pool scan** (an allocated or
  a freed object) or **by traversal of the network tracking structures**, and the owner's own two
  fields (PID and name, either of which can be absent — an absent owner is "not in the record",
  never an indicator of concealment). Nothing says the connection was live or that traffic passed.
  When the same upload holds process rows, the row adds an **internal consistency note** against
  them — "consistent with one submitted process row: X, created T", "not consistent: the
  submitted process row at PID N is named Y", "…was created after this socket's Created value",
  "…reports exit before this socket's Created value", "ambiguous: 2 distinct submitted process
  rows have PID N", or "no process rows submitted to compare". It is a comparison of submitted
  rows, not validation, and it never rewrites the socket's own owner fields; cross-tool
  correlation on the process name happens only when exactly one submitted row is consistent. A
  tuple outside its protocol's shape (a non-listening TCP object with no peer, a port above 65535,
  an address that is not one) is kept as a row marked *tuple incomplete* and mints no indicator.
  Two rows at one object offset are one object reported twice; a row without an offset never
  folds. An externally addressed object in stored state ESTABLISHED is Low as a triage priority,
  not as a claim of traffic.

Text that looks like a Volatility diagnostic (`Unsatisfied requirement …`, a traceback, `unable to
read a requested page`) is shown in the import note as **unverified text**, never used to grade or
to claim a failure — an artifact value can spell it. A **Volatility 2** export is recognised only
to say that its profile-based layout is not read; re-run under Volatility 3 or export JSON.
Volatility's `-` and `N/A` cells are absent values and never become a name, a path or an IOC.

**The run envelope: what makes an empty result a completed search.** Nothing in an export says
whether the plugin completed. A **run envelope** written by the script that invoked Volatility —
the command, the plugin, the exit status, **stderr as its own field** (never a `2>&1` capture),
the SHA-256 of the image, and the stdout it describes — does. Upload one JSON object per run, or a
bundle `{ "type": "dfir.volatility-run", "envelopeVersion": 1, "runs": [ … ] }`; each run carries
`"type": "dfir.volatility-run"` and embeds its stdout (`stdoutBase64` for the raw bytes, or
`stdout` as text) beside `command`, `plugin`, `exitStatus`, `stderr`, `imageSha256` and,
optionally, `stdoutSha256`, `volatilityVersion`, `symbols`, `renderer`, `startedAt`, `endedAt`.
The embedded export imports exactly as it would on its own, and one row per run states what the
envelope establishes:

- *Memory run envelope (uploader-supplied, unsigned) states: windows.malfind — **windows.malfind
  completed with no rows over the pages this image holds and the structures the plugin reads; not
  evidence about pages the dump does not hold** [exit 0; 0 rows in the embedded export; …]* — exit
  0, a header or rows read, zero rows, no page-error line on stderr. Low.
- *did not complete: symbol/translation validation failed: Unsatisfied requirement …; the absence
  of rows is not evidence* — a validation line on stderr, or any non-zero exit (`did not complete:
  exit status 137`). Medium.
- *did not complete after N rows; later candidates may never have been searched* — `Volatility was
  unable to read a requested page` on stderr (Volatility treats that error as terminal). Medium.
- *a Volatility 2 run (profile-based); the export is not read; the envelope names the run* — a
  `vol.py` / `--profile` command line. The legacy workflow is named, never imitated.
- An exit 0 **wins over a traceback on stderr** (an optional import can fail loudly while the
  plugin succeeds); the row says *stderr carries a traceback (unverified; the run exited 0)*.
- A `windows.crashinfo` run **of the same image** (same `imageSha256`) in the same bundle whose
  dump is a `Bitmap Dump (0x5)` adds *over a dump that may not hold user-space pages; an empty
  result does not clear user-space behaviour* to an empty malfind / cmdline / dlllist /
  ldrmodules / handles / envars / vadinfo / yarascan run; without one the row says *dump type not
  established for this run*.

What the envelope does **not** establish: its own provenance. It is uploader-supplied and
unsigned, so every verdict is worded as the envelope's statement; an attestation scheme is out of
scope. The whole `stderr` is scanned before anything is shortened (past 1 MB the verdict is
*indeterminate*, never "completed"). The digest of the embedded stdout is computed over the bytes
(`stdoutBase64`) or the UTF-8 text (`stdout`), and a stated `stdoutSha256` that disagrees — line
endings, a BOM, an encoding — leaves the run *applied to nothing* while its export still imports.
An envelope with no stdout embedded is applied to nothing: two images' empty exports are
byte-identical, so a digest alone names no run — the envelope must travel with its stdout. An
export whose own label names another plugin than the envelope (`{"windows.pslist.PsList": []}`
under a malfind envelope) leaves the run applied to nothing too. Embedded bytes are read by their
BOM (UTF-8, UTF-16) or as strict UTF-8 — invalid bytes are not guessed at. The row's identity is
the whole material envelope, so two runs with the same words stay two rows and a re-import folds.
256 runs per bundle are read; the rest are counted; the bundle's rows share one `maxEvents`
budget.

### Intact (trimmed VolWeb output)

Intact runs VolWeb over a RAM image, then combines and trims the result into two files. Drop either
or both on the **Import** button — both are recognised as memory imports:

- `memory_payload.json` — the Volatility 3 plugin tables (process tree, cmdline, malfind, svcscan,
  dlllist, mutantscan, userassist, …) plus a stripped copy of the YARA hits.
- `yarascan_results.jsonl` — one YARA hit per line, with the matched string and value.

Three things are specific to Intact:

- **The two YARA sets overlap.** The copy inside `memory_payload.json` is a subset of the JSON-Lines
  file. Importing both is the obvious thing to do, so a hit is keyed on the address and the rule name
  and lands on ONE timeline row either way — it is never counted twice.
- **Memory YARA hits grade Low**, one tier below a file-based YARA match. A match in RAM names no
  file, and a rule set loaded into memory matches its own strings. When many DIFFERENT rules fire
  inside a few kilobytes of one another, that is a rule file rather than a set of detections, and
  those rows drop to Info with the reason shown in the row.
- **Intact caps its tables.** A table that came back holding the cap is named in the import note:
  rows beyond it were never exported, so absence in that table is not evidence of absence.

### Nuclei scan results

Import the results of a [Nuclei](https://github.com/projectdiscovery/nuclei) scan you ran against your own
assets — for example to show which exposed service had the weakness an attacker later used. Write the
results with `-jsonl` (or `-je <file>`), or use the JSON-array export; drop the file on **Import** and it is
recognised on its own. The Markdown export (`-me`) is not read.

What each finding becomes:

- **One event per finding**, described as *"Nuclei exposure finding: &lt;name&gt; (&lt;CVE ids&gt;)
  [&lt;matcher&gt;] at &lt;target&gt;"*. A finding is **our weakness, not attacker activity** — nothing in the
  event says an attack happened.
- **The time is the scan time** — when Nuclei found the weakness, not when anyone used it. The event is
  marked as scan time, so a gap between scan findings is never read as log tampering.
- **Severity is Nuclei's own**: critical, high and medium carry over; low, info and unknown are Info. Info
  findings (technology detection, banners) follow the normal rule: they are searchable in the
  super-timeline and the AI never reads them.
- **CVE ids** from the template's classification are in the description, so text search finds them and a
  CVE on CISA KEV shows up in the KEV digest.
- **IOCs** are the scanned host and its IP only. Values Nuclei extracted (versions, tokens) stay in the
  event details and never become IOCs.
- **Dropped on purpose**: the raw request, response and curl command — they are large and can carry live
  session tokens. A user name and password written into a URL (`user:pass@`) is removed too. The uploaded
  file itself is kept as evidence, like every import.
- A line that is not a usable finding (bad JSON, no template, no time, no target) is skipped and counted in
  the import note; the rest of the file still imports.

### PowerShell console history

PowerShell keeps the commands typed at its prompt in `ConsoleHost_history.txt`. Import the file itself (its
name must end in `ConsoleHost_history.txt`), or the rows of a Velociraptor PSReadline artifact such as
`Windows.System.Powershell.PSReadline`. Each command gets the grade it gets in a
[PowerShell transcript](#powershell-transcripts): credential dumping, log clearing and backup deletion are
High; a download with `DownloadFile` or `certutil -urlcache`, and `net user <name> <password> /add`, are
Medium. Some ordinary administrator lines are Medium too, for example `powershell -NoProfile -File build.ps1`.
The file has no time per line, so a row does not show when its command was typed. To raise rows that an
older version stored as Info, import the same history file again: the rows get the new grade and are not
doubled.

A Velociraptor row names the account whose home folder holds the file, at any grade, so the same command
from two accounts is two rows. A collection imported again into a case made by an older version adds these
rows a second time.

### Linux shell history collected with Velociraptor

The rows of `Linux.Sys.BashHistory`, or of any artifact that returns the text of a shell history file in
`Line` and its path in `OSPath`, get the same grade as the imported history file: a reverse shell, a download
piped to a shell and a read of `/etc/shadow` are High. Every row, at any grade, names the account whose home
folder holds the file, so the same command from two accounts is two rows. Two commands that differ are two
rows, at any grade and at any length, so a web scanner run against two addresses keeps both. A row longer
than 600 characters ends in a short mark, and the row's details show the full command. A time that zsh stores
in front of a line does not stop the web scanner tag. Lines of other files, such as `.python_history`,
`.mysql_history` or `.bashrc`, are not graded this way.

A row stands at the time the command was typed when the history holds it, as in the imported file: the zsh
time in front of the line, or the bash `#` time line before it. A command without such a time has no typed
time: the row has no time, or the file or collection time that the export carries. If a case already holds
these rows from an older version, import them into a new case. A collection imported again into the old case
adds these rows a second time, and the old rows stay beside them.

### PowerShell transcripts

A PowerShell transcript holds the commands typed at a PowerShell prompt and what they printed. Import it in
either of two forms; both are recognised on their own:

- **The transcript file**: `PowerShell_transcript.<host>.<random>.<time>.txt`, written by
  `Start-Transcript` or by the "Turn on PowerShell Transcription" policy.
- **A Log Analytics export** of a custom table that collects those files: one row per transcript line, with
  `Computer`, `FilePath`, `RawData` and `TimeGenerated`. The table is often `PSTranscript_CL`, but the name
  does not matter. Export the query result as JSON (or JSON Lines). A CSV export is not read.

What you see:

- **One event per command**, described as *"PowerShell transcript command [&lt;user&gt;]: &lt;command&gt;"*,
  on the transcript's host. The event details name the user, the Run As user, the process ID and the
  transcript file.
- **Commands are graded like a logged script block (event 4104).** A command is Info unless the
  PowerShell tables find something: credential dumping is High, and a download cradle, an encoded command or
  an execution-policy bypass is Medium. Discovery commands (`whoami`, `net group`) get their ATT&CK
  technique but stay Info. One difference: a transcript command that names a security setting (WDigest, UAC,
  a Defender off switch) keeps its High also when it only reads it, because the write can be in the next
  command. The content tagger then runs as for every import, so an Info command is
  searchable in the super-timeline and the AI does not read it unless a rule grades it up.
- **One event per PowerShell launch**: *"PowerShell transcript session started"* with the full
  `powershell.exe` command line from the transcript header. It is graded on its own, so an
  `-EncodedCommand` launch shows there and does not raise the commands that ran in it.
- **Output events per transcript** with the lines the commands printed and PowerShell's error records.
  Long output is split over several events, whole lines each. Output is Info and is not graded by the
  command tables, but you can search it and the content tagger reads it.
- **One event per secret that the output shows**: *"PowerShell transcript shows a secret in the output"*, with
  the kind of secret and a short id, **never the value**. An attacker often prints a secret to carry it out
  through a remote command, so check it and revoke it. A signed access token, an Entra application secret, a
  vendor key (AWS, GitHub, Slack and others), a database address with a password, a private key
  and a PFX certificate file in base64 are **Medium**. A Kerberos ticket in base64 and the client key of a
  Kubernetes login file (kubeconfig) are **High**. Ordinary base64 and a certificate without its key give no
  event. A private key counts as text, the way a key file is printed, and in base64. As text it needs some
  lines of the key itself: a search that prints only the first line of key files gives no event. In a Log
  Analytics export the lines can be mixed, which can hide such a key.
  All output is read for this, also lines over the limits. Each computer gets up to **5** events per kind in one import, then one event that says how many
  further different values there were. To see a value, open the output event or the transcript.
- **One event per transcript that lists saved-password files**: *"PowerShell transcript lists saved-password
  files"*, **Medium**. These are the files in `...\Microsoft\Credentials` where Windows keeps saved passwords,
  so a listing of them can be a search for passwords. The details name the first 20 folders and the number of
  files in each. All output is read for this, also lines over the limits. In a Log Analytics export the
  lines can be mixed, so a table of file names can be missed or counted under another folder.
- **One event per transcript that shows Group Policy passwords**: *"PowerShell transcript shows a Group Policy
  password"*, **High**. Old Group Policy files on the domain share (SYSVOL) can hold a password that anyone can
  decrypt, because the key is public. The details name the first 20 files and the number of different values,
  **never a value**. If the output only lists such files, the event says *"lists Group Policy password files"*:
  open them to see if they hold a password. All output is read for this, also lines over the limits.
  A command that names such a file is **High** too, also when the output does not show the file.
- **Commands, launches, printed secrets, saved-password listings and Group Policy passwords come first under the event limit** (`DFIR_MAX_EVENTS`, 2,000 by default).
  Output events use what is left, and the import note says how many groups were over the limit.
- The same command, launch or output from one user on one host is **one row with a count**, with its first
  and last time. Automation runs the same commands thousands of times.
- Lines PowerShell writes for itself on every run (`$global:?` and the `Out-String` record) are left out.

Time and order:

- **A transcript file** gives each command its own `Command start time`. That time is the host's local
  clock with no time zone, so it is read as UTC and the import note says so.
- **A Log Analytics export** does not keep the line order of a file: lines collected in the same second
  arrive mixed. Each command therefore takes its row's `TimeGenerated`. An output line cannot be tied to
  the command that printed it, so the output event lists the transcript's distinct lines, not in file
  order. A user, Run As user or process ID shows only when the whole file has one value for it.
- Rows in the export that are not transcript lines are skipped and counted in the import note.

### Sandbox reports (CAPEv2, Falcon Sandbox)

A sandbox report says what a **file** does when detonated in a lab. It says nothing about what
happened on any host, so its rows are handled differently from every other import:

- **Every sandbox row goes to the super-timeline, never the forensic timeline.** The verdict and each
  behavioural signature are there to search and to promote; the AI never reads them as chronology.
  A detonation on 10 September is not something that happened on the victim on 10 September.
- **The sample's verdict reaches the AI through the events that carry its hash.** When any host
  artifact in the case (a process create, a file listing, an Amcache row) carries the same SHA-256,
  that event gains a compact `<sandbox:…>` tag naming the source, verdict, family, score and top
  signatures — at the event's own time and place. Import order does not matter: a report imported
  last week annotates a sighting that arrives today.
- **Two detonations of one sample are two records.** The newest shows first; a benign rerun never
  hides a malicious one.
- **A sandbox row is never merged with a host row**, even when they share a hash. Before this rule,
  a KAPE "file created invoice.exe" could come out of correlation described as the sandbox's
  "injects into explorer.exe" — a real host event narrated with lab behaviour.
- **The AI is not yet told what the tag means.** The synthesis prompt's tag glossary is a governed
  built-in (#378): changing it requires a real-model no-regression run against an accepted baseline.
  Until that lands, the model reads the tag by its own words — `sandbox`, the source, the verdict.

- **Only a real SHA-256 joins.** A report whose sample hash is missing or malformed still produces
  super-timeline rows and IOCs, but no verdict can attach to a sighting.

### Web access logs: decoded requests and attack shapes

A request target arrives in the log the way the client sent it — encoded. `%2e%2e%2f` is `../`,
`%3B` is `;`, and `%2525` decodes twice. The combined-log importer now decodes each request target
and Referer (up to three layers, never evaluating anything) and looks for **attack shapes** in the
decoded text and in the User-Agent:

- **traversal** — `../` segments followed by a sensitive target (`etc/passwd`, `win.ini`, `.env`,
  `.ssh/`, `id_rsa`, `.git/`); a lone `../` or a relative image path does not count.
- **cmd** — a shell separator followed by an interpreter or transfer tool with an argument
  (`;cat /etc/passwd`, `&& curl http://…`), or by a recon command (`;id`, `|whoami`, `x|uname -a`).
  A REST field list such as `fields=name|id` does not count. A request that adds a Windows account or a
  group member through a parameter such as `cmd=` or `exec=` (`cmd=net user bob … /add`) counts too; plain
  `net user` and `net use` do not. In such a parameter, a change of folder joined to a known command with
  one `&`, as the Windows shell does it (`cmd=cd C:\inetpub & dir`), counts as well.
- **expression** — `${jndi:…}`, a nested lookup, or a template expression with an operator or a
  call (`{{7*7}}`); a plain placeholder such as `${price}` does not count.
- **sqli** — `union select`, `' or 1=1`, a timing call with an argument, a stacked statement; a
  function name in a docs path or a search box does not count. A stacked statement is `DROP`,
  `INSERT`, `UPDATE`, `DELETE` or `EXEC` after a semicolon, and also a command that changes the
  database's structure or accounts after a closed value (`1';ALTER TABLE users …`): `ALTER`,
  `CREATE EXTENSION / FUNCTION / PROCEDURE / ROLE / USER / LOGIN`, `TRUNCATE TABLE`, `GRANT` and
  `REVOKE`. `CREATE TABLE`, `CREATE VIEW` and `CREATE INDEX` do not count.

A row that carries one is graded **Medium** with T1190 and its description starts with the
evidence: `[web-attack: cmd] [status: 200] [match: ";cat /etc/passwd"] GET /index.php?cmd=…`. The
family names the field when it was not the target (`expression@ua`, `sqli@referer`). The HTTP
status sits in its own slot and is stated, not interpreted: **a 200 does not prove the command
ran and a 500 does not prove it was stopped** — the prefix says "web-attack", never "compromise".
Rows with no attack shape are unchanged.

The match shows about 60 characters. A longer one keeps its start, the part each rule matched and
its end, with `…` where text was left out. A row with several long matches divides its room between
them. To read the whole request, open the row's **[details ▶]**: it shows the decoded request, at most
600 characters, start and end. The AI gets the same text, masked.
An access log holds no POST body, and the first 2,048 characters of a request are stored.

Two different payloads on one path are two rows; the same payload with different padding is one.
In a parameter such as `cmd=` or `exec=`, a command is compared from the start of the value. In any other
parameter it is compared from the first command the importer knows, or from a change of folder (`cd`) in
front of it; other text in front of it is padding. The comparison runs to the next parameter (`&name=`),
at most 8,192 characters. So `cmd=cd /var/www && ls` and `cmd=cd /home && ls` are two rows, and each match
starts with its first command. A stacked statement is compared together with the statements in front of it
and behind it. Each is read up to 200 characters, or to the next `&` or `--`. So `DROP TABLE users` and
`DROP TABLE orders` are two rows, also behind `' OR 1=1`, a `UNION SELECT` or an `ALTER TABLE`, and random
text behind `--` makes no new row.
A quoted value that is cut short in the match ends with `…` and its quote.
A scanner run is bounded: after 64 distinct payloads on one path, the rest fold into one
`[overflow: …]` row per path that names every family seen. A field longer than 64 KiB is not
inspected at all — the row says `oversized@target (N chars, not inspected)` instead of silently
scanning a prefix — and a decoded control character is shown as `\x00`, never written as the byte.
### Web access logs: Sigma rules

Apache, nginx, Squid and IIS access logs, and Azure Application Gateway access logs, are also graded at
import by the SigmaHQ **web server** and **proxy** rules (122 load from the bundled release: web
shells, exploit attempts against named CVEs, path traversal, known attack-tool user agents and URLs).
Application Gateway requests always use the web server rules; see
[Azure Application Gateway access and WAF logs](#azure-application-gateway-access-and-waf-logs).

- **One rule pack per import.** A file declared as a Squid log is graded with the proxy rules.
  Otherwise the proxy rules are used only when most requests in the file are full URLs or CONNECT
  tunnels; one crafted request cannot switch packs. The import's note says which pack graded it and why.
- **Scanners do not flood the timeline.** On a web server, a rule only raises severity when the server
  answered the request (2xx or 3xx). A matching request answered 404, 403, 400 or 5xx is tagged, with a
  note saying why. Web-shell rules, and rules that themselves test the response status, grade at any
  status. Proxy rules are never held back by status (a C2 beacon answered 404 is still C2).
- **Encoded attacks still match.** URL fields are checked both as logged and URL-decoded, so
  `%2e%2e%2f` matches a `../` rule. A field the log wrote as `-` counts as absent.
- This sits on top of the importer's own attack-shape grading, which is unchanged: Sigma only adds a
  rule name, ATT&CK techniques and, when allowed, a higher severity.

Rules that need data these web logs do not record (cookies, the request content type, the destination
address) are not run, and Settings → Sigma rules lists them with the reason.

### IIS logs

Import an IIS log file as it is: the `u_ex*.log` files under `C:\inetpub\logs\LogFiles\W3SVC<n>\`,
in the W3C format IIS writes by default. It is recognised by its `#Fields:` line, so keep the lines that
start with `#`. IIS rows are **Web Access Log** rows, graded like Apache rows and by the same Sigma web
server rules. What is special to IIS:

- **Any set of columns works**, and a file whose columns change half way is read correctly. A column the
  log does not have is treated as unknown, never as empty.
- **The detailed status is shown**, for example `[IIS 404.15]`, and two detailed statuses stay two rows.
- **Windows sign-in is not a refusal.** Windows sign-in starts with one or two `401` answers. Such a
  row is Info with `[sign-in challenge, no user name was logged]`. A wrong password, and a `403`, stay
  Low.
- **Behind a gateway or load balancer**, the address in the log is the gateway's. If the log has an
  `X-Forwarded-For` column, the row shows it and different clients stay on different rows. The client can
  write that header itself, so it is never used as the source address and never becomes an indicator.
- **Behind an Azure Application Gateway, log the request ID** to get one file-transfer row for a request
  that both logs hold. The gateway sends its ID in the `x-appgw-trace-id` header. In IIS, add a custom
  logging field with the source type *Request Header* and the source name `x-appgw-trace-id`. The name of
  the field is free: if it is not the name of the header, the one custom column that holds such an ID is
  used, and if two columns fit, none is. Import the two logs in either order. An ID that two requests in
  one log carry is not used.
- **The server name** comes from the log when it has the `s-computername` column, which is the short name.
  If you declare the same server by its full name for the import, the full name is used.
- **Repeated requests are one row with a count**, so many uploads to one page read as one row. The size
  is shown for `GET` requests only.
- **The size includes the response headers**, so it does not prove that a file was sent. The Web Data
  Exposure panel therefore shows an IIS request as a retrieval request, never as a confirmed disclosure.
- **Cookies are never shown or stored in a row**: they hold live sessions.
- **Lines that cannot be read are counted** in the import note, for example a last line cut short because
  the log was copied while IIS was writing it.

An ordinary request is Info, so it is in the super-timeline only. A web page the attacker planted can
have an ordinary name and get ordinary requests: search the super-timeline for its name.

Not read: IIS FTP logs, `HTTPERR` logs, the older IIS and NCSA log formats, and IIS logs exported from
Azure Log Analytics as a table.

### Web access logs: what one line establishes

A combined-format line (Apache, nginx, Squid) carries more than the request and the status, and the
importer used to drop it: everything a deployment appends after the User-Agent — Squid's result and
hierarchy codes, a request time, a vhost, an `X-Forwarded-For` header — was parsed past. A cache
**hit** therefore read exactly like a **miss**, a `CONNECT` tunnel read like a request for a URL,
and a 302 read like a 200 with a small body. Each line now says what its own fields establish:

- **The request target's form**, as HTTP defines it, never the deployment's role: an
  `[absolute-form request target]` (a full URL — usually a proxy, but an origin server must accept
  one too), `[tunnel attempt to vault.example.invalid:443 — the requests inside are not in this
  record]` for a `CONNECT`, `[asterisk-form request (server-wide)]`, `[invalid request target]`. An
  ordinary path adds nothing, so those rows read as before.
- **The proxy's two legs**, when the FILE is a Squid log: the result code says what the proxy did
  for its client, the hierarchy code says what the next hop was — `[proxy: served from its cache;
  upstream: not contacted]`, `[proxy: cache miss; fetched upstream; upstream: fetched from the
  origin (direct)]`, `[proxy: revalidated upstream and served its cached copy]`, `[proxy:
  revalidation failed; served the stale cached copy]`, `[proxy: denied the request]`. "The origin"
  is said only where the hierarchy code names a direct fetch — a fetch through a parent or a
  sibling proxy says so instead. **A cache hit is not a new transfer from the server.**
- **Whose format it is, declared — never read off the lines.** A token that looks like a Squid
  code proves nothing on its own: an Apache `LogFormat` can append a request header, and the
  client writes that header. No count of lines or of clients turns the client's text into the
  server's format — twenty unanimous Squid-shaped lines from two addresses are still twenty
  requests. The Squid slot is read only under a **declared** trailer layout (the import option
  `trailerProfile`; the import screen does not expose it yet), and the row then says
  `(squid_combined, declared format)`. Even then a line's value must be a result code **and** a
  hierarchy code the tables name (`squid_combined` always writes both, so a bare `TCP_MISS` is not
  the field). Without a declaration every appended token is shown as `[trailer: …]` — verbatim,
  unlabelled, never an indicator, and never the client's identity — and a hit and a miss still
  stay two rows, because the trailer's text is part of the row's identity.
  A line whose slot holds something the tables do not name (`TCP_FOO:BAR`, or a known result with
  an unrecognised hierarchy such as `TCP_MISS:NONCE_7`) keeps that value as one of those tokens
  rather than reading as a disposition: uninterpretable text must not become a claim, and it must
  not become an unbounded key either;
  its brackets and control characters are neutralised, so a token cannot forge a tag the reader
  trusts — and so are the request target, the Referer, the User-Agent and the auth user, which the
  client writes too. **An address named only in a Referer is no indicator**: the client claimed it,
  nothing observed it; a named Referer host stays a domain indicator as before.
- **A row that does not show its whole record says so.** When anything shown was clipped or
  neutralised — a long trailer, an attack excerpt, a bracket turned into a parenthesis, a line
  rebuilt past 600 characters — the description ends in an identity mark (`#` and 22 characters of a digest
  of the row's full key). Two records that read alike then stay two rows through import; the
  Companion's re-import check treats one time, one text and one host as one observation. A line
  shown in full carries no mark. What a `[trailer: …]` tag shows is never read as an
  artifact by the merge either: a hash or a file path a client appended to its request cannot
  join that request to an unrelated event that really carries the hash or the file. **A forwarded-for header is not the client**: `srcIp` stays the address the server or
  proxy actually saw.
- **What the status and the byte count do not say.** `[redirect — the Location is not in this
  format]` for 301/302/303/307/308; `[not modified — no body]` for 304 (never a redirect);
  `[no body by definition (HEAD)]`; `[no body for this status]` for 204 and 1xx; and on a `CONNECT`,
  `[the logged size is the tunnel's, not a response body]` — or, when the proxy did not answer 2xx,
  `[no tunnel was established; the logged size is the HTTP response's]`. A byte count is the size
  the server
  logged — Apache's excludes headers, Squid's includes them, neither is network bytes, and no
  status proves the client received them. An invalid target mints no destination indicator either:
  a malformed host never becomes a domain IOC or the key's host field, only the row's own path
  identity: a bracketed literal must be an address, and a registered name must be real labels with
  well-formed escapes.

On a row that also carries an attack shape (the decoding above), the attacker-shaped parts give way
to the record's own facts: the matched excerpts and the shown target shrink so the status's tag and
the proxy's legs always fit, and every tag closes its own bracket.

Keys: the target's form and the proxy's disposition join the aggregation key, so a hit and a miss
of one URL are two rows. The appended tokens are
not part of a row's base identity — an attacker can write them, and a request time would be one
group per request — but a digest of them is a bounded **variant** of it: a row that shows a
trailer never folds into a row that does not, and beyond 64 distinct values on one path the rest
fold into one row that says so. A row that also carries an attack shape is identified by its
payload instead, so trailer churn cannot crowd out a genuinely different payload; its trailer text
still shows on the row that survives. A very long request target can never push the status or these
facts out of the row: past the 600-character clip the row is laid out status-first, and the tags
are kept whole in evidence order — the proxy's legs, what the status establishes, what the size
does not, the target's form, and the uninterpreted trailer last.

**What the format cannot hold.** There is no request or session identifier, no HTTP/2 stream id, no
`Location` header, no content type, and no response body — so which request led to which redirect,
which response carried which payload, and which file on an endpoint matches a transfer cannot be
read from one line. That chain (and the proxy-to-workstation link) is a join across records and
formats, with its own issue.

### macOS quarantine records: what one record establishes

An `LSQuarantineEventsV2` row (CSV or JSON dump) is a **download event**, and the row says only
what the record establishes:

`macOS quarantine [kind: web download] [agent: Safari (com.apple.Safari)] [data url: https://…]
[origin: https://… ("page title")] [sender: name <address>] [time: Cocoa seconds (column LSQuarantineTimeStamp)] [event: <uuid>]
[local file: not in this record — joined by the event identifier]`

- **The kind** is Apple's `LSQuarantineTypeNumber` (web download, other download, email
  attachment, message attachment, calendar attachment, other attachment); a number the table does
  not name is shown as such.
- **Two URLs, two facts.** The data URL is the *resource* the agent fetched; the origin is the
  *referring page* (the lure, on a phishing question). The URL's last path segment is never called
  the file: the database keeps no local path. The file is joined through the event identifier —
  the same UUID sits in the file's `com.apple.quarantine` attribute — and that join is a separate
  design. A row therefore never says the file ran or was malicious; every row is Info.
- **Time by its declared form, never by its size.** The native `LSQuarantineTimeStamp` column is
  Cocoa seconds (since 2001) and is decoded as such; an ISO string is ISO. A converted dump names
  its epoch in the column: `unix_time` (or `epoch`) is Unix seconds, `unix_ms` (or `epoch_ms`) is
  Unix milliseconds. A number under a generic header (`timestamp`, `time`) could be either an
  aliased native column or a converted one, so it establishes no time; the row then says
  `[time: not readable — the column names no epoch …]` and keeps the raw value. The encoding used
  is always named on the row.
- **Indicators.** The data URL and its host (an address is an `ip`, a name a `domain`) when the
  scheme is http(s) or ftp; the origin URL and its host only when http(s) — a `mailto:` origin or
  a `file:` data URL mints nothing. A sender name or address is never an indicator.
- **Identity.** Each event identifier is its own row; a re-dump of the same record folds; two
  records that share an identifier but disagree on a fact stay two rows and both say `[event
  identifier shared by records with different facts]`. An identifier that is not a UUID is shown
  as text and is never used to join.
- **The xattr.** When a persistence collection pastes the raw `com.apple.quarantine` value under a
  plist header, the finding says `[quarantine mark: download, sandbox (+0x0080); agent Safari;
  marked 2020-08-17T05:52:44.000Z (Unix hex); event …]` — the flags per Apple's SPI, the time in
  the attribute's own Unix-hex form, the agent, the event id. The attribute carries no URL. The
  finding is raised only when the flags say `download` (or a legacy collection pasted the URL);
  a sandbox-only mark, or one that cannot be decoded, is shown and raises nothing.
- **The origin alias.** `LSQuarantineOriginAlias` is bookmark data: it is part of the row's
  identity (two dumps that differ only in it are two rows) and is never shown.

### macOS quarantine: what one upload joins

A **file-attribute record** — a path and its raw `com.apple.quarantine` value, as `xattr -p
com.apple.quarantine` over a directory, `ls -l@` or a collector glob with `xattr()` emit them,
one file per CSV row or JSON object — is read by the macOS importer beside the database dump, and
the two are joined only through the event identifier both carry, inside one upload.

- **The attribute row** reads `macOS quarantine attribute [file: /Users/x/Downloads/installer.dmg]
  [quarantine mark: download, sandbox (+0x0080); agent Safari; marked 2020-08-17T05:52:44.000Z
  (Unix hex); event 8f1c…] [download event: data url https://…; origin https://…; agent Safari
  (com.apple.Safari) — the database record with this event identifier] [agent agrees] [marked and
  recorded in the same second (attribute: Unix hex; database: Cocoa seconds)] [download flag set]
  [host: mac-01]`. The record is recognised by the one header no other export carries,
  `com.apple.quarantine`; `quarantine`, `xattr` and a path column are not a signature. The path
  columns read are `path`, `file`, `fullpath`, `name`, `filename`, `OSPath`; every occurrence is
  read, and a record with two different paths or two different attribute values says so
  (`[path: 2 values in this record]`) and joins nothing — as does a record with two different host
  values (`[host: 2 values in this record]`) or a clipped path. An optional `sha256`/`md5` column
  is carried when it is valid hex and rides on the row, so the file correlates with any other
  record carrying the same hash; a `size` column when it is a number. Two readings of one file that
  differ in hash or size are two rows, never silently one. Nothing is minted as an indicator — a
  path is not one, and the database row already carries the URLs.
- **An empty cell is not absence.** `[attribute value empty or not reported — absence of the
  attribute not established]`: a blank cell can be a collection failure, a null the exporter
  wrote, or a field the collector did not read. The row never says "no quarantine attribute"
  and never "local origin" — Gatekeeper-exempt agents write no attribute and a stripped one
  leaves no trace. A value that is not the four-field form (a bare URL, garbage) is
  `[quarantine mark (not decodable): …]` and carries no identifier; a path past 4,096 characters
  or a value past 1,024 is clipped, marked and never joined.
- **The join.** For an identifier both a database record and an attribute record carry, the
  database row's `[local file: not in this record — …]` becomes `[local file:
  /Users/x/Downloads/installer.dmg — the file's quarantine attribute carries this event
  identifier]`, and the attribute row gains the `[download event: …]` span above. Agreement is
  said per fact and never assumed: `[agent agrees]` (the attribute keeps the agent's name, the
  database its name and bundle id — compared against both) or `[agent differs: attribute curl;
  database Safari (com.apple.Safari)]`; `[marked and recorded in the same second …]` or `[marked
  ≤10 s after the record …]` / `[marked ≤24 h before the record …]` (a band, never the exact
  seconds, with both encodings named — the attribute is written when the file is created, the
  record when the agent logs the event, so they can differ) or `[time not compared: the database
  time is not readable]`; `[download flag set]` or `[download flag not set]` — `— sandbox mark
  only` is added only when the flag word is exactly the sandbox bit. Several files with one identifier read `[local files: 2 — a.zip, a/app.bin — the same
  identifier on several files: a copy, or an archive's extracted members; the records do not say
  which]` (a `.zip` propagates the mark to what is extracted; the row never decides). Identical
  attribute records are one file; a file with two different attribute values is an ambiguity —
  `[local file: an attribute record carries this identifier, but the file carries two attribute
  values — not joined]` — never two files.
- **What is never joined.** A basename, a URL's last segment, a time; an identifier whose
  database records disagree (#1009's `[event identifier shared by records with different facts]`
  — both sides say `database records with this identifier disagree — not joined`); a record on
  another host (a `hostname`/`host`/`computer`/`fqdn`/`clientid`/`machinename` column partitions
  the join, hostnames compared case-insensitively; records naming no host are one partition per
  upload and every joined row says `[host not named in the records]`; a named host never joins an
  unnamed record; a record with two host values joins nothing); an attribute with no
  database record (`[download event: not among this upload's database records]`) or a database
  record with no attribute (`[local file: not in this record — no attribute record carries this
  identifier in this upload]`, said only when the upload carried attribute records at all — a
  plain database dump reads as before). The joined database row carries no structured path: the
  correlate layer case-folds paths and an APFS volume may not, so the exact path lives in the
  row's words and data only.
- **Identity, bounds, grading.** The host, the path, the raw value, the join state and every
  joined fact are the attribute row's identity; the join state and its facts join the database
  row's, so a joined row is another row than the unjoined one and a re-dump folds. 65,536
  attribute records are retained per upload (the rest fold into one overflow row that shows
  nothing); 256 files are tracked per identifier while the lists are built (`256+` past it), three
  shown, eight named in the database row's provenance. Every row is Info
  with no technique: quarantine presence is provenance, not execution and not maliciousness —
  the join says which link it established and which it did not. Each joined field's provenance
  names the record it came from: each listed path rests on its own attribute record, the URLs and
  agent on the database record (addressed by position, `record:N`), the agreement facts on both,
  and a refused join on every database record it consulted.
- **What this does not do.** It does not join the file to the evidence it ran (no macOS
  process-execution record is parsed), the origin URL to a browser-history visit (link 3 of
  #1037), or anything else across uploads; a bare URL in the attribute column (a legacy collector
  form) is not decoded here. The one cross-upload join that exists is the persistence link below.

### macOS quarantine: the download → persistence link across uploads

A [macOS persistence collection](#collecting-macos-persistence-artifacts) and a quarantine-database dump are never one
upload, so a launchd job whose program carries a quarantine mark (`# quarantine:
0083;5f3a1b2c;Safari;<uuid>` on the plist's header) and the database record that logged the
download meet when the case merges — joined by the event identifier alone, never by a file name,
a URL segment, a path or a time.

- **The persistence finding** gains `[download record: data url https://…; origin https://…;
  agent Safari (com.apple.Safari) — the database record with this event identifier; agent agrees;
  marked and recorded in the same second (attribute: Unix hex; database: Cocoa seconds); download
  flag set; host not compared — the persistence collection names no host]`. The agreement facts
  are the same ones the within-upload join states, said per fact and never assumed; a database
  record that names a host adds `; the database record names mac-01` — the collection carries no
  host header, so the pair is said to be on one host by nobody.
- **The database row** gains `[persisted as: /Users/Shared/.a/agent — the program of launchd job
  com.vendor.helper (/Library/LaunchAgents/com.vendor.helper.plist); its quarantine attribute
  carries this event identifier — set to run by launchd; whether it ran is not established by
  these records]` and is raised to **Medium** — never higher — so it survives the Info demote and
  sits in the forensic timeline beside the finding it explains. The persistence finding keeps the
  severity its own evidence earned. Several jobs with one identifier read `[persisted as: 4
  launchd programs — a, b, c and 1 more — the same identifier on several files: a copy, or an
  archive's extracted members; the records do not say which — …]`.
- **What is never joined, and says so on both sides.** An identifier whose database records
  disagree (`database records with this identifier disagree — not joined`); a database record
  naming two hosts (`the database record names two hosts — not joined`); a mark whose fourth
  field is not a UUID, the legacy URL form, or an undecodable value (no identifier — nothing to
  join). A sandbox-only mark still joins and says `download flag not set — sandbox mark only`:
  the database proves a download event was logged, the flag says what the file's own mark says.
  Past 8,192 distinct database identifiers in a case, a job whose identifier is not among them
  says `not compared — more than 8,192 database identifiers in the case`.
- **Import order matters, as it does for the Windows download-mark join.** A database row is
  Info, and Info rows leave the forensic timeline after each import settles; a dump imported
  *before* the persistence collection is out of reach when the collection arrives. Import the
  persistence collection first, or re-import the database dump afterwards — the notes are
  recomputed from the current evidence on every merge, and a re-import is the recovery.

### macOS quarantine: the visit before the download, and the file that ran

Two more merge-time joins complete the chain *this URL was fetched — which file is it — did it run*:

- **Origin page ↔ browser visit.** The database record's origin page and download URL are matched
  against browser-history visits — Velociraptor `Visited` rows and Hindsight `Browser visit` rows
  — by URL equality alone (scheme and host folded, path exact; never a host, a basename or a
  time). Only a visit dated *before* the record by more than the tolerance is noted: the record
  gains `[origin page visited: … — <time>]` or `[download URL visited: …]`, the visit row gains
  `[preceded a quarantine record: <download URL>]`, and both are raised to Medium so they sit
  together in the forensic timeline. The note says the browser reached the page before the download
  event was logged — never that the visit caused the download (no technique is added). Two named
  hosts must agree; an unnamed side attaches only when the pair names one host, and says so.
- **Marked file ↔ ran or used.** A file carrying a quarantine mark — an attribute record, or a
  launchd job's program — is matched against process-start rows whose executable is the *same
  path* (byte-exact: APFS may be case-sensitive, so `Installer` and `installer` are two files) and
  against Spotlight store items for that path with a last-used date, each dated after the mark.
  The marked row gains `[ran a quarantine-marked file: <process row> — 17 min after the mark]` or
  `[quarantine-marked file used: Spotlight last-used … — opened or used, not necessarily
  executed]`; the evidence row gains `[a quarantine-marked file: <path>]`; both raised to Medium.
  A hash both rows carry and disagree on vetoes the match. Eight evidence rows are named per
  file, the rest counted.
- **What these do not say.** Malicious; that the download caused the run; that a file with no
  such record never ran. No macOS process-execution log is parsed for this — unified-log `exec`
  messages are free text — so the join runs over the process-start rows the case already holds
  (EDR/SIEM JSON, Velociraptor process artifacts) and over Spotlight usage.
- **Import order.** All of these rows are Info before a join raises them, and Info rows leave the
  forensic timeline after each import settles: import the browser history and the process
  evidence *after* the quarantine dump and the persistence collection, or re-import the dump last.
  The IOC provenance view shows the visit and the record for a URL regardless of order — both
  importers mint the `url` indicator.

### TLS records: what one record establishes

Zeek `ssl.log` and `x509.log` and Suricata `tls` records are folded into rows the way `conn`
folds into flows — one row per observed relationship, one per certificate — and each row says only
what its records say:

- **A session row** reads `TLS <client> → <server>:<port> [sni: …] [TLSv13, cipher …] [cert:
  subject …; issuer …; fp …] [chain check: ok] [ja3 …] [ja3s …] — N TLS records`. Every fact shown
  is part of the row's identity: a TLS 1.3 session that established and a TLS 1.2 attempt that did
  not, a different certificate, a different chain-check result, a different sensor — each is its
  own row. A record with no SNI says `[no SNI]`; one the sensor saw fail says `[not established]`;
  a resumed session says `[session resumed]` and, when the sensor saw no certificate, `[no
  server certificate observed in this record]`; a client certificate, when Zeek saw one, is shown
  apart as `[client cert: …]`; a session whose TLS client was the connection's responder (Zeek's
  `^` in `ssl_history`) is attributed the right way round and says so.
- **What the words mean.** The SNI is the name the *client* asked for — a claim, like a DNS query,
  and the row's only indicator. The certificate is what the *server* presented. `chain check` is
  the sensor's own verdict on the chain (`ok`, `self signed certificate`, …) — it is not
  "benign". JA3 and JA3S are TLS library signatures, not identities. Nothing on a row says
  malicious, C2, "the same operator", or "an inspection proxy": an issuer is shown as written, and
  what it means is the analyst's call.
- **A certificate row** — one per certificate identity — reads `[certificate: <fingerprint or cert
  identity>; subject …; issuer …; valid …–…; covers N names: a, b, c (+n more)] — N certificate
  records`. A certificate's identity is the leaf's DER bytes hashed here when the record carries
  them, else a source-given fingerprint (Suricata `tls.fingerprint`, Zeek builds that write one) —
  the same order on the session and on the certificate row, so one certificate keys one way — or
  else its issuer and serial — the pair that names one certificate under one CA — spelled
  `certid-v1:…` and never called a fingerprint.
  A certificate with no serial and no fingerprint (a standard Zeek `ssl` row) has **no** identity:
  its subject and issuer are attributes of the session, and a renewed certificate with the same
  names is the same session shape. The attributes a certificate row shows are its first
  observation's; the row is marked (`#…`) to say so.
- **Names on a certificate are not contacts.** A certificate covering `www.example.net` does not
  establish that anyone asked for it, so SAN names and the subject CN are never domain indicators
  (they used to be — a CDN certificate minted a hundred). They stay on the certificate's row for
  the analyst and for the graph. A fingerprint is never an indicator either — no indicator type
  means "certificate", and `hash` means a file — and it is shown as its ends (`fp abcdef01…ef01`)
  so the merge never reads it as one.
- **Every row is Info** and carries no technique: a handshake proves nothing on its own. Rows are
  kept most-seen-first under the import's event budget, so a scanner's one-off names cannot crowd
  out the persistent relationships.
- **A session joined to its certificate record.** A Zeek `ssl.log` row that carries only
  `cert_chain_fuids` (Zeek 4–5, or a Zeek 6 export without `cert_chain_fps`) takes its identity
  from the `x509.log` row in the same upload whose `id` is that FUID, on the same sensor, and says
  `[cert: subject …; issuer …; cert identity certid-v1:… — identity from the x509 record]`. The
  join fills only the identity, never the record's own facts; a row with its own fingerprint keeps
  it, and when the x509 record's fingerprint of the same kind disagrees the row says `x509 record
  for this chain disagrees, not joined`. Two x509 records for one id that disagree join nothing
  (`x509 records for this chain disagree`); a session whose own subject or issuer differ from the
  x509 record's keeps the identity and says `subject/issuer differ from the x509 record`; past the
  certificate bound (below) a chain whose x509 record was not retained says `x509 record not among
  those read`, never a silent "unavailable". Records that name no sensor are one partition per
  upload and never join records that name one. Every join fact is part of the row's identity. A
  Suricata `tls` record carries its certificate inline and needs no join.
- **What this does not do.** It does not link relationships across uploads or across sensors, or
  decode chain members (a chain entry is a sha256 and nothing else). The relationships one upload
  establishes are the rows below.

### TLS relationships: what one upload establishes

Beside the session and certificate rows, the network importer builds **relationship rows** over
the un-aggregated TLS sessions of one upload, per sensor — one row per *node*: a server
certificate identity, a name (SNI), a client certificate identity (mTLS), or a JA3 hash. Each row
lists the distinct values the sessions showed beside the node, the observation range, and the
leads a cluster suggests, and every claim is bounded to what the retained records show. Rows start
`TLS-graph ` so they are found in the super-timeline apart from the session rows.

- **A certificate row** reads `TLS-graph certificate sha256 3f2a1b0c…9c0d [presented under: 3
  names — a.example.net, b.example.net, c.example.net] [at server addresses: 2 — 203.0.113.9:443,
  203.0.113.10:443] [client addresses: 14] [chain check: ok] [subject: …] [issuer: …] [valid:
  2023-11-03 – 2024-01-23] [lists 200 DNS names] [observed 2023-11-14 22:13 → 2023-11-15 09:00]
  @ sensor01 — 212 session records, 1 certificate record`. The names are the SNIs the clients
  asked for — claims, like a DNS query — and never indicators here either; the certificate's own
  facts come from the upload's certificate records (Zeek `x509`, Suricata DER) for that identity.
  Sessions with no SNI are counted (`[no SNI in 2 sessions]`), as are the sessions Zeek marked
  `SNI does not match the certificate`. **Every count is a count of addresses** — `client
  addresses: 14` — never of clients, devices or a fleet: NAT puts many clients behind one address
  and DHCP gives one client several. `[issuer string shared by 3 certificate identities in this
  upload]` is a string equality; nothing verifies a signature, so the row never says "signs".
- **A name row** — emitted when a name was served with two or more certificate identities or at
  two or more server addresses (a name with one certificate at one address is already said by the
  certificate row and the session rows) — reads `TLS-graph name [name: cdn.example.net] [served
  with: 2 certificates in sequence — a renewal or a replacement; the records do not say which; the
  later certificate lists the same DNS names — cert identity certid-v1:… (2023-11-14 22:13 →
  2023-12-01 08:00), cert identity certid-v1:… (2023-12-01 08:00 → 2024-01-05 08:00)] [at server
  addresses: 1 — 203.0.113.9:443] [client addresses: 14] …`. "In sequence" is said only when
  every identity has a readable range and every pair was compared (64 identities at most);
  otherwise the row says `their order is not established by the readable times`. Sessions whose
  certificate identity was unavailable are counted on the name. "The same DNS names" is said only
  when both certificate records were retained, agree with themselves and list their names
  completely. A Suricata record's inline certificate fields (subject, issuer, validity, SANs)
  feed the node under the same identity, with no certificate record counted.
- **A client certificate row** (mTLS) reads `TLS-graph client certificate sha256 … [presented by:
  1 client address — 10.0.0.5] [presented to: 2 servers — 10.0.0.9:8443, 10.0.0.10:8443] [under:
  2 names — a.corp, b.corp] …`.
- **A JA3 row** — emitted when a hash has two or more sessions — reads `TLS-graph ja3 e7d705a3…6865
  [client addresses: 3] [to server addresses: 2 — …] [under: 2 names — …] [a TLS library signature
  — every client with the same stack shares it; never an identity] …`. A hash seen from 150
  addresses says `[client addresses: 150]` and nothing more.
- **A JA3S row** — the server's own signature, emitted when a hash has two or more sessions —
  reads `TLS-graph ja3s f4febc55…fda8 [server addresses: 1 — 203.0.113.9:443] [under: 2 names —
  …] [client addresses: 3] [a TLS library signature of the server stack — every server with the
  same stack shares it; never an identity] …`. It raises no lead: a server stack concentrated on
  few addresses is the ordinary case.
- **Decoded chain members.** A Suricata record's `tls.chain` / `tls.certificate` entries are
  read from their own DER bytes — subject and issuer in the certificate's RDN order, serial, every
  SAN, validity and the CA bit — so an intermediate or root carries `subject C=US, O=…, CN=Root
  CA; … decoded from the DER` instead of a sha256 alone. The leaf keeps the record's stated
  fields on top; when a stated subject or issuer names a different set of RDN components than the
  bytes, the row says `record subject differs from the DER's` — a state, never a pick. Bytes that
  will not decode leave the entry with its sha256 and nothing else. Nothing is verified (no
  signature check, no chain validity) and no SAN becomes an indicator.
- **Leads, with the alternative in the same span.** A lead ranks first under the budget and is
  kept before a plain node at the bound; it is a stronger *basis*, not a grade — every row stays
  Info with no technique, and every lead ends `a cluster proves nothing on its own — strengthen it
  with a process that made the connection or a payload`. The four: `lead: one certificate
  presented under 57 names — shared hosting, a CDN or an inspection proxy present one certificate
  for many names; the records do not say which` (8 names or more); `lead: presented under 1 name
  not among the 200 DNS names listed by the retained certificate record: evil.example` (compared
  only against the record's typed DNS names — exact, or a `*.` entry covering exactly one more
  label — with both sides in wire form; never made when the record lists no DNS names, when its
  list was truncated at 64, when the certificate records for the identity disagree, when the
  certificate records exceed the retained bound, or for an SNI that is not a valid hostname; the
  row then says `[covered-name comparison not made: …]`); `lead: served with 2 certificates in
  alternation — observation ranges overlap; the records do not say both were served at one instant`
  (an observation of each identity falls inside the other's range; ranges that merely follow each
  other are the sequence fact above); `lead: 40 sessions from 3 client addresses to only 2 server
  addresses — concentrated` (20 sessions or more to at most 3 server addresses).
- **What is never said.** "Same operator", "malicious", "benign" (`chain check: ok` is the
  sensor's verdict on the chain and nothing more), "CDN", "proxy" or "interception" as a decision
  (only as the named alternatives), "connected" (a session record is a handshake the sensor saw —
  the rows count *session records*), a covered name as a contact, a JA3 as an identity, a
  fingerprint as a file hash. Nothing fetches, resolves or connects to any observed infrastructure.
  A row carries no source or destination address of its own — it names many — so it never joins an
  endpoint event by address on its own; the session rows do that.
- **Certificate records that disagree.** Two certificate records for one identity that differ in
  subject, issuer, validity or DNS names make the row say `[certificate records for this identity
  disagree: subject, names]`, and every derived claim that needs the disputed field (the
  covered-name comparison, the issuer-string count, "the same DNS names") is withheld. An absent
  fact is not a disagreement: a chain member carries no facts beside the leaf.
- **Range, sensor, coverage.** The range is the first and last readable session time; sessions
  with none are counted (`[1 session with no readable time excluded from the range]`). Rows are
  partitioned by sensor (`observer.name`, or Suricata's `host`): one sensor's clock, one node.
  Records that name no sensor — a plain Zeek log directory — are one partition per upload, and
  every such row says `[sensor not named in the records]`, so a mixed upload's ranges are visibly
  resting on that. 65,536 session observations and 65,536 certificate observations are retained
  per upload for the join and the graph; a session past the bound still folds into its session
  row but is absent from the graph, and every relationship row then says `[graph over 65,536 of
  90,000 session records]` and `[certificate records: 65,536 of 90,000 read]`. Distinct values are
  tracked to 256 per edge (the 256 lexicographically smallest, so the listing is the same in any
  upload order) and said as `256+` past it; three are shown, eight kept in the row's data. 8,192
  nodes are kept per kind, chosen by lead first, then most sessions, then earliest, then identity
  — the same set in any upload order; the rest fold into one overflow row per kind, sensor and
  source set. Session shapes and certificate shapes have separate 8,192-shape bounds, so an
  upload of many distinct certificates can never fold the session rows into overflow.
- **Identity.** Every fact the words and the row's data show is the row's identity: a re-import
  of the same upload folds, another upload's different edges are another row. Session and
  certificate record counts, each certificate's session count on a name row and the coverage
  statement are aggregates, like every row's count;
  `uid`, x509 `id` and record indexes are never keyed. The graph, TLS session, flow, web and DNS
  families share the event budget the upload's detections leave, round-robin.
- **What this does not do.** It does not strengthen a lead with endpoint evidence on its own —
  the correlate layer unions the *session* rows by address as it does today. Relationships across
  uploads and sensors are the dashboard's **TLS Relationships** panel (below).

### TLS relationships across uploads: the dashboard panel

The **TLS Relationships** panel (Analyst, Lead, Report, Deep-Dive and Hunt Prep views) reads every
TLS-graph row in the case — forensic and super-timeline, every upload, every sensor — and merges
them by node identity at read time: one entry per certificate, name, client certificate, JA3 or
JA3S, with the union of what every sensor saw beside it and, per observation, which sensor and
which upload saw it and when. Nothing is persisted; nothing contacts observed infrastructure; the
AI never reads the panel.

- **The graph.** The same controls as the Asset graph (filter, fit, fullscreen, PNG, refresh,
  layout and edge style, transparency, kind toggles). Nodes: certificates, names, client
  certificates, JA3, JA3S, and the server endpoints the rows list; edges: a certificate *presented
  under* a name and *at* a server, a JA3/JA3S *under* a name / *presented by* a server, a client
  certificate *presented to* a server. Tap a node for its observations table. The drawing is
  bounded (400 nodes, 1,200 edges); the table under it lists every node the route returned.
- **Between sensors, stated — never resolved.** A certificate whose names differ between sensors
  reads `names differ between sensors: sensor-a only a.example.net; sensor-b only b.example.net`;
  a name served with different certificates on different sensors is said the same way. When any
  sensor's list was incomplete (`256+`), the comparison is withheld: `names not compared between
  sensors: a sensor's list is incomplete`. Leads keep the sensor that raised them. "Same
  operator", "moved" and every verdict stay unsaid: a certificate shared across names is shared
  hosting, a CDN, an inspection proxy or one operator, and the records do not say which.
- **Bounds.** 4,096 nodes per call (the rest counted), 64 observations kept per node (sensors and
  uploads still counted over all), 32 values listed per unioned edge. Rows an upload folded past
  its own bound are counted as `folded` — nothing is known about them.

### Web requests and transfers: what one record establishes, and what one upload joins

Zeek `http.log` and `files.log` and Suricata `http` and `fileinfo` records are folded into rows
the way TLS records are — one row per request/response pair, one per transfer the sensor
reassembled — and the rows are joined **only through an identifier both records carry**: a Zeek
`fuid` named by the request's `resp_fuids` / `orig_fuids`, or Suricata's `flow_id` + `tx_id`.
Nothing is joined by timing, by shape or by adjacency.

- **A request row** reads `HTTP GET [target: www.example.com/dl/setup.exe] → 200 [body: sha256
  3a7b0000…c9e1; 1.2 MB whole; mime: application/x-dosexec] [203.0.113.9 → 198.51.100.7:80]
  [HTTP/1.1] — N records`. The pair is one record: Zeek logs the request and its status on one
  line, Suricata's `http` event carries `status`. A row with no status says `→ no response
  recorded`. The target is read by the same rule as a combined-log line (a `CONNECT` is a tunnel
  attempt with no URL; a 304 is `not modified — no body`); the Host header is validated as a host
  and is the row's domain (or ip) indicator. The Referer's named host is a domain indicator, an
  address in it is not. A request body the client sent (`orig_fuids`) reads `[body sent by the
  client: …]`. A `username` (proxy auth), the User-Agent and Zeek's `proxied` headers are shown
  neutralised in their own spans and are never indicators or identities.
- **A transfer row** reads `Transfer over HTTP: sha256 3a7b0000…c9e1; 1.2 MB whole [mime: …]
  [filename: setup.exe] [from 198.51.100.7 to 203.0.113.9] [request: GET [target: …] → 200] — N
  records`. Direction is said only when the record says it (`is_orig`, or the old schema's
  `tx_hosts`/`rx_hosts`); a Suricata `fileinfo` names the flow's two endpoints and says `sender not
  recorded`. A transfer over SMTP, FTP or SMB names no request.
- **Coverage is the sensor's own counters, and it decides what the digest is.** Zeek's
  `seen_bytes` / `total_bytes` / `missing_bytes` / `timedout` and Suricata's `state` / `gaps` /
  `start` read as: `whole` (seen equals total, nothing missing), `seen; object size not recorded`
  (no size from the peer, delivered to EOF), `N of M seen` (truncated), `seen, K missing`
  (gapped — Zeek computes no digest across a gap), `a range, not the whole object` (a 206
  response or a non-zero offset), `timed out`, or `size not recorded`. **Only `whole` and
  `unsized` make the digest a file identity:** then it is the row's `sha256`, a hash indicator,
  and the identity an endpoint file is joined by. Otherwise the row says `partial digest sha256 …
  over the bytes seen` — kept on the row, never a hash indicator, never a file identity.
- **The redirect hop says what the record says.** Zeek's `http.log` carries no Location, so a 3xx
  reads `[redirect target: not in this record]`; Suricata's `http.redirect` reads `[redirect
  target (stated by the server): …]` — the server's claim, never an observed follow. The next
  transaction on the same connection (`uid`, `trans_depth` + 1) is named as `[next: GET … (transaction
  2) — order on the connection, not the redirect target]`; its absence is `next transaction (2) not
  in this upload`, a gap is `later on this connection: transaction 4 — not adjacent`, and an
  HTTP/2 row (a `stream_id`) is `not read: HTTP/2 stream` — interleaved streams are never
  ordered by depth.
- **A shared identifier is necessary, not sufficient.** A `files` record over SMTP against an
  http carrier, a connection id present on both sides that differs, or two different sensors
  read `[body: identifier conflict — not joined]`; two `files` records with one `fuid` and
  different facts read `[body: conflicting files records]` and neither is chosen. A 206 on any
  request that carries a body makes that body a range.
- **Every missing hop is named.** A `fuid` with no `files` record: `[body: no files record in
  this upload]` (the identifier stays on the row's data, never in its words). A transfer whose
  request record is absent: `[request: not in this upload]`. When an upload had more records
  than the importer reads (65,536 per kind), every absence says `not among the records read`
  instead. A Suricata `fileinfo` carries its request inline and says `[request (inline): …]`.
- **Transfer → endpoint file.** The two rows never merge: a transfer is a *wire* observation, and
  the file event on the endpoint is a *host* observation; they are joined by the hash and by
  nothing else. Two transfers of one file at two times stay two rows too — a wire row folds only
  with the same record re-imported. The hash indicator's provenance chain lists both — the transfer row as the
  indicator's own extraction and every event that carries the same hash as a field. The row
  never says the file ran, reached disk or came from this transfer.
- **Identity and bounds.** A row's identity is every fact it shows — every body's digest and
  coverage, every joined request, the redirect hop, the client's fields — so two different chains
  are two rows and a repeated chain folds with a count; `uid`, `fuid`, `trans_depth`, `flow_id`
  and `tx_id` are locators and never part of it. Identifier lists are read to 32 per record
  (proxy headers to 8), 8 bodies and 4 requests are named per row (the rest counted), a repeated
  identifier is followed to 16 records, shapes past 8,192 per kind fold into one overflow row
  that shows nothing — a late row that names a file or is graded displaces a plain shape rather
  than folding — and under the import's event budget rows that name a file identity come first,
  then graded rows, then the most seen. A method that is not an HTTP token and a version that is
  not a version reach no words.
- **Grading.** An attack pattern or a secret in a Zeek-seen target grades exactly as it would in
  an Apache line (Medium, T1190). Every other row is Info with no technique.
- **What this does not do.** It does not join a proxy log's client to a workstation (that needs
  the trailer-profile declaration and a host identity across logs), does not order HTTP/2
  streams, and does not join an `http` upload to a `files` upload imported separately.

### DNS records: what one record establishes

Sysmon Event 22 and the Windows DNS Client operational log (`Microsoft-Windows-DNS-Client/
Operational` — 3006 query called, 3008 query completed, 3020 query result) are read for what one
record establishes, and no more:

- **A query is not a resolution, and a resolution is not a connection.** The row says which
  process asked for which name, what type of record it asked for when the record says so (`[A
  query]`; Sysmon does not log the type, so `[type not in this record]`), and what the resolver
  client reported: `[returned: …]` on success, `[NXDOMAIN — the name does not exist at this
  resolver]`, `[no records of the queried type]`, `[timed out — no answer]`, `[refused]`, `[server
  failure]`, or `[status 1234 (not in the table)]` for a code the table does not name — never read
  as success or failure. A record that carries no status (3006) says `[outcome not in this
  record]`; a 3006 also says whether the call went to a server at all (`[not a network query]`),
  because a call is not a transmission — and it does not say the call was answered. A resolved query and a NXDOMAIN of the same name are two rows; a re-query answered
  with the same set of values is one row with a count and a first/last time — **the count is how
  many times that answer was seen, not how many values it had, and the row does not keep each
  observation's time**.
- **Returned, not answered.** The values are what the resolver *returned* for the query. The record
  keeps no owner name and no section for them, so an address returned beside the answers (an
  ADDITIONAL-section record, an unrelated AAAA on an A query) reads exactly like an answer. The row
  therefore never says "resolves to", and a returned address is **never an indicator** — nothing in
  the record observed a connection to it. A queried name is a domain indicator even when it never
  resolved (a name that fails is still the lead), but only when it is a real name with at least one dot (`wpad` is a valid query and not an
  indicator): a query name
  that is not one (`good.example] [returned: …`, a path) is shown neutralised, marked `[query name
  is not a valid name]`, and mints nothing.
- **Whose view it is.** These records are the endpoint's own stub resolver's view: the answer is
  whatever the host's configured resolver returned — from its cache or not, the record does not
  say — and the record does not name the resolver or say whether it forwarded. A network sensor's
  `dns.log` is a different view (its client may be a forwarding resolver, not the endpoint), and a
  resolver's own log is a third; neither is read as events today. TTLs are not in these records.
- **What the merge does not read.** The queried name and the returned values are shown inside
  `[query: …]` and `[returned: …]` tags that the merge never scans for a file hash or a path, so a
  TXT answer of 32 hex characters or a path-shaped name cannot join the query to an unrelated file
  event. A row whose shown text is not its whole record — more than eight returned values, a long
  value, a neutralised character — ends in an identity mark (`#…`) so two records that read alike
  stay two rows through import.
- **Churn is bounded.** An authority can answer one query with a new value every time. The first
  64 distinct returned-value sets for one query (on one host, from one process, with one status)
  stay separate rows; every later distinct set folds into one row that says `[overflow: distinct
  returned-value sets beyond 64 for this query folded; none shown]` — so a churning answer can
  never crowd unrelated evidence out of the import's event budget.
- **What this does not do.** It does not join a Windows record's returned values to a later
  Sysmon 3 / firewall connection from the same host; that join is spec'd on #996. A network
  sensor's own records are joined inside one upload — the next section.

### DNS answers and connections: what one upload joins

Zeek `dns.log` records and Suricata `dns` answer/response events are folded into rows the way
TLS and web records are — one row per exchange shape — and each returned **address** is joined
to the connection records of the **same upload** (Zeek `conn.log`, Suricata `flow` / `netflow`)
from the **same client** on the **same sensor**, and to nothing else. A Suricata `dns` query
event establishes a query and stays indicator-only.

- **The row** reads `DNS 10.0.0.5 → 10.0.0.1: [query: www.example.com] A → answered
  [93.184.216.34: connection record ≤10 s after the answer arrived, inside the window — answered
  by the peer] [returned: 93.184.216.34, 2606:2800::1] [2606:2800::1: no connection from
  10.0.0.5 in this upload] [window: TTL 300 s +1 s] @ sensor01 — 12 records`. The arrow names
  the server the client asked — a recursive resolver, or an authority when the client is itself
  a resolver (`[authoritative answer]`); the record does not say which, so the row never says
  "resolver". A Suricata event whose ports do not say which end asked reads `a ↔ b (direction
  not in this record)` and asserts no client. The outcome is the response code as the record
  says it: `answered`, `NXDOMAIN — the name does not exist at this server`, `NOERROR — no records
  of the queried type`, `SERVFAIL`, `REFUSED`, `rejected by the server`, `no response recorded`
  (a Zeek line that saw none; a Suricata answer event with no code says `response code not in
  this record`), or an unknown code inside its own `[rcode: …]` span. The sensor (`observer.name`,
  or Suricata's own `host`) is shown after the tags.
- **Returned, or answers.** Zeek keeps the answer section's data with no owner name, so its values
  are `[returned: …]` — never "resolves to", exactly like the Windows records. Suricata keeps
  `rrname` per answer, so those read `[answers: www.example.com CNAME cdn.example.net;
  cdn.example.net A 93.184.216.34]` — the record's own claim, still not a resolution the sensor
  verified. A Suricata v1 event is one answer RR per event and its `rrname` is that RR's owner,
  so the row says `[query: (not in this record)]` and mints nothing. Eight values are shown, 32
  are read, and the identity covers every value. An untyped value that looks like an address
  (Zeek keeps no RR type per answer) is an address only when the query could return one — a TXT
  answer that spells an address is data, never a lead.
- **The window is the answer's own TTL, and it says so.** It opens when the answer *arrived*
  (Zeek's `ts` is the query; its `rtt` moves the arrival later) and closes TTL + 1 s later — the
  second is for the client's resolve-to-connect latency, so a TTL-0 answer followed by a
  connection in the same second is inside it. A record with no TTL gets `[window: fixed 300 s —
  no TTL in this record]`. A folded row shows the TTL range across its records (`TTL 240–300 s`),
  because a cached answer counts down on every re-query. The window bounds candidates and
  confirms nothing: TTL is cache guidance, a client may hold an answer past it, and the same
  address is returned for many names.
- **What one address's lead says** — one of, and each is part of the row's identity:
  `connection record ≤10 s after the answer arrived, inside the window` (the gap is a band —
  ≤1 s, ≤10 s, ≤60 s, ≤10 min, ≤1 h, ≤24 h, >24 h — never the exact seconds); `first connection
  record ≤1 h after the answer arrived — after the window`; `a connection record began before
  this answer arrived` (the client did not wait for it); `a connection open at the time of this
  answer — started before it`; `earlier connection records only — none after this answer`; `no
  connection from 10.0.0.5; other clients connected inside the window — the record does not say
  they used this answer` (said only when the client is itself observed as a queried server, i.e.
  it forwards); `no connection from 10.0.0.5 in this upload`. An in-window or after-window lead
  is always said even when an earlier record also began before the answer arrived or was open at
  that time — that fact is added beside it (`; a connection was also open at the time of this
  answer`), never instead of it. A lead whose address another record returned to the same client
  for a different name inside the window adds `also returned for other names to this client
  inside the window`.
- **A connection record is not a connection.** Zeek's `conn_state` and Suricata's packet counts
  say whether the peer ever answered: `answered by the peer` (SF, S1, S2, S3, RSTO, RSTR, RSTRH,
  SHR, OTH; a flow with packets to the client), `no reply from the peer` (S0, REJ, RSTOS0, SH; a
  new flow with none), or nothing when the record carries no state (a `netflow` record). The
  lead never says the client "connected"; a lone SYN to a returned address is a record with no
  reply.
- **What is never joined.** The DNS exchange's own connection (the shared `uid` / `flow_id`);
  a record from another sensor (`observer.name`, or Suricata's `host`); a name (nothing connects
  to a name); a query that returned no address (`[no address returned — no connection can be
  matched]`); a client that is loopback, link-local, multicast or absent (`[connection join: the
  asking address is not one a sensor's connection records can be matched to …]` — a host's own
  stub resolver, LLMNR and mDNS name nothing the sensor can match); an upload with no connection
  records at all (`[connection join: no connection records in this upload]`, once per row, not
  per address) or whose connection records carry no start time (`… carry no start time — not
  joined`); and any upload whose connection records exceed the index (1,048,576) — then no lead
  is computed for any row, because a partial index would compute a wrong "first connection", and
  every row says `connection records exceed the index — not joined`.
- **Identity and bounds.** A row's identity is the exchange's ends, the query (its wire form —
  one row per name, not per capitalisation), the type, the response code, the flags, every
  returned value, the window basis and every lead's state, band and reply; `uid`, `flow_id` and
  the TTL values are not. 65,536 DNS records are retained per upload (the rest fold into an
  overflow row that shows nothing and still mint their indicators), 8,192 shapes are kept with
  rank eviction (an in-window lead displaces a plain shape rather than folding), and under the
  import's event budget rows with an in-window contact come first, then rows answered with an
  address, then the most seen. The flow, TLS, web and DNS families share the budget that the
  upload's detections (alerts, notices) leave, round-robin, each in its own order, so a day of
  `dns.log` cannot evict the biggest flow. The join is linear in the records: every lookup is a
  binary search over a list sorted once, so a beacon that resolves and connects every second for
  a day joins in seconds.
- **Grading and indicators.** Every row is Info with no technique — a web visit is exactly this
  shape; the lead is a stronger basis, not a higher grade. When automatic tagging is on, a lookup a
  tagger rule grades higher is kept ahead of the 8,192-shape limit and the family's budget share,
  and the aggregator then grades it (see "The floor, the event limit and the content tagger"). The queried name is a domain indicator
  by the same rule as the Windows records (a real name with a dot, in wire form), minted against
  the row so its provenance names the row; a returned address is never an indicator, even when
  connected — the contact is a fact on the row, not a reputation claim about the address.
- **What this does not do.** It does not join a `dns.log` upload to a `conn.log` upload imported
  separately (one upload has one clock; two do not), does not read a resolver's own log, does not
  pair a Suricata query event with its answer event, and does not join the Windows records
  (Sysmon 22 / DNS-Client) to Sysmon 3 — all still open on #996.

### Mobile evidence with no clock (iLEAPP / ALEAPP)

Most of what a phone examination is for has no timestamp: the installed-apps list, permissions,
accounts, settings. Those tables used to be refused ("no usable timestamp column") and a row whose
time cell was empty was dropped. Now:

- **Every row is imported.** A row with no usable time is kept **undated**: it shows as `(undated)`,
  sorts after every dated row in the super-timeline, stays inside any time window you set (it
  cannot be proven out of range), and is searchable and promotable like any other row. The import
  response and the activity line say how many rows carry no clock.
- **An undated row never borrows a time.** Correlation merges rows that share a file hash or a path
  — but never an undated row into a dated one, so an installed-app entry cannot come out saying it
  happened when some file event on the same host did. Undated rows still fold with each other.
- **A Timesketch export says what it left out.** Timesketch requires a time per event, so undated
  rows are omitted from the JSONL and the push; the status line gives the count.
- **Each row keeps the meaning of its clock.** A LEAPP table often has several time columns
  (Timestamp, Created, Last Modified) and a row's populated one is not the same for every row. Each
  row takes its first populated time column and names it in the description —
  `iLEAPP Files [Last Modified: 2026-05-03 09:00:00]: …` — with the raw text kept as written, so a
  guessed normalisation is visible. The unused clocks stay in the description as `Header: value`.
- **Rows that differ only in time are different events.** Two "app opened" rows at two times are two
  rows, not one row with a count; only byte-identical rows fold.
- **Every LEAPP row is Info** — evidence, not a verdict — so it lives in the analyst-only
  super-timeline and reaches the AI only through the deterministic tagger's rules, exactly like the
  generic import path. The dedicated LEAPP button now runs the same import spine as the generic
  button: the import lock, the super-timeline copy, the tagger, the import record and undo.

### Mobile rows: where the content came from (the origin registry)

A LEAPP row says what an artifact table holds. It does not say that a person acted on this device:
a synced tab, a notification, a cached link, a history row placed by iCloud sync, an app pushed by a
managed account are all rows the device holds. So every LEAPP row now carries an **origin tag**,
read from the row's own columns against a registry of known iLEAPP / ALEAPP artifacts:

```
iLEAPP Safari Browser - History [Visit Timestamp: 2026-05-02 10:00:00] [origin: synced-from-another-device, device-local, history — leapp-origin-2026-09-18]: …
iLEAPP Safari Browser - iCloud Tabs [origin: synced, cloud, tab (row names device "Ana's iPad") — leapp-origin-2026-09-18]: …
ALEAPP Android Notification History [origin: not-established, device-local, notification — leapp-origin-2026-09-18]: …
ALEAPP Knowledge [origin: not established — leapp-origin-2026-09-18]: …
```

**Facets, not a class.** *Acquisition* (recorded on this device / synced from another device /
synced / from a store account / not established — a notification's package names the app that
posted it and establishes neither delivery nor a read, so its acquisition stays not established), *locality* (device-local / cloud),
*record type* (history, tab, notification, account, device, app inventory, usage, power, permission,
network) and *authorship* are
read separately, and each names the column that established it. A facet with no establishing
column is *not established* — never inferred from another. **Authorship is "not established" on
every row**: no column in the registry identifies a person. Safari's `Origin` is Safari's own
record-origin fact (the visit record originated on this device, or was synced from another), not "a
person visited"; a Chromium `Transition Type` is kept as a navigation fact. An account or device a
row names is an association ("the row names device X"), never an actor or a source.

**The registry is pinned to upstream** — iLEAPP `main@6dc251d857c0` (2026-09-14) and ALEAPP
`main@ce0880dc232c` (2026-09-18), registry version `leapp-origin-2026-09-18` — by the artifact's
exact upstream name (the TSV filename) and its exact header tuple. A file whose headers differ from
the pinned tuple reads "artifact known, headers differ from the pinned release"; an artifact not in
the registry reads "not established"; a status or configuration sub-artifact reads "excluded". A
bare TSV carries no producer version, so the most a row can say is that its headers match the
pinned release — the file's own LEAPP version is not recorded. Covered artifacts: Safari History,
iCloud Tabs, Tabs (BrowserState / SafariTabs), Notification Duet, Account Data, Apple Account
Device List, knowledgeC - App Usage, PowerLog - Application Runtime, Application Permissions (the
modern `last_modified`-schema TCC export only — the older, pre-iOS-13 schema still reads
"headers differ"), App Data (netusage); Chromium Web History / Web Visits / Search Terms, Android
Notification History, Accounts_ce, installedappsGass, InstalledappsLibrary, and the Android
permission and usage tables — App Ops Permissions (modern and Legacy), App Ops Recent Accesses,
App Ops Permission Modes, App Op Modes and Permission Grants (Permission Store), Usage Stats. The
import response, the activity line, the timeline note and the run manifest all carry the
registry's coverage counts.

**Android permission and usage rows say what the OS stored, nothing more.** An AppOps row is
evidence the OS recorded a permission operation for that package — never proof the user
consciously granted it, and never proof of malicious use. `App Ops Permissions` has no outcome
column: the outcome is which of its two timestamps is populated, and the row is dated by, and
names, that clock (`[Reject Timestamp: …]`); when both are populated the row is dated by the
access and the reject stays in its cells. The three tables that carry a mode or a grant say which
column spoke — `(op mode ALLOWED)` for the mode in force at an access, `(mode ERRORED)` for a
configured mode, `(granted Yes)` for a stored grant — with the value exactly as ALEAPP wrote it
(its `OP_MODES` at android-15.0.0_r1: `ALLOWED`, `IGNORED`, `ERRORED`, `DEFAULT`, `FOREGROUND`,
or the stored integer outside that set; `Granted` is `Yes` / `No`, or the raw flags when
undecidable). A stored mode or grant is a state at collection time, not a grant event and not
evidence the permission was ever exercised; the tables that carry no clock import undated. A
Usage Stats row is presence in the OS's usage ledger, not execution of a particular function; its
`Time Active` columns are durations and are never read as the row's clock. Each row types its
package the same way an app-inventory row does, so the requested ↔ granted ↔ used join below can
read it; a row's `Proxy Package Name` (an op performed by one package on behalf of another) is
typed beside it and is never identity.

**Requested ↔ granted ↔ used, by package on the subject device.** `GET
/cases/<id>/mobile-permission-chains?device=<name>` lists, for every Android package the
device's own rows name, three columns kept apart: *requested* from a MobSF report, *granted* from
the stored Permission Store / AppOps state, *used* from a dated AppOps access — each row naming
its artifact, the column that spoke, the value verbatim and the record locator. A MobSF report
has no device, so it takes part only once the analyst has attested it to that device through the
same `POST /cases/<id>/static-report-attestations` used for olevba/capa/FLOSS reports
(`subjectHost` is the device name given at LEAPP import); a report whose package merely matches
is listed as an unbound candidate and never joined — same name is not the same binary. The
attested APK's sha256 is compared with the device's installedappsGass hash and the result said
(`agrees` / `disagrees` / no inventory hash), never enforced. Permission Store rows carry full
permission names and AppOps rows carry op names — two vocabularies (`COARSE_LOCATION` is not
`ACCESS_COARSE_LOCATION`); a row joins at permission level only on an exact normalized match, and
every other row stays at package level with that sentence, so there is no "used but not
requested" reading. Absence of a state row is a collection gap (pre-Android-15 devices keep grant
state in `runtime-permissions.xml`, which no artifact here reads), never "not granted"; a
reject-dated row, a legacy per-mode clock and a proxied access are listed but never count as use.
The named readings — requested-not-granted, requested-granted-used, requested-used,
requested-state-conflict — are labels on what the rows show, never a grade; the join is computed
on every read and writes nothing to the timeline.

**The subject device.** Give `device` on `/import-leapp` (the extraction's subject as you name it);
it becomes the rows' host. It is never read from a row: a device a row names is an association.

**The infection window.** When an app-inventory row of the subject device lists a package or
SHA-256 that is a case IOC with a live malicious verdict, that row is the earliest sign of
compromise on that device, and the device's other mobile rows say which side of it they sit on:
*before the earliest sign of compromise*, or *after the earliest sign — malware present on the
device is a possible alternative source of this record; its capabilities are not read*. Content
the device holds (a malicious link in a notification, a synced history row) never opens a window.
Rows with no subject device get none. The window is recomputed on every merge, so a revoked
verdict takes it away; an undated sign gives no window; an inventory row's clock is the store's or
the table's, not an install time.

**What it never says.** Device possession does not establish authorship. Shared accounts and
synchronised browsing or media place content on a device without a local action. A cached link is
not an opened link. A notification is a message received, not read. Presence of malware alone
neither attributes nor explains away unrelated activity. Rows imported before the tag existed
join their tagged re-imports in correlation; two different readings of one content stay two rows.

### Defender detections: what the action means

Microsoft Defender's Operational log records a detection (event 1116) and, separately, the action
it took on it (1117) or failed to take (1118, 1119). Those events used to import as plain
informational rows — the threat, the file and the result unread, and invisible to the AI. Each
now imports as a Medium row whose description starts with what Defender did:

| First token | Meaning |
|---|---|
| `[control: unknown]` | Detected; the action is a later event |
| `[control: remediated]` | Quarantine / Remove / Clean reported success |
| `[control: blocked]` | Block reported success |
| `[control: allowed]` | Defender was told to **allow** it — an explicit decision, not a cleanup |
| `[control: none-observed]` | The action was "no action" |
| `[control: remediation-failed]` | The action failed (the error code and text follow) |

Then the threat name and its severity, the flagged file, its container when it sat inside an
archive, and any further flagged members (listed; the first member is the row's path). Two actions
on one file are two rows, whatever order they were logged in.

What these rows do **not** say: a detection is the scanner's claim, not a verdict; `allowed` is not
a compromise and `remediated` is not proof the payload never ran; no second alert is not evidence
that it did; the scanner runs as SYSTEM, so its identity is never the person who launched the file;
a drive letter alone is not removable media. Hayabusa's own Defender rows keep their Sigma grading
and do not yet carry this token.

### Defender episodes: an action, then a later start of the same file

When a process-start record (Sysmon 1, Security 4688, an EDR start row) names the same host and
the same path as a file Defender acted on, and is dated after that action, the start row gains a
note and rises to at least Medium:

```
[after Defender: remediation-failed of Trojan:Win32/Wacatac.B!ml; a process later started from the
same path C:\Users\a.mehta\Downloads\invoice.exe (1h 5m later)]
```

The Defender row gains its own note saying how many starts followed and when the first was. The
pass runs on every merge, so the two records can arrive in separate imports and in either order.

**Which action the note names.** Defender's records about one detection on one host form an
*episode* (the Detection ID, else the threat name and path; two records further apart than
`DFIR_DEFENDER_EPISODE_GAP_HOURS`, default 24, are two episodes). A start binds to the **one**
record whose interval it falls in — from that record until the next record of the episode — and
the note carries that record's disposition. After *remediation failed*, then a start, then a
successful quarantine, the start says `remediation-failed`; the reverse order says `remediated`.
A start inside two seconds of the record has no established order and is not paired. A detection
with no action yet reads `detected (no action recorded)`.

**Path versus file.** Defender Operational records carry no file hash, so from an EVTX export the
note says exactly what the evidence supports: *a process later started from the same path*. It
never says "the same file", "retry" or "re-dropped", and adds no technique — a process start is not
a user-mediated launch and supports execution, not completion. Only when the Defender record
itself carries the file's digest (an export that includes it) and a start row carries the same
sha256 does the note say *the same file (sha256) later started* and the row rise to High. A digest
is never borrowed from an earlier row at the same path, nor from another tool's row that
correlation merged with the Defender record: the file may have been replaced before Defender
looked. Every flagged resource counts, including a second archive member; a resource past
the bounded list is said, not matched.

**The finding.** For a record that *allowed* the threat, *failed to remediate* it, or says it
*remediated* it, followed by a same-sha256 start, one deterministic finding is created at
synthesis: severity High, `control` = that record's disposition and `execution: observed`, both
machine-set (an analyst's outcome decision still wins). It links both rows, so the generic
high-severity backfill does not raise a second finding. A path-only pairing gets no finding.

**Hosts and bounds.** Two rows pair on the same full host name, or on a short name that names
exactly one host in the case; `ws01.corp-a` and `ws01.corp-b` never pair. Two explicit, differing
drive letters are two locations. A start that falls inside the intervals of two Defender records
binds to the later record; two records at the same instant establish no order and claim nothing.
Per host the newest 512 Defender records are indexed (an unread one says so on its own row); per
record at most 64 starts inside its interval are read and the rest counted on its note.

**What it does not say.** No second AV alert is not evidence that the file ran or that remediation
held; the scanner's identity is never the launcher — read the start row's own account; a drive
letter is not removable media; `allowed` is not a compromise verdict and `remediated` is not proof
the file never ran. Hayabusa's Defender rows carry no typed block and form no episode on their
own; when a Hayabusa row and the Windows importer's row describe the same record they merge and
the episode still forms.

**Same short name, different domains.** Rows from two machines that share a short name in
different domains (`ws01.east.example.test` and `ws01.west.example.test`) stay separate rows. A row
that records only the short name (`ws01`) joins a full name only when the rows it matches come from
one machine with that short name; the merged row then shows the full name. When the matching rows
come from two domains, the short-name row stays on its own.
When you dismiss a short name and a full name in Duplicate Hosts as different hosts, later imports
keep the short name's events apart from the full name's, and the detectors that pair events on one
host (download then run, ransomware precursors, certutil transfers, process injection, the JNDI
join, collection requests already satisfied, second-look host restrictions) treat the two names as
two machines too. Rows that were already merged before the
dismissal stay merged. If you undo the dismissal, the next import re-checks the whole case once.

### Cloud remote execution (AWS Systems Manager, Azure Run Command)

A cloud identity can run commands on a machine without ever logging on to it. Those calls now
import with the evidence they carry and with the phases kept apart:

- **Discovery** — `ListDocuments`, `DescribeInstanceInformation`, `GetCommandInvocation` and the
  like are Info: listing what could be run is not running it.
- **Request** — `SendCommand` is **High** and reads `[AWS-RunShellScript@1] cmd-… Pending: requested
  → i-0abc…`, with the commands themselves (`cmd: "…"`) when the document is a shell or PowerShell
  script. The whole payload is graded by the same tables a shell history is (tradecraft, spilled
  secrets, recon), so a `curl … | sh` sent through SSM grades like one typed at a prompt. The
  status at the call is *Pending*: **the result is not in CloudTrail** — the row says "requested",
  never "ran". A fleet-management document (`AWS-RunPatchBaseline`, `AWS-UpdateSSMAgent`,
  `AWS-GatherSoftwareInventory`, `AWS-InstallWindowsUpdates`) is Low **only** with routine
  parameters; an agent downgrade, a patch override list, or a parameter the document does not
  normally take is High with the reason. Any other document, custom ones included, is High.
- **Connection** — `StartSession` is High and names the target, the document and the session id.
  A port-forwarding session names the remote host and port it reaches through the node and is
  tagged as a tunnel. The session's commands are not in CloudTrail (Session Manager logging to
  S3/CloudWatch holds them, when enabled). `ResumeSession` is a connection too — often the only
  evidence when the start lies outside the collected logs.
- **Lifecycle** — `TerminateSession` is Info.

Every request and session is its own row (the command or session id is part of the identity);
a denied call is Medium and says the request did not execute. Nothing says which user the command
ran as — the SSM agent's configured user does, and guest evidence decides.

Azure `runCommand/action` and the managed `runCommands/write` (on a VM or a scale-set instance)
grade the same way: High, the target machine named, and the note that the script body is not in
the Activity Log. Two machines by one caller are two rows. One case does carry the script: a
request Azure rejects quotes it in its status message. The row then shows a shortened copy of the
submitted script, and a statement that runs a known offensive tool is tagged as that tool.

**One command is one row.** Azure logs one command up to three times: Started, Accepted, then
Succeeded or Failed. They share one row, which starts at the first record, ends at the last, and says
the result and the duration, for example `[Azure command: example-setup, Succeeded, took 4 min 42 s]`.
The name appears when Azure records one. Two commands are never joined. A command whose start or
result is not in the same file says so. Import the file into a new case to see this for a case
imported with an older version.

**One role grant is one row.** Azure logs one role assignment as a begin record, which names the role,
the account and the scope, and an end record, which says how it ended. They share one **High** row, for
example `[Azure role grant: Succeeded, took 2 s]`. A refused grant says so, with the reason that Azure
gives: `[Azure role grant: attempted, Failed, took 2 s — <reason>]`. Two grants are never joined, also
when they are in the same second. When the records overlap, or do not say which assignment they belong
to, each record keeps its own row. This also applies to the Azure Activity table of Log Analytics.

**Registering the Key Vault provider is Low.** It only turns the service on in a subscription. A failed
registration is **Medium**. Writes to a vault and changes to its access policies stay **High**.

**A failed Azure call says why.** Every failed Activity Log row shows the reason that its own record
gives, before the outcome: `— reason: <Azure's message> [Failed]`. For a call that Azure Policy denied,
the reason names the policy. Calls that failed for different reasons are different rows. When the record
gives no reason, the row shows only `[Failed]`.

**Microsoft Defender for Cloud alerts** inside an Activity Log export (category `Security`) import
as their own events, naming the alert, the machine and the description. Credential theft, web
shell, hack tool and pass-the-ticket alerts are **High**, other alerts **Medium**, and sample
alerts **Low**. The status updates of one alert share its row. In a large file, alerts past the row
limits are counted per alert name and machine (see *Large cloud exports*).

### IAM changes: what the record says

An IAM change used to import as `AWS PutRolePolicy (iam) by bob` — High for every policy write,
Low and wordless for every detach or delete, the policy document unread. A single CloudTrail record
holds no before-and-after, so the row now says exactly what the record establishes and nothing
more:

- **What the call did** — a verb, never a direction: `attaches managed policy`, `replaces inline
  policy`, `removes permissions boundary`, `sets access key status Active`, `adds user to group`.
  A detach or a delete stays Low but says so, so an eradication step reads as one. Attaching a Deny
  policy tightens and detaching one loosens — which is why no row claims "widened" or "narrowed";
  and a status update says the status requested, not "re-enabled", because the record does not
  hold the status before it.
- **What changed** — every identity the record names: the user, role or group, the policy (by
  name), the version, the access-key id, the MFA serial. Identities the response creates — a new
  access key's id, a new policy version's number — are read too. Two policies attached to one role
  in one minute are two rows.
- **The document's own words** — `grants — all actions on all resources`, `all actions except
  iam:* on all resources`, the escalation permissions it names (`iam:PassRole`, `sts:AssumeRole`,
  `iam:CreatePolicyVersion`, …), `denies 1 statement`. A broad grant is High; a Deny-only document
  keeps the call's grade. A managed policy's document is **not in the record** — the row says so and
  claims nothing about it, `AdministratorAccess` included.
- **The AWS quarantine policy** — when `AWSCompromisedKeyQuarantine` (any version) is attached to a
  user, the row adds `AWS attaches this policy when it finds the user's access key exposed`. Look for
  what that user's keys did before this row.
- **Who a role trusts** — `allows sts:AssumeRole to external account 999988887777` (High), `to any
  principal — unrestricted public assumption` (High), `to same-account`, `to service
  lambda.amazonaws.com`. A statement with a Condition is marked `(conditional)` and the row carries
  `conditional — not evaluated here`; the word "unrestricted" is dropped, but the grade is not — a
  condition the row did not evaluate may restrict the principal or may be vacuous, and an
  unevaluated condition never lowers a grade.
- **Role passing** — `iam:PassRole` is a permission, not an event. The row for the call that uses
  it names the binding: `passing instance profile … → i-0abc` on `RunInstances` (a profile, not a
  role — the two can differ), `passing role … → my-function` on Lambda, both roles on an ECS task
  definition, the role on a CloudFormation stack, the role on a Glue dev endpoint. Medium on
  success. A `PassRole` denial reads
  `role passing denied: <role>` — an attempt, Medium, never "passed".
- **A failed call is an attempt** — `attempted to replace inline policy — denied (AccessDenied)`,
  the requested document shown, no High floor: the change did not happen. Only an authorisation
  code reads "denied"; any other error (`EntityAlreadyExists`, `LimitExceeded`) reads "failed".

Every row with a document ends with `effective access depends on controls not in this record`:
permission boundaries, organisation policies and resource policies decide what the grant does, and
the record holds none of them. A replace (`Put*`, `UpdateAssumeRolePolicy`) also says `previous
document not in this record`. Those qualifiers, the outcome and the object have reserved room in the
description; a long principal name or a long document is clipped before they are.

### AWS identities: which credential, which role, which account

Every CloudTrail row now says who called in the record's own words, after the head: `AssumedRole
key ASIA… (temporary) session i-0abc123 since 2024-05-01T09:00:00Z CloudTrail mfaAuthenticated=false
issuer Role arn:aws:iam::…:role/admin-role`. Each clause is a field of the record, rendered
literally:

- **The kind** — `IAMUser`, `Root`, `AssumedRole`, `Role`, `FederatedUser`, `SAMLUser`,
  `WebIdentityUser`, `AWSService`, `AWSAccount`, `IdentityCenterUser`; an unlisted value is shown
  as `Unknown type <value>`, never mapped to a guess. `AWSService` is a request made by an AWS
  service; `AWSAccount` is a principal of another account whose identity this record does not
  carry; `SAMLUser` and `WebIdentityUser` name the external caller of an issuance, not a credential
  in use.
- **The credential** — the access key id the call was signed with (or an Identity Center
  credential id) and its class: `temporary` for an assumed role, a federated user, or a user or
  root whose record carries a session (GetSessionToken credentials keep the user's type);
  `long-term` for a user or root without one. The `ASIA`/`AKIA` prefix is shown as data and never
  used to classify or grade — a temporary key alone is normal telemetry.
- **The session** — its name, when it started, `CloudTrail mfaAuthenticated=<value>` (the
  record's own claim about MFA at AWS, not a verdict on a provider's MFA), a source identity,
  `credential originated from a console session`, `instance-role credentials delivered via
  IMDSv1|IMDSv2` (the row never says the credential was stolen — that needs the instance's own
  addresses from another source), `federated via <provider>`, and the **issuer** with its own
  type (`issuer Role arn:…` for an assumed role, `issuer IAMUser arn:…` for a federated user).
- **The accounts** — `cross-account: caller <A>, recipient <B>` when the record was delivered to
  an account other than the caller's. An account boundary is not an organisation boundary; the
  row says nothing about organisations. The two records CloudTrail writes for one cross-account
  action (one in each account, sharing a `sharedEventID`) are **one row** with both records as
  provenance and `[also in account <B>]` — when they arrive in one file; two files are two
  rows. A large file read in batches (see *Large cloud exports*) merges the pair only when both
  records fall in the same batch of 5,000 records; a pair split across two batches stays two
  rows, both kept. On that row the caller's account is `cloud.accountId` and the resource owner's is
  `cloud.recipientAccountId`, so a Hunt on either account finds the action. The notice sits in
  front of the row's caveats, which are never the part that clips.
- **Issuance rows** — `AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`,
  `GetFederationToken`, `GetSessionToken` and `AssumeRoot` read their own fields: `issues
  temporary credentials role arn:… session deploy → key ASIA… expires … MFA device … source
  identity … external id supplied`. The issued key id is the row's identity, so a later call can be
  matched to the issuance that minted its credential by the key it carries — never by a role's
  display name. A denied call is `attempted to assume role … — denied (…)`; a record with no error
  and no response (CloudTrail truncates large events) is `requested to assume role … — outcome
  unknown`, never an issuance, and never invents a key. `AssumeRoot` (a root session for a member
  account) is High only when the response proves a session was issued; denied or unknown is
  Medium. `invoked by delegate provider account <id>` names an external product acting with
  delegated permissions.

Two calls by one session name under two access keys are two rows. The credential, the issuer, the
kind and the recipient account are typed on every row (`authentication.credentialId`,
`authentication.issuer`, `authentication.mechanism`, `cloud.recipientAccountId`) and searchable in
Hunt. A merged cross-account action keys on its `sharedEventID`, so two distinct actions that share
every other dimension stay two rows.

**What one upload joins: the credential lineage.** Beside the rows, the importer emits one summary
row per credential whose upload records form a lineage — `AWS credential lineage: ASIA…7Q (account
111122223333) [issued 2024-05-01T09:00:00Z by AssumeRole of arn:aws:iam::…:role/Deploy as session
ci-42 by IAMUser arn:aws:iam::…:user/alice (MFA not recorded on the issuance) — record:0; uses: 14
records 09:00:12Z (record:1) → 11:40:03Z (record:40); first use from each source: 203.0.113.5
aws-cli/2.15 at 09:00:12Z (record:1, 12 records); 198.51.100.7 python-requests/2.31 at 10:02:40Z
(record:33, 2 records); second source 62 min after the issuance; the workload's own addresses are
not in this evidence; privileged change: iam CreateAccessKey at 10:03:10Z (record:34) — after the
second source; record retention and the trails' selectors are not in this evidence; issuance and
14 uses in this upload]`. It is built over every record of ONE upload, before aggregation and the
event cap, because the data-plane rows a credential is used for are Info and leave the forensic
timeline at import; a lineage across uploads is not built. A **live cloud collection** counts as
one upload: its lineage is built once over every page of the run (see "Collection jobs and
evidence manifest" below), and its rows say "this collection" instead of "this upload".

- **Joined through the access key id only** (or the Identity Center credential id). A session name
  or a role's display name never joins: two sessions named `ci-42` under two keys are two rows.
  The owning account is the target role's for `AssumeRole*`, the target principal's for
  `AssumeRoot` (as an account id or a root ARN), the caller's for a session or federation token —
  so a cross-account assumption's issuance and its uses meet on the role's account. A cross-account
  replica counts once, and the informative replica is the one read whichever the file lists first.
- **"Issued at" only on the exact key.** A use whose key no issuance record exposes says `no
  issuance record in this upload exposes this credential id (N records, first → last)`; an
  `AssumeRole` request for the same role and session whose response is not in the record is listed
  beside it and never joined. A workload key (`ec2RoleDelivery`, or `inScopeOf` naming a Lambda
  function or an ECS task) says `delivered by the service; no STS record is expected` — never
  "missing".
- **Every source, never "new".** Each address and client is named with its first use and its
  record count; `the workload's own addresses are not in this evidence` is said whenever there is
  a second source or a workload key — nothing in this case supplies an instance's addresses.
- **Shapes are exact, successful calls.** Enumeration is ≥ 3 services inside 10 minutes from a
  fixed list (`sts GetCallerIdentity`, `iam ListUsers`, `s3 ListBuckets`, `ec2 DescribeInstances`,
  …); a privileged change and remote execution are fixed lists too (`iam CreateAccessKey`, `kms
  PutKeyPolicy`, `cloudtrail StopLogging`, `ssm SendCommand`, `lambda Invoke`, …). A denied call is
  an attempt and raises nothing; an `s3 GetObject` across three services is not enumeration.
- **Grade only raises.** A privileged change or remote execution after the first use from a
  second source → High; a shape or a second source → Medium; an issuance with single-source uses
  → Low (a lineage to pivot on, not a finding). An issuance alone, or single-source uses with no
  issuance and no shape, is no row. Techniques are the shapes' own.
- **Every record is scanned; only the narration is bounded.** 256 rows per upload (the rest
  counted), the 64 earliest sources tracked per key (8 named, further distinct sources counted,
  further records "from untracked sources"), 256 records cited with the issuance, the first and
  last use and the decisive shape always among them (the rest counted as `N further records not
  individually cited`). The decisive shape — the record the grade rests on — is never clipped from
  the words. The row's identity is (account, key), so a re-import folds; the summaries never evict
  a source row (`maxEvents` bounds source rows; the result's `summaries` counts these).
- **Bulk reads match by key.** A cloud bulk-read group is now one credential in one account of
  one provider; the assumption that produced the reader's session is the issuance that minted THAT
  key in that account, before the reads began (`matched by the key id`); rows without a key fall
  back to the role-name-and-time match and say so.

**What one upload joins: the compute lifecycle.** One summary row per EC2 instance the upload's
records form a lifecycle for — `AWS compute lifecycle: i-0abc… (account 111122223333, us-east-1)
[launched 2024-05-01T09:00:00.000Z by IAMUser arn:aws:iam::…:user/alice from 203.0.113.5
aws-cli/2.15 (record:3) — image ami-…, type c5.24xlarge, key pair deploy-key, instance profile
arn:…:instance-profile/web, groups sg-0a (web), subnet subnet-1 in vpc-9, private address
10.0.1.5, availability zone us-east-1a, startup configuration supplied (content not shown);
recorded configuration changes: AuthorizeSecurityGroupIngress recorded on sg-0a: tcp 22 from
0.0.0.0/0 (any address) at … by IAMUser user/alice (record:5) — after the launch; StopInstances:
running → stopping at … (record:30); ModifyInstanceAttribute: startup configuration replaced
(content not shown) at … by IAMUser user/bob (record:31) — after the launch; StartInstances:
stopped → pending at … (record:32); API calls using instance-role credentials: 12 records … → …;
sourceIPAddress recorded on these calls: 198.51.100.9 aws-sdk-go/1.44 first … (record:8, 12
records); remote-access requests (requested; whether anything ran is not in CloudTrail): ssm
SendCommand [AWS-RunShellScript] at … (record:12); a correlated API sequence: stop, startup
configuration replaced, start; recorded facts: startup configuration replaced after the launch,
any-address ingress rule recorded on a group the instance holds (2 kinds); what ran on the
instance and its network egress are not in CloudTrail; record retention and the trails' selectors
are not in this evidence; terminated …]`. Built over every record of one upload, like the
credential lineage; a lifecycle across uploads is not built. A live cloud collection counts as one
upload here too. The importer also adds a summary row for an identity that is refused on many
different actions or roles, or that reads the startup data of many servers or many secrets, and for an
address that checks many identities: see the five AWS sweeps in [Advanced](advanced.md).

- **Joined through the instance id only**, scoped by the owning account (the launch response's
  `ownerId`, else the record's recipient account — never the caller's) and the region. An image
  id joins nothing (one image launches many instances); a security group joins by id, never by
  name; a session joins only as `AssumedRole` with `ec2RoleDelivery` set, the instance id as the
  session suffix of both `principalId` and the ARN, and the instance's account — a role session
  a person named `i-…` never joins.
- **The launch facts are the response's own.** Image, type, key-pair name, instance profile,
  groups, subnet, VPC, private address, availability zone. The startup configuration is
  three-valued — `supplied (content not shown)`, `supplied; CloudTrail removed its content`, `not
  in this record` (a launch template can carry one the record does not expose, so absence is never
  "none") — and its content never reaches the row, the aggregation key or the envelope; neither
  does key material, an SSH public key or a session token. A service launch reads `request made by
  AWS service autoscaling.amazonaws.com; signing principal …; requesterId …` — literally, never
  "on behalf of".
- **A record is what it recorded.** `StopInstances: running → stopping` is the record's own
  transition; `RebootInstances requested` has none. An ingress rule is `AuthorizeSecurityGroupIngress
  recorded on sg-…: tcp 22 from 0.0.0.0/0 (any address)` — never the group's state — and is on
  the row only for a group the instance's own records name (the launch, or a successful
  `ModifyInstanceAttribute` group set); a group-name-only request is not joined. Both request forms
  are read: the `ipPermissions` list and the older top-level form (`ipProtocol`, `fromPort`,
  `toPort`, `cidrIp`). Any source with a prefix length of 0 (`x.x.x.x/0`, `…/0` in IPv6) is marked
  `(any address)`. The rule is also on its own `AWS AuthorizeSecurityGroupIngress` row, whether or
  not an instance in the upload holds the group: `opens sg-… to tcp 22 from 203.0.113.254/0 (any
  address)`. `Replace…` and
  `Disassociate…IamInstanceProfile` name the instance only in a successful response and the row
  keeps the returned state (`association entered associating`). `AssociateAddress` is on the row
  only when its request names the instance, with the allocation id and the address as separate
  literals; a disassociation only through an association id the instance's own records returned.
  "Before" / "after the launch" only on strictly ordered timestamps.
- **Remote-access requests** name the instance exactly — `SendCommand` by `instanceIds` or
  `Targets[InstanceIds]`, `StartSession` by its target, `SendSSHPublicKey` by `instanceId` — a tag
  selector never names one. They read `requested; whether anything ran is not in CloudTrail`. An
  authorization error reads `denied`, any other error `failed`; neither joins.
- **Instance-role credentials from the caller's address (T1552.005).** When a call made with the
  instance's own role credentials comes from the same IP address as a successful remote-access
  request to that instance, the row names it and adds T1552.005 — the credential was used off the
  instance; confirm against the instance's egress address. This is address equality within the
  upload, not time order, and it is context only: it never raises the grade.
- **The grade counts distinct recorded-fact kinds.** A startup configuration replaced after the
  launch, an instance profile associated or replaced after the launch, an any-address ingress rule
  on a group the instance holds, a privileged change / remote execution / enumeration by the
  instance-role credentials (the lineage's exact call sets), a remote-access request to the
  instance. Two or more kinds → High, one → Medium, none → Low (still a row, to pivot on). No
  single CloudTrail record makes a High; cost, instance type, a region or an open port is a fact,
  never a verdict; "cryptomining", "rogue" and "unauthorized" are never said.
- **Bounded, never file-ordered.** 256 rows per upload (the rest counted), 4,096 instances
  tracked, per instance the 24 earliest and 8 latest lifecycle records (8 named in the words, the
  rest counted), 16 groups with 16 + 16 rule records each, 8 address associations, 8 remote
  requests, 64 sources of instance-role calls (8 named), 256 records cited. The row's identity is
  (account, region, instance id, this upload), so an identical re-import folds and two uploads
  about one instance stay two rows.

### GCP identities: who acted, what a policy change did, what a credential call established

A GCP Cloud Audit Log row used to read `GCP SetIamPolicy (iam) by alice@… on
serviceAccounts/svc@…` — High whatever the policy change was, the member and the role unread,
the impersonation chain and the key behind the call ignored. Each record now reads for what it
states, and every capability is nominal:

`GCP SetIAMPolicy (iam) by alice@corp.example from 203.0.113.11 on
serviceAccounts/svc@acme.iam.gserviceaccount.com — authority over service account
svc@acme.iam.gserviceaccount.com granted to user:bob@corp.example — added a binding for
roles/iam.serviceAccountTokenCreator, whose documented permissions include: generating access
tokens and ID tokens for the service account, signing blobs and JWTs (nominal; conditions, deny
policies, principal access boundaries and inheritance are not evaluated by this record)`

- **Disks, images and snapshots.** Creating one is Low: nothing left the project. It is High (T1537) when the
  record names a source in another project; the row then says
  `with its source in project …`. That entry is written when Google accepts the copy, so look for the entry
  that ends the operation to see if it worked. Sharing one is High
  (T1537) when the role lets its holder copy the data and the member is public, outside the caller's domain,
  or a service account of another project. The image that a new disk boots from is not read, because shared
  and public images are used for this all the time.
- **The method name, shortened in the title.** The versioned API package in front of the method
  (`google.iam.admin.v1.`, `google.cloud.orgpolicy.v2.`) is left out, so
  `google.iam.admin.v1.CreateServiceAccount` reads `CreateServiceAccount`, the same way `SetIamPolicy`
  and `storage.buckets.create` already read. A method without such a package is shown as logged. The
  full method stays on the event's record. Rows imported before this change keep the long form until
  you run a Sigma re-grade. To correct a row that the re-grade counts as not matched, undo that import
  and import the file again, or use a new case.
- **GKE calls are graded by the Kubernetes rules.** GKE writes Kubernetes API calls to the audit log
  (`serviceName` `k8s.io`). A command run in a container, a read of secrets, a role or role binding change and a
  pod or workload with host access get the same grade as in a Kubernetes audit log. The row names the cluster, the namespace
  and the object, and for a role binding the role and who receives it. A refused call is an attempt: it is
  **Low** and ends with `[DENIED: …]`. Any other failure ends with `[FAILED: …]`. Routine calls of the cluster's
  own accounts are **Info**, so they stay in the super-timeline. The same accounts are still graded when they run
  a command in a container, or create a pod with host access outside the system namespaces. Rows imported before
  this change keep their old grade and text: import the file into a new case.
- **Who acted, as the record says.** `principalEmail` is typed only by a documented
  service-account address shape — `name@<project-id>.iam.gserviceaccount.com` (home project, an
  id), `<number>-compute@developer…` (a number), `<id>@appspot…`, or a Google-managed service
  agent (`home project not derivable from the address`); anything else is `user or unknown` —
  groups never authenticate. `principalSubject` is kept verbatim and typed only by its prefix
  (`a federated principal`, `a federated principal set`, else `opaque subject`).
  `serviceAccountKeyName` reads `authenticated with credentials derived from key …/keys/<id>;
  this record does not identify the key holder`. The delegation chain is whole, in order and
  typed — `delegation authority recorded as: alice@… → mid@… → principal://…` — never
  "impersonated by", never one selected impersonator.
- **A caller without an e-mail is named by its subject.** Workload identity federation (a CI pipeline,
  or a workload in another cloud) is logged with a `principalSubject` and no `principalEmail`. The row
  then reads `by principal://…`, and each subject has its own row and, in a large import, its own row
  limit. A subject longer than 160 characters is cut and ends in a short code, so two long subjects
  never read the same. The summary row of a virtual machine names the subject too, for the insert and
  for each later operation.
- **Each identity behind one service account has its own row.** When several pipelines or people act
  through the same service account, the row reads `by <the service account>` and names the identity in
  `delegation authority recorded as: …`. Calls with a different chain are different rows and, in a large
  import, have their own row limit. When a long policy-change row has little room, the chain leaves out
  the fixed part of a pool's address (`principal://…/<pool>/subject/<subject>`); the event's record keeps
  it whole. The summary row of a virtual machine names the service account on each line and lists each
  identity behind it once, with the records it was read from: `delegation authority recorded as:
  alice@… (record:0, record:3), bob@… (record:1)`. It names at most three, fewer when the row has little
  room, and counts the rest.
- **Rows imported before these two changes keep their old text**, which can hold the calls of several
  identities in one row. A Sigma re-grade counts such a row as not matched and leaves it as it is. This
  applies to callers without an e-mail and to calls with a delegation chain. To separate the identities,
  undo that import and import the file again, or use a new case.
- **Projects are typed, never guessed.** The log's project (from `logName`, else
  `resource.labels.project_id`) and the resource's project (from `resourceName`, any `//service/`
  prefix skipped) carry their namespace (`projects`, `folders`, `organizations`,
  `billingAccounts`) and kind (an id or a number); `projects/-` is ignored. `the log's project and
  the resource's project differ` is said only for two ids or two numbers — never a "cross-project
  use" verdict.
- **A policy change is its delta.** `SetIamPolicy` / `setIamPermissions` reads
  `serviceData.policyDelta` or `metadata.policyDelta` (`serviceData` is deprecated; identical
  copies fold, differing copies are both kept and said); a response snapshot is never turned into
  a delta, and a record with no delta reads `policy set on …; the delta is not in this record`
  (Medium; a storage policy keeps the exposure reading). Each binding delta is one row, in one of
  three directions: `authority over service account X granted to <member>` (the policy is on the
  service account), `access granted to serviceAccount:X on <resource>` (the account is the
  member), or `to <member> on project p — nominally applies to the service accounts under it;
  inheritance not evaluated`. A condition is shown, never evaluated; `deleted:` members keep
  their `?uid=`; `allUsers` / `allAuthenticatedUsers` read `(public member)`.
- **A role's words are its documented permissions, nominal.** Classified predefined roles:
  `serviceAccountTokenCreator` and `serviceAccountOpenIdTokenCreator` (token generation, High),
  `serviceAccountUser` (`attaching the service account to a workload (actAs) — not the
  permission to mint credentials`, Medium), `serviceAccountKeyAdmin` (High), `serviceAccountAdmin`
  (High), `workloadIdentityUser` (federated token generation, Medium), `owner` / `editor`
  (`service-account key creation and actAs`, Owner adds project IAM policy — High),
  `securityAdmin` / `resourcemanager.projectIamAdmin` (`changing allow policies at its scope —
  policy writing, not impersonation`, High), `securityReviewer` (`read-only reconnaissance of IAM
  policies and keys`, Low). A custom role reads `its permissions are not in this record`
  (Medium); any other predefined role `role as recorded; not classified here` (Medium on ADD).
  A removal is Low. A public member is High only on a classified dangerous role or a storage
  bucket; on an unclassified role it reads `public member on an unclassified role` (Medium). No
  effective permission is ever emitted.
- **IAM Credentials calls are four facts.** `GenerateAccessToken` → `access token generated for
  service account …` and `GenerateIdToken` → `ID token generated …` (High, T1550.001);
  `SignBlob` / `SignJwt` → `blob / JWT signed by service account … — no token established by
  this record` (Medium). The lifetime, audience, scopes and delegates are quoted. The service
  account is read from `request.name` and `resource.labels.email_id`; a numeric `resourceName`
  is the 21-digit unique id — the durable identity, never read as an email or a project. Every
  row says `a DATA_ACCESS record — present only where Data Access audit logging is enabled for
  iamcredentials`.
- **Keys.** `created key …/keys/<id> for service account … (USER_MANAGED, GOOGLE_PROVIDED); the
  key material is not in the record` (High, T1098.001); `uploaded key` High; `deleted` /
  `disabled` / `enabled key` Low.
- **A denied call is an attempt** — `attempted, denied (7: PERMISSION_DENIED)`, `requested a
  binding for …`, `access token requested for …` — Medium, never joined as done.
- The head keeps the digest-preserving clip (#940); every imported string is neutralised and the
  row stays within 600 characters. The envelope carries a `gcp` block (principal, delegation,
  projects, binding / credential / key) and, for a binding or credential row, `object` the
  service account (`cloud_principal`, its unique id when recorded).

Not built yet (stays open on #931 item 12): workload attachment (a versioned method matrix for
GCE / Functions v1–v2 / Run v1–v2 with update-mask handling), and the per-service-account join
(control granted → credentials minted → calls authenticated as the account → projects touched).

### Cloud logging changes: the state the request establishes

A logging-configuration call used to grade High whatever it did — `StartLogging` like
`StopLogging`, a `PutEventSelectors` that adds S3 data events like one that drops them, a new
Azure diagnostic setting like one that unchecks every category. Each call now reads for the
**state its request establishes after a successful call** — never a direction from a prior
value the record does not carry, so `reduces` and `extends` are never said:

- **CloudTrail** — `logging stopped for trail …` (High, T1562.008) / `logging started for trail
  … — enabling a source does not reconstruct its past` (Low); `trail deleted` (High); `trail
  created: … — recording state not established (StartLogging is a separate call)` (Low, the
  request's settings quoted). `UpdateTrail` quotes the fields present (`isMultiRegionTrail
  false; includeGlobalServiceEvents false; …`) — High when the resulting configuration itself
  excludes coverage (`multi-region off, global service events off, log-file validation off`),
  else Medium with `the prior configuration is not in this record`. `PutEventSelectors`
  replaces the whole selector set, so the row states the **resulting** selectors as fact —
  `management events excluded; data events: none selected` (High), `management WriteOnly
  (excluding kms.amazonaws.com); data events: none selected` (Medium), `data events:
  AWS::S3::Object arn:aws:s3:::bucket/`, advanced selectors quoted field by field — with `the
  prior selectors are not in this record`. Insight selectors, event data stores, VPC flow logs
  (`flow logs deleted: fl-…` High / `created for vpc-… (ALL)` Low), GuardDuty (`detector d1
  disabled` High; every `dataSources.*.enable` and `features[].status` read one by one —
  `s3Logs disabled; EBS_MALWARE_PROTECTION DISABLED` High; `findingPublishingFrequency … —
  delivery cadence, no coverage change` Low) and S3 bucket access logging (`disabled for bucket
  b` High / `enabled … → logs/b/` Low). A denied call is `attempted, denied` (Medium).
- **GCP** — `sink deleted` (High), `sink created: … → destination; filter …` (Low), `sink
  disabled` / `sink enabled` only when the `updateMask` names `disabled`, `sink reconfigured:
  filter …` with the prior configuration not in the record (Medium); `exclusion created: …;
  filter …` (High — an exclusion drops entries), `exclusion deleted` (Low); `log bucket …:
  retention set to N days; previous retention not in this record` only when the mask names
  `retentionDays`. The IAM **audit-config deltas** of a `SetIamPolicy` record are each one row,
  exact: `audit-config exemption added for user:x on DATA_READ (allServices)` (High), `exemption
  removed` (Low), `log type DATA_WRITE entry removed for storage.googleapis.com` (High), `entry
  added` (Low) — always with `effective audit logging is the union of configurations — not
  established by this record`.
- **Azure** — `diagnostic setting deleted: audit on vaults/kv1` (High); a write reads the request
  body's logs (`category` or `categoryGroup`), metrics and destinations apart: `every log
  category disabled in the resulting setting (AuditEvent, allLogs)` (High), otherwise `log
  categories on: …; off: …; destination workspace …/workspaces/law` with `the prior setting is
  not in this record` (Medium); metrics never bear T1562.008; no body → `the request body is
  not in this record` (Medium); `logProfiles/delete` High.
- Every row carries a `loggingChange` envelope block (provider, target, state, the quoted
  facts, `priorStateInRecord: false`); every displayed string is neutralised; the
  "prior configuration" and "denied" notes are reserved from clipping.

Not built (stays open on #931 item 14): per-upload coverage rows (what each cloud upload can
and cannot answer — deferred until it has a storage model that does not flood the forensic
timeline), AWS Config recorder calls, and the billing half (dropped by triage).

### Google Cloud logs other than audit logs

A Cloud Logging export (a sink, `gcloud logging read` or a Logs Explorer download) can hold any log, not only
audit and flow logs: Cloud SQL (`postgres.log`, MySQL, SQL Server), GKE container `stdout` and `stderr`,
`kubelet`, `container-runtime`, Kubernetes `events`, VM `syslog`, the guest agent, the serial console, and Cloud Run
or App Engine requests. The importer reads all of them, and it reads each record by what it is, so a file that
mixes audit, flow and other logs keeps them all.

- **What a row says.** `Google Cloud log <log type> <platform severity> (<resource, machine, cluster, namespace,
  container>): <message>`, then the other fields of a structured line. The row's message field holds up to 4,000
  characters of the line, and search reads it. The host is the VM, node, pod or database. When the
  record has only a VM's instance ID, the row shows it as an instance ID.
  An entry that Google exported with nothing in it reads `(empty entry)`, followed by its labels.
- **Grade.** Rows start at **Info**, so they go to the super-timeline. Google's own `severity` is shown but not
  used: GKE marks everything a container writes to `stderr` as `ERROR`. These reach the forensic timeline:
  a PostgreSQL statement that gives a role superuser rights (**High**), a download piped to a shell in container
  output (**Medium**), a line that shows a password or key (**Medium**), and repeated failed database logins
  (**Medium**).
- **Repeated failed logins.** Five or more failures within an hour on one database, for one user or from one address
  that tried several users, give one summary row. PostgreSQL, MySQL and SQL Server lines are read. A single
  failed login stays Info. The count covers one file, so failures split over several files are not added up.
- **Separate rows.** Different lines never share a row, and neither does the same line from two workloads. An exact
  repeat adds to the row's count.
- **Indicators** come from the logged text and fields, not from the log name or the resource labels. A bare
  hexadecimal ID is a container or trace ID in these logs, so it becomes a hash indicator only where the line calls
  it a hash.
- **Limits.** One file keeps up to 50,000 of these rows, or `DFIR_MAX_EVENTS` when it is set. A large case can
  reach the super-timeline's own limit (`DFIR_SUPERTIMELINE_MAX`, 100,000 rows by default), so raise it before you
  import many files. A file of 32 MB or more, or a `.gz` file, is read in batches (see *Large cloud exports*).
- Files imported before this version keep their old rows. Import them into a new case.

### Cloud flow logs: AWS VPC, Azure VNet, GCP VPC

Three importers read the traffic records a cloud platform's own network plane writes. Every row
is a Low-severity `network/flow` event with the 5-tuple, the protocol name, and the platform's
own verdict word; public IPv4 peers become case IOCs, private and IPv6 peers never do. None of the
three feeds the beacon detector (an interval-aggregated row would read as a low-jitter beacon).

- **AWS VPC Flow Logs** — the default (version 2) 14-field text line. `NODATA` (nothing crossed
  the interface) and `SKIPDATA` (AWS dropped records — a collection gap, never "no traffic") are
  counted separately from malformed lines and named in the import note. A flow's private endpoint
  is attributed to the EC2 instance that held that IP at the time when a CloudTrail upload's
  compute-lifecycle rows are also in the case (see the compute-lifecycle section above).
- **Azure virtual network flow logs** — the current Network Watcher JSON (`{ "records": [...] }`,
  `flowLogVersion` 4). One tuple, one row: `Azure VNet flow: 10.0.0.6:23956 -> 192.0.2.180:443
  (tcp) outbound from NIC 112233445566, end, rule DefaultRule_AllowInternetOutBound [3 packet(s)/
  767 byte(s) sent, 2 packet(s)/1580 byte(s) received since last update] [encryption NX]`.
  Direction is relative to the logged NIC, never to the organisation. A **begin** (`B`) or
  **denied** (`D`) row prints no counters — the platform measured nothing. Counters on
  `continuing`/`end` rows are increments since the previous tuple, never a connection total. The
  retired **NSG flow log** format is recognised and refused by name (the note says how many
  records), never misparsed; so is any `flowLogVersion` other than 4. **No VM is attributed**: the
  record names a NIC by MAC, and nothing in the case binds a MAC to a VM.
- **GCP VPC Flow Logs** — a Logs Explorer or sink export of `LogEntry` objects (`logName` ending
  in `vpc_flows`). `GCP VPC flow (reported by SRC): 10.128.0.2:51234 -> 203.0.113.9:443 (tcp)
  observed [12 packet(s), 8420 payload byte(s), 2024-05-01T09:59:58.123Z–2024-05-01T10:00:03.000Z]
  [src instance web-1 (my-proj/us-central1-a, Google's annotation)] [dest: no instance
  annotation]`. Instance, VPC and GKE names are **Google's own log-time annotations**, printed as
  such — not a join made here — and a side without one says so. `DROPPED` records print the
  dropped counters and the drop reason. Bytes are user payload only (no headers), so they do not
  compare to the other two providers. **The records are sampled**: a flow that does not appear is
  not evidence that no traffic occurred, and the import note says so.

### Azure Storage data-plane logs (blob reads and writes)

The Azure Storage importer reads the requests a storage account logs: the diagnostic-settings
resource log (`PT1H.json` blobs in `insights-logs-storageread`, `-storagewrite`, `-storagedelete`)
and the Log Analytics tables `StorageBlobLogs`, `StorageFileLogs`, `StorageQueueLogs` and
`StorageTableLogs` (export the query result as JSON or JSON lines). A large or gzipped export is read
in batches, like a large CloudTrail export.

Each request becomes **one event** with the account, container and blob, the operation (`GetBlob`,
`PutBlob`, `ListBlobs`, …), the credential type (SAS, account key, OAuth, anonymous), the caller
address, the status and the response size. A SAS signature (`sig=`) is never kept: the query
string is removed from every stored address. Caller addresses go to the IOC list. A request whose
`time` is not a time (free text) is kept **undated**, with the text it carried in its evidence,
and the import note counts it: `N record(s) with an unreadable time, kept undated`.

Successful reads by SAS, account key or anonymous access are also summed into **one read summary
per caller address and container**: how many downloads and list calls, how many distinct blobs (up
to ten named), the response bytes the service logged, and the most distinct blobs read within 60
seconds.

| Read summary | Grade |
|---|---|
| Caller on a private network (a backup job, a service in the virtual network) | Low |
| Public caller | Medium, T1530 |
| Public caller and 5 or more distinct blobs within 60 seconds, or 500 MiB or more of responses | High, T1530 |

Reads by OAuth or Kerberos name their principal and are not summed. The summary says the service
answered the reads; it does not say where the data went.

A caller that **guesses container names** gives one Medium row (T1619), `Possible storage container
name guessing`: one caller with one credential asked one storage account for **10 or more different
container names within 60 seconds**, and the service answered that the container does not exist or
that the name is not valid. The row gives the caller, the credential type, the number of names and
requests, and up to ten names. Repeated tries of one name, missing blobs, refused requests, anonymous
requests and Azure's own calls do not count, and neither does a name that the same log shows to exist
or to be created. A tool that checks many containers looks the same, so see who the caller is first.
Slow guessing (about 7 seconds or more between names) is not found, and each import is counted alone.

Every successful operation signed with the **account key** is also counted into one Low row per
account and import: `Storage account-key use on <account>: 10 read(s), 90 write(s) and 0 delete(s)`.
Each record is counted, before any row limit. When the Azure Activity log in the same case shows that
someone listed the keys of that account, a Medium row `Storage key listed for <account>` (T1552.001)
gives the reads, writes and deletes of the 24 hours after the listing, or up to the next listing. When
one caller listed the keys more than once in one Activity log file, those listings share one row: it
gives the first and the last time, and covers the 24 hours after each listing. Only a listing that
worked counts. Azure writes a begin and an end record for one call: when the end record says that the
listing failed, the row of the begin record ends with `[this call failed]`. Both records must be in one
file. The two files can come in either order. When a later import brings a listing nearer to the
operations, they move to the row of that listing, and a row left with none is removed, also when that
row covers several listings. The row shows closeness in time only, never that the listed key
was the one used. It also says when the numbers are incomplete: the log covers a part of that time,
some records have no readable time, or the numbers come from rows of an import made before this
count existed (import the log into a new case for exact numbers). For a very busy account a number
can be a range, such as `2996–3001`.

Operations signed with a **SAS** are not in these numbers, and the row says so. A person who listed the
key can make a SAS from it, and a key listing followed by SAS use alone gives no `Storage key listed`
row. SAS reads are in the read summaries, by caller address, so look there too.

When synthesis answers an exfiltration question in a cloud case, it is told whether the case holds
storage data-plane rows: none means "not collected"; rows it was not given means "not checked".

### Azure traffic analytics (NTANetAnalytics, NTAIpDetails)

Network Watcher **traffic analytics** writes processed flow logs to Log Analytics. A JSON Lines export
of its tables (one row per line, the `Type` column naming the table) is recognised by itself, and a
large one is read from disk one line at a time, so a 200 MB export never has to fit in memory.

- **NTANetAnalytics** — one network-flow event per capturing NIC, flow (source, destination, port,
  protocol, direction, allow/deny, rule) and UTC day. Repeated intervals of the same flow fold into one
  counted event whose bytes are added up each way, with Azure's own VM names on both ends. A row that
  lists several public addresses (`DestPublicIps`) becomes one flow per address, each with its own
  bytes. Ordinary flows stay **Info** (super-timeline only). The import grades up:
    - a flow with a **threat verdict** — `FlowType` `MaliciousFlow`, or an address an NTAIpDetails row
      marks with a threat type, in the same file or in an earlier import: **High** when allowed, **Low**
      when denied;
    - **bytes leaving a workload** to a public address in one day: **High** at 1 GiB or more to an
      external address, **Medium** at 100 MiB; **Medium** at 1 GiB or more to an Azure-owned address
      (for example a storage account);
    - **fleet traffic is not exfiltration**: when at least 4 hosts, and at least half of the hosts that
      reached the internet that day, each sent 100 MiB or more to the **same** external address, the
      volume rule grades each host's flow **Low** and adds one **Medium** summary row ("N hosts sent X in
      total to …") — the shape of log shipping to an external SIEM, backup or evidence collection. A host
      that sent 10 times the other hosts' median (and at least 1 GiB) still grades **High**, and so does an
      address only a few hosts used. An address with a threat verdict is never treated as a fleet. Only
      flows in one upload count (a fleet exported one file per VM is not joined), and a later upload that
      covers the same address and day replaces the summary row rather than adding a second;
    - a flow **allowed after the same flow was denied** earlier the same day at the same NIC: **Medium**.

    Every graded row says why. Status rows, link-local chatter (LLMNR, mDNS) and malformed rows are
    counted in the import note.
- **NTAIpDetails** — an address with a `ThreatType` becomes an IOC carrying the verdict, plus one event
  per address (**Medium** for C2, malware and phishing; **Low** for other threat types). Rows without a
  threat type are reference data and are counted, not imported.
- **NTATopologyDetails** — reference data: counted and skipped.

The event cap (`DFIR_MAX_EVENTS`) applies: graded flows are always kept first, including a flow a
tagger rule grades (the rule reads the flow's final text before the cap). Ordinary (Info) flow groups
over the cap go to the super-timeline, where they can be searched and promoted (the AI never reads them),
and the note says how many. Graded flow groups over the cap are not imported (they go to the
super-timeline when `DFIR_SUPERTIMELINE_MAX` is `0`); the note counts them, and
raising `DFIR_MAX_EVENTS` and importing again brings them in. Importing the same export again skips every record the
case already holds, so bytes are never counted twice.

**The threat and flow files can arrive in either order.** A flow file imported after its NTAIpDetails
file is graded as if both were one upload. An NTAIpDetails file imported after the flows re-grades the
flows already in the case by the same rule: a graded flow keeps its own reasons and gains a
`[threat address: …]` note, and an ordinary flow that was in the super-timeline only is promoted into
the forensic timeline, at most 200 per import (allowed flows first). The import note says how many
were promoted and how many were left; search the address in the super-timeline to see the rest. A
graded flow an earlier import left over the event cap, or one under a minimum severity, cannot be
re-graded, and threat rows imported before this version are not used.

### Azure Application Gateway access and WAF logs

The Application Gateway importer reads the gateway's access log and its Web Application Firewall
(WAF) log, in any of the three shapes Azure writes them:

- the Log Analytics tables `AGWAccessLogs` and `AGWFirewallLogs` (JSON lines or a JSON array);
- the older `AzureDiagnostics` table, rows with `Category` `ApplicationGatewayAccessLog` or
  `ApplicationGatewayFirewallLog`;
- the diagnostic-settings export to a storage account (`PT1H.json`, `{"records": [...]}`).

Drop or upload the file; it is detected by the record's category or table together with the
client address and a status, URI or rule id. A large or gzipped export is read in batches, like a
large CloudTrail export. Records of any other kind in the same file are counted in the import note
and not read.

**Access records** become web requests, read like a web server's access log:
`GET /Track.aspx?ref=… -> 200 (1486b) (host app.example.com) (ua curl/8.0.1) from 203.0.113.50`.
The client address is the gateway's own connection peer, and it becomes an IP indicator. The
request target the client sent is decoded and checked for attack shapes, as in
[Web access logs: decoded requests and attack shapes](#web-access-logs-decoded-requests-and-attack-shapes).
The backend server, its status, a rewritten URI, the gateway's error, the WAF mode and the
transaction id are in the event detail. A record with no request line (a TLS or connection
failure) is an Info event that says so.

| Access record | Event severity |
|---|---|
| ordinary request | **Info** (super-timeline) |
| 401 / 403 / 407 | **Low** |
| attack shape in the decoded request, or a secret in the URL | **Medium**, T1190 |
| the WAF matched an attack rule on this request (same upload, or a separate WAF upload) | **Medium**, T1190 |
| ... did not block it, no custom rule allowed it, and the gateway answered 2xx | **High**, T1190 |

**Sigma rules on access records.** When Sigma grading is on, each request is also checked against
the SigmaHQ **web server** rules, as an Apache or nginx access log is (see
[Web access logs: Sigma rules](#web-access-logs-sigma-rules)). The gateway is the internet-facing
web server, so the proxy rules are never used. The same status rule applies: a matching request the
gateway answered 2xx or 3xx is raised to the rule's level and, at High, reaches the forensic
timeline; a matching request answered 404, or 403 (a WAF block included), is only tagged, with a
note saying why. Web-shell rules, and rules that test the status themselves, grade at any status.
The gateway never logs a Referer or an authenticated user name. To the rules these are **unknown**,
not empty, so a rule that needs their value, or needs them to be absent (the ReGeorg web-shell rule
does), never matches an Application Gateway request. The import note names the Sigma release and how
many requests matched, and **Re-grade this case** (Settings → Sigma rules) re-checks earlier
Application Gateway imports. WAF records and records with no request line are not checked by Sigma.

**WAF records** become detections, graded by the rule that matched — never by the action (a
gateway in Detection mode blocks nothing) and never by the message (an anomaly-score message carries
the score):

| WAF rule | Event severity |
|---|---|
| SQL injection, command execution, XSS, path traversal / LFI, RFI, PHP, Java, protocol attack, session fixation, Microsoft web-shell, CVE and AppSec rules | **Medium**, T1190 |
| anomaly score (949xxx, 959xxx, 980xxx), protocol enforcement, scanner detection (T1595), custom rules, bad bots | **Low** |
| Bot Manager classification | **Info** |

The grade is the WAF's own: the matched data in a WAF event is the attacker's payload, so content
tagger rules may tag a WAF event but never change its severity or techniques.

**Repeated requests fold into one event with a count**: requests by method, status, client, host,
WAF verdict, attack shape and path (the query is not part of it); WAF matches by gateway, policy,
rule set, rule, action, client and path. A scanner's thousands of identical requests and matches
become a few rows. Two different attack payloads to one page are two rows. After 64 different
payloads from one client on one page (per method and status), the rest share a row that says
`[overflow: more than 64 different payloads on this page: …]`.

**Joining requests to their WAF verdict.** Each WAF match names its request's transaction id. When
the access and WAF records are in the **same upload** — the `AzureDiagnostics` table holds both, or
an export of both tables in one file — each request shows its WAF verdict
(`[waf: matched, not blocked: SQLi — answered 2xx]`, or `blocked`, or `allowed by a custom rule`),
in any record order. A transaction id is joined only within the gateway that logged it; a record that
names no gateway is not joined. Up to 250,000 transactions are joined; any past that are counted in the
import note (a large, streamed import shows them as one Low event).

**Separate access and WAF uploads are joined too.** A Log Analytics export usually comes as two files,
`AGWAccessLogs` and `AGWFirewallLogs`. Import them in either order. A request that reached the
forensic timeline (Low or above on its own) gets the same grade as in one upload. An ordinary request
is Info and stays in the super-timeline when its access file comes first; it is not joined then (see
below):

- **WAF file first, access file second.** The access import looks up the WAF verdicts already in the
  forensic timeline, so the request is graded before the severity floor and the event cap. The
  verdict is shown in a note:
  `[waf verdict: matched, not blocked: SQLi — answered 2xx — 1 of 1 request; from a separate upload]`.
  The request text itself shows only what its own file says, so **Re-grade this case** still pairs
  the row, and it never lowers a grade a WAF verdict from another upload gave.
- **Access file first, WAF file second.** The requests already in the forensic timeline are raised
  when the WAF file arrives, with the same note. Repeated requests fold into one event, so the note
  says how many of them the WAF matched: `— 3 of 40 requests`. A later WAF file that matches more
  requests updates the count. A grade is only ever raised.
- **Requests in the super-timeline are not joined.** An ordinary request is Info and lives in the
  super-timeline, which the join never reads. The WAF import note counts them: "N WAF-matched
  transaction(s) have no request row in the forensic timeline (not imported yet, or graded Info —
  search the super-timeline for the transaction id)".
- **Up to 256 requests per event are checked.** An event that folds more requests lists the first
  256 transaction ids. A WAF match on a later one does not join, and the note then reads
  "1 of the 256 requests checked (300 in this row)".
- **The lookup reads at most 20,000 WAF events** of the case; past that the import note says so.
- **Events imported before this version carry no transaction list and are not joined.** To get the
  join on an existing case, undo both imports and import the two files again.

An export that holds both tables, imported after an access-only export of the same period, joins the
access records it shares with the earlier export as well: those are skipped as duplicates, and its
WAF records raise the requests already in the case. Undoing the WAF import puts the requests back as
they were before it.

### AWS GuardDuty findings

The GuardDuty importer reads Amazon GuardDuty findings: the output of
`aws guardduty get-findings` (`{"Findings": [...]}`), a JSON array of findings, JSON lines, or the
camelCase spelling an EventBridge rule delivers. The pages the live collector saves (see
[Cloud collection](cloud-collection.md)) use the same shape. Drop or upload the file; it is
detected by the finding type (`Purpose:ResourceType/Family…`) together with GuardDuty's own service
name or ARN. A Security Hub (ASFF) export also wraps its findings in `Findings`, but it is not read
as GuardDuty. A large or gzipped export is read in batches, like a large CloudTrail export; its row
limits are counted per finding type and resource (see *Large cloud exports*).

Each finding becomes **one event**:
`GuardDuty finding Recon:EC2/Portscan: Unusual outbound port scan — Instance i-0abc… (account
123456789012, eu-west-1, severity 5)`. The event time is the first time GuardDuty saw the activity
(`Service.EventFirstSeen`, else the finding's creation time). The finding's description, id, ARN,
count and first, last and update times are in the event detail.

| GuardDuty severity | Event severity |
|---|---|
| 9.0 and above | **Critical** |
| 7.0 – 8.9 | **High** |
| 4.0 – 6.9 | **Medium** |
| below 4.0 | **Low** |
| archived finding (any score) | **Info**, with "archived" in the description |
| no numeric severity | **Low**, counted in the import note |

An Info event never reaches the forensic timeline, so archived findings are in the super-timeline
only. The grade is GuardDuty's own: content tagger rules may tag a GuardDuty event but never change
its severity or techniques, because its resource names and description come from the account and
could match an unrelated rule. The remote address of the finding's action (network connection, API call, Kubernetes call,
port probe, RDS login) becomes an IP indicator, and a DNS request's domain a domain indicator.

**MITRE ATT&CK** is added only where the finding type itself establishes the technique. Any other
type carries no technique:

| Finding type | Technique |
|---|---|
| `CryptoCurrency:*`, `Impact:EC2/BitcoinDomainRequest.*` | T1496 Resource Hijacking |
| `…InstanceCredentialExfiltration.*`, `UnauthorizedAccess:EC2/MetadataDNSRebind` | T1552.005 Cloud Instance Metadata API |
| `…/SSHBruteForce`, `…/RDPBruteForce`, `…/WinRMBruteForce` | T1110 Brute Force |
| `Recon:EC2/Portscan` | T1046 Network Service Discovery |
| `Backdoor:EC2/DenialOfService.*` | T1498 Network Denial of Service |
| `Trojan:EC2/DNSDataExfiltration` | T1048 Exfiltration Over Alternative Protocol |
| `Stealth:IAMUser/CloudTrailLoggingDisabled`, `Stealth:S3/ServerAccessLoggingDisabled` | T1562.008 Disable or Modify Cloud Logs |
| `Policy:IAMUser/RootCredentialUsage` | T1078.004 Cloud Accounts |
| `Exfiltration:S3/*` | T1530 Data from Cloud Storage |
| `Discovery:S3/*` | T1619 Cloud Storage Object Discovery |
| `Execution:Runtime/ReverseShell` | T1059 Command and Scripting Interpreter |

**Duplicates.** A finding is identified by its account, region, id and last update time. Importing
the same findings again (or collecting an overlapping window) imports nothing twice. When GuardDuty
updated a finding in between, the update is imported as a new event, so each update is on the
timeline. No Sigma rule reads GuardDuty findings, and the Cloud Coverage panel does not list them.

### Azure DNS query logs

Two Log Analytics tables are read as DNS lookups, as JSON Lines or a JSON array: **ASimDnsActivityLogs**
(the Sentinel ASIM DNS schema, for example a Windows DNS Server) and **DNSQueryLogs** (Azure DNS
Private Resolver and DNS security policy). Each is recognised by its `Type` column, or by its own
columns when the export left `Type` out. A large JSON Lines export (32 MB or more, or over the drop
folder's size limit) is read from disk line by line, so a multi-gigabyte table imports without being
held in memory. A JSON export that wraps the rows in `records` or `value` is read too, and a line
longer than 1 MB is skipped and counted.

These tables hold millions of rows, so repeated identical lookups become **one row**: the same name,
type, response code, source and destination, network (VNet or DNS server) and policy decision. The
row shows how many records it stands for (an ASIM row's `EventCount` is added in, whether the
export writes it as a number or as text, up to 1,000,000 per record), the first and last time, and
the distinct values the server returned (up to eight, then a count). The record's two ends are shown as the record states
them: a Windows DNS Server's response record names the server as its source and the client as its
destination.

| What the record shows | Event severity |
|---|---|
| A DNS policy blocked the query (`Block`, `Deny`, `Drop`, `Sinkhole`) | **High** |
| A DNS security policy alerted on it (`Alert`) | **Medium** |
| A threat-intel category or name (`ThreatCategory` / `ThreatName`) | **High** |
| A subdomain label of 40 or more characters, with no hyphen and high entropy (possible DNS tunnelling; an all-hex label needs less, a run of one repeated digit never counts) | **Low**, T1071.004 |
| Any other lookup, NXDOMAIN and `REFUSED` included | **Info** |

An Info row never reaches the forensic timeline, so ordinary lookups are in the super-timeline only.
`None` and `BilledNoMatch` mean no policy rule matched and are not shown as a decision.

Every valid queried domain becomes a **domain IOC**, with the same name check other importers use
(an IP address, a single-label name or a malformed string is not one). Returned addresses and the
clients are not IOCs: a DNS record does not show that anything connected to them. The import keeps
at most `DFIR_MAX_EVENTS` rows (2,000 by default), most severe and busiest first; the import note
names the rows over that limit, the domains whose rows were cut (they stay IOCs, without a linked
event), and any record it skipped.

### Microsoft Graph activity logs

The Graph importer reads the logs of requests made to Microsoft Graph, from either table that
records them: **MicrosoftGraphActivityLogs** (Log Analytics / Sentinel) and **GraphAPIAuditEvents**
(Defender XDR advanced hunting). It reads JSON lines, a JSON array or a CSV export. A file is
detected by the request columns (method, URI, status) together with the table name or Graph's own
app and service-principal columns. A large or gzipped export is read in batches, like a large
CloudTrail export.

Each request becomes **one event**: `Graph API POST /applications/{id}/addpassword — credential
added to application or service principal by <user or service principal> via app <app id>
from <address>`. Ids in the path are shown as `{id}`; the full path is in the event detail, with the
status, the table, the scopes and roles, the user agent, and the token, sign-in, session and
request ids, so a request can be tied to the sign-in that issued its token. The **query string is
not kept**: the detail lists only the parameter names (`$filter`, `$search`). Its values are in the
stored evidence file. This is so a search text cannot change the grade. A request whose time is
not a time (free text) is kept **undated** and the import note counts it: `N record(s) with an
unreadable time, kept undated`.

| Request | Event severity |
|---|---|
| Credential added to an app or service principal, directory role assignment, consent or app role grant, Conditional Access or named-location change, domain federation change, mailbox rule, Temporary Access Pass | **High** |
| Authentication method change, MFA details, mailbox settings, user created, user / group / app deleted, group membership, app or service principal created or updated, user risk dismissed | **Medium** |
| Any other change (a write not listed above), mail sent, guest invited | **Low** |
| Every read, and read-like functions sent as POST (`$batch`, `getMemberGroups`, `getByIds`, `estimateAccess`, `runHuntingQuery`, …) | **Info** |

A refused change (status 4xx / 5xx) is graded one step lower and says `failed (<status>)`. The
wording states only what the request shows: an accepted role request is "directory role
assignment request", and a mailbox settings update does not claim that forwarding was turned on.
MITRE techniques match the Entra audit importer for the same actions (T1098.001 for credentials,
T1098.003 for role and app role grants, T1528 for consent, T1556.009 for Conditional Access).

**Aggregation.** Reads and minor changes that repeat exactly (same caller, app, address, method,
endpoint and outcome) are one event with a count, in the super-timeline. The ids in the detail of
such an event are those of its first request. A Medium or High request is always its own event.

**Bulk reads.** One **Medium** event is added for each token that read 50 or more distinct mail
messages or attachments (T1114.002) or requested 50 or more distinct drive item downloads (T1530).
It gives the counts, the first and last time and a few sample paths. A drive download answered
302 is counted as a download URL issued; the log does not show whether it was then fetched. A
request with no token id is grouped by caller, app and hour, and the event says so. Large files
are counted over the whole file.

**Duplicates.** A request is identified by its request id, which both tables share. Importing both
tables of one tenant, or the same file again, does not import a request twice. Whichever table is
imported first is the one kept: the Log Analytics table has the sign-in id, the Defender table does
not.

Not read yet: requests from an app the case has not seen before are not graded on that basis, and
a Graph request is not yet joined to its Entra sign-in event automatically.

### CloudTrail grading: attack steps above the AWS-service noise

Measured on the public SANS 504 S3 ransomware lab, where the noise used to bury the attack:

- **A full-admin inline policy is Critical.** A `PutUserPolicy`, `PutRolePolicy` or `PutGroupPolicy`
  whose document allows every action on every resource with no condition is Critical (it was High).
  When the policy names the caller's own user (or the role of the caller's session), the row says
  `granted to the caller itself`. A conditional grant, a `NotAction` / `NotResource` grant, an
  escalation permission such as `iam:PassRole`, and a policy version stay High.
- **AWS services acting on their own stay at Info.** A call by an `AWSService` caller (log delivery
  writing into a bucket, CloudTrail writing its own files) is no longer Low for an unknown write or
  Medium for a failed call. The importer's own table, its decoders and the bundled rules still grade
  such a call.
- **A read-only "not found" answer is not a probe.** A failed read whose error says the thing does
  not exist or is not enabled (`NoSuchBucketPolicy`, `ObjectLockConfigurationNotFoundError`,
  `NoSuchWebsiteConfiguration`, `DashboardNotFoundError`, `InsightNotEnabledException`, also
  `NoSuchEntity` / `NoSuchBucket`) is no longer raised to Medium. A denied read (`AccessDenied`) and
  any failed write still are.
- **Bucket recovery checks after a privileged change are High.** `GetBucketVersioning`,
  `GetBucketObjectLockConfiguration` and `PutBucketVersioning` set to `Suspended` are raised to High
  when the same access key granted itself a policy or created an access key earlier. The row says
  which change and when. On their own, these calls keep their grade: every S3 console page makes
  them.
- **Per-file imports join in any order.** A trail delivered as one file per region and five-minute
  slice puts the change and the check in different files. You can import those files one by one
  (whole-file or gzip, from the drop folder or the Import button), in any order:
  - **The change first:** the check is raised when its file arrives. The row says `earlier in this
    case`.
  - **The check first:** the check is Info in its own file, so it goes to the super-timeline. When
    the change arrives, the import finds that check by its access key and promotes it to the
    forensic timeline at High. The row says `promoted from the super-timeline when the change
    arrived`.
  - The import's timeline note gives the number of checks promoted. One import promotes at most
    50 (the earliest first), and the note tells you how many it did not promote. The note also
    tells you when a limit stopped the search: at most 20 access keys per import, and at most 5,000
    super-timeline rows per key.
  - This is the one place where an import reads the super-timeline by itself. It promotes only these
    checks. The AI never reads the super-timeline: it sees a promoted check only after the check is
    in the forensic timeline.
  - Files imported with release 0.45.0 or earlier do not have the data that this join reads, so
    they are not joined. Import them again to join them.
  - If you set a minimum severity on the import, Info checks are not kept anywhere, so they cannot
    be joined later. Import CloudTrail without a minimum severity to keep this join.
- **A console sign-in without MFA is Medium** (#2604). A successful `ConsoleLogin` by an IAM user
  whose `additionalEventData.MFAUsed` is `No` reads `console sign-in without MFA (by IAMUser)` and is
  Medium (T1078.004). A root sign-in stays High. An assumed-role or federated (SSO) session is not
  graded: it signs in through its identity provider.
- **SSM parameters read with decryption are Medium** (#2604). A successful `GetParameter`,
  `GetParameters` or `GetParametersByPath` with `withDecryption` true, by an IAM user or an
  assumed-role session, reads `reads parameters with decryption (by IAMUser)` with the parameter
  names, and is Medium (T1552). It is not graded when an AWS service made the call (`invokedBy`, an
  AWS service caller, a service-linked role) or for workload credentials (an EC2 instance role, a
  Lambda or ECS task, a delegate provider). A read without decryption keeps its grade.
- **A key made by `CreateAccessKey` gets a credential-lineage row**, even with one use: issued when
  and by whom, its first use and source, and the key that created it. The creation and the use must
  be in the same upload (or the same streamed window).
- **The lineage row states the enumeration burst**: how many read calls, across how many services,
  over what span, and which were denied.
- **A bucket policy is graded by who it lets in.** A `PutBucketPolicy` whose every Allow statement
  names only AWS services (for example `cloudtrail.amazonaws.com`) or the bucket's own account is
  Medium, and the row says `policy grants only …`. An outside account, `*` (even with a condition),
  or a policy the importer cannot read in full stays High.
- **ATT&CK techniques that CloudTrail proves wrong are withheld.** A generic bundled rule can tag a
  row on the event name alone. CloudTrail removes the technique, but keeps the rule's match line and
  adds an `ATT&CK … withheld` note, in four cases: T1565 on an object write by an AWS service; T1486
  on the `AWS_KMS` key whose policy grants only CloudTrail and this account; T1048 on a bucket policy
  for AWS services or this account only; and T1110 on one failed console sign-in that a success by the
  same principal from the same source follows within 10 minutes. Several failures keep T1110. The
  grade never changes, and no other log source does this.
- **Rows say when the user agent claims Terraform.** A CloudTrail row shows the caller's user agent
  in a shortened `[ua: …]` (30 characters on IAM and logging rows, 40 on Systems Manager rows, 80 on
  the others), which often cuts off the word `Terraform`. When the full user agent contains
  `Terraform/` or `terraform-provider-`, the row ends with `[user agent claims Terraform]`. The note
  is always last, so the AI sees it on long rows too, and it is never shortened. A bulk-read summary
  says when every call, or some calls, in its window made the claim. The user agent is set by the
  caller, so the note is not proof: an attacker can set it or run real Terraform. Severity, ATT&CK
  techniques and row grouping never change because of it. Brackets in the shown user agent are
  turned into parentheses, so a user agent cannot fake the note. The tag-only rule
  `cloud_aws_client_terraform` (tags `iac`, `iac_terraform`) finds these rows in the super-timeline.
  Cases imported before this change keep their old rows until the file is imported again.

**EC2 instance-role credentials used away from the instance.** The importer recognises an instance
credential from two facts CloudTrail records itself: the credential was handed out by the instance
metadata service (IMDSv1 or IMDSv2), and the session is named after the instance id. A session
name alone does not count, because whoever calls `AssumeRole` chooses it. One call from a public
address gets a Medium note, not a finding: an instance behind a NAT gateway, or an instance with its
own public IP address, calls from that address every time. The same instance credential used from
**two or more different public addresses** raises its credential-lineage row to High (T1552.005,
T1078.004), because one instance has only one egress address. Private addresses, calls with no
address, and other sessions add nothing new. The check covers one upload: two addresses in separate
uploads are not joined.

### CloudTrail identities as IOCs

Besides the caller's IP address, a CloudTrail import adds the identities behind the attack to the
IOC list, each with a short context note (for example `AWS access key — issued by CreateAccessKey
for dev-user at 2021-07-29T13:10:42Z`):

- **The IAM user or role** that made a call graded High or Critical, as its full ARN. For an assumed
  role this is the role's ARN, not the per-session ARN.
- **Its long-term access key** (`AKIA…`). Session keys (`ASIA…`) change every console session and
  are not added.
- **The key a successful `CreateAccessKey` issued**, at any grade.
- **The policy, user or role a successful call created** — the policy name from `PutUserPolicy`,
  `PutRolePolicy`, `PutGroupPolicy` or `CreatePolicy`, the user from `CreateUser` or
  `CreateLoginProfile`, the role from `CreateRole`.

Nothing is added for a call by the account root or by an AWS service. These IOCs have the type
`other`: they are never sent to a threat-intel provider and never go into the IOC block list. Label
them in the IOC panel (attacker / ours / responder / unknown) — see the IOC panel in the dashboard
reference.

These IOCs never get a threat-intel verdict. One that was extracted from an event graded High or
Critical, or one you labelled, still counts as signal: the IOC panel's **Signal only** lens (on by
default) keeps it, and the report's IOC table lists it. One extracted only from a lower-graded event,
with no label, is hidden by **Signal only** once other IOCs in the case have been enriched, and the
report counts it as an observation. Turn the lens off, or label the IOC, to see it. The streamed
CloudTrail importer (every `.json.gz` upload and every large file) records the same link. It counts
only an event that reached the forensic timeline as its own row. An event that went to the
super-timeline or into a budget aggregate gives no link.

Records already in the case are not read again, so importing the same files into an existing case
adds none of these IOCs. Import into a new case to get them for evidence imported before this
change.

### Coverage rows on the timeline

Some timeline rows are notes about the evidence, not events: **Cloud coverage gap** (the case has
cloud audit logs but no host telemetry, so the instance metadata service cannot be checked), **Cloud
object logging is off**, **Cloud object reads were not all examined** and **Browsing evidence without
an account**. Their source is `Coverage`, and a re-merge replaces them instead of adding another.

- **Object logging that began part-way.** When a CloudTrail selector change turns on S3 object
  logging and the case has no object-level record before it, the object-logging note reads **Cloud
  object logging begins at &lt;time&gt;**. It says that object reads, overwrites and deletes before
  that time cannot be seen, and that other trails' selectors are not in the evidence. It is the same
  note, so the forensic gate keeps it too.

- **Where they sit.** Each one sits at the time of the **earliest** event it describes: the earliest
  cloud audit record, the earliest cloud object record, or the earliest browsing record. It no longer
  depends on the order in which the files were imported.
- **All four are Medium, and the forensic gate never removes them.** They stay on the forensic
  timeline whatever gate the case uses, even High or Critical, the same as a row you promoted or
  typed in. So AI synthesis can still learn that "nothing found" here does not mean "nothing
  happened". A case that lost a note to a High gate before this change gets it back on the next
  import that holds the evidence the note describes.

### Sigma rules grade CloudTrail, Microsoft 365, Entra, Azure Activity, GCP and Google Workspace imports

AWS CloudTrail records, Entra ID **user sign-ins** and **directory-audit** records (Graph and Log
Analytics exports), **Azure Activity Log** records (REST, diagnostic-settings and Log Analytics
exports), **GCP Cloud Audit Log** records and **Google Workspace** audit activity (admin, login and Drive
events from a Reports API export) are checked against bundled [SigmaHQ](https://github.com/SigmaHQ/sigma) rules as
they are imported. No AI is involved, and the same file always gets the same result. CloudTrail,
**Microsoft 365 unified audit log**, Azure Activity and Google Workspace records are also checked against the bundled
[Suzaku](https://github.com/Yamato-Security/suzaku-rules) rules for them, which by default only label
events unless the rule is critical (see
[Settings → Sigma rules](settings.md#sigma-rules)).

- **A high or critical rule raises the event** to the rule's level. The description starts with
  `Sigma: <rule title>`. A severity the importer already gave is never lowered.
- **A rule below the minimum level (default: medium, low or informational), or any rule from SigmaHQ's
  threat-hunting set, labels the event but does not grade it.** The description does not change:
  only a rule that set the severity names itself at the start of the row, so a row another rule
  graded High never seems to say "not graded". The severity does not change. Any severity the row shows comes from the companion's other rules,
  and an Info row stays Info, goes to the super-timeline, and is never read by the AI. The details
  carry a `Sigma note: not graded — …` line that says why: the rule is below the minimum level, it is
  a threat-hunting rule, or the log source does not let Sigma raise that record. Hover over the row
  title to see the same reason. Rows imported before this change still start with
  `Sigma (medium, not graded): <title>` (or the older `tag only`) until you run a Sigma re-grade or
  import the file again.
- **Every match is recorded on the event**: the rule id, level, status, author, the SigmaHQ release
  and a link to the rule. The rule's ATT&CK techniques are added to the event.
- **One event, not two.** When the importer's own tables and a Sigma rule flag the same record, it
  stays one event with both verdicts.
- **Tagger rules still match a Sigma-matched event.** The content tagger reads the description both
  with and without the Sigma lead, so the cloud tags, ATT&CK techniques and grades still apply.
- **A CloudTrail logging or AWS Config call that failed because its target was not found is only
  tagged.** It changed nothing, so it keeps the importer's grade (Low) and carries a `Sigma note:`
  saying why. A denied or otherwise failed attempt can still be raised. A rule that checks the error
  code itself still grades.
- **A cross-account CloudTrail action** (two records, one row) keeps the matches of both records.
- **A Google Workspace record with several events** is checked one event at a time: each event's row
  carries only the rules that event matched. A rule for one Workspace application (login, admin, Drive)
  runs only on that application's events. Workspace rows imported before this change cannot be re-graded;
  to grade them, undo that import and import the file again, or use a new case.
- **An Entra audit record or a GCP record that becomes several rows** (a GCP IAM policy change with
  several binding changes) carries its match on the first row, with a note that the rule matched the
  whole record.
- **GCP records only.** A GCP Cloud Audit Log file can hold Azure Activity Log records too; those are
  never graded by Sigma, and the import note names the Sigma release only when the file held GCP records.
  This applies to file imports and to live GCP collection alike.

Which rules run (by default): SigmaHQ `stable` and `test` rules for `aws/cloudtrail`, `azure/signinlogs`,
`azure/auditlogs` and `gcp/audit`. The 15 bundled GCP audit rules are all `medium`, so at the default
minimum level (high) they **only label** GCP events — the details then list, for example, `Sigma rule:
Google Cloud Firewall Modified or Deleted` with a `Sigma note: not graded` line. Set the minimum level to medium to let them raise events. Some of them
name GCP methods the way another log pipeline spells them (`.serviceAccounts.disable` for what a real
audit log calls `DisableServiceAccount`). The Companion runs the rules as SigmaHQ wrote them and also
matches the real name for those exact calls, so every one of the 15 fires on real Cloud Audit Log
records; the event still shows the method name as logged. A rule is not run when it uses a field the Companion cannot read in these exports
(for example `properties.message`), and six rules that need tenant-specific values (an application id,
a country list, an approved-inviter list) or that match routine sign-ins are shipped switched off.
The server log lists, per source, how many rules loaded, were disabled, or were refused.

Entra records exported through the Microsoft 365 Unified Audit Log, and service-principal sign-ins, are
not graded by Sigma yet. Newer SigmaHQ releases, the statuses used, the minimum level that raises severity
and the disabled rules are all managed in [Settings → Sigma rules](settings.md#sigma-rules). Each import's
note in the capture timeline records the release, content and settings it was graded with, and so does the
report's chain-of-custody appendix.

An import keeps the grading it got. To apply a newer release, a disabled rule or a new exclusion to a
case you already imported, use **Re-grade this case** in [Settings → Sigma rules](settings.md#sigma-rules).
It parses the stored import files again (CloudTrail, Entra, GCP audit and web access logs), shows a preview of
what would change, and changes only the Sigma part of the rows the import kept. It never adds rows;
re-import the file for records the import did not keep.

### Entra applications: credentials, grants, roles, sign-ins

An application that gains a credential, then a powerful permission, then acts, is the classic
tenant takeover. Each of those is an Entra directory-audit record, and each used to import as
`Entra audit: Consent to application by admin@…` — High whatever the consent said, and the
permission itself never shown. Both export shapes (the Graph `directoryAudits` object and the
Unified Audit Log's AzureActiveDirectory record) now read the same way, one row per change:

- **One change in both logs is one row** (#4166). When a case holds the Entra audit log and the
  Microsoft 365 unified audit log, a change that both logs recorded is one row with two sources,
  `Entra ID` and `Microsoft 365`, and it is not counted as seen by two independent tools. The two
  records must name the same request, operation, target and result, at most 2 seconds apart. If one
  of these is missing or different, or if one log uses the same request for two different changes to
  the target, the rows stay separate. A counted row (`×3`) merges only with a counted row for exactly
  the same changes, also when a file was read in batches (32 MB or more, gzip, or a live collection;
  #4180). In a live collection, a page of each log must then hold the same repeats. A directory change
  from the unified audit log always has the source `Microsoft 365`, also when that log is the only
  one; it no longer counts as an identity sign-in log in the collection plan. Cases imported before
  this change keep their old rows; use a new case, or undo the imports and import the files again.
- **Credentials** — `adds Password credential (2 now) 9c1d2e3f-… "deploy" for Sync`: the
  credential ADDED is the record's new list minus its old list, by key id. Two credentials in one
  record are two rows. No secret value exists in the record and none is stored; a removal reads
  `removes …` and is Low. The key id, the key name (up to 40 characters) and the application are
  always whole, on failed, timed-out and result-unknown rows too: `attempted to add
  AsymmetricX509Cert credential (2 now) — failed <key id> "<key name>" for <app>`.
- **Application permissions** — `grants application permission RoleManagement.ReadWrite.Directory
  on Microsoft Graph for Sync — read and write all directory RBAC settings (any directory role,
  Global Administrator included, to any principal)`. The words are Microsoft's own description of
  the permission — the nominal grant; a data permission also says `nominal reach — application
  access policies are not in this record`, because an Exchange access policy can narrow it and the
  record does not say. The class (grant management, credential management, directory RBAC,
  identity takeover, data read, data write/send) sets the grade — High for every named class,
  Medium for anything else on Graph.
- **The API is identified only by its immutable application id.** A display name can be set to
  "Microsoft Graph" by anyone who owns a custom API, and a custom API can expose a scope spelled
  `Mail.ReadWrite` that reads no mailbox. When a record names its API only by a tenant-specific
  object id (every consent record does), the row says `API not identified in this record` and
  stays Medium whatever the spelling — unless another record of the same export states that
  object id's application id (an app-role assignment does, a service-principal sign-in does), in
  which case the class applies.
- **Consent** — `grants delegated permission Mail.Read on Microsoft Graph for Sync (admin consent,
  for all users) — read the signed-in user's mail`, one row per scope. A delegated scope is
  described as what the app can do AS THE SIGNED-IN USER, and the row says `delegated — as the
  signed-in user, within that user's access`: a delegated `Mail.Read` reads the mail of whoever is
  signed in, never every mailbox. A one-user consent to `openid profile User.Read` is Low; other
  scopes Medium; a data-write or identity scope High; admin consent for all users of a data or
  identity scope High. `IsAppOnly` consent grants application permissions and reads as such. A
  consent listing more than 32 scopes shows 32 and one more row saying how many were cut.
- **Permission names stay whole** — on failed, timed-out, result-unknown, revoke and self-grant
  rows too: `attempted to grant application permission — failed
  DeviceManagementServiceConfig.ReadWrite.All on Microsoft Graph for Sync`. The grantee and the
  consent reach (`for all users` / `for one user`) are never cut either. When a long permission, a
  long app name and the consent words do not all fit, the row shortens the rest first, in this
  order: the one-user id, the name of an API that is not identified, the API's short name
  (`on Graph`), then `admin consent` to `admin`, then the consent kind. The full values stay in the
  stored event.
- **Directory roles** — `assigns directory role Global Administrator to service principal Sync —
  can manage everything in the tenant`: each built-in role carries its documented capability
  (`Application Administrator — can add credentials to any application and consent on its behalf —
  then sign in as it`); High for a tier-0 role (Global Administrator, Privileged Role
  Administrator, Privileged Authentication Administrator, Application Administrator, Cloud
  Application Administrator, Partner Tier2 Support, Hybrid Identity Administrator), Medium for the
  other built-in administrator roles, and only the name for a custom role — nothing is claimed
  about a role the table does not know. `eligible` and `activates` (a PIM activation) are kept in
  the words — an eligible assignment is not an active one. The role name (up to 60 characters) and
  the member are both always whole, on eligible, self-grant and failed rows too:
  `attempted to assign eligible directory role — failed <role> to user <member>`. An owner row
  works the same way: `attempted to add owner — failed <owner> to service principal <app>`.
- **Self-grant** — when the initiating application IS the subject (by id, never by name), the row
  starts `self-grant:` and is High.
- **Attempts** — `attempted to grant application permission … — failed … [requested, not granted]`,
  Medium, no High: the change did not happen.
- **Risk the tenant cannot see.** A sign-in whose risk level is `hidden` (the tenant has no Entra
  ID P2 licence, so no risk check was possible) reads `[risk level not visible (no Entra ID P2)]`,
  never `[risk: hidden]`, and is not tagged `risk`. A mailbox chain says `level not visible (no Entra
  ID P2)` the same way. A real level (`[risk: low]`, `[risk: high]`) is shown as before.
- **Application sign-ins** are rows now (they used to be dropped): `Entra sign-in: application
  Sync (app-id) token issued → Microsoft Graph from 198.51.100.7 credential: clientSecret k-1`.
  The credential type comes from `clientCredentialType`, never from a key id; a secret is Low, a
  certificate Info. `credential rejected (invalid client secret, AADSTS7000215)` is Medium; any
  other failure is Low with its code. Two sign-ins from two addresses, or with two credentials,
  are two rows. A Unified Audit Log sign-in record (`UserLoggedIn`, `UserLoginFailed`) is never
  read as a directory change — its `ResultStatus` says the request completed, not that the login
  succeeded.
- **Setting changes graded by what changed** (#2604). `Update user` is the most common change in
  any tenant, so the operation name grades nothing. The row is graded only when the record holds a
  readable old value AND a readable new value, compared as lists, never as text:
  - `clears the per-user MFA requirement (StrongAuthenticationRequirement → [])` — a non-empty
    requirement emptied — **High** (T1556.006), the same grade as `Disable Strong Authentication`.
  - `disables the advanced auditing plan in a licence` — a licence's `DisabledPlans` gains a plan
    named `…ADVANCED_AUDITING` for a licence the old value also lists — **Medium** (T1562.008). The
    Graph export holds this in the `AssignedLicense` property. The Unified Audit Log puts it in
    `additionalDetails`, often split over several records; the first record holds the licence
    change and is read. A licence with no old value proves no change and is not graded.
  - `lets every user consent to apps for themselves` — `Update authorization policy` adds a
    `ManagePermissionGrantsForSelf.*` policy to the default user role — **Medium** (T1528).
    Removing that policy is not graded.

  Each user in a record is read against its own properties, and each graded change is its own row,
  so it never merges with a routine `Update user`. A failed or unknown result reads `attempted to …`
  and is Medium with no technique. Other `Update user` records keep their plain Info row.
- **Changes to who the tenant trusts.** These are rare, and all can be ordinary administration, so
  they are **Medium** leads:
  - `changes how a domain signs in` — `Set domain authentication` or `Set federation settings on
    domain` (T1484.002). The new issuer is shown when the record holds it. An issuer on the host
    `any.sts`, the value a known federation backdoor tool writes, is **High**.
  - `sets the sync identity a federated sign-in is matched to` — `Update user` gives a user a new
    `SourceAnchor` / `ImmutableId` (T1098). Directory sync does this for every user, so the accounts
    and the application that Microsoft's sync tools create are left out. They are known by name only,
    so check for a newly created account or application with such a name.
  - `changes security defaults` — `turns security defaults off` when the record says so (T1556.006).
    Turning them on is not graded.
  - `changes which outside tenants are trusted` — cross-tenant access or identity sync settings added
    or changed (T1484.002). Removing one is not graded.
- **Device code sign-ins.** A successful sign-in with a device code is **Medium** and shows `[device
  code sign-in]`: a phished code gives the attacker a session that passed MFA. Azure CLI and
  PowerShell use the same flow, so check who signed in and from where. Later sign-ins of that session
  show `[session started by device code]` and keep their grade. Only exports that hold
  `authenticationProtocol` / `originalTransferMethod` can show this: Microsoft Graph **beta** does,
  Graph v1.0 and the Unified Audit Log do not. A row without the label does not prove that no device
  code was used.
- **SharePoint site administrator added** (`SiteCollectionAdminAdded`) is **Medium** (T1098) and names
  the site and the new administrator.

Every grant and role row ends `assigned, not yet observed in use`: the row says what was given,
never that it was used. A sign-in after a credential was added is a separate row, not a link — the
chain is the finding below. A familiar application name or a verified publisher is neither proof
of safety nor of compromise; read the initiator, the capability and the consent reach.

**What one export joins: the privilege path per application.** Beside the rows, the importer
emits one summary row per application whose records form a path — `Entra privilege path: Sync
(app id …) [2024-05-01T10:00:00Z credential added by admin@…: Password k-new "deploy";
2024-05-01T10:02:00Z privileged capability granted by admin@…: application permission
RoleManagement.ReadWrite.Directory on Microsoft Graph (directory RBAC); 2024-05-01T10:05:00Z
signed in → Microsoft Graph (clientSecret k-new) — with the new credential; 2024-05-01T10:06:00Z
acted: Add member to role — consistent with the granted RoleManagement.ReadWrite.Directory; the
authorization the token carried is not in the record; all four stages in order]`. It is built
over every record of ONE export, before aggregation and the event cap, because sign-in rows are
Info or Low and leave the forensic timeline at import; a chain across exports is not built.

- **Joined through the application's app id only.** A change names its subject by an object id;
  that id links to an app id only through a record of the same export that states both (a sign-in
  carries `servicePrincipalId` and `appId`; a consent record carries `ServicePrincipal.ObjectID`
  and `ServicePrincipal.AppId`). A display name is never a join — two applications named `Sync`
  are two findings. A change made by an application is joined from either Microsoft log: the unified audit log
  lists the application's name, app id and object id together, and each is read as what it is (#4225). A case
  that already holds such rows keeps them: use a new case. A change whose id no record links is counted (`N changes named an
  application by an id no record of this export links to an app id — not joined`).
- **Both Microsoft logs, one row** (#4180). When one file or one live collection holds the Entra audit
  log and the unified audit log, each change is one step, not two. When the two logs are two imports,
  the two summary rows become one row with two sources if both logs hold the same changes to the
  application (credentials, grants, roles, and their removals and failed attempts). The row shows the
  reading with the higher grade, else the longer text. The rows stay separate when one log holds a
  change that the other lacks (for example a different date range), when a change names no request,
  when the application has more than 1,024 steps, or when the credentials shown are more than 2
  seconds apart. Steps of two imports are never added together.
- **Four stages, in order, inside a 30-day window opened by the credential.** A credential added;
  a capability granted (an application permission or a directory role — a delegated scope needs a
  signed-in user and is not a step; an eligible role is not an activated one; a failed attempt is
  not a step); a *successful* sign-in whose credential key id matches the key this episode added
  (`signed in … — with the new credential` only on the exact key-id match — otherwise `with an
  unmatched credential`; a certificate thumbprint is never a key id; a rejected attempt with the
  matched key is listed and never counted; a matched sign-in before the grant says so); an
  action by the application whose operation is *consistent* with a granted permission by the
  literal table (`Add member to role` ↔ `RoleManagement.ReadWrite.Directory`, `Add app role
  assignment to service principal` ↔ `AppRoleAssignment.ReadWrite.All`, application writes ↔
  `Application.ReadWrite.All` or `.OwnedBy`, owner writes need `Directory.Read.All` as well, user
  writes ↔ `User.ReadWrite.All`, …; a tier-0 directory role covers any) — worded `consistent with
  …; the authorization the token carried is not in the record`, never "exercised". An operation the
  table does not name says `the action's required permission was not mapped`; one mapped but not
  granted says `needs …, not among the permissions live at that time`. A credential removed, or a
  grant or role revoked, ends its interval: a later step is judged against what was live at its
  time; a re-grant after a revocation is its own interval. The order is a real one — each stage
  strictly after the one before; equal timestamps establish none.
- **Grade by stages.** All four with a tenant-control grant (app-role grant management,
  delegated-grant management, credential management, directory RBAC, identity takeover, or a
  tier-0 / admin directory role) → High; three → Medium; two → Low; a lone step is no row. A
  data-class grant (`Mail.Read`) is a stage but never carries the path to High. Techniques are
  the steps' own: T1098.001 for the credential, T1098.003 for a directory role.
- **Absence rests on the export and is scoped to the window.** `no successful sign-in with the
  new credential inside the window among the 88 sign-in records of this export (2024-05-01 →
  2024-05-31)`, or `sign-in log not in this export`; the same for directory changes; a match
  outside the window is listed under `outside the 30-day window`, never contradicted. Graph
  directory audits name no tenant: they join the export's sign-ins only when those name one
  tenant, else the row says so. Every credential opens an episode; the finding is the episode of
  the highest grade, then the most recent, and names the others. 1,024 steps per application are
  read; the rest are counted.
- **Never said:** "enabled", "exercised", "automation" or "rotation" (the initiator is named on
  every step — `by Deployer (an application, not a user)` when it is one), that a failed sign-in
  was a use, that a name links records. 256 findings per import, by grade, then completeness,
  then recency; one row counts the rest. The row's identity is a digest of (tenant, app id), so a
  re-import folds.

### A sign-in right after a new application credential

A successful service principal sign-in with a client secret or certificate is **Medium** when:

- the address is new for that application **in this sign-in upload** (compared by network; the
  upload's earlier successful sign-ins are the history, never the whole case), and
- a credential was added to the application within the 24 hours before. The key id the sign-in
  names must be the added one; a sign-in that names no key id is matched on the application, and the
  row says so.

It is **High** when threat intel calls the address malicious. An address labelled *attacker* raises it to
High too, like every other event of that address, before or after the import (see **Attacker addresses
raise their events** in the dashboard reference). The row says which credential add it follows: the time, the
key and who added it. The audit log and the sign-in log can be separate imports, in either order.
While it waits for the audit log, a new-address secret sign-in stays Low, and so does a certificate
one that leaves an address the upload already showed for the application. If the case's forensic cut
is above Low, a sign-in imported before the audit log is not in the forensic timeline and is not
raised. Audit and sign-in rows imported by an older version are not joined; import the files into a
new case to get the grade.

### Conditional Access named locations

A named location with "trusted" set usually exempts its addresses from MFA. The Entra audit log
records each change to one, with its IP ranges, in both export shapes (#4011).

- **The change is graded.** Adding a trusted location, making one trusted or widening one is
  **Medium** (T1556.009). Any other add, update or delete is Low. Country locations hold no address
  and are not read.
- **Addresses are labelled.** A forensic row whose source or destination address is inside a range
  ends with `[named location: 203.0.113.20 (trusted named location "branch egress")]`, and the AI
  reads the same text. The label follows the definition in force at the row's time. Upload order
  does not matter for the forensic timeline; a super-timeline row imported before the audit log
  keeps its old text.
- **MFA skipped through a trusted location** — **High**. An account is stopped at MFA from an address
  outside a trusted location and, within 4 hours, signs in from inside it with no MFA step. It is
  one extra row that names both sign-ins. It stays quiet when the sign-in records a completed MFA
  step, or when the blocked address completed MFA afterwards.

Only changes present in the audit export are known. A location defined before the export's window,
and never changed inside it, gets no label.

**A long-unused account registers MFA.** An attacker who has the password of an account that nobody uses
can register their own phone. One **Medium** row (T1098.005) is added when an MFA method is registered on
an account after 30 days or more without a successful sign-in, by the person or by an administrator. An
ordinary registration stays Info.

- The silence may end up to 7 days before the registration, because whoever registers has just signed in.
  The row shows the last sign-in, the return and who registered the method.
- An account with no earlier sign-in at all is reported as weaker evidence. It gives no row when the audit
  log shows that it was created in the 30 days before.
- The sign-in logs must cover those 30 days: at least two other people of the same domain must sign in
  during every 6 days of them. If not, there is no row, and the import note says how many registrations
  were not checked (counted once for each account and day). Entra keeps sign-in logs for 30 days or less,
  so one portal export is often too short. A Unified Audit Log export or logs from a SIEM reach back further.
- The sign-in log and the audit log can be imported in any order. If a later upload shows that the account
  was in use, the row stays and says that it is no longer supported.
- A person who returns from long leave gives the same row. Check with them.
- An export that holds only interactive sign-ins can make an account look unused when only a mail program
  or another background application uses it.
- A guest account is checked only when enough other people from the guest's own domain are in the logs.
- Read from Entra audit logs and the Unified Audit Log. Okta and Google Workspace registrations are not
  read here.

**When the sign-in history is too large to read whole.** MFA fatigue, MFA skipped through a
trusted location and sign-in after failures read the case's stored sign-ins oldest first, up to
100,000. Past that, the newest sign-ins are not checked. Password spray reads the newest first,
so past its limit the oldest stored sign-ins are not matched against the upload. The import note
says so whether or not a finding row was made.

### Mailbox access and forwarding: what one record says

A mailbox compromise leaves Unified Audit Log records of the Exchange workload: an inbox rule
created, a mailbox forwarding address set, a permission granted, a delegate binding to messages,
mail sent as the owner, items deleted. Each used to import as `M365 Exchange: New-InboxRule by
bob@… → bob@…` — High for every rule whatever it did, the rule's actions never read, and a
delegate binding to ten mailboxes folded into one row. Each record now reads for what it holds:

- **Inbox rules** — `creates inbox rule ".." forwards to drop@… (outside the mailbox's domain),
  deletes the message on every message`. The actions and conditions are the cmdlet's own
  parameters. A rule that forwards or redirects outside the mailbox's domain is High, and so is a
  rule that deletes mail or moves it to a hiding folder (RSS Feeds, RSS Subscriptions,
  Conversation History, Archive, Deleted Items, Junk, Notes). A rule that forwards inside, marks
  read, or moves to an ordinary folder is Medium; other actions Low.
  `Set-InboxRule` carries only what changed: the row reports those deltas (`now forwards to …`,
  `renamed to …`, `now enabled`) and says `effective conditions and actions not in this record` —
  an absent parameter is unchanged, never absent, so a rename never reads as a harmless rule.
  `Disable-` and `Remove-InboxRule` are posture only and Low: removing a rule is not creating
  persistence. Outlook-created rules (`UpdateInboxRules`) read the same way from the rule's JSON
  actions.
- **"Outside the mailbox's domain"** compares the address with the domain of the mailbox owner —
  the only tenant fact the record holds. The row never says "external to the tenant": the
  tenant's verified domains are not in the record. A recipient that is not an SMTP address gets
  no class. When the record names the mailbox by alias (`alice\Rule`), the row compares against
  the tenant domains the record itself proves instead: the organisation part of an Exchange path
  (`…/Microsoft Exchange Hosted Organizations/<domain>/…`) and the domain of the acting user's UPN.
  It then says `outside the tenant domains this record names`. With no such proof (an application
  or the system acting on an alias) the address stays unclassed.
- **BEC pairings** — a hiding rule (delete, or move to a hiding folder) created by the same actor
  on the same mailbox within 10 minutes of a rule that forwards outside is **Critical**, in either
  order. The row adds `[BEC pairing: hides mail; a forward-out rule by the same actor on this mailbox
  is within 10 minutes in this export]`. A privileged directory role granted at most 24 hours after
  an `Add user` record for that user is **High** and says so; the `Add user` row stays Medium. The
  pairs join across streamed batches and across separate uploads too: when the second half of a
  pair arrives, the stored half is raised and the note says `in this case` instead of `in this
  export`. Both halves are forensic-timeline rows (each is graded Medium or above), so nothing is
  read from the super-timeline. One mailbox written as an alias, an Exchange path or a UPN still
  joins; two UPN mailboxes with different domains (`finance@a…` and `finance@b…`) or two different
  tenants never do. A counted (aggregated) row joins only on the time of the record it shows, never
  on its span, so a repeated rule stored as one counted row can miss a pair. A pair cannot
  join when one half is not kept as its own forensic row: a whole-file import over the event cap
  (`DFIR_MAX_EVENTS`), Medium rows a streamed import folded past its budget, a severity floor above
  Medium, or rows imported before this version.
- **Mailbox forwarding** (`Set-Mailbox`) — `sets SMTP forwarding to x@… (outside the mailbox's
  domain)` (High); `sets forwarding to in-organization recipient …` (`ForwardingAddress` — an
  alias, name or DN, no domain class; Medium); `a copy stays` / `no copy stays` only when
  `DeliverToMailboxAndForward` is in the same record; `clears SMTP forwarding` (Low). When both
  addresses are set the row says `ForwardingAddress takes precedence`. Every partial change says
  `effective forwarding state not in this record`.
- **Mailbox audit settings** (`Set-Mailbox`) — `sets AuditLogAgeLimit to 00:00:00 (zero: the mailbox
  keeps no audit records)` and `turns mailbox auditing off (AuditEnabled False)` grade **High**
  (T1562.008), whoever runs them. Any other age limit, or a change of the audited actions
  (`AuditOwner`, `AuditDelegate`, `AuditAdmin`, `DefaultAuditSet`), is **Medium** for a person (Low
  for Exchange's own service host) and says `the prior value is not in this record`.
  `turns mailbox auditing on` is Low (Info for the service host). Two records with different values
  stay two rows, so "lowered to 1 day, then to zero" is visible as two steps. A record that also
  sets forwarding stays a forwarding row and carries the audit words. A mailbox audit change is never
  a persistence stage of the mailbox chain.
- **Admin cmdlets graded by the parameter that decides them** (#2604). The bundled Suzaku rules for
  these cmdlets only label them, and some match every use of the cmdlet:
  - `turns the mailbox audit bypass on (AuditBypassEnabled True)` (`Set-MailboxAuditBypassAssociation`)
    — the account's mailbox actions are no longer audited — **High** (T1562.008). `requests the
    mailbox audit bypass off` is Low.
  - `enables POP and IMAP on the mailbox` (`Set-CASMailbox` with `PopEnabled` or `ImapEnabled` True)
    — **Medium** (T1114.002). The row says the protocol was enabled, not that mail was collected.
    `OWAEnabled` alone, or a protocol turned off, keeps the plain Info row.
  - `creates role group "…" with the ApplicationImpersonation role` (`New-RoleGroup`) and `assigns
    the ApplicationImpersonation role to "…"` (`New-ManagementRoleAssignment`) — whoever holds it
    can act as any mailbox — **High** (T1098.002). Any other role keeps the plain row.
  - `Remove-DlpCompliancePolicy` (a Security & Compliance record, `[policy "…"]` on the row) —
    **Medium** (T1562.001).

  A failed or unknown result reads `attempted to …` (or `[FAILED]`) and is Medium with no technique.
  A `-WhatIf` or `-ValidateOnly` run is Low and says `dry run`. A graded record never merges with a
  routine use of the same cmdlet.
- **Permissions** — `grants FullAccess on alice@… to helper@… (outside the mailbox's domain)`.
  FullAccess or SendAs granted by a person to another account is High. The same grant by the
  service itself (`NT AUTHORITY\SYSTEM`, a system `UserType`, or an application) is Low, which
  covers Exchange provisioning its discovery mailboxes. A self-grant and every other right stay
  Medium. `Add-RecipientPermission` names its `Trustee`; removals Low. A `-Deny` entry reads in its
  own direction: `adds a Deny entry …` restricts (Low), `removes a Deny entry … (effective access
  may widen)` is Medium. A `-WhatIf` or `-ValidateOnly` cmdlet reads `simulates …` — no change
  was made.
- **Access** (`MailItemsAccessed`) — `binds 5 items in 2 folders (7 operations) on alice@… as
  delegate via REST session sess-…`. The item count is the items the record LISTS;
  `OperationCount` counts operations and is shown separately, never as messages. `Sync` is folder
  scope (`syncs folder "\Inbox"`, with `possible offline copy after sync`). Every access row says
  `item access; whether a person read the content is not established`. Grade is
  privilege-based priority, not suspicion: Admin logon (eDiscovery, MAPI Editor, impersonation —
  Microsoft records a FullAccess administrator as Delegate) Medium, Delegate Low, the owner's own
  access Info. `AppId`/`ClientAppId` is shown as `client app …` — the client, not the actor,
  unless the record's `UserType` says the actor is an application. A throttled record says the
  item list is incomplete.
- **Send, move and delete** — `sends as ceo@… to cfo@… (inside the mailbox's domain), x@…
  (outside the mailbox's domain)` (the identity the record's own `SendAsUserSmtp` names, the
  recipients it lists; a non-owner: Low, the subject bounded), `copies 2 items from "\Inbox" to
  mailbox drop@… to "\Archive"` (a cross-mailbox destination is named), `hard-deletes 3 items
  from "\Inbox"` (the items the record lists; one `Item` on a single-item record). A hard delete
  is at least Low, even by the owner. An owner's move to Deleted Items stays Info.
  `AnonymousLinkCreated` (an anyone-with-the-link share) is Low.
- **A failed or unknown result is an attempt** — `attempted to create inbox rule "r" — failed`,
  Medium, no technique. A `PartiallySucceeded` result reads `partly creates …` with `which
  actions completed is not in this record`.
- **A condition the reader does not decode is still a condition** — `conditions supplied, not
  decoded: senderdomainis, except from`; `on every message` is said only for a successful
  `New-InboxRule` that supplied no condition or exception parameter at all.

Every Exchange row keys on the tenant, record type, operation, outcome, mailbox, actor, address,
client application, client string, logon and access type, session, and a digest of the complete
scope (every folder and item id, the operation count and throttling state, the cmdlet's complete
parameter values), so ten mailboxes bound by one delegate are ten rows and two addresses are two
rows; when a record's scope identity is incomplete, the record id joins so it never folds.

**Coverage — read before treating an absent row as absence of access.** Whether a
`MailItemsAccessed` record could exist for a period depends on licence, audit configuration and
retention at the time. From Microsoft's pages: mailbox auditing has been on by default since
January 2019; `MailItemsAccessed` shipped with Advanced Audit (E5) on 20 February 2020; broader
logging was announced on 19 July 2023 with the rollout from September 2023, and `MailItemsAccessed`
for Audit Standard entered public preview on 20 May 2024 — Microsoft's current page says E3 and
E5 are enabled by default and publishes no general-availability date. Retention: Audit Standard
keeps records generated before 17 October 2023 for 90 days and records from that date for 180
days; Audit Premium keeps Exchange records for one year. The 1,000-record / 24-hour throttling
behaviour (once a mailbox exceeded 1,000 `MailItemsAccessed` records in 24 hours, further access
went unlogged for the rest of the day) has no Microsoft-published retirement date; a throttled
row therefore says the gap depends on the service behaviour at the time of the event. An absent
`MailItemsAccessed` row never proves absence of access without verified coverage for the period.

**What one export joins: the mailbox chain per mailbox and session.** Beside the rows, the
importer emits one summary row per mailbox and session whose records form a chain — `Mailbox
chain: alice@… (join: session 3f2a1b0c…) [2024-05-01T10:00:00Z signed in from 203.0.113.9
(Chrome…) OAuth2:Authorize; 2024-05-01T10:03:00Z accessed: binds 5 items in 2 folders (7
operations) as delegate via REST; 2024-05-01T10:05:00Z configured: creates inbox rule "."
forwards to drop@… (outside the mailbox's domain), deletes the message — delivery through the
forwarding is not in this evidence; 2024-05-01T10:08:00Z sends as alice@… to cfo@…; items listed:
6 across the joined records; continuous coverage of the window is not established by this
export; licence, audit configuration and retention are not in this evidence; four stages in
order]`. It is built over every record of ONE export, before aggregation and the event cap,
because the sign-in and the owner's access rows are Info and leave the forensic timeline at
import; a chain across exports is not built.

- **The join is said, never assumed.** Records that carry the same `SessionId` (mailbox-audit
  access, `UpdateInboxRules`, sends, deletes; a UAL logon whose device properties name one) join
  by session. A record with no session — an admin cmdlet such as `New-InboxRule` or `Set-Mailbox`,
  a logon without one — joins the ONE session of that mailbox sharing its actor and client address
  within 24 hours, and the step says `(joined by actor + address, not by session)`; with two or
  more matching sessions it joins none and is counted; with none, such records form an
  `actor + address, 24-hour window` chain of their own. A session is one id, one actor and one
  address inside one window — a placeholder id shared by another actor, or reused months apart,
  joins nothing. A record with no actor or address to join by joins nothing and is counted. A
  logon joins only inside its own tenant. Two sessions on one mailbox are two findings; one
  session on two mailboxes is two findings.
- **Identity.** The mailbox is its GUID; a UPN resolves to the GUID a record of the same export
  states beside it; a cmdlet naming the mailbox by an alias, a display name or a DN joins nothing
  and is counted. A name is never a join.
- **Stages count only in order and only for what landed.** sign-in < access < rule / forwarding /
  permission < send / delete (sends and deletions only; a bind is an access; a move, copy or
  update is `not a stage:`), each strictly after the previous — the subsequence with the most
  stages, then the highest-graded one; a step before the stage it would follow is listed as out
  of order. A failed or partial command, a `-WhatIf` run, a removal, a disable or a cleared
  forwarding is listed as `attempt:` / `simulation:` / `reversal:` and never counted; a rule
  record with no decoded action (an enable, a rename) is `not a stage:`. A UAL `UserLoggedIn` is a sign-in only when `ErrorNumber` is absent or 0, no
  `LogonError` is set and `ResultStatus` says success — `ResultStatus` alone reports the
  operation, not the authentication.
- **Risk.** An interactive sign-in of the export for the same user, address and tenant within
  ±10 minutes lends its verdict as `a contemporaneous sign-in in the sign-in log (1 min apart)
  carries risk: atRisk, medium — not established as the same sign-in`. Nothing says "suspicious".
- **Never said.** "forwarded" (only configured, with `delivery through the forwarding is not in
  this evidence`), "read" (accessed / bound; a folder sync adds `possible offline copy after a
  folder sync — inferred, not observed`), a count the records do not list (`items listed: N across
  the M cited records; K operations in aggregated records, items not listed` — every cited record
  is in the row's evidence), absence as proof: an
  absent stage is `no access record for this mailbox among the 1,204 supplied Exchange
  mailbox-audit records (earliest …, latest …)` or `… log not in this export`, always with the
  coverage clause above.
- **Grade only raises.** The row is never below its highest step; an owner signing in, reading
  and sending their own mail is all Info and is no row. Three or more stages with a persistence
  step → High when the destination is outside the mailbox's domain, else Medium; three stages
  without one → Medium; two → Low. Techniques are the steps' own. 256 chains per import, 1,024
  steps per mailbox and stage (the earliest kept, the rest counted — the same finding whatever the
  file order); the summaries never evict a source row; the row's identity is (tenant, mailbox,
  join), so a re-import folds.

### Process access and remote threads: what the record establishes

Sysmon writes three records when one process reaches into another: **Event 10** (ProcessAccess —
a handle was opened, with these rights), **Event 8** (CreateRemoteThread — a thread was started in
another process) and **Event 25** (ProcessTampering — the sensor saw an image replaced or locked).
Event 10 used to be graded by its id: Medium + T1003 on every handle, so `explorer.exe` opening
`chrome.exe` read as credential dumping, with one special case for `lsass.exe`. Event 8 was High +
T1055 on every row unless the source was a known benign process. The fields that say what the
record establishes were never read.

A row now says the rights, the trace and the start, and grades by the record's own evidence
first — source trust lowers only one documented routine shape:

- **Rights, decoded by bit** (`GrantedAccess`): `opens lsass.exe with VM_READ|QUERY_LIMITED_INFORMATION
  (0x1010) from mimikatz.exe — handle rights, not a read observed`. `ALL_ACCESS` is a display alias;
  every rule runs on the bits. A bit outside the table is shown as hex and never lowers a grade.
- **The call trace** (`CallTrace`): a frame no module backs (`UNKNOWN(…)`) means code outside any
  module opened the handle — High whatever the rights or the source, `call trace has 1 unbacked
  frame`. A module outside System32 is named (`via tool.dll`).
- **Grades for a handle (Event 10)**, in order: an unbacked frame → High; a write-, duplication-,
  thread-creation- or VM_OPERATION-capable handle on `lsass.exe` → High + T1003.001, no trust
  exception; a read-capable handle on `lsass.exe` → High + T1003.001, unless the source is a benign
  accessor at its own system or vendor path AND the mask is exactly the routine read shape
  (VM_READ plus query/synchronize bits, nothing else, no unknown bit) AND the trace is absent or
  fully backed → Low with no technique; rights absent from the record (a feed that drops the
  field) → the source context decides, and the row says `rights not in this record`; rights present
  but unreadable → Medium, no technique; query-only on `lsass.exe` → Low. On any other target a
  write-capable handle, a duplication right (`can yield full access`) or a thread-creation right is
  Medium with no technique and `handle rights, not a write observed` — a system-path source is said
  in the words, never used to lower; a system process name or an EDR agent's name from a non-system
  path raises to High (`a system process name from a non-system path`); a read of another process
  is Low from a non-system path and Info from a system one; query-only is Info.
- **A remote thread (Event 8)** reads where the thread starts: outside any module (`StartModule` is
  `-`, empty or `UNKNOWN`) → High + T1055, `thread start outside any module`; a `LoadLibrary*`
  start → High + T1055.001, `the DLL-injection shape`; a masqueraded system or EDR name, or a
  source at a suspicious path (Temp, AppData, Public) → High + T1055; a module-backed start from an
  untrusted source → Medium + T1055; from a benign thread source at its system path → Low, no
  technique. A start ABSENT from the record is not an unbacked claim: `start module not in this
  record`, Medium + T1055 (Low from a benign source).
- **Tampering (Event 25)** keeps the sensor's verdict (High + T1055.012) and names the `Type`.

**Identity is kept for the join.** Both process GUIDs and pids are in the row's key (two instances
of one image are two rows; PID reuse stays two rows; how a feed spelled the image path is not in
the key) and in the canonical envelope — the source as the `subject`, the target as the `object`,
each `{ process, GUID, name, pid }`, the target as the event's process with its provenance on the
Target fields. A record with no usable GUIDs (absent, all zeros, malformed) keys on its own record
id (or its position in the import) so it never folds with another, and says `process GUIDs not in
this record`. Events 8, 10 and 25 are canonical process events (`access`, `remote_thread`,
`tamper`). Trust is root-anchored: `C:\Staging\Windows\System32\svchost.exe` is not a system
path, a core Windows name (`svchost.exe`, `csrss.exe`, …) is trusted only from the Windows
directory — `C:\Program Files\Acme\svchost.exe` is not it — and a call trace is read to its
end: an unbacked frame past the thirty-second still grades. The key also carries the evidence the
record holds (rights or their absence, the unbacked count, the first module outside the system
directories), so two records with the same processes and different evidence stay two rows.

**What a handle does not prove.** A read-capable handle on `lsass.exe` is the credential-dump
shape; it is not a read. A write-capable handle is the injection precondition; it is not a write.
A remote thread is an execution transfer; whether its code was hostile is not in the record. The
sequence is the join below.

**What the case joins: sequences by process GUID.** At every merge, the Sysmon 10 / 8 / 25 / 1
rows are joined only through a matching process GUID — the record's own identity, normalised one
way for every row (braces off, the zero GUID rejected; a Sysmon 1 row now carries its GUID as
`process.id`) — never through an image name and never through closeness in time alone. The facts
the join reads are structured (`event.action`: the decoded rights, the thread start, the tamper
type, whether the source is a path-anchored system image), never the prose; a row imported before
this version says `structured rights unavailable — this row may predate the sequence mapping` and
raises nothing.

- **Injection-shaped: access, then execution transfer.** A write-capable handle (VM_WRITE with
  VM_OPERATION, or ALL_ACCESS) — or, as its own shape, a thread-capable one (CREATE_THREAD) —
  opened by source S on target T, then a remote thread from the *same* source GUID into the *same*
  target GUID at or after the handle and within 10 minutes. Both rows read `[injection sequence:
  injection-shaped: write-capable handle VM_WRITE|VM_OPERATION from evil.exe (guid 1111…) into
  notepad.exe (guid aaaa…), then remote thread 3 s later starting at 0x7ff… — outside any module —
  access, then execution transfer; no memory write was recorded]`, raised to High + T1055. The
  words say what the records establish: a shape, never a completed injection — Sysmon never
  records the write. A thread before the handle, or outside the window, is said (`not the
  sequence: the thread precedes the handle by 7 s`) and raises nothing; a handle alone or a thread
  alone gets nothing (Sysmon 10 is commonly filtered; silence is not evidence); a read-only handle
  is not the shape.
- **Hollowing: created, image replaced, reached into.** For a target whose Sysmon 25 says `Image
  is replaced`: the Sysmon 1 that created it (`created 10:00:00 by evil.exe`, or `creation not in
  the case (or imported before this version)`), the tamper (`image replaced 0.4 s after
  creation`), and any handle or thread into it afterwards (`a remote thread into it 1 s later` /
  `no handle or thread into it seen`) — on the tamper row, High + T1055.012; the creation row and
  the rows into it are noted too. `suspended / resumed not in the records`: Sysmon has neither. A
  tamper of another type is left to its own grade.
- **GUID-less feeds** (eCAR, Velociraptor remote-thread rows, `pid:N` ids) join only on one host
  with both endpoints' pids matching, inside an hour, every such note ending `by pid — PID reuse
  not excluded`; a GUID and a pid are never compared.
- **A path-anchored system source keeps its grade.** When the per-record rule applied its
  path-anchored exception to both members (a Low grade from a source with a real system path — a
  basename alone is never trusted), the sequence is noted with `source is a path-anchored system
  image — shape kept, grade not raised`; the timeline never re-decides trust. A memory observation
  for the target is not read here: a memory row has no process lifetime to attribute it by.
- **Bounds, recompute, provenance.** The join slides with the record: the 64 handles nearest before
  a thread inside its window (and the one just before the window and the one just after the
  thread, so a stale or out-of-order pair is said), the 64 rows nearest after a tamper — the rest
  counted on the row (`N rows beyond the index were not evaluated`), so old noise never hides a
  new pair; four sequences named per row, the rest counted; every name and address neutralised, every note capped; the notes are recomputed from
  the current evidence on every merge and nothing is lowered. Correlation now keeps every
  registered note from every merged member, not one note from one member.

### NTFS alternate data streams: a download mark is not a hidden payload

NTFS lets a file carry named streams beside its contents. Windows and browsers write one —
`Zone.Identifier`, the mark of the web — next to every download, and an attacker can write
another: a 1 MB executable hidden behind `notes.txt:payload.dll`. Three artifacts show streams,
and each used to read them the same way: an MFTECmd `$MFT` row (`IsAds`, the stream after the
colon in the file name, `HasAds` and the copied `ZoneIdContents` on the host file's own row), a
Velociraptor `Windows.NTFS.MFT` row (the stream in the path) and Sysmon Event 15 (the stream's
first bytes in `Contents`) — a bare path with a colon in it on the MFT surfaces, Medium +
T1564.004 for every stream on Sysmon, a browser's mark included.

A stream row now says what the record establishes, in this order — evidence before the name,
because the name is attacker-chosen:

1. **Executable content** — the record's own bytes, magic or type say code (`MZ`, `PE32`, `ELF`,
   `#!`, a code MIME type): `alternate data stream "SmartScreen" on notes.txt (40960 bytes) —
   executable content (starts with MZ)`, Medium + T1564.004, whatever the stream is called.
2. **A download mark** — `Zone.Identifier` whose contents have the mark's structure (or, with no
   contents in the record, a mark-sized stream): `downloaded from the Internet zone
   (https://…, referrer …)`; the grade is the same rule EvidenceOfDownload uses — Medium for a
   runnable or a disk image from the Internet or Restricted zone, Info for a document — with
   `download provenance, not execution`. A `Zone.Identifier` that fails the structure, or is
   larger than any mark, is a named stream wearing the name.
3. **A code-like name or a size** — a stream named like code (`payload.dll`, `run.ps1`) is
   Medium + T1564.004 with `stream content not in this record`; a stream of 64 KB or more,
   whatever it is called (a `SmartScreen` of 1 MB included), is Low (`large named stream`). A
   name never excuses the size the record carries.
4. **An application stream** — a literal list (September 2026): `SmartScreen`, `OECustomProperty`,
   `encryptable`, `favicon`, `Afp_AfpInfo`, `Afp_Resource`, `com.dropbox.attrs`,
   `com.dropbox.attributes`, `com.apple.quarantine`, `com.apple.FinderInfo`,
   `com.apple.ResourceFork`, `WofCompressedData`, `$TXF_DATA`,
   `{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}`, `Win32App_1`, `evernote.metadata`, `Evernote.Base`,
   `ms-properties`. Info by name, at an ordinary size.
5. **A named stream** with no signal — an empty one and everything else — is Info. The name is
   the lead, never the proof.

A host file's own MFT row reads its flag and its mark: `MFT: C:\…\tool.exe (40960 bytes) — has
alternate data streams; downloaded from the Internet zone (https://…) — download provenance, not
execution`. The URL and the referrer become url indicators. On Sysmon Event 15 the `Hash` field is
the hash of the file the stream was added to, never the stream's: the row's path and hash are
that host file's (not the process that wrote the stream), the hash joins the row's identity so
the same stream re-created on a replaced file is a second row, and no hash is claimed for the
stream. A stream row is its own row: `payload1.dll` and `payload2.dll` on one file are two, the
same stream on `WS-01` and `WS-02` is two (an MFT key no longer folds the digits of a host name),
and ransomware detection reads the host file's name, never a stream's (`report.docx:cache.akira`
is not an encrypted file).

**Download marks carry no technique.** The `Zone.Identifier` stream establishes where a file came
from — the zone and, when the browser wrote it, the URL. It does not establish that the file ran
(T1204.002) or that a compromised website delivered it (T1189); both used to be attached to every
runnable download from the Internet zone, on the EvidenceOfDownload rows too, and are withdrawn.
The grade stays Medium: a runnable pulled from the internet is worth an eye. What corroborates a
mark is the join across records below; no technique returns with it — an execution record says
that code ran, not that a user opened it (T1204.002) or that a website delivered it (T1189).

Reading rules the rows enforce: a normal `Zone.Identifier` stream is not a hidden payload;
download provenance is not execution, user intent or proof of a drive-by; a missing or stripped
mark is inconclusive — propagation depends on the software that wrote the file (a `.iso` mounted
strips the mark from what is inside; many tools never write one); a stream's name is not its
content.

**What the case joins: a mark and the records that say the same file ran.** At every merge, each
download-mark row is read against the execution records of the same file — Prefetch (whose row now
carries the executable's own path, read from the `FilesLoaded` list when exactly one entry's leaf
is the executable's name, and the PECmd `ComputerName` as its host), Sysmon 1, Security 4688 and
EDR process starts — and against the presence records (Amcache, ShimCache). The file is the same
file only when the path below the volume root matches (drive letters, `\VOLUME{…}` GUIDs and
MFTECmd's leading `.\` stripped, case folded — never a basename), the volumes agree where both name
one (a GUID against a drive letter is `volume not compared`), the hosts agree where both name one
(an unnamed record attaches only when the case's records for that path name at most one host;
otherwise `N records not attributed — the case names several hosts with this path`), and the
hashes agree where both carry the same digest (a mismatch is `path reused … — not the same file`,
and nothing is raised). A process start that carries the marked file's hash under another path is
joined `by hash`. Junctions, 8.3 names and `\\?\` device paths are not resolved: a mismatch is a
miss, never a guess.

The mark row then reads `[download-marked file executed: against the host file's recorded
creation time; …; Prefetch last run 2026-05-02T10:00:03Z, 3 s after; Sysmon 1 process start …,
3 s after]` — raised to **High**, with no technique — when an execution record is dated more than
2 s after the row's own anchor. The anchor is named because it is not the same thing on every
row: a Sysmon 15 row's time is the stream's creation; an MFT host row's time is `Created0x10`, the
host file's recorded creation, which does not prove download-before-execution. A run before the
anchor (`1 d before`), within 2 s of it (`order not established (within 2 s)`) or with no readable
time is said and raises nothing; presence records are listed as `present (not an execution
record)` and raise nothing. Eight executions are named, the rest counted; 64 records are indexed
per path or hash and the rest are `beyond the index, not read`. A note whose evidence has since
left the case comes off on the next merge; the severity a pass raised stays — no pass lowers. The execution record
that corroborated a mark is itself raised to Medium — `[ran a download-marked file: …]` — so it
survives the Info cut. The notes are recomputed from the current evidence on every merge; nothing
is ever lowered.

**Order matters, because nothing automatic reads the raw record.** The pass reads the forensic
timeline only (the boundary in the architecture notes), so an ordinary Prefetch row imported
*before* its mark was demoted to the super-timeline and is out of the pass's reach. Import the MFT
/ Sysmon collection before the execution artifacts, or re-collect; a Prefetch row already graded
above Info (a named tool) is reachable in either order.

**A hidden stream and the command line that referenced it.** A stream row graded Medium as a
payload or a code-named stream is read against every process start's command line for a
`file:stream` token (`rundll32 C:\Users\x\notes.txt:payload.dll,Entry`; a drive letter is never
one). An absolute reference that resolves to a stream row on the same host raises that row to
High: `[stream referenced by a command line: rundll32 … (Sysmon 1, 2026-…, ws-01)]` — the same
volume and the same host rule as the mark join (a hostless stream row attaches only when the
commands referencing it name at most one host). A bare or relative reference (`wscript
notes.txt:run.js`) resolves to nothing — the working directory is not in the record — and is not
a lead either: the same token shape is an ordinary `host:port` argument. An absolute reference
with no stream row at that location is a Medium lead on the process row: `[command line
references a stream: C:\…\other.txt:p.dll — no stream row at this location carries it]`.
Sysmon 15 stream rows carry the host path only and are outside this half; command lines are
scanned to 4,096 characters, four references each, every excerpt and every host, time and
artifact label is neutralised, and every note is capped.
### Google Workspace OAuth: which app, which scopes, what it called

A Workspace account takeover through OAuth leaves records of the `token` application in the
Reports API export. Each used to import as `Google Workspace token: authorize by alice@… →
Mail Backup Pro` — High whatever the app was granted, the display name and nothing else. Two
apps can share a display name; the application's identity is its `client_id`, and the row now
names both. Each of the application's five events reads for what its record establishes:

- **`authorize`** — `authorises Mail Backup Pro (client 1234…apps.googleusercontent.com, WEB)
  for 2 scopes: gmail.readonly, openid — authorization recorded; this record does not evidence
  API use`. The grade follows the scopes granted, by a literal table of full scope URIs taken
  from Google's OAuth scope catalogue (as of September 2026 — no family shorthand, no prefix
  match); the highest wins. **High**: full mail (`https://mail.google.com/`), `gmail.readonly`
  and every Gmail modify/send/settings scope, `drive`, `drive.readonly`, `drive.meet.readonly`
  and `drive.scripts`, Docs/Sheets/Slides/Forms (read-only included), `calendar`,
  `calendar.events`, `calendar.calendars`, `calendar.acls` and the legacy
  `https://www.google.com/calendar/feeds`, `contacts`, `contacts.other.readonly` and the legacy
  `https://www.google.com/m8/feeds`, the Admin SDK directory (users, groups, members, org units,
  devices, domains, roles, user security and schemas), data transfer, reports and group
  settings/migration, Cloud Identity groups, policies and inbound SSO, Vault eDiscovery,
  `cloud-platform`, Cloud Search, Classroom rosters, coursework and submissions, Photos, Meet
  conference records (transcripts), Apps Script, Chat messages/import and the organisation-wide Chat read (`chat.app.all.messages.readonly`). **Medium**: metadata-only and activity scopes
  (`gmail.metadata`, `gmail.labels`, the Gmail add-on current-message scopes, `drive.metadata*`,
  `drive.activity*`), read-only Calendar, Contacts, Keep, Tasks, Chat spaces and memberships,
  `directory.readonly`, the read-only Admin SDK and Cloud Identity device, alias, schema and
  settings scopes, licensing and alerts, Classroom courses and announcements, Cloud Search
  settings and indexing, the People `user.*.read` scopes — and **every scope the table does not
  name** (conservative: a scope Google adds after this table is written reads Medium until the
  table is updated). **Low**: per-file and app-data Drive (`drive.file`, `drive.appdata`,
  `drive.install`, `drive.apps.readonly`), free/busy and public calendar reads, Classroom topics
  and add-ons, Meet space creation and settings, and the identity-only scopes (`openid`, `email`, `profile`,
  `userinfo.*`). Four classes
  are shown and the rest counted. A record with no `scope` reads `scopes not in this record` and
  stays High — the table cannot say less when the record does not.
- **`activity`** — `API call drive.drive.files.get by Mail Backup Pro (client …) 4096 bytes
  returned product DRIVE — bytes returned are not proof that file contents were downloaded`. The
  application is the actor here (it called the API on the user's behalf). Info. A response size
  is shown only when the record carries `num_response_bytes`, and it is kept as the record's
  exact digits (the field is a 64-bit integer; an export that wrote it as a bare number beyond
  2^53 was rounded by the JSON parser and is not claimed); two calls to one method that returned
  different sizes are two rows, so a large transfer never folds under a small one.
- **`request`** — `requests access: … for 1 scope: gmail.readonly requester bob@… — access
  requested, not granted by this record`, Low. A delegated request reads `delegated request —
  Google does not display the requested scopes` and claims no scope count.
- **`deny`** — `denied access: … rejection ADMIN_BLOCKED`, Low; the rejection type is the record's own
  word (an admin block and a restricted-service policy are different controls).
- **`revoke`** — `revokes Mail Backup Pro (client …) scopes: drive, gmail.readonly`, Low. The
  row never says what happened after it. Two reading rules: a password reset does not revoke
  every token, so a revocation is the only record of the grant ending; and activity after a
  revocation may be delayed delivery of earlier calls or a legitimate re-authorization — read
  the `authorize` rows around it before calling it a bypass.

Every token row keys on the tenant, the client id (when a record carries none, the record's
own id joins the key so two applications never fold behind one display name), the sorted set of
scopes (a reordered duplicate folds; a real difference is a second row), the API method with its
response size and product, and the request, requester and rejection fields; every Workspace row
of any application now keys on the tenant (`id.customerId`), so two customers' identical rows
stay two. The record's actor is read for what it is: a user (`email`/`profileId`), a service
account or two-legged-OAuth caller (`callerType: KEY` and its `key`), or an application
(`applicationInfo.oauthClientId`) — when an application record also names the user it acts
for, the row reads `by <app> as <user>`, both identities are in the key (two applications
impersonating one user are two rows) and the user is the envelope's subject; an application
or key record with no stable id never folds with another (a name is a label); a record that
names no actor claims none. Token rows carry the canonical envelope: the actor and the application typed as
actor and object (or actor and subject on an `activity`; a requester named on a `request` is
the subject), the cloud principal following the actor (the client on an `activity`, the user's
profile id, the key or the application's client id otherwise, typed as `user`, `key` or
`application`), the tenant, the API method as the resource, and a locator to the record and
event they came from.

**What one export joins: the OAuth lifecycle per client.** Beside the rows, the importer emits
one summary row per client whose export records form a lifecycle — `Google Workspace OAuth
lifecycle: Mail Backup Pro (client 1234….apps.googleusercontent.com) [alice@…: authorized
2026-05-02T10:00:00Z (High: gmail.readonly) — record:0/event:0; activity: 42 calls, 184,220,113
bytes returned, 3 methods (gmail.users.messages.get ×38, …) 10:01:00Z → 12:03:00Z; 42 after an
authorization and before a revocation; revoked 2026-05-02T18:00:00Z (record:91/event:0); bob@…:
authorized … no activity record in this export; no revocation record in this export; the current
grant state is not established; 2 users authorized this client in the 1,204 token records of this
export (2026-05-01 → 2026-05-31); the Reports API retains token events for 6 months; the export's
completeness for the period is not established by this evidence; highest authorization covered:
High]`. It is built over every record of ONE export, before aggregation and the event cap, because
`activity` rows are Info and leave the forensic timeline at import; a lifecycle across exports is
not built.

- **Identity is the tenant, the client id and the user's profile id.** The app name is a label —
  two clients named "Mail Backup Pro" are two rows. A user is a real `profileId` (Google's
  placeholder id and an empty id join nothing); an email resolves only through a record of the
  same tenant that states both, and two ids for one email teach nothing. A token record missing
  a tenant, a client id or a user is counted (`N token records without … — not joined`).
- **Activity is placed in time, never tied to a grant.** A call is "after an authorization and
  before a revocation" for the same user, "before any authorization in this export — the grant
  predates the export or was not exported", or "after a revocation": with a later authorization
  before it, said so; with none, `delayed delivery of earlier calls or a live token; not
  established`. No record carries a grant or token id, so nothing says "under the grant" or which
  scopes a call used. A call at the same timestamp as an authorization or a revocation is
  `order not established`. An authorization with no scope in the record claims no tier.
- **A request never opens a lifecycle**; request- or deny-only clients get a Low summary so the
  evidence stays visible. A missing revocation is `no revocation record in this export; the
  current grant state is not established` — never "live".
- **Beside, never joined into the grade:** admin app-control rows (`ADD_TO_TRUSTED_OAUTH2_APPS`,
  `REMOVE_FROM_TRUSTED_OAUTH2_APPS`, `ADD_TO_BLOCKED_OAUTH2_APPS`, `REMOVE_FROM_BLOCKED_
  OAUTH2_APPS`) joined by `OAUTH2_APP_ID` only for an `OAUTH2_CLIENT` (an Android, iOS or
  Chrome-extension id is not a client id); `login_success` / `login_failure` rows of the user, in
  the same tenant, within ±10 minutes of an authorization (`contemporaneous, not established as
  the same session`); Drive rows of the user between an authorization and a revocation are
  counted, `not attributed to the app`.
- **Totals cover every record, the narration is bounded.** Calls and bytes are summed over every
  activity record (bytes as an exact big integer); 64 methods tracked per user (8 named, calls
  beyond them counted); 16 users named per row (the rest counted); 256 rows per export ordered by
  grade, then the highest scope tier, then users — the omitted row carries the count and the
  highest omitted grade. The grade is the highest authorization the row covers (the scope tier);
  activity with no authorization in the export is Medium (the scopes are unknown). The row's
  identity is (tenant, client id), so a re-import folds; the summaries never evict a source row
  (`maxEvents` bounds source rows; the result's `summaries` counts these).

### Google Drive sharing and access: what one record states

A Drive audit sharing change used to import as `Google Workspace drive: change_user_access by
alice → Q3 plan` — Medium whatever it said, a removal graded like a grant, the sharee and the old
and new values unread. Each record now reads for what it states:

`Google Workspace drive: change_user_access by alice@corp.example from 203.0.113.10 — broadens:
none → can_edit for bob@partner.example (may be a user, a group or a domain; the recorded address
domains differ) — overall visibility newly external; now shared_externally — on Q3 plan (doc
1AbC…, spreadsheet, owner alice@corp.example)`

- **Direction along the documented chain only.** A permission moves along `none < can_view <
  can_comment < can_edit < organizer < owner`; a link audience along `private <
  people_within_domain_with_link < public_in_the_domain < people_with_link < public_on_the_web`.
  Up reads `broadens`, down `narrows` (`(access removed)` for `none`), equal `no change in
  level`; a transition through a resource-specific value (`can_respond`, `can_view_published`) or
  a value the table does not name reads `direction not established: old → new` — never a guess
  from the event name.
- **Three separate facts on a row.** The permission direction; the overall-visibility direction
  from Google's own `visibility_change` (`newly external` / `back to internal` / `unchanged`);
  the resulting `visibility`, quoted. A grant inside the domain on a document already shared
  externally is `overall visibility unchanged; now shared_externally` — not a new exposure.
- **"Newly external" comes only from `visibility_change = external`.** A target address whose
  domain differs from the owner's reads `the recorded address domains differ` and grades nothing
  (aliases, groups, domain targets, shared-drive owners and consumer accounts all defeat that
  comparison). `target_user` "may be a user, a group or a domain" — the record does not say which.
- **Grades by established capability.** High (T1537): newly external, or a link / public audience
  (`people_with_link`, `public_on_the_web`), or a link scope for `all` domains. Medium: a grant of
  `can_edit` / `organizer` / `owner`, an owner transfer, `change_acl_editors` to writers, a
  shared-drive add or role raise, domain-wide visibility, `direction not established`. Low: an
  internal `can_view` / `can_comment` grant, every narrowing or removal (an eradication step reads
  as one), inherited permissions enabled / disabled (`direction not established by this
  record`). Info: every `*_hierarchy_reconciled` row (`reconciled from a parent folder change —
  not an action on this item`) and every `primary_event=false` row — one folder action fans out
  to thousands of these, and they never enter the forensic timeline on their own.
- **Access records read for what the event means.** `download` reads `download recorded`
  (`by application project N — an application's fetch, not shown to be a person's download` when
  `originating_app_id` is set); `preview` and `view` are never a download; `sync_item_content` is
  `item content synced`; `access_item_content` / `prefetch_item_content` are `an application
  accessed / prefetched content on behalf of the recorded user` with `api_method` when recorded;
  `email_as_attachment` is `sent as an attachment`. A record with no actor fields reads `no actor
  identity in this record` — never "anonymous". (Google logs edits and downloads by
  not-signed-in link visitors but not their views, so absence of a view record is not absence of
  a view — see [Drive log events](https://support.google.com/a/answer/4579696).) The table's
  grades stand: `download` / `copy` Low, the rest Info.
- **Identity is the document id.** A title is a label; the row's key carries the tenant, the
  event, `doc_id`, the target, the actor, the direction and both values, so two sharees of one
  action are two rows and a grant and its later removal are two rows. A record with no `doc_id`
  reads `document not identified in this record` and never folds. Every displayed string is
  neutralised and bounded; the envelope (`driveSharing` / `driveAccess`, `object` the file,
  `cloud.resource` the document id) carries the values as recorded.

Not built yet (stays open on #931 item 11): a per-document join of a broadening change to the
access records after it — no record ties an access to a permission, and the join needs
per-dimension intervals before it is honest.

### Google Takeout: the records and the job lifecycle

The Reports API `takeout` application (`applicationName=takeout`) records a user's data
exports, and the importer now reads its four events by their own schemas:

- `STARTED_USER_TAKEOUT` → `Google Workspace takeout: STARTED_USER_TAKEOUT by alice@corp.example —
  Takeout requested — job 3f9c… — target user alice@corp.example; initiated by (as recorded)
  alice@corp.example; products mail, drive; destination recorded as EMAIL (a download link);
  START_TIME 1777716000 (as recorded)` — Medium, T1530.
- `COMPLETED_USER_TAKEOUT` → `Takeout prepared — job … — status COMPLETED` (Medium); a status
  of `FAILED`, `CANCELED` or `IN_PROGRESS` reads `Takeout not prepared — … — status FAILED` (Low).
- `DOWNLOADED_USER_TAKEOUT` → `Takeout download started — job …` — High, T1530.
- `SCHEDULED_USER_TAKEOUT` carries no job id: `periodic Takeout scheduled — every 2 MONTH;
  expiration … (as recorded); status …` — Medium, never joined to a job.

The audit actor, `USER_EMAIL` (the target user) and the literal `INITIATED_BY` value are three
independent facts — no delegation is inferred from their inequality. The integer times are shown
as recorded (`START_TIME 1777716000 (as recorded)`): Google documents them as integers, not as an
epoch, so nothing converts them; `id.time` is the row's timestamp. A destination is a recorded
setting (`destination recorded as DRIVE (Google Drive)`) — nothing says "transferred" or
"delivered".

**What one export joins: the Takeout job.** One row per job whose id appears in the export —
`Google Workspace Takeout job: 3f9c… (target user alice@corp.example) [requested
2026-05-02T10:00:00Z by alice@corp.example (record:2/event:0) — products mail, drive;
destination recorded as EMAIL (a download link); prepared 2026-05-02T10:42:00Z — status COMPLETED
(record:5/event:0); download started 2026-05-02T11:03:00Z by alice@corp.example
(record:9/event:0); Takeout audit retention is not in this evidence]` — joined only by tenant +
`TAKEOUT_ID` across the started / completed / downloaded records. Three stages, each from its own
record; a missing one reads `no requested / prepared / download record in this export`; a
completion with any status but `COMPLETED` reads `completion recorded — status FAILED, not
prepared`. Download started → High; prepared → Medium; requested only → Medium (`requested; not
shown to be prepared or downloaded`); failed or canceled with no download → Low. A Drive folder
named "Takeout" or an uploaded archive is never a stage. 256 rows per export (the rest counted);
the row's identity is (tenant, job id), so a re-import folds.

**The stored outcome.** A failed or canceled job is stored as failed, on its record row and on its job
row, so the hunt `event.outcome=failed` finds it. A job still in progress, a completion without a
status, and a job only requested store no outcome. A job with a download is stored as a success. Rows
already in a case keep the old value, and importing the same file again skips its records: undo that
import first, or use a new case.

## Cloud tools

This section answers one question: *"I ran tool X, version Y. Which file do I drop into the
companion, and what happens to it?"*

!!! warning "Built from synthetic samples"
    Every row below is backed by an automated test, but the test files are **synthetic**. They are
    built from each tool's documented output format, with `example.com` names and fake ids, and
    they have **not been checked against real tool output**. A real export with extra or renamed
    columns can route differently. If yours does, the import result names the format it picked —
    report it.

**What the status means**

- **works** — the file goes to an importer that reads its rows.
- **misrouted** — the file goes somewhere else (another importer, or the generic AI CSV reader),
  although an importer that reads it exists. Until that is fixed, expect the wrong grading, or an
  AI call for a file that should not need one.
- **unsupported** — nothing reads this file's meaning today. It is refused, or it reaches the
  generic AI CSV reader, or it lands as a generic row with its detail unread.

**What to run, and what to drop in**

The command names follow each tool's own documentation; check `Get-Help <command>` for your version.

- **Microsoft-Extractor-Suite (Invictus-IR) 4.1.0** — `Get-UAL` writes `UAL-Combined.csv` (or
  `.json` / `.jsonl` with `-Output`); drop that file. `Get-UALGraph` writes
  `<date>-<search>-UnifiedAuditLog.json` (Graph audit records); each grades exactly as the same
  record from `Get-UAL` does — the same tag rules, severity and ATT&CK techniques. The Entra sign-in cmdlet writes `SignInLogs*.json`, and
  `Get-ActivityLogs` writes `ActivityLog.json`. `Get-MailboxRules`, `Get-TransportRules`, the OAuth
  permissions cmdlet, `Get-MailboxAuditLog` and `Get-MFA` write CSV snapshots — see the table for
  what happens to each.
- **DFIR-O365RC (ANSSI) 2.0.x** — `Get-O365Full` writes one `UnifiedAuditLog_<tenant>_<date>_<hour>.json`
  per hour; drop each file (the drop folder takes a whole folder). `Get-AADLogs` writes
  `AADSigninLog_*` and `AADAuditLog_*`; `Get-AzRMActivityLogs` writes `AzRM_*`. A file with two
  arrays run together (`][`, written by an interrupted or repeated run) is read whole. The import
  note says what was repaired to read a file: a byte-order mark removed, documents joined, or
  unreadable text skipped.
- **Log Analytics / Microsoft Sentinel** — run the table query (`SigninLogs`,
  `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`,
  `AADManagedIdentitySignInLogs`, `AuditLogs`, `AzureActivity`, `OfficeActivity`) and export the
  result, or `az monitor log-analytics query --workspace <id> --analytics-query "<table> | where TimeGenerated > ago(30d)" -o json > <table>.json`.
  JSON and CSV exports of these tables are both read. In a CSV, the JSON columns (`Status`,
  `InitiatedBy`, `TargetResources`) are read too, so a sign-in grades as its Graph equivalent does.
  A service principal or managed identity row is read when it keeps `TimeGenerated`, `ResultType`,
  `AppId` and `ServicePrincipalId` or `ServicePrincipalName`. The outcome comes from
  `ResultType`: a numeric code, or `Success` / `Failure` with the error code in `ResultSignature` (a
  failure with no code still reads as failed). If the columns disagree, the row never reads as a
  success; any other value reads as outcome unknown. The resource application comes from
  `ResourceIdentity` and the tenant from `AADTenantId`. If you imported such rows with an earlier
  version, import them into a new case: the same sign-ins are skipped as duplicates in the old one.
- **Azure diagnostic settings → storage account** — download the `PT1H.json` blobs from the
  `insights-logs-<category>` container (one per hour per resource) and drop them. An Entra
  category (`SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`,
  `ManagedIdentitySignInLogs`, `AuditLogs`) is read as the Entra sign-in or audit record it carries,
  so it grades like the same record exported from Graph. An Activity Log category reads like the
  REST Activity Log, with the caller taken from the record's sign-in claims (the user name, or the
  application id).
- **AWS CloudTrail** — `aws s3 sync s3://<bucket>/AWSLogs/<account>/CloudTrail/ ./cloudtrail`.
  The `.json.gz` objects are read as downloaded: the Import button uploads the file, and the
  server decompresses it while it reads (see *Large cloud exports* below). The drop folder reads
  them the same way. Prefer the S3 objects to the console's Event history CSV: the CSV
  has no identity type, ARN or request parameters, so less can be concluded from each row.
- **GCP Cloud Audit Logs** — `gcloud logging read 'logName:"cloudaudit.googleapis.com"' --format=json > audit.json`,
  or copy the objects a Cloud Storage log sink wrote (`gcloud storage cp -r gs://<bucket>/cloudaudit.googleapis.com ./`).

**Configuration snapshots are observed state, not actions.** The Microsoft-Extractor-Suite inbox
rules, transport rules, OAuth permissions, MFA, risky users and risk detection CSVs are a picture of the tenant taken when the
tool ran. They say what a rule, grant or account held *at that moment*. They do not say when it was
set up, by whom, or what it held before. So the companion never turns a snapshot row into an action
such as "New-InboxRule". Each row becomes an **observation**, and its text says so:
*"state observed at collection; history unknown"*. To learn when a rule was created and by whom,
look for the matching action (for example `New-InboxRule`) in the Unified Audit Log.

- **Time of an observation** — the collection time. MES puts it in the file name
  (`20261101-100000-MailboxRules.csv`), from the collecting computer's clock, with no time zone; the
  companion reads it as UTC. Keep the file name when you copy the export. If the name has no time,
  the import time is used, which is later than the real collection; the event detail says which
  time was used. `WhenChanged` and creation times are kept in the event detail only.
- **Re-import and newer snapshots** — the companion remembers, per case, what each rule, grant or
  account looked like in every snapshot. Importing the same snapshot again adds nothing. A newer
  snapshot in which a rule is different adds **one** "state differs from the snapshot collected …"
  event with a short list of what changed (graded at least Low). An *older* snapshot imported after a
  newer one never reports a change. The import note counts new, changed, unchanged and older rows.
  A rule that is missing from a newer snapshot is not reported as removed.
  **Undo** of a snapshot import also makes the companion forget what that import observed, so
  importing the file again shows its rows again, and later snapshots are compared only with the
  snapshots still in the case. **Redo** remembers them again.
- **Entra ID Protection risk** (`RiskyUsers.csv`, `RiskyEvents.csv`) — a risky-user row is timed at
  Entra's last risk update and a detection at its activity, not at collection. Dates are read as
  day/month/year, UTC (month/day only when the file cannot be read day-first), or ISO. After AI
  synthesis, a finding or key-question answer that names an account shows its *Entra risk* level,
  state and last update; the AI is given the list of at-risk accounts; and an account at risk inside
  the case window that no finding names gets a **Medium** lead. The case window is the scope you set,
  else the span of Medium-and-above activity with a day on each side. Dismissed or remediated risk is
  shown as such and raises no lead.
- **What is graded above Info** (Info rows stay searchable in the super-timeline):

    | Observed state | Grade |
    |---|---|
    | Inbox rule forwards or redirects to an address outside the tenant | High |
    | Inbox rule deletes mail, or moves it to RSS Feeds, RSS Subscriptions, Conversation History, Archive, Deleted Items or Junk Email | Medium |
    | Inbox rule forwards inside the tenant | Low |
    | Transport rule redirects or copies mail outside the tenant | High |
    | Transport rule redirects or copies mail, and the export cannot say if the address is outside | Medium |
    | Transport rule deletes the message | Medium |
    | OAuth **application** permission `Mail.ReadWrite`, `Mail.Send`, `MailboxSettings.ReadWrite`, `full_access_as_app`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` or `AppRoleAssignment.ReadWrite.All` | High |
    | The same scopes as a **delegated** permission | Medium |
    | Account with no MFA method registered | Low |

    "Outside the tenant" means a domain that is not one of the tenant's domains *as the file shows
    them*: the mailbox domains in an inbox-rules file, or the `CreatedBy` domains in a
    transport-rules file. No MFA method registered is only Low because the snapshot cannot show
    whether Conditional Access or security defaults still require MFA at sign-in. The tagger rules
    are the `snap_*` rules in `tags.yaml`; the importer grades the same way, so the grades hold
    with the tagger off.

**Cloud detection rules (tagger).** Besides the rules above, `tags.yaml` ships rules for cloud
techniques that had no rule of their own:

- **AWS** — `PutEventSelectors` (what a CloudTrail trail records was replaced) is tagged with
  T1562.008; `ModifySnapshotAttribute` that **shares** a snapshot with another account or publicly
  grades **High** (T1537); a `PutBucketAcl` / `PutBucketPolicy` that **makes a bucket public**
  (an AllUsers / AuthenticatedUsers grant, a `public-read`-style canned ACL, or an Allow statement for
  `Principal "*"` with no condition) grades **High** (T1530). The AWS row now says what the request
  asked for — `shares snapshot snap-… with account …`, `makes bucket b1 public (canned ACL
  public-read)` — so a removal, an account-scoped policy or a conditional `"*"` never matches. It is
  the *requested* posture: S3 Block Public Access can still override it, and that is not in the
  record.
- **AWS RDS and Lambda sharing** — `ModifyDBSnapshotAttribute` / `ModifyDBClusterSnapshotAttribute`
  now say what the request shared: `shares DB snapshot … publicly (restore attribute "all")` or
  `shares DB snapshot … with account …` grades **High** (T1537); `removes sharing of DB snapshot …` is
  not graded by the rule. Lambda `AddPermission` says who it granted: `grants lambda:InvokeFunction to
  any principal ("*") on function …` with no condition grades **High** (T1098); `to account …
  (another account)` grades **Medium**. A conditional `"*"` (`under a condition (sourceArn set; not
  evaluated)`), a service principal (`to service s3.amazonaws.com`) and the account's own principal
  (`(this account)`) are not graded. `function URL with no authentication` is stated when the request
  sets `FunctionUrlAuthType NONE`. SNS and SQS calls of the same name are not read. A failed call,
  or one an AWS service made, is left to the importer's own grade. Rows imported before this version
  keep their old text until the file is imported again.
- **GCP** — a `SetIamPolicy` binding added for `roles/owner` grades **High**; one added for a public
  member, or for a member whose domain differs from the caller's own (marked `(outside the caller's
  domain)` on the row), grades **Medium** (T1098.003). The record never names the organisation's
  domains, so this compares with the caller only, and says nothing when the caller is a service
  account.
- **Microsoft-Analyzer-Suite lists** — the suspicious-operation, move-to-folder, risky OAuth
  permission and user-agent lists of
  [Microsoft-Analyzer-Suite](https://github.com/evild3ad/Microsoft-Analyzer-Suite) by Martin Willing
  (MIT licence) are the `mas_*` rules. `Set-AdminAuditLogConfig` grades **High** (T1562.008); a new
  inbound connector, a transport rule enabled or disabled, a junk-mail configuration change, an owner
  added to an application or service principal, and Microsoft security detections (Defender for
  Office 365, Teams impersonation, outbound-spam restriction) grade **Medium**; an inbox rule that
  moves mail to a folder used to hide it, in any of the listed languages (`Archiv`, `RSS-Feeds`,
  `Posta indesiderata`, …), grades **Medium** (T1564.008); a grant of one of the suite's high-risk
  OAuth scopes grades **High** as an application permission and **Medium** as a delegated one
  (T1528). Search queries, sync-client full downloads, inbox-rule enable/disable and mailbox
  delegation changes are tagged only. Entra sign-in rows and Unified Audit Log sign-in records
  (`UserLoggedIn`, `UserLoginFailed`) now show the client's user agent (`[ua: …]`). A sign-in from an
  offensive tool (AADInternals, AzureHound, TeamFiltration, …) grades **Medium** from either export;
  a sign-in from an HTTP library the suite links to AiTM kits or password spraying (`axios`,
  `Go-http-client`, `okhttp`, `node-fetch`, …) grades **Medium** from an Entra sign-in export only,
  because only that export says whether the sign-in was interactive. PowerShell, Azure CLI, Python
  and Postman clients are tagged for review only. A user agent is what the client *claimed*, not
  proof of the tool used. The suite's country, ASN and application lists are not included. Per-user
  MFA being turned off (`Disable Strong Authentication`) grades **High** (T1556.006), from a UAL
  export or an Entra audit export. Cases imported before this change keep their old rows until the
  data is imported into a new case.
- **TrailDiscover (AWS operations seen in the wild)** — the AWS CloudTrail operations that
  [TrailDiscover](https://github.com/adanalvarez/TrailDiscover) by Adan Alvarez (CC BY 4.0) marks as
  used in real attacks are the `td_aws_*` rules. Of its 305 in-the-wild operations, 61 are left out
  because the CloudTrail importer, a bundled Sigma rule or an earlier rule already grades or tags
  them, and 17 high-volume data calls (S3 object reads and writes, KMS encrypt, Bedrock model calls,
  SES send, …) are left out so that routine traffic is not tagged. These grade:

    | Grade | Operations | ATT&CK |
    |---|---|---|
    | **High** | a GuardDuty member account leaving its administrator (`DisassociateFromMasterAccount` / `DisassociateFromAdministratorAccount`) | T1562.001 |
    | **Medium** | GuardDuty invitations deleted (`DeleteInvitations`) | T1562.001 |
    | **Medium** | an AWS Organizations invitation accepted (`AcceptHandshake`) | T1666 |
    | **Medium** | SES production access requested (`PutAccountDetails`) | T1578.005 |
    | **Medium** | EC2 serial console enabled (`EnableSerialConsoleAccess`), or an SSH key pushed for a serial console session (`SendSerialConsoleSSHPublicKey`) | T1021.008, T1021.004 |
    | **Medium** | the IAM role of a running instance replaced (`ReplaceIamInstanceProfileAssociation`) | T1098.003 |
    | **Medium** | another account copied, or made a volume from, a snapshot shared with it (`SharedSnapshotCopyInitiated`, `SharedSnapshotVolumeCreated`) | T1537 |
    | **Medium** | a SAML or OpenID Connect identity provider created in IAM | T1136.003, T1484.002 |
    | **Medium** | an RDS database instance deleted (`DeleteDBInstance`) | T1485 |
    | **Medium** | Bedrock model access enabled (`PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`, `PutFoundationModelEntitlement`) — the first steps of LLMjacking | T1496 |
    | **Medium** | a root password recovery request (`PasswordRecoveryRequested`) | T1078 |

    A graded rule does not fire when an AWS service made the call on the account's behalf, or when the
    call failed (the importer already grades a failed change Medium, and that grade stays). The other
    211 operations are **tagged only** — `traildiscover` plus their ATT&CK tactic (`discovery`,
    `persistence`, `impact`, …) — so you can find them in the super-timeline; they keep the importer's
    grade. Discovery calls and routine changes are never graded, so they do not fill the forensic
    timeline. The rules read the row as the importer writes it, which does not show the request
    details for these calls: an RDS snapshot shared publicly or a Lambda permission granted to
    everyone cannot be told apart from a harmless one yet, so those two are tagged only. Grading of
    `PutBucketAcl` / `PutBucketPolicy` is unchanged. Azure Sentinel (MIT) and Panther (Apache-2.0)
    AWS rules were used as a cross-check only; Elastic rules are not used (their licence does not
    allow it). A weekly check in the project's repository opens an issue when TrailDiscover adds an
    operation or changes its used-in-the-wild flag or techniques, so the rules can be brought up to
    date in a later rule pack.
- **GCP audit rules from Panther, Sentinel and Chronicle** — the `gcp_*` rules fill gaps in GCP Cloud
  Audit Log coverage, ported from [Panther](https://github.com/panther-labs/panther-analysis) GCP
  audit rules (Apache-2.0, the main source), the Azure Sentinel GCP Audit Logs and GCP IAM analytic
  rules (MIT) and Google's [Chronicle](https://github.com/chronicle/detection-rules) GCP rules
  (Apache-2.0), with Rhino Security Labs'
  [GCP privilege-escalation list](https://github.com/RhinoSecurityLabs/GCP-IAM-Privilege-Escalation)
  (BSD-3-Clause) as the reference for which methods matter. A call the GCP importer, a bundled Sigma
  GCP rule or an earlier rule already grades or tags is left out — service-account keys, access-token
  minting and signing, logging sinks, audit-config changes, owner and high-privilege role grants,
  public or outside members, firewall changes and disk / image / snapshot sharing are all graded by
  the importer already. These grade:

    | Grade | Calls | ATT&CK |
    |---|---|---|
    | **High** | a GCS object created whose name looks like a ransom note (`HOW_TO_DECRYPT_YOUR_FILES.txt`, `RANSOM_NOTE.html`, …) | T1486 |
    | **Medium** | an organization policy deleted or cleared (`OrgPolicy.DeletePolicy`, `ClearOrgPolicy`) | T1484 |
    | **Medium** | a project ownership invitation sent (`InsertProjectOwnershipInvite`) | T1098.003 |
    | **Medium** | a GCS HMAC key or an API key created (`storage.hmacKeys.create`, `ApiKeys.CreateKey`) | T1098.001 |
    | **Medium** | a workload identity pool provider or a workforce pool created or updated, or an inbound SSO profile created or updated — an outside identity provider trusted | T1484.002 |
    | **Medium** | a Cloud Logging log bucket deleted (`ConfigServiceV2.DeleteBucket`) | T1562.008 |
    | **Medium** | a VPC Flow Logs configuration deleted (`DeleteVpcFlowLogsConfig`) | T1562.008 |

    A graded rule does not fire when the call was denied (the importer already grades a denied call
    Medium) or when a Google-managed service agent made it. Where the sources disagree on a grade the
    lower one is used. Other calls are **tagged only**, so you can find them in the super-timeline:
    code and workload deployments under a service account (Cloud Build, Deployment Manager, Cloud
    Functions, Cloud Run, Cloud Scheduler, instance metadata) — everyday CI/CD that the importer
    already reads for the attached service account — custom IAM role changes (the GCP importer grades
    `CreateRole`, `UpdateRole` and `UndeleteRole` Medium, T1098.003, for any caller; `DeleteRole` is
    not graded), policy, security-service and logging changes,
    key / secret / data destruction, API key reads, and service-account and role enumeration. The rules
    read the row as the importer writes it, which does not show the request body: a firewall rule
    opened to `0.0.0.0/0`, flow logs switched off on a subnet, DNSSEC turned off or an owner invitation
    to an outside domain cannot be told apart from a harmless change yet. Elastic rules are not used.
    A weekly check in the project's repository opens an issue when a Panther or Sentinel GCP rule file
    is added, removed or changed.

**Size limits.** The Import button **uploads** every data file as it is: the browser sends the
file's bytes, and the server writes them to disk inside the case folder and imports them from
there, the same way Import-from-path does. The stored copy and its hash in the chain of custody are
therefore your original file, a UTF-8-with-BOM or UTF-16 export included. The browser reads a file
of up to 32 MB only to check whether it is a Windows log export that names no host; a larger file,
or any `.gz` file, is never read in the browser. No path on
the server is needed, so this works on a remote or Docker deployment, for any analyst who may add
evidence to the case. An upload is limited to 2,048 MB (`DFIR_MAX_UPLOAD_MB`); a larger one is
refused with a message that names the setting, and nothing is kept. If the upload stops part-way,
nothing is kept either.

A cloud export (M365 / Entra, CloudTrail, GCP / Azure Activity) of 32 MB or more, or any `.gz`
one, is **streamed** — see *Large cloud exports* below — and has no size limit of its own. A Plaso
super-timeline always streams. Any other file is held in memory whole and refused above 256 MB
(`DFIR_MAX_IMPORT_FILE_MB`). A smaller cloud export takes the whole-file path, which keeps at most
2,000 aggregated events (`DFIR_MAX_EVENTS`), most severe first.

**Azure Activity: one call, one entry.** The Activity Log writes a *Started* and a *Succeeded*
event (sometimes an *Accepted* one too) for one management call. These are counted together in one
entry, so a burst of calls shows as one counted row and not as two or three rows that look the
same. A *Failed* call is always its own entry, graded Medium as before.

**Azure Activity: VM extension writes.** An extension write on a VM or a scale set is graded by
where the caller called from. It is Low when the address is usual for that caller in the same
upload, and Medium when it is not. The completion record of a write often has no caller address.
It then takes the grade of its own call's start record: the same correlation id, operation, full
extension resource id and caller, up to two hours earlier. The row says *call started from* with
that address. The completion stays Medium when the upload holds no such start record (for example,
the start is only in an earlier file, the record has no correlation id or names only a resource
group, or the two records state different operation ids), when a matching start is from an unusual
address or failed, and when the completion itself failed. Repeated routine installs are counted
together: one row for the starts and one row for the completions. A failed completion is never
replaced by a start row in the AI prompt.

A call that failed never makes its address usual, so an extension write that follows a failed attempt
from a new address is Medium. A call that failed and then succeeded still counts, and so does a call
with no result in the file. Rows already imported keep their grade. To correct them, undo that import
and import the file again, or use a new case.

**Azure Key Vault: secret reads and refused calls.** A Key Vault record says *Success* even when
the service refused the call; only its HTTP result shows the refusal. The row reads that result. A
403 says *read attempt refused (403)* with the first line of the service's own reason, and another
error says *not completed* with its code (for example 404). Both are stored as failed and are
counted apart from allowed calls to the same secret. The refusal alone does not raise the grade: a
secret read by an application or a managed identity is Medium only when its address or client
program is not usual for that identity in the same upload, and Low otherwise. A refused call never
makes an address or a client usual. Rows imported before this change keep their old text. To correct
them, undo that import and import the file again, or use a new case.

In a large import, Medium Key Vault reads are counted per operation and identity: the application, managed
identity or person that the row names. Each identity has its own 25 detail rows per operation, so an
application that reads many secrets does not hide another one (see *Large cloud exports*).

**Azure Activity: caller names.** The Activity Log names a service principal (an application) by
its id, a long GUID. When an Entra sign-in export or an Entra directory-audit export in the same
case names that id, the Azure row shows the name in parentheses after the id:
`… by 3f2a…6666 (backup-automation) …`. Names are learned from every record of those uploads,
including sign-ins graded Info that never reach the forensic timeline, and from an upload of records
the case already holds. The id stays on the row, grouping still uses the id, and the super-timeline
copy keeps the id only. The name is shown only when the case knows exactly one name for the id: a
second, different name for the same id removes it, and so does Undo of the import that taught it.
Undo puts back the case as it was before an import, so undoing a *later* import also forgets a name
learned after it. Only the Graph shape of a directory audit teaches names (not the M365 Unified
Audit Log shape), and a name is shown at most 64 characters long, without brackets or parentheses.

**Drop folder.** The drop folder reads a file up to 200 MB whole (`DFIR_DROP_MAX_BYTES`). A cloud
export or a Plaso super-timeline over that size is streamed instead of refused, and a `.gz` cloud
export is decompressed while it is read, at any size. The streamed import's note (which budgets were
reached, whether the file was gzip) is written to `drop-log.txt` and the *last import* banner. A
Hayabusa timeline saved as JSON Lines (one detection per line, as a Velociraptor hunt's Hayabusa
result is) is read line by line when it is over the cap, and imports exactly as a smaller copy would;
a Hayabusa CSV or pretty-printed JSON timeline over the cap is still refused. A
`.gz` file of any other kind is decompressed next to itself, in the same folder: `auth.log.2.gz`
becomes `auth.log.2`, `Security.evtx.gz` becomes `Security.evtx`, `logs.tgz` becomes `logs.tar`. The
`.gz` moves to `_processed/`, `drop-log.txt` names the new file, and the next sweep imports it like
any dropped file, so the host still comes from an `asset=<HOST>/` folder. The decompressed file
follows the same size rules as any other, so a decompressed log over the cap that does not stream
still ends in `_failed/`. A name that is already
taken gets `_1`, `_2`, …; nothing in the folder is overwritten. A `.gz` that decompresses to more
than 8 GB, or is corrupt or cut short, is refused and moved to `_failed/`, and no partial file is left.
The Import button and Import-from-path still refuse a `.gz` that is not a cloud export. Any other file over the cap is refused and
moved to `_failed/`; import it from its path on the server instead. A file that is still being written
when it is read moves to `_failed/` with *"the file changed while it was being read"*; drop it again
when it is complete.

A file of 16 MB or more that is read whole is checked first against the server's import memory
guard. If the guard refuses, the file is not read and moves to `_failed/` with the guard's reason. If
the server stops while it reads or imports such a file (for example, it runs out of memory), the stop
is counted. After two stops on the same file, the file moves to `_failed/` with a reason that says
so, and the server does not try it again on each restart. This also covers small files imported
together in a batch, including a batch of small gzip CloudTrail files. If the server stops during a
batch, the next sweep imports the files of that batch one at a time, so a file that stops the server
again is found on its own and moved to `_failed/`. Later sweeps batch again.

If the server stops after a dropped file was stored but before the file left `drop/`, the next start
imports the file again from the copy it already stored. The case keeps one stored copy and one
chain-of-custody record for those bytes. The activity log then says *"resumed after a restart; reused
stored copy 0001_<name>"*, how many events the interrupted attempt had already added, and what this
run added. If the file in `drop/` changed, or the stored copy is missing or no longer matches, the
file is stored again as new evidence. This applies to a file that is read whole, a large file that is
streamed from disk (such as a CloudTrail export over the drop size limit), and a small file imported
together with others in a batch, including a batch of small gzip CloudTrail files.

The same applies to a macOS `.btm` file and to the output of a tool that runs automatically on a raw
file. For a tool, the tool runs again. If its output is the same, the stored output is used again. If
its output is different, it is stored as new evidence. A result file in a hunt-export zip or an
offline collection zip also keeps one stored copy after a restart. For these result files, the
server log (not the activity log) says *"resumed after a restart — reusing stored copy …"*.

### Large cloud exports

A 1M-row UAL export or a 1 GB CloudTrail set imports in one go. The companion reads the file from
disk in batches of 5,000 records and never holds it whole, so memory does not grow with the file.

**What you get.**

- **Critical and High rows: always kept, one event each.** Nothing graded High is ever folded into
  a count, with three exceptions that stand for one thing each: the records of one Azure command, the
  records of one Azure role grant, and the status updates of one Defender for Cloud alert, share a row.
- **Medium rows: kept in detail, up to a budget** — 25 distinct rows per rule and actor (for
  example 25 `Set-Mailbox` by one admin), and 10,000 per import. Rows that a small-file import would
  merge (for example the same sign-in repeated by one user from one address) become one counted row with its first and
  last time, and use the budget once. In an Application Gateway log, all the different attack payloads
  sent to one web page use the budget once, so one attacked page does not hide the others.
  Past the first budget, that actor's other rows for that rule
  become one counted event. If those rows are not all alike, it shows the first one and says so. Past
  the second, the rest are counted per rule and source
  address — a password spray against a million accounts becomes one counted event per attacking
  address, not a million events.
- **Defender for Cloud alerts: counted per alert name and machine.** The budget of 25 applies to each
  alert name on each machine, and a counted alert row holds one alert name on one machine, with its
  count and its first and last time. If an import has too many different pairs even for that, the rest
  share one row that says it holds several names or machines and names none of them.
- **GuardDuty findings: counted per finding type and resource.** The same rule: the budget of 25 applies
  to each finding type on each affected resource (in one account and region), so a counted finding row
  never shows one instance for findings on several. The row keeps the remote address of its first finding,
  and says *the remote addresses differ* when the others do not all have that address; each address is
  still an indicator. The last shared row names no type, resource or address when it holds several.
- **Failed read-only CloudTrail calls: 10 per principal, then one counted event.** A scanner or
  CSPM role that is denied on dozens of `Get`/`List`/`Describe` actions no longer fills the forensic
  timeline. The first 10 distinct failed reads by one principal (across all actions) are kept one by
  one; a repeat of one of them merges into its row. Past that, the principal's other failed reads
  become one Medium event: *"`<principal>`: N failed read-only call(s) across M action(s), first →
  last"*, with each action and its count (the 20 most called are named). Each folded call is still
  written to the super-timeline, so you can search for it, within the import's super-timeline room.
  A failed **write** (Put, Create, Delete, Attach…) is never folded this way, and no grade changes.
- **Low rows: counted** in the forensic timeline, and kept one by one in the super-timeline.
- **Info rows: kept one by one in the super-timeline**, up to 50,000 per import and never more than
  the room the case's super-timeline has left (`DFIR_SUPERTIMELINE_MAX`, 100,000 rows by default), so
  one import never pushes out the rows earlier imports put there. Rows past that room are counted.
- **Whole-export summaries** (credential lineages, compute lifecycles, AWS sweeps, privilege paths,
  mailbox chains, service-account joins) are built over the first 25,000 records of a larger file. A live
  collection builds them once over its first 25,000 records per log type, not per page (see
  "Collection jobs and evidence manifest").
- **Repeated Entra changes**: the import remembers up to 100,000 of them, to merge a counted row with
  the same counted row of the other Microsoft log. Past that, each log keeps its own counted row.
- **CloudTrail cross-account pairs** (the two records one cross-account action writes, one per
  account) become one row only when both records are in the same batch of 5,000 records. A pair
  split across two batches stays two rows; neither record is lost.

**What "counted" means.** A counted event stands for many rows: it carries how many, the first and
last time, and the list of the records it stands for (open the event to page through them). When a
case gathers more than 5,000 distinct counted events from one import, further rows are counted more
coarsely — by rule alone — and the event says so. The original file is kept as evidence, unchanged,
so every row can still be found.

**Before anything is counted**, each row is deduplicated against the records the case already holds
(a record repeated later in the same file counts once), graded by the import-time Sigma rules and
the tagger's severity rules, and only then budgeted — so a row a tagger rule raises to High is kept
on its own, never folded away. Password-spray and sign-in sequences are found across the whole file
through the sign-in store, not from memory. When a password-spray row also counts sign-ins of an
earlier import, each of those is cited with the short name of its import before the record number; a
record number alone is a record of this file.

**What it tells you.** The import note in the case timeline, the *last import* banner and the
**Cloud Coverage** panel all list what happened to the file: how many rows were kept on their own,
how many were counted and why (which budget), how many went to the super-timeline, duplicates
skipped, unrecognised records, records too large to read (over 16 MB each), repairs made to read the
file (a byte-order mark, joined documents, unreadable text skipped), and whether the summaries saw
the whole file.

**Tested size and memory.** On the synthetic benchmark (8 cores, Node 22, the server started with
`--max-old-space-size=1024`), one 1M-row UAL export imports in 8–9 minutes as JSON lines and 10–11
minutes as CSV, with the server's memory peaking under 2 GB. A 30-object, 1.2M-record CloudTrail set
(`.json.gz`) needs `--max-old-space-size=2048`: the limit is the size of the case it builds, not the
file — at 1 GB the server's own heap guard refuses the last objects once the case holds ~21,000
events. Below 32 MB the whole-file path still applies: the Import button reads such a file in the browser
and sends it whole. A larger file is uploaded as it is and streamed.

**gzip.** A `.gz` file is decompressed while it is read. A file that decompresses to more than 100
times its compressed size (past the first 64 MB), or to more than 20 GB, is refused as a possible
decompression bomb.

| Tool | Version | Output file | Detected today | Should go to | Status | Notes |
|---|---|---|---|---|---|---|
| Microsoft-Extractor-Suite | 4.1.0 | UAL-Combined.csv | `m365` | `m365` | works | `AuditData` column claims it. |
| Microsoft-Extractor-Suite | 4.1.0 | UAL-Combined.json | `m365` | `m365` | works | — |
| Microsoft-Extractor-Suite | 4.1.0 | UAL-Combined.jsonl | `m365` | `m365` | works | — |
| Microsoft-Extractor-Suite | 4.1.0 | UAL `-AuditDataOnly` JSON | `m365` | `m365` | works | — |
| Microsoft-Extractor-Suite | 4.1.0 | `<date>-<search>-UnifiedAuditLog.json` (Get-UALGraph) | `m365` | `m365` | works | Graph `auditLogRecord`; the nested `auditData` is merged, and the Graph fields fill any envelope field it omits — graded like the legacy UAL record (#2304). |
| Microsoft-Extractor-Suite | 4.1.0 | `SignInLogs*.json` (Graph signIn) | `m365` | `m365` | works | — |
| Microsoft-Extractor-Suite | 4.1.0 | ActivityLog.json | `cloud` | `cloud` | works | Azure Activity Log. |
| Microsoft-Extractor-Suite | 4.1.0 | InboxRules.csv | `cloudsnapshot` | `cloudsnapshot` | works | Observed state at collection, not actions (#2305): `RuleIdentity` + the mailbox + the rule name + an action column claim it. |
| Microsoft-Extractor-Suite | 4.1.0 | TransportRules.csv | `cloudsnapshot` | `cloudsnapshot` | works | Observed state (#2305): `Name` + `State` + `WhenChanged` + `Description` + `Mode`/`CreatedBy`/`Priority`. `WhenChanged` is detail only. |
| Microsoft-Extractor-Suite | 4.1.0 | OAuth permissions CSV | `cloudsnapshot` | `cloudsnapshot` | works | Observed state (#2305): `PermissionType` + `AppId` + `Permission` + `ConsentType`; one observation per app, scope and principal. |
| Microsoft-Extractor-Suite | 4.1.0 | RiskyUsers.csv | `cloudsnapshot` | `cloudsnapshot` | works | Observed state (#4012): `UserPrincipalName` + `RiskLevel` + `RiskState` + `RiskLastUpdatedDateTime`. Timed at Entra's last update, read day/month/year UTC. Dismissed and remediated risk shows as such. |
| Microsoft-Extractor-Suite | 4.1.0 | RiskyEvents.csv | `cloudsnapshot` | `cloudsnapshot` | works | Observed state (#4012): the same columns plus `RiskEventType` + `ActivityDateTime` + `DetectedDateTime`. One row per detection, timed at its activity. |
| Microsoft-Extractor-Suite | 4.1.0 | `mailboxAuditLog-<UPN>.csv` | `m365` | `m365` | works | Claimed by `Operation` + `LogonType` + `MailboxOwnerUPN` + `LastAccessed`. The day/month order of `LastAccessed` is decided per file from a date with a part above 12 (never from AM/PM), read as naive UTC; with no such date the rows have no time, and the import note counts them. |
| Microsoft-Extractor-Suite | 4.1.0 | MFA CSV | `cloudsnapshot` | `cloudsnapshot` | works | Observed state (#2305): `MFAstatus` + the user + the method columns. Graded Low: Conditional Access enforcement is unknown. |
| DFIR-O365RC | 2.0.x | `UnifiedAuditLog_<tenant>_YYYY-MM-DD_HH-00-00.json` | `m365` | `m365` | works | — |
| DFIR-O365RC | 2.0.x | same, with the concatenated-arrays bug (`][`) | `m365` | `m365` | works | Every record of both arrays is read, and the join is disclosed in the import note. |
| DFIR-O365RC | 2.0.x | `AADSigninLog_*` | `m365` | `m365` | works | — |
| DFIR-O365RC | 2.0.x | `AADAuditLog_*` | `m365` | `m365` | works | — |
| DFIR-O365RC | 2.0.x | `AzRM_*` | `cloud` | `cloud` | works | Azure Activity Log. |
| Log Analytics export | — | `SigninLogs` (JSON) | `m365` | `m365` | works | `ResultType` + `UserPrincipalName` + `AppDisplayName` claim it ahead of Azure Activity. The `Status` string (or `ResultType`) is read, so a wrong password grades Medium as in Graph. |
| Log Analytics export | — | `SigninLogs` (CSV) | `m365` | `m365` | works | Same columns and mapping as the JSON row. |
| Log Analytics export | — | `AADNonInteractiveUserSignInLogs` (JSON) | `m365` | `m365` | works | As `SigninLogs` (JSON). |
| Log Analytics export | — | `AADNonInteractiveUserSignInLogs` (CSV) | `m365` | `m365` | works | As `SigninLogs` (CSV). |
| Log Analytics export | — | `AADServicePrincipalSignInLogs` (JSON) | `m365` | `m365` | works | Claimed by `ResultType` + `AppId` + `TimeGenerated` + a service principal id or name, with no `UserPrincipalName`. |
| Log Analytics export | — | `AADServicePrincipalSignInLogs` (CSV) | `m365` | `m365` | works | Same columns and mapping as the JSON row. |
| Log Analytics export | — | `AADManagedIdentitySignInLogs` (JSON) | `m365` | `m365` | works | Claimed by `ResultType` + `AppId` + `TimeGenerated` + a service principal id or name, with no `UserPrincipalName`. |
| Log Analytics export | — | `AADManagedIdentitySignInLogs` (CSV) | `m365` | `m365` | works | Same columns and mapping as the JSON row. |
| Log Analytics export | — | `AuditLogs` (JSON) | `m365` | `m365` | works | `ActivityDisplayName` + `InitiatedBy`/`TargetResources` claim it ahead of Azure Activity; the JSON-string columns are read. |
| Log Analytics export | — | `AuditLogs` (CSV) | `m365` | `m365` | works | Same columns and mapping as the JSON row. |
| Log Analytics export | — | `AzureActivity` (JSON) | `cloud` | `cloud` | works | — |
| Log Analytics export | — | `AzureActivity` (CSV) | `cloud` | `cloud` | works | Claimed by `OperationNameValue` + `Caller` + `CorrelationId`; rows map as the JSON export does. |
| Log Analytics export | — | `OfficeActivity` (JSON) | `m365` | `m365` | works | — |
| Log Analytics export | — | `OfficeActivity` (CSV) | `m365` | `m365` | works | Claimed by `Operation` + `RecordType` + `OfficeWorkload`. |
| Azure diagnostic settings | — | `PT1H.json`, Entra `SignInLogs` category | `m365` | `m365` | works | Claimed by an Entra (`microsoft.aadiam`) `resourceId` + Entra category + `properties`; the Graph sign-in under `properties` is unwrapped and grades like the Graph record (#2304). |
| Azure diagnostic settings | — | `PT1H.json`, Azure resource log (Key Vault `AuditEvent`) | `cloud` | `cloud` | works | Routing depends on `resourceId`; a record without it and without `correlationId` is not claimed. |
| AWS CloudTrail | — | S3 object `…_CloudTrail_<region>_….json` (decompressed) | `aws` | `aws` | works | — |
| AWS CloudTrail | — | S3 object `…_CloudTrail_<region>_….json.gz` (as downloaded) | `aws` | `aws` | works | Decompressed while it streams (#2303); the Import button uploads a `.gz` file as it is, and the drop folder reads it too (#2336). |
| AWS CloudTrail | — | Console Event history CSV | `aws` | `aws` | works | Claimed by `Event name` + `Event source` + `Event time`. The CSV has no identity type, ARN or request parameters, so rows read from a `CloudTrail event` column when present, else from the columns alone. |
| GCP Cloud Audit Logs | — | `gcloud logging read --format=json` (array) | `cloud` | `cloud` | works | — |
| GCP Cloud Audit Logs | — | GCS sink JSON lines | `cloud` | `cloud` | works | — |

### Collection jobs and evidence manifest

Live cloud collection (the **Cloud logs** toolbar button, which opens the **Cloud Collection**
panel) pulls logs straight from a cloud account of the case instead of from an export file. This
version ships the collection engine only: the AWS, GCP and Microsoft collectors come with #2313,
#2314 and #2315, and until then the panel lists each provider as *not available yet*.

**Starting one.** Pick a cloud account attached to the case (Settings → Cloud accounts), the log
sources and the time window, then press **Start collection**. It runs as a background job with a
progress line per source. You need write access to the case; the public demo has no cloud
collection at all. Every start and every resume is written to the audit log.

**Every page is evidence.** Each page the cloud returns is saved byte for byte under
`<case>/evidence/cloud/<collection>/pages/`, and `manifest.jsonl` beside it gets one line per page:
the request (no secrets), the provider's request id, when it was retrieved, the page token in and
out, the file name, its size, its SHA-256 and its record count. The first line records the provider,
the account, tenant or project id, the caller identity, the sources, the window, the SDK versions,
the companion version and the start time. The manifest is append-only — nothing in it is ever
rewritten.

**Two stages.** The cloud is read first, outside the case's import slot, so a slow query (a Graph
audit query can take ten minutes) never blocks other imports into the case. Then each saved page is
imported, one at a time, through the same streaming importer as a large export file, with the same
grading, budgets and deduplication. Every event names its collection and page file in its sources,
and carries the provider's record id.

**One Cloud Coverage row per collection.** The **Cloud Coverage** panel and the AI's coverage
block show a collection as one row per log type and account, which grows as each page lands
("… records across N collected pages"); collection pages never push a manually uploaded export
out of the panel. The record count is a total over the pages, so a record fetched on two pages is
counted twice.

**One AWS credential lineage per collection run.** The CloudTrail credential lineages, compute
lifecycles and sweeps are not built page by page. When the last page is imported, they are built once over
every CloudTrail page of the run, in page order, as if the collection were one large export file:
a key issued on page 1 and used on pages 2 to 8 gives one row that says where it was issued, with
every source. The rows appear when the import step ends, not during it, and name
`summary-aws` of the collection in their sources. They cover the first 25,000 CloudTrail records
of the collection, the same limit as a large file; for a larger collection the import note says
how many records the summaries cover. A stopped or partial run gets them over the pages it saved;
**Resume** rebuilds the same rows over every page — no second row — and removes, from both
timelines, a row the rebuild no longer reports (for example a key pushed past the 256 lineages
shown by a busier one). Tagger rules run again on the rebuilt rows. Two collections, or a
collection and a file upload, still give two rows for the same key.

**The same for Microsoft and GCP.** The same step builds the Microsoft and GCP whole-export
summaries once per collection run, one set per log type (`summary-m365` for Entra and the audit
log, `summary-cloud` for Azure Activity and GCP audit logs): the Entra privilege paths, the mailbox
chains, the GCP service-account joins and the GCP, Azure VM and Azure scale-set compute
lifecycles. Directory audits and sign-ins are collected as separate sources, so they are always on
different pages; built once over both, a path with a new credential, a privileged grant, the
sign-in with that credential and the action reaches **High**. These rows say "this collection",
not "this export" or "this upload". **Password spray** is also read once over the whole run: a
spray spread over several pages of one run is one row, not "across N uploads" — that wording stays
for a spray across separate collections or uploads, and each collection counts as one upload there,
however many pages it has. The row cites each sign-in with the short name of its page (it ends in
`p1`, `p2`, …) before the record number. A record saved twice (a re-read page window) is read once.
If the sign-in history of other uploads is too large to read whole, the rebuild keeps every earlier
summary row of the collection and the import note says so. **MFA fatigue** is still found page by
page: each page replaces the same row, so it never repeats.

Other background jobs of the case wait behind a running
collection while `DFIR_JOBS_PER_CASE` is 1.

**The result** is **complete** (every source's results for the window were read to the end),
**partial** (the panel lists every missing window and why: a provider error, a page token that
expired too often, a full disk) or **failed** (nothing came back).

**If the server stops.** The collection shows **Resume** in the panel. Press it to continue — the
account's credential is opened again, with the same checks. (The Resume of the Background jobs menu
refuses a collection and points to the panel, because it cannot open the credential.) Resuming
never loses or duplicates evidence or events:

- Every saved page is hashed again. A page whose hash no longer matches, or whose file is gone, is
  marked corrupt, moved to `quarantine/`, and its window is fetched again.
- A page file with no manifest line (the server stopped between saving it and writing its line) is
  moved to `quarantine/`, hashed and listed. It is never deleted: after a page token expires it may
  be the only copy of what the cloud returned.
- A half-written last line of the manifest is dropped and cut off before anything is appended.
- Each source continues from its last page token. A token the cloud no longer accepts (GCP tokens
  expire after 24 hours, Graph queries expire too) restarts that window from its start; the
  deduplication absorbs the overlap.
- A page that was half imported when the server stopped is imported again from the start: what its
  first attempt left (deduplication records, super-timeline rows, sign-in records) is undone or
  matched, so the event and finding counts end up the same as an uninterrupted run.

**A full disk** stops the collection as partial and keeps everything already written. Free space,
then press Resume.

**Durability on Windows.** Each page is written to a temporary file, flushed to disk, renamed, and
only then given its manifest line, which is flushed too. Linux and macOS also flush the folder after
the rename. Windows cannot flush a folder, so there a power cut right after a rename can leave a page
with no manifest line — which the next Resume finds and quarantines as above.

### Before a collection: the pre-check

**Check and start…** runs a pre-check first and shows it; nothing starts until you press
**Confirm and start**. Per source it lists:

- **Retention.** The part of the window older than the source keeps, where nothing can come back:
  Entra sign-in and audit logs 7 days (Free) or 30 days (P1/P2), the unified audit log 180 or 365
  days, CloudTrail `LookupEvents` 90 days, Azure Activity 90 days. GCP Data Access audit logs are
  off by default, so only services someone enabled have any.
- **Ingestion delay.** Clouds deliver logs late. Each source has a default overlap — AWS 15 min,
  Microsoft Graph 60 min, GCP 5 min — and you can set your own in **Ingestion overlap (min)**. These
  are defaults, not completeness guarantees.
- **Microsoft query quota.** The submissions this collection needs at least, and how many this
  companion has used for the tenant in the last 24 hours — *used by this companion (estimate)*,
  never "what the tenant has left". See `DFIR_CLOUD_M365_QUERY_BUDGET` in Settings. A start is
  refused when the budget is already used.

### Dense windows, throttling and completeness

**Dense windows split.** When the cloud caps a window's results (Graph `isRecordCountLimitExceeded`,
or a page cap), the window is collected again as two halves, and again, down to the source's
minimum window (1 minute for Graph, 1 second for CloudTrail and GCP). At the minimum it falls back
on partitions (Graph: record type or service; GCP: log name; AWS: region). A window that is still
capped is marked **incomplete — too dense** and the collection moves on. The capped pages stay
evidence and are imported; deduplication removes the records the smaller windows return again.
Every split is a manifest line, so a Resume continues the same tree. Each split costs Microsoft
query submissions: a window split into N pieces costs about 2N−1.

**Throttling.** Requests are paced per source (Graph sign-ins 5 per 10 s, CloudTrail `LookupEvents`
2 per second per region, GCP 60 per minute). On HTTP 429 or a `Retry-After` the collection waits
and retries, from a retry budget per run; a window whose retries run out is listed as missing.

**What the result says.** Every window that is incomplete is listed with its reason — too dense,
budget used, a provider error. Each source also shows its **acquired cutoff**: the newest time its
results are settled up to, which is when the end of the window was read minus the overlap (or
earlier, when the source itself says so — a GCS sink's last complete hourly batch). To pick up
later events, collect again from the cutoff; overlapping windows are safe.

## What the log says about an import

Every import — the Import button, a server path, the drop folder, a push, an external tool, MCP, a
Velociraptor hunt, flow or monitor — writes to the session log (`logs/session-*.log` beside the cases root, or `DFIR_LOG_DIR`) and
to the case's own log, under one prefix you can grep for: `[import]`.

```
[import] CASE-1 0018_velo-flow_Windows.NTFS.MFT.json: start — velociraptor, 104 MB
[import] CASE-1: velociraptor import — 5000/100000
[import] CASE-1 0018_velo-flow_Windows.NTFS.MFT.json: parsed and merged in 31 s
[import] CASE-1 0018_velo-flow_Windows.NTFS.MFT.json: done — forensic +3, super +99997, IOCs +5
[import] CASE-1 0019_x.json: FAILED (velociraptor) — Invalid string length
```

- **start** names the file, the format and the size, before any work happens.
- **progress** lines are throttled to one every ten seconds per case, so a long import stays
  visible without flooding the log. A batched Velociraptor import logs one line per batch instead.
- **parsed and merged** is the wall time the importer took.
- **done** is what the analyst will find after the demote pass: rows that reached the forensic
  timeline, rows that reached the super-timeline, and IOCs. An import that changed nothing (a live
  monitor poll with no new rows, or a re-import of a file the case already holds) logs this line
  at `debug` only.
- **FAILED** carries the error, with any absolute path redacted. A cancelled import says
  `cancelled … stored evidence retained` instead.

If the server dies mid-import, the last `[import]` line names the file and how far it got.

**An import that remembers its records (Hayabusa, Chainsaw, SIEM, firewall, flow and cloud logs) and a
restart cut off** after its rows reached the case but before the case had saved its record fingerprints:
at the next start the server removes that import's rows, logs a `WARN` line and adds an import entry to
the case activity log: `Import <file> was interrupted by a restart before it finished; its N row(s)
were removed.` Import the file again; a file still in the drop folder is imported again on its own.
Without this, the second import would add every row a second time. This also covers a large import whose
fingerprints were only partly saved. Imports into every case wait until this check has run, so a
drop-folder re-import cannot get there first.

**A large cloud export read in batches (CloudTrail, M365 / Entra, GCP / Azure Activity) that a restart
cut off** before its events were saved: at the next start the server forgets the records that import
had already marked as seen, logs a `WARN` line and adds an import entry to the case activity log:
`Import <file> was interrupted by a restart before its rows were saved; import the file again.` Without
this, importing the file again would skip every record as a duplicate, and its High and Critical events
would never appear. Rows that the cut-off import had already written to the super-timeline stay there,
so a search can show some of them twice. The forensic timeline is not affected. If the server cannot
read those records at the start, it tries once more. If that also fails, the activity log says
`Import <file> was cut off by a restart and could not be checked`. Restart the companion and then
import the file again. The next start checks that import again.

If the fingerprints cannot be saved
for another reason (a disk or database error), the import keeps its rows and the case log warns that
importing the same file again will add its rows twice.

A CSV or log import from the **Import** button that a restart interrupted continues, on **Resume**,
from the last row or log pattern it finished; at most one batch is read twice and none is skipped.
If the file's rows or patterns no longer match what was saved (for example after an upgrade changed
how logs are grouped), Resume refuses with "start a new import" instead of guessing.

A resumed import writes an **import** line to the case activity log, ending in `— resumed`, and
adds an Undo step when it added anything, the same as a normal import. That Undo step takes back
what the resume added. Rows from batches committed before the interruption were already in the case
when you pressed Resume, so they stay.

### Cancelling an import

An import from a format's own button (THOR, SIEM, Chainsaw, Hayabusa, Velociraptor, KAPE, M365,
AWS, Plaso, Wazuh, LEAPP and the other dedicated importers) shows in the **Jobs** panel and can be
cancelled there while it waits for the case **and** while it runs. What a cancel leaves depends on
how far the import got:

- **Before it writes to the case** (the usual case: most importers parse the whole file first and
  write once at the end) — nothing from that file is added. The stored evidence stays, so you can
  import it again. No failure is reported.
- **A batched Velociraptor import** stops before its next batch and removes the batches it already
  wrote, so again nothing from that file stays.
- **A CSV or log import** (an AI import, run in batches) keeps the batches it already finished. They
  are graded and filtered like any other import and appear in the import history with an undo
  point, so **Undo** removes them. The activity log marks that import as cancelled.

Once the importer has finished, Cancel closes, so a cancel never leaves an import half graded.
Until a cancelled import has fully stopped, no synthesis or other job starts on the case.

If the job list cannot be saved (for example a full disk), an import still runs, so the evidence is
processed. It shows as a failed job with a note that the evidence was processed anyway, and it waits
for the case's running jobs and keeps new ones out until it ends.

## Evidence Drop Folder (Auto-Import Inbox)

Every case gets a `cases/<id>/drop/` folder on creation. Copy any file into it — at any depth, subfolders included — and a background poller picks it up once the file size/mtime is stable (safe for Dropbox/OneDrive sync), then imports it through the same detection + import chain as the **Import** button. Screenshots are ingested as capture evidence; everything else is imported as an artifact.

Processed files move to `drop/_processed/`; failures move to `drop/_failed/`; the duplicate copies of a
[Velociraptor hunt export](#velociraptor-hunt-exports) move to `drop/_skipped/`. Failures are reported in the dashboard **📥 Drop** banner and any configured notification channel.

If that move fails (for example, antivirus or a sync client still holds the file open, or
`_processed/` is read-only), the file stays in `drop/` and is not imported again. Its
`drop-log.txt` line says it could not be moved, and why. The watcher tries the move again on each
poll and finishes it once the block is gone. If you change the file while it waits, the watcher
treats it as new evidence and imports it again. This memory does not survive a server restart: after
a restart, a file still left in `drop/` is imported one more time.

The watcher never reads or moves a file through a link that leads out of `drop/`. Do not replace
`_processed/`, `_failed/` or a subfolder with a link to another disk: the move is refused and the
file stays in `drop/`. To keep evidence on another disk, move the whole cases folder there.

A subfolder named `asset=<HOST>` at the top of `drop/` (for example `drop/asset=DESKTOP-01/`)
declares the host every file under it came from — the drop-folder form of the Import button's
*Which host did this file come from?* prompt (above). It applies to Windows log exports with no
collector name inside (Chainsaw, Hayabusa, Velociraptor GUI downloads), including a raw `.evtx`
handed to an external tool; a file that names its own collector is never overridden. An
Apache/nginx/Squid combined access log takes it too: the log names no server, so every row lands on
the declared host and ends `[host source: … declared for this import]`. Any other kind of file
ignores it. An invalid host name declares nothing. A KAPE / EZ Tools CSV takes the
declared host too, and with no `asset=` folder can take its KAPE output folder's name when the case
already knows that machine — see [KAPE / EZ Tools CSVs](#kape-ez-tools-csvs).

Every auto-processed file's outcome (imported / failed / pending, with reason) is appended to a
running `drop-log.txt` in the same `drop/` folder — including the terminal outcome once a
previously-pending file is later run manually. Use it as an audit trail of everything the watcher has
seen for this case.

Each finished drop import also writes one `import` entry in the case's **Activity Log**, as an
Import-button upload does: a file, a hunt zip, a batch of small files (one entry for the batch) and
an offline collection each get one, with the events and IOCs it added. When a count is not known,
the entry says so instead of showing zero. Screenshots, files handed to an external tool and pending
files write no entry.

A symbolic link or hardlink in `drop/` is never imported (security) and stays where it is, but the
watcher writes one `SKIPPED` line to `drop-log.txt` and one to the server log the first time it sees
each link, not on every poll (and once more after a server restart).

A dropped JSON file that no importer recognises still imports, as generic SIEM events at default
severity Low. Its `IMPORTED` line in `drop-log.txt` carries a warning that says the format was a
guess, and the case log gets a WARN line. Velociraptor uploaded reports get the same warning: in the
`warnings` list of an uploads-only import, and in the case log for a hunt collect.

A closed or archived case does not import from its drop folder, the same as the **Import** button.
Files you drop into it stay in `drop/`, and the dashboard **📥 Drop** banner says how many wait and
that the case is closed. Reopen (or restore) the case and the next poll imports them.

Enabled by default. Configure via `DFIR_DROP_ENABLED`, `DFIR_DROP_POLL_S` (poll interval), `DFIR_DROP_MAX_BYTES` (size cap), `DFIR_DROP_REVIEW_MB` (when a large drop is reviewed first).
Raising the cap above about 448 MB does not raise the whole-file limit: a text file is never read
whole past it, because the server cannot hold a single string that large. A bigger Velociraptor JSON
Lines result, cloud export or Plaso super-timeline streams instead; any other kind is refused with a
sentence that says so.

### Review of a large drop

When the files that wait in a case's drop folder are larger than 2 GB in total, they are not imported
at once. The dashboard first shows a card with one line for each log type: the number of files, the
size, an advice with its reason, and the buttons **Import**, **Choose files** and **Later**. The
advised choice is already set. One **Start import** button accepts all lines.

- **Import** imports all files of the type.
- **Choose files** opens the list with the size and the first time read from each file. Tick files by
  hand, by date range or by name. The files you do not tick go to Later. A Velociraptor hunt folder
  is imported whole or not at all.
- **Later** leaves the files in the drop folder. They are not deleted, not moved and not forgotten: the
  dashboard lists them by type, and you can import them from there at any time, with the same result.

The type comes from a small sample of each file: its name, its start and, for a large file that is not
compressed, a part from its middle and its end. So the card says *Sampled as*. A `.gz` file is sampled
from its start; other archives are not opened and have their own line. No AI is used. The advice says
what to import first, not that a file has no value. When the drop holds no audit or endpoint logs, the
card says so, because the types marked **Part first** then matter more.

For Google Cloud exports, only files from the `cloudaudit.googleapis.com` logs are listed as audit
logs. A container's log is *Container output*, whatever name the app gave it. An agent or service log
that the Companion does not know is *Mixed or unknown*, with the advice to import it.

The card also shows the free disk space and how full the super-timeline is: a full super-timeline
drops its oldest rows when new ones come in.

The list is made when the copy has stopped, that is, when two polls in a row see the same files. It is
kept over a restart and waits for you with no time limit, and the notification channels get one
message. Files that arrive after it are not added to it; they get their own check after you start. A
file that changes after the review goes back to a new review. `drop-log.txt` and the activity log
record what was chosen and by whom.

While files are still being copied into the drop folder, the finished ones wait too, so that the start
of a large copy is not imported before its size is known. In a small drop this wait ends when the
last file has settled, or after ten minutes.

As long as files wait, the report names them under *Investigation limitations*, by type and count.

Set the limit with `DFIR_DROP_REVIEW_MB` (Settings → drop folder); 0 turns the review off. Files that
are already set to Later stay there until you import them.

### Velociraptor hunt exports

A Velociraptor hunt export can carry the same rows up to four times: each client folder's
`results/<Artifact>.json`, its `.csv` twin, the hunt-wide `results/All <Artifact>.json` (all clients
combined) and its `.csv` twin. The drop folder recognises a hunt export, whether you drop the `.zip`
or the unzipped folder, and imports **one copy of each artifact**. A hunt export `.zip` picked with
the **Import** button is copied into the case drop folder and imported from there the same way; the
status line says so. When the drop folder is turned off (`DFIR_DROP_ENABLED=off`), the Import button
says that instead of importing it (#3424). The import order is:

1. the hunt-wide `All <Artifact>.json`, when the export has one;
2. otherwise the per-client `.json` files;
3. a `.csv` only when that artifact has no `.json` at all (again the hunt-wide copy first).

The hunt-wide copy is preferred because it is **one import for every client** (#2810). Each import
merges into the whole case, so one file per client per artifact made a large hunt slow, and the
slower the bigger the case grew. A hunt-wide copy has no client folder, so each row's own host fields
(`Fqdn`, `Hostname`, …) name the host; Velociraptor writes `Fqdn` on every hunt result row. Per-client
files take their host from the client folder name (`<hostname>-C.<id>`). A zip that was already
part-way through its per-client files when you upgraded finishes those artifacts per-client, so
nothing is imported twice.

**Unzipped folder.** Everything that is not imported — the other copies, each client's metadata
(`client_info.json`, `collection_context.json`, `log.json`, `requests.json`, `uploads.json`, …) and
`hunt_info.json` — moves to `drop/_skipped/` with its full relative path. Nothing is deleted. One
`SKIPPED` line per hunt in `drop-log.txt` says how many files were set aside and why. Other files in
the folder (for example a client's `uploads/` tree) are handled like any dropped file. The watcher
waits until every file of the hunt has settled, but it cannot wait for a file that has not appeared
yet: drop the `.zip`, or unzip somewhere else and move the finished folder into `drop/` in one step.

**Zip.** Only the members to import are read, streamed from the zip on disk (ZIP64, so a hunt zip
over 4 GB works); nothing else is extracted. A member over `DFIR_DROP_MAX_BYTES` is unpacked to disk
first and imported from there when it is a format that streams (Velociraptor JSON Lines). One member
failing never stops the rest. The zip moves to `_processed/` if at least one member imported, or to
`_failed/` if none did. Each failed member is extracted to `_failed/<zip name>/<path in the zip>`
(the zip name without `.zip`), with its reason on a `FAILED` line `<zip>!<member>` in `drop-log.txt`
— drop just that file back in to retry it. A crash or restart in the middle of a zip picks up where
it stopped and does not import a finished member again. A member that was stored but not finished is
imported again from its stored copy, so the case does not get a second copy of it.

**Refused for safety.** A member whose name leaves the zip (`../`, an absolute or drive path), a
symbolic-link member, an encrypted member, two members with the same name, and a member whose
compression ratio marks it as a zip bomb are refused and never extracted. A hunt zip that would
inflate to more than 64 GB across the members it imports is refused as a whole. A `.zip` that is not
a hunt export is handled exactly as before (an external tool input).

**Oversized results wait for you in `drop/_held/`.** Before Velociraptor results import, each result
file is measured on its own:

- a file with one PC's results over `DFIR_HUNT_ARTIFACT_HOST_MAX_MB` (default 50 MB), or
- a file with several PCs' results in it (the hunt's `All <Artifact>` copy, or a dropped file that names
  more than one client) over `DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB` (default 200 MB).

Sizes are never added up across files: a hunt where 100 PCs each have a 40 MB file for the same artifact
holds nothing (#2805). A file held earlier by the old across-PCs sum is released by the next sweep when
its own size is within the limit.

This covers a dropped hunt zip, an unzipped hunt folder, a single Velociraptor result file you drop by hand,
and a collected bundle hunt (see the Velociraptor integration). Other file types import as
before. A held result is moved, or extracted from the zip, to `drop/_held/` under the path it would have
had in `drop/`, so it keeps its client folder and its PC. Everything else imports as usual, and a zip
completes as usual. A held file gets a `SKIPPED` line in `drop-log.txt`.

The dashboard banner's title states both limits and carries **Import all anyway** and **Skip all**. Below it, each held file is listed with its PC, size and the limit it crossed:

- **Import anyway** moves the file back into `drop/`, and the next sweep imports it.
- **Skip** moves it to `drop/_skipped/`. Move it back to its place in `drop/` later and it imports.

A very large artifact (a Hayabusa result of hundreds of MB, for example) is usually mostly noise:
post-process it in a Velociraptor notebook, keeping only the rows and columns you need, and drop the
smaller result into `drop/` instead. 0 turns a limit off.

### Velociraptor offline collection zips

An offline collector (one PC's `Collection-<host>-<date>.zip`) imports its results, whether you drop
it into `drop/`, pick it in the dashboard's **Import** button, or import it from its path on the
Companion machine (`import-file`, see the API reference) (#3336). Before this, such a zip
waited in the "run a tool" banner and no rows came in.

**What is recognised.** A zip with `collection_context.json` or `client_info.json` at the top and a
`results/` folder is a plain collection. A zip whose only content is an encrypted `data.zip` (with or
without `metadata.json`) is an encrypted collection. A collection whose artifacts returned nothing
holds only `collection_context.json`, `requests.json`, `client_info.json` and the log; it is
recognised, nothing is imported, and the summary says "This collection contains no results". A hunt
export (it has `hunt_info.json`) is handled as above, and any other `.zip` is handled exactly as
before.

**What is imported.** Each `results/<Artifact>.json` is mapped like any other Velociraptor result. The
`.csv` twin of a JSON result is skipped. Files under `uploads/` are not imported; the summary lists how
many were skipped. A result file that cannot be read is skipped and named in the summary; the others
still import. If the zip is dropped again, result files already imported are not imported twice.

**Large result files.** A result file larger than the drop folder's in-memory limit
(`DFIR_DROP_MAX_BYTES`, 200 MB by default), such as an MFT or USN journal result, is no longer
skipped (#3356). It is copied to a private temporary folder outside the case and read one record at
a time, and the copy is deleted when its import ends. It still counts toward the limit on how far the
zip may inflate. Only JSON Lines can be read this way. That is what offline collectors write, so in
practice every result qualifies. A large result in another layout, or a UTF-16 one, is skipped and
named in the summary with the reason. The rows of such a file name the collection zip and the file
inside it as their source, because no second copy of the file is stored in the case.

**The host.** It comes from `client_info.json`, then from `collection_context.json`. When neither
names the PC, the dashboard asks for it (as for a bare Windows log export), and in the drop folder an
`asset=<HOST>/` folder names it. The file name is never used as the host.

**Encrypted collections.** The password is tried in this order:

1. the password of a collector built in this case whose ID is in the file name (`-c<first 8
   characters of the build ID>`);
2. the passwords of the case's other collectors;
3. yours. In the dashboard a password box opens. In the drop folder the zip moves to
   `drop/_encrypted/`, a `PENDING` line goes in `drop-log.txt`, and a banner lists it with a password
   box and an **Import** button.

A password you type is used for that one import and is never stored. Nothing is imported until the
password opens the zip and passes its integrity check. A wrong password gives "This collection is
encrypted and the password did not open it", and the zip stays where it is. A damaged zip, and a
collection encrypted with a certificate (X.509) instead of a password, are refused with their own
messages. The limits on the number of files and on how far the zip may inflate cover both the outer
zip and `data.zip`; a zip that declares more files than the limit is refused before it is read. The
decrypted `data.zip` is written to a private temporary folder outside the case, deleted when the
import ends, so it never ends up in a case export or a closed-case ZIP.

**Super-timeline only.** A collector built as super-timeline only sends its rows to the super-timeline
only when the zip was opened with **that collector's own password** (one the companion made). The
password proves which collector made the zip, so a renamed zip still counts; a zip whose file name
names a different collector of the case does not, and imports normally with "Could not confirm which
collector made this zip". A zip without a password, or one opened with a password you typed, is never
confirmed: when its file name and artifact list match a collector, the summary names that collector,
but the rows import normally.

**Activity log.** Each finished import of a collection adds one "import" entry to the case's activity
log, with the summary line, whichever way the zip came in (#3357). When the zip was opened with a
collector's own password, the entry names that collector build by its full ID, so the build and the
import of its zip can be matched. An import that stops part way adds its entry when it finishes.
Importing a collection that is already in the case again adds an "already imported — nothing new"
entry instead of a second "imported" line (#3367).

### Many small CloudTrail files are imported in batches

AWS delivers CloudTrail to S3 as thousands of small `.json.gz` files. When you drop a folder of
them, the watcher imports them in batches of up to 100 files (32 MB in total; a file over 4 MB
imports on its own). The watcher works through the files in name order. Only a continuous run of
small gzip CloudTrail files from the same `asset=<HOST>` folder forms a batch. Any other file
imports on its own, in its place in that order.

What stays per file:

- Each file is copied, hashed and recorded in the chain of custody as its own evidence file, with
  its own import number. Its rows carry its own name as their source.
- Files are read and added to the case one after another, in the same order as one at a time. The
  forensic timeline, IOCs, super-timeline, tags, Cloud Coverage and AWS account weaknesses come out
  the same as importing the files one by one.
- `drop-log.txt` gets one `IMPORTED` or `FAILED` line per file. Each file moves to `_processed/` or
  `_failed/` on its own. A file that cannot be read fails alone, and the rest of the batch goes on.
- The **⚙ jobs** row counts files done out of the total.

What the batch shares:

- **One Undo step per batch.** Its label names the file count, for example *AWS CloudTrail drop
  batch (100 files)*. **Undo import** takes back every file of the batch together: their forensic
  rows, IOCs and timeline notes, and their records in the duplicate-record ledger, so dropping the
  same files again imports them again. As with the Import button, Undo does not remove
  super-timeline rows, tags, Cloud Coverage or account weaknesses. When you import the same files
  again after an Undo, the kept super-timeline rows show **Promoted** again for every event that
  goes back into the forensic timeline, and their tags stay on them. Single files from the drop
  folder still get no Undo step.
- **One analysis run per batch.** **Analysis Runs** shows one import run for the batch, with one
  artifact per file. **View manifest** lists every file with its SHA-256, and its configuration
  names the file count and the first 20 stored file names.
- **One case-timeline note** for the files that added nothing, with their count and stored names
  (the first 20). A file that added rows keeps its own note.
- One grading pass (super-timeline copy → tagger → demote) after the last file, and one tagger run.

If the batch cannot start (for example, the import memory guard refuses its size), every file of
the batch is imported one by one instead. If the batch's grading pass or its note fails, the files
stay imported and their `drop-log.txt` lines say which step failed. After a failed grading pass,
the next sweep first copies the batch's rows to the super-timeline, runs the tagger on them and
demotes, before any other batch runs. That batch gets no Undo step and no import summary. A failed Cloud Coverage or
weakness update is retried file by file. A failed Undo step, import summary or run record is written
to the case log, as on the Import button. A file is never sent to `_failed/` because a shared step
failed.

Batching stops when the case's super-timeline is within 50,000 rows of its cap
(`DFIR_SUPERTIMELINE_MAX`, default 100,000). From then on the files import one at a time, so every
file still gets its full share of the super-timeline.

If the server stops in the middle of a batch, the files stay in `drop/`. The next sweep first
grades the rows the interrupted batch had already added, then imports the files again. Their
records are already in the ledger, so they add nothing a second time.

### Runs of small uncompressed exports are merged with one save

Many exports also arrive as runs of small uncompressed files: one file per table of a Defender XDR
advanced-hunting export, a SIEM export split into pages, GCP or Azure activity logs written per
hour. On a large case, adding each of them on its own meant reading the whole case, checking it and
writing it back once per file, which took tens of seconds per file.

The watcher now batches a continuous run of small uncompressed files of one of these kinds:

- **Defender advanced hunting** (`mdehunting`),
- **generic SIEM / EDR JSON** (`siem`),
- **GCP Cloud Audit and Azure Activity logs** (`cloud`).

The same limits as for CloudTrail apply: up to 100 files and 32 MB per batch, each file under 4 MB,
from the same `asset=<HOST>` folder, in name order. A file that the watcher would not read as
text on its own (a zip, an image, a file a tool claims, a large SIEM file it reads in parts) never
joins a batch. A file that turns out to be of another kind when read in full leaves the batch and
imports on its own, in its place.

Everything listed above for CloudTrail batches holds here too: each file is its own evidence file
with its own hash, custody record and import number, files are added in order, a file that fails
fails alone, and the batch has one Undo step, one analysis run and one grading pass.

What is new is how the files are added to the case. The watcher reads the whole case once, adds the
files to it one after another in memory, and writes the case back once. The result is the same as
adding them one at a time. While it does this, your own edits to the case (adding an event, an IOC,
a note) wait. To keep that wait bounded, the watcher stops adding files after about 20 seconds,
writes the case back, lets your edits through and then goes on with the rest of the batch. An edit
can therefore wait those 20 seconds plus one write of the case, which grows with the case: on a case
of 100,000 events the longest wait measured was under a minute. Duplicate GCP / Azure records across the files of a
batch are skipped exactly as they are one file at a time.

If writing the case back fails, every file added since the last write fails, nothing of them is
kept (not even their duplicate-record ledger entries), and dropping them again imports them in full.
If the write failed in a way the companion cannot check (the case could not be read back), the files
also fail, as a single import would, but some of their rows may be in the case; the next sweep
grades them.
If the server stops before the case is written back, nothing of those files is in the case and they
are still in `drop/`, so the next sweep imports them again.

Other cloud exports (Microsoft 365, GuardDuty, Okta, Google Workspace) and plain `.json`
CloudTrail files are still imported one file at a time: their importers read the case or sign-in
history between files, so they cannot be merged in memory.

## SO-CRATES (direct API)

Set `DFIR_TOOL_SOCRATES_URL` (for example `http://localhost:8000`) in **Settings → Tools**. Importing
a PCAP, binary, EVTX, or archive then offers SO-CRATES alongside any local tool that claims the same
file — tick one or both, since a local Suricata and SO-CRATES run different rulesets. Verdicts flow
into the forensic timeline tagged `SO-CRATES` plus the underlying engine.

Analysis is asynchronous: the run returns immediately and the banner shows
`SO-CRATES: analyzing (network)…` until results land. Because SO-CRATES keys every analysis by MD5,
re-importing an unchanged file costs one request instead of a re-analysis.

Only detections are imported — Suricata alerts, YARA file matches, and Zircolite Sigma alerts. Raw
telemetry (dns/http/tls/flow) stays in SO-CRATES, one click away in its own UI.

### Password-protected archives

The Companion extracts the archive itself before uploading. This is deliberate: the SO-CRATES API
can only ever try `infected` (its password list is built server-side from the filename, with no
request field to override it) and it extracts through Python's `zipfile`, which cannot open
WinZip AES archives at all — so a 7-Zip archive fails there under any password.

- Leave the password box empty for `infected`; type one for anything else.
- ZipCrypto and WinZip AES-128/192/256 are both supported.
- A `YYYY-MM-DD` date in the filename also tries `infected_YYYYMMDD` (the malware-traffic-analysis.net
  convention).
- **Every** file in the archive is analyzed, up to 25 entries. SO-CRATES itself keeps only one file
  per archive and discards the rest.
- Nested archives are reported rather than unpacked recursively.

### Exposure

SO-CRATES has no authentication of any kind and binds `127.0.0.1` by default. Pointing
`DFIR_TOOL_SOCRATES_URL` at a non-local address means unauthenticated evidence reachable by anyone
who can route to it. Every submission is written to the case custody log as a `transferred` entry
for the file sent (one per archive entry), since the uploaded file stays on the SO-CRATES host until
deleted there.

## Per-Format Import Buttons

The toolbar also exposes per-format buttons for cases where you want to import by type explicitly:

- Import THOR
- Import SIEM/EDR
- Import Chainsaw/EVTX
- Import Hayabusa
- Import Velociraptor
- Import Log
- Import Suricata/Zeek
- Import KAPE/EZ
- Import M365/Entra
- Import AWS CloudTrail
- Import GCP/Azure
- Import Plaso
- Import Sandbox
- Import Memory

Some of these offer additional options (like a severity floor prompt for THOR).

## Custom Declarative Importers

You can teach the Companion a new file format **without writing code** by dropping a JSON importer spec into the importers folder. The spec describes how to detect the file and how to map its columns to forensic events.

Manage custom importers in **Settings → Importers**. A built-in AI prompt (`GET /importers/prompt`) can write the spec for you — describe your file format and it generates the JSON.

!!! tip "Security"
    Declarative importers are pure data — no code is executed. User-supplied regex patterns are length-bounded to prevent ReDoS attacks.
