# Changelog

All notable changes to DFIR Companion are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Maintainer note:** keep entries concise (one line each). New detection rules go under
> `#### Rules added` inside `### Added`, with what is detected and its grade; every other `Added` line
> says what the analyst can now do. Add changes under `[Unreleased]`
> as you go; on release, rename it to the version + date, bump `companion/package.json`,
> `extension/package.json`, `extension/manifest.json` (+ both `package-lock.json`) and the `image:`
> tag in `docker-compose.yml`, then tag `vX.Y.Z`. `tests/architecture/versionSync.test.ts` fails if
> any of the six disagree.

## [Unreleased]

### Added

- **Checks built from the bug history** — CI now tests general rules for the routes, 69 import formats, the exports and the stores, and lints the dashboard and extension code; see `CONTRIBUTING.md`

### Fixed

- **Closed cases and Watson** — a note about what the analyst just did no longer lands in the chat after the case is closed
- **Graph PNG buttons** — disabled until the graph is drawn, not silently doing nothing
- **Archiving on Windows** — the server closes the case's own log file before it archives, restores or deletes the case, which Windows refused while it was open; an export or custody check logs its line before it answers
- **Answers stay with their case** — a late AI, export, backup, report-version or panel answer is no longer drawn after you open another case
- **Closed cases stay closed** — work that was queued or running when a case is closed (edits, AI runs, second look, enrichment, hunt suggestions, Watson) no longer writes into it
- **No lost updates in side records** — two AI calls ending together no longer lose one's cost, a drop sweep no longer brings back a removed file's waiting row, and saving a bundle's time-scope correction no longer overwrites a bundle edit
- **A removed IOC stays removed** — an IOC you remove, or an exclude rule you add, while synthesis or a second opinion runs is no longer undone when the run is saved
- **Both compliance settings are kept** — the discovery date and the frameworks saved at the same moment no longer overwrite each other
- **Joined rows keep every finding** — a row joined with others about the same file now names each other finding and adds up repeats of its own
- **Evidence rows name their source file** — 16 import types (Chainsaw, k8s audit, LEAPP, PowerShell transcript and others) now record the hash of the file each row came from
- **Cloud bulk reads by different readers stay separate** — two clients, or two GCP projects, reading at the same moment are no longer merged into one
- **A Kubernetes audit time with no year is no longer dated 2001** — the current year is assumed and marked, as for syslog
- **Text that is not a time is no longer stored as one** — the event is kept undated and shows the text; ctime, RFC 1123, web-log and compact times are read as UTC
- **Times with no zone no longer depend on the server** — Application Gateway, Azure DNS and traffic analytics, exporter flow, GCP flow log and Nuclei times are read as UTC
- **More passwords are masked** — piped into `--password-stdin`, set with `reg add /ve` under a password key, on a one-line Sysmon registry record, or holding a doubled quote
- **Times with a zone word are read** — "2026-05-14 12:10:00 UTC" and similar forms are stored as UTC times, and an iLEAPP or macOS display date is no longer rewritten into garbled text
- **A list or an object sent as a text field is no longer saved as "[object Object]"** — remediation, sensitive locations, IOC whitelist rules, custom tools and hunt bundles
- **A screenshot with a very long or odd timestamp is stored** — it answered with a server error before
- **A refused template or bundle id is no longer repeated in full in the error**
- **MCP server lists and hunt-id lists take text ids only** — a value of another kind is ignored, not read as "[object Object]"
- **One damaged optional field no longer hides a whole saved row** — the row shows without that field; a row with a damaged required or status field stays out, and the file is copied aside
- **A line break in evidence, a note or a feed cannot add lines to an AI prompt** — every prompt block keeps one entry on one line
- **A bulk action sent with a stray non-text id no longer tags a row called "[object Object]"** — bulk tagging, enrichment, remediation and timeline actions take text ids only
- **A KEV feed's CVE id or a rule title cannot add lines to the AI prompt** — every field of a matched entry stays on its one line
- **One bad entry no longer wipes saved asset edits or ticket links** — asset renames, merges and added assets, and Jira and ServiceNow references, are read entry by entry
- **A record a saved file can no longer be read from is not overwritten for good** — the damaged file is copied aside before the next write
- **One odd value no longer loses a whole AI answer** — a null or number where a model should write text empties that field and keeps every other row
- **A request field of the wrong kind is no longer saved as "[object Object]"** — timeframe labels, import file names, the LEAPP device name and IOC exclude patterns; an exclude pattern must be text, so a stray value can no longer purge indicators
- **Imports cope with an odd field** — a list or object where text belongs no longer shows as "[object Object]", and a very long address no longer fails a whole flow file
- **Report layout survives hostile evidence text** — host names, MITRE tags, times, screenshot names and the summary can no longer add headings, links or break a table row in the report and its Word copy
- **Indicator source chains open again** — one indicator holding a NUL character no longer fails the whole list
- **A damaged case file is kept, and you are told** — a copy is kept beside a damaged or wrong-shaped state file, and the case activity log names it
- **A file that cannot be read is no longer saved over** — playbook hunts, the starred report, finding tasks, synthesis history and "different hosts" decisions report it instead of reading as empty
- **A synthesis whose history cannot be saved still succeeds** — a warning says what was not saved, and no second run is needed
- **A case opens when its host decisions cannot be read** — clock alignment is switched off for the view and the page says why
- **A state restore brings your decisions back too** — finding outcome, assignment, restored severity, merged IOCs, dismissals, remediation boundaries, attribution, source trust, clock offsets and more are now in backups; backups made before this leave them as they are
- **Containment form keeps what you type** — a live update no longer empties the name, proof and note of a containment record being written
- **A log's pattern-cap warning stays on its own import** — a capped log brought in by push, drop or tool run no longer puts the warning on the next upload
- **Refused drop files fail the job** — a drop-folder import in which every file was refused no longer shows as succeeded
- **Chain of custody records what arrived** — a push, tool upload or Watson paste now gets a "received" entry, as an upload does
- **Import card for super-timeline-only imports** — a dropped, pushed or tool-run file that adds only super-timeline rows now shows what it added
- **Guessed formats are flagged for tool runs, pastes and replays** — they now say when unrecognised JSON was read as generic SIEM events
- **Pasted data counts the rows it read** — Case Statistics shows a paste with the same row count as the same file imported
- **Large exports count their super-timeline rows** — the import card and message for a large or gzipped Graph, Azure Storage or Velociraptor file now match a small one
- **Rows cut by the row limit are reported everywhere** — the "Import finished" message now says how many, and a push, tool run, paste or replay says so in the activity log
- **Push and replay say when they finish** — both now send the "Import finished" notification, as an upload does
- **Pushed, tool-run and dropped imports can be replayed** — each is now listed under Analysis runs
- **Replay can be undone** — a replayed import now gets an Undo step and its own import card
- **Replayed LEAPP import no longer doubles its rows** — a replay names the artifact as the first import did
- **Activity log for every import** — a push, tool run, Watson paste or replay now leaves the same import entry the Import button leaves
- **Hand edits mark conclusions out of date** — hypotheses, added questions, notebook entries (when the AI reads them) and manual events now show on the activity log, and set the out-of-date pill when the next synthesis would read something else
- **AI provider errors** — a key quoted back by a server is removed from the message, a Stop is reported as a cancel on every provider, and a Bedrock network failure is retried
- **Command-line analysis matches the server** — `synthesize`, `deep-pass` and `reanalyze` now scan with Presidio when it is set, and read the same marks, trust weights, clock skew, incident type and KEV data
- **SID rules for indicators** — a whitelist rule or manual entry of type `sid` keeps its type (a rule no longer applies to every type)
- **Cleared and out-of-scope items stay out everywhere** — AI report prompts, Jira and ServiceNow pushes, the report's playbook tasks and session summaries now follow false-positive marks and the scope window, as the report does
- **Held AI calls say why** — a Presidio or duplicate-host hold now answers with a sentence as well as its code, and language-hunt regenerate, the containment check and the missed-evidence review show the hold instead of the code
- **Watson reads the case as the report shows it** — cleared and out-of-scope findings are no longer in the findings it is given
- **Handoff brief follows the scope window** — findings that only out-of-scope evidence supports are no longer listed as open work
- **Watson collections keep the host of event-log rows** — a row that names its machine under `System.Computer` is no longer given the collection client's name
- **Previous findings in AI analysis** — synthesis and the second opinion no longer show the model cleared or out-of-scope findings as its own previous findings
- **Asset edits reach the host lists** — removing or renaming an asset now applies to host ranking and the AI's host list, and marks conclusions out of date
- **A web page instead of data says so** — a proxy or sign-in page answering a read now shows an error sentence, not "undefined" or an empty panel
- **A double click sends once** — case password, server set, AI preview, template, setup wizard, ZIP archive and Settings dialogs hold their buttons and stay open until the answer arrives
- **Live updates leave your work alone** — scope dates being edited are no longer replaced, and the opened "what changed" blocks stay open
- **Second-look leads stay with their case** — a read waiting or in flight at a case switch could take over the new case's collection-leads block
- **No cockpit counts from the last case** — after a case switch the Now header kept the other case's phase, new-item count and investigator until the new data landed
- **Typed text stays with its case** — switching cases left drafts in the fields, where the next click could send them to the other case; each case now gets its own drafts back
- **Served location with root "/"** — it is now refused, where it was saved and then broke the case's served-locations list
- **The server stays responsive during redacted export** — it, the deep-pass preview and static report checks now wait their turn with the other whole-case reads
- **Fast on many events from one moment** — merging thousands of events that share a path, host and time no longer grows with the square of their number
- **Fast on long unbroken text** — account extraction, anonymization and path redaction no longer take seconds on very long runs of characters
- **No stall on long runs of spaces** — a description, template, query or command line with very long blank runs or a repeated word no longer holds up import or analysis
- **Internal names are not looked up outside** — enrichment no longer sends the case's own machine and domain names to external services; the row says so
- **DeHashed and ServiceNow errors without the key** — error text from the service can no longer show the API key or sign-in
- **More passwords masked for the AI** — `docker login -p`, `xfreerdp /p:`, `web.config` and `unattend.xml`, and no part of an internal IPv6 address in shortened text
- **Saves at the same moment** — clock offsets, correlation settings, finding tasks and the anonymizer's pending list no longer lose one of two changes
- **Settings file safe after a failed read** — a save no longer replaces an unreadable `.env` with only the new values
- **No folder for an unknown case** — reading login-graph events of a case that does not exist no longer creates it
- **Disk-image acquisition times** — times written as `Mon Jan 12 10:00:00 2026` are read, and a log with no time is no longer given the import time
- **Result files with a byte-order mark** — capa, FLOSS, olevba and MobSF results saved with one are imported instead of refused
- **THOR findings from two machines** — the same finding on two hosts stays two rows
- **Amcache file replaced at the same path** — both hashes are kept instead of one row
- **LEAPP re-import and origin** — a stored file name no longer adds duplicate rows or hides the artifact from the origin registry
- **Encoded and slash phone numbers masked** — numbers in web-log form (`%2B`, `+` as the space) and `+49 30/…` went to the AI in clear when phone masking was on (closes #4441)
- **Held files listed only when complete** — a file still being extracted from a hunt zip no longer shows in the held list with a partial size (closes #4442)
- **Collector build no longer shown as interrupted** — a build that ended at the moment the page asked for its state could be reported as "Interrupted: the companion stopped" (closes #4443)
- **Reason for a refused upload always arrives** — on Windows the connection could close before the client read why a file up to 16 MB was refused (closes #4444)
- **Analysis runs readable while one is recorded** — the run list no longer fails, and the integrity check no longer reports an unreadable or mismatched ledger, during an import or AI run (closes #4436)
- **International phone numbers masked** — a `+` number written with spaces, dashes or dots went to the AI in clear when phone masking was on (closes #4435)
- **Cisco ASA logs with a year** — `logging timestamp` and RFC 5424 lines are now stored with their own year, and lines that cannot be read are counted in the import note (closes #4433)
- **Year stated by a later import** — a row marked "year assumed" loses the mark when a record folded into it states the year, as a Microsoft Sentinel Syslog export does; two separate log file imports of one record still stay two rows (closes #4440)
- **Two machines never share a grouped row** — a Falco alert seen on two machines at once, or one flow denied by two Cisco ASA firewalls, showed only the first; the grouping step now keeps machines apart for every importer that uses it
- **First nfdump record lost** — an nfdump JSON file that starts with a byte-order mark no longer loses its first flow
- **Report template id that broke reports** — an id that cannot be stored is refused, instead of being saved and failing every later report of the case
- **Exposure targets and false positives take text only** — a wrong-typed value is refused, instead of being saved as `[object Object]`
- **Failures that skipped their own handling** — an error while promoting served-file downloads or checking Google Data Access logs is now reported as that step's failure

## [0.52.0] - 2027-01-01

### Added

- **Unusual Sign-ins panel** — lists people who signed in from a new country or network, or from two places too far apart for the time between them, one table per person (closes #4386)
- **Check an indicator list** — paste a list of IPs, ranges, domains, hashes or file names and see which ones appear anywhere in the case, on which hosts and when (closes #4385)
- **Ordered hunts** — in the Hunt Workbench, search for A, then B, within a time limit, for the same user or host; for example failed sign-ins, then a success, then a new inbox rule (closes #4387)
- **Hunt library** — save a hunt once and run it in every case; client names are marked first, so you can replace them with variables (closes #4388)
- **Choose the timeline columns** — show fields side by side on both timelines, with ready-made Firewall, Sign-in and Process sets, sorting, and a CSV of the same columns (closes #4389)
- **Review of a large drop** — when more than 2 GB waits in the drop folder, a card lists it by log type with advice, and you choose what to import now and what to leave for later (closes #4334)
- **Keep every super-timeline row** — set the super-timeline event cap to 0 and no row is removed; the default stays 100,000 (part of #4384)
- **Keep the rows over the import limit** — with that cap at 0, rows past the per-file import limit go to the super-timeline instead of being left out; the AI does not read them (part of #4384)
- **Hunts read the whole case** — a Hunt Workbench search no longer stops at 100,000 rows; the time limit stays (part of #4384)
- **Switch for the backup before synthesis** — turn it off in Settings → Diagnostics so a synthesis starts sooner on a large case; you then cannot roll back to just before it
- **Full command and readable web request in the row details** — open a row to see the stored command line, or an attack request with its URL encoding removed; the AI reads both, with passwords in the command hidden (closes #4153)

#### Rules added

New detections that run by themselves: at import, on Shodan data, or in the AI Agent Forensics scan. Most lines give the grade first.

- **Long-unused account registers MFA** — Medium: a Microsoft 365 account adds an MFA method after 30 days or more without a sign-in
- **Changes to who a Microsoft 365 tenant trusts** — Medium (was Info): domain federation, a user's sync identity, security defaults off, cross-tenant access; a known backdoor issuer is High
- **Device code sign-in** — Medium: a successful sign-in with a device code, a common phishing method; needs an export that holds the sign-in protocol (Graph beta)
- **New SharePoint site administrator** — Medium (was Info): the row names the site and the new administrator
- **More remote-access tools** — Medium (was Info): about 30 more products in Prefetch and Amcache, such as Splashtop, NetSupport, Action1 and NinjaRMM
- **Port scan** — Medium: one row for the whole scan, with its source, targets and ports, also when the ports are listed in a command, PowerShell or Python (closes #4156, #4201, #4209)
- **File accepted after rejected uploads** — Medium: a client gets a server file accepted after several rejected scripts, or the IIS worker writes a `web.config` (closes #4158)
- **Later requests to a possible web shell page** — Medium: requests to a page that was already reported for moving many server files (closes #4157)
- **SQL injection that changes the database** — Medium: a web request that adds a command such as `ALTER` or `GRANT` after a closed value (closes #4159)
- **Storage container name guessing** — Medium: one caller tries 10 or more Azure storage container names within a minute (closes #4160)
- **Secrets printed in a PowerShell transcript** — Medium or High: a key, token, password or ticket shown in the output; the row never shows the value (closes #4162, #4176, #4185, #4187)
- **AI attack tool named in the User-Agent** — label `aof-user-agent`, no grade change: web and cloud rows that name a tool such as HexStrike, RedAmon or ARTEX
- **AWS quarantine policy** — note on the row, no grade change: AWS attaches this policy when it finds the user's access key exposed
- **Attacker servers in Shodan data** — 71 more server fingerprints, and rules that need the full certificate name, such as Tuoni, Pantegana and DcRat, now match (part of #4336)
- **AI Agent Forensics scan** — now also covers Amazon Q, Trae and the saved conversations of Zed (closes #4336)

### Changed

- **Large cases open faster** — the host list, duplicate hosts and IOC badges appear sooner on the first open after a start or an import
- **Faster asset graph** — large cases with many repeated events build it sooner
- **The AI sees more of the proof** — a successful action, another cloud account or a file the web server handed out no longer loses its place to a similar row
- **Six cloud actions graded Medium instead of Low** — Azure SAS tokens, web app credentials, SQL firewall rules; AWS S3 public access, server roles, DynamoDB exports
- **Calmer dashboard** — fewer emoji, stripes and capital letters, explanations in "?" tooltips, real plurals, and long lists that start with 10 rows
- **Faster synthesis on large cases** — the Companion no longer repeats the same work for equal rows before and after the AI answers
- **Faster dashboard** — repeat visits reuse unchanged files, and a large case opens and redraws with less work

### Fixed

- **Long-unused account note counts correctly** — unchecked MFA registrations count once per account and day, and "signed in again" needs an earlier sign-in (closes #4428)
- **Faster Microsoft 365 imports in a case with a long-unused account row** — the import reads the stored sign-ins once, not twice (closes #4427)
- **Kubernetes audit imports use a little less memory** — same rows, no extra index of every record (closes #4426)
- **Every Kubernetes account keeps its own line in the AI's input** — one user's secret listing no longer hides another's; import the audit log into a new case to get it (closes #4418)
- **A prompt that the model refuses as too long** — synthesis cuts it and sends it again, a deep pass splits the batch, and the coverage line shows what was left out (closes #4417)
- **Watson answers after a "too long" refusal** — it cuts the timeline once and sends again, instead of an error on each question (closes #4421)
- **Deep pass names all hosts of a grouped row** — and the commands that differ, as synthesis does (closes #4423)
- **Deep pass token estimate** — measures the text that is sent, system prompt included (closes #4422)
- **Flaky indicator check test** — waits for the saved result (closes #4420)
- **Cancelled super-timeline downloads** — the server ends the work when the browser leaves during a CSV or JSONL download (closes #4410)
- **Second-opinion queue test** — waits for the queued job instead of a fixed time, so it no longer fails on a busy machine (closes #4407)
- **Indicator check test** — waits for the job to end before it reads the status (closes #4414)
- **AI stub port test** — uses a port no parallel test can hold, and fails at once when a port is taken (closes #4415)
- **Save hunt keeps your earlier hunts** — a new name now saves a new hunt instead of replacing the selected one, and replacing a saved query asks first
- **Quoted Windows paths in hunts** — a hunt for "C:\temp\tool.exe" keeps its backslashes and finds the rows; before, it found nothing without a warning (closes #4396)
- **Detection rules box collapses fully** — collapsed, it hides the rule versions and update buttons too
- **Import from DFIR-IRIS** — events are graded like in every other import, and Info events move to the super-timeline (closes #4379)
- **IRIS v3** — push, import and the connection test work with DFIR-IRIS v3 as well as v2.4 (closes #4376)
- **Pushing to IRIS again** — a second push updates the same IRIS case instead of making a new one, and import by name finds the case (part of #4376)
- **Import line of a file with many hosts** — it says how many hosts the file holds instead of naming only the busiest one (closes #4374)
- **Dropped files stay in the drop folder** — a subfolder or `_processed/` that is a link can no longer make the Companion read or move files elsewhere (closes #4357)
- **Unlocked collection that cannot be moved** — logged and shown as imported, with a warning not to unlock it again (closes #4365)
- **Hunts that wait in the drop folder** — the drop log names the file that could not be moved to `_skipped/` and why (closes #4366)
- **Large drop samples and links** — the review of a large drop no longer reads through a subfolder that was replaced by a link (closes #4348)
- **Run tools on a held file** — the status line says a file waits in the drop review, not "skipped (no tool)" (closes #4350)
- **Raw-file banner and the drop review** — the banner no longer offers to run a tool on a file that waits in the review or in Later (closes #4358)
- **Replaced raw files with the drop review off** — Run tools works on the new version (closes #4361)
- **Drop choices that could not be logged** — the server log says so when the drop log or activity log cannot be written (closes #4346)
- **Report note on one unexamined file** — stays in the singular to its end (closes #4359)
- **Dashboard on a phone** — the Watson bar no longer covers the right edge of every panel, and the graph View menus and the technique pop-up stay inside their panel
- **Mode button icons** — the Enrich, Anon and AI icons stay readable when the mode is on in the light theme
- **Leftover plurals** — Host Scope, the Later list of a large drop, Super-Timeline, Timeline Anomalies, Host & Account Ranking and the Investigation Log use real singulars and plurals
- **Advice for archives in a large drop** — the sentence no longer reads as cut off (closes #4345)
- **Large drop record** — an unchanged record is no longer checked again on every sweep, about 0.3 s less per sweep at 20,000 files (closes #4349)
- **IOC list and the time window** — the list no longer shows IOCs from outside the case's time window after the last-import details load
- **Hourly case backups run again** — they were skipped for every case stored in the current database; only changed cases are copied (closes #4351)
- **Google Cloud logs in the review of a large drop** — app and agent logs are no longer listed as Cloud audit, so the warning about missing audit logs shows (closes #4340)
- **High events missing from the attack path** — container commands, snapshots, cloud storage reads and other techniques now have their stage (closes #4327)
- **New disks and snapshots in Google Cloud** — no longer High as a transfer to another account; a copy from another project or a share with an outsider is (closes #4330)
- **Slow imports at the super-timeline limit** — choosing the oldest rows to drop no longer reads the whole super-timeline, up to three times per import (closes #4333)
- **Google Cloud log entries with no payload** — read by the Google Cloud importer as an Info row with their labels, not as generic SIEM events (closes #4328)
- **Containers that allow privilege escalation** — that setting alone is no longer graded High as host access (closes #4314)
- **Evidence rows in a full AI prompt** — a row that finds no free seat no longer stops the next evidence rows (closes #4313)
- **Seats claimed by unseated rows** — a row that finds no seat no longer keeps out another row that shows the same evidence (closes #4321)
- **GKE add-on changes with host access** — the Info row names the workload and what gives the access, and two workloads are two rows (closes #4315)
- **Kubernetes impersonated calls** — the row names the account and groups a call impersonated, and each account keeps its own row (closes #4320)
- **Kubernetes debug containers with host access** — a `kubectl debug` container that can reach the host is High like the pod, and the row says why (closes #4311)
- **Application changes in the unified audit log** — a change made by an application joins its Entra privilege path, with the same grade from either Microsoft log (closes #4225, #4325)
- **Kubernetes workloads with host access** — a DaemonSet, Deployment, Job or CronJob whose pods can reach the host is High like the pod, and the row says why (closes #4308)
- **Google Cloud logs other than audit logs** — Cloud SQL, GKE, VM and request logs keep their message, host and own row, start at Info, and raise clear security lines (closes #4305)
- **GKE calls in GCP audit logs** — graded by the same rules as a Kubernetes audit log, with the cluster, namespace, object and role in the row (closes #4304)
- **Refused Kubernetes calls** — a call the API server refused is Low and marked as denied, and an anonymous command run in a pod that worked is High (closes #4303)
- **Single rows in the AI prompt** — a Medium or High row that shows something no other sent row shows gets a line in the synthesis prompt (closes #4294)
- **Matched part of a long web request** — a shortened match keeps its start, the part that each attack label matched and its end (closes #4295)
- **Record pointers of combined gateway rows** — a gateway row keeps every record pointer of the web server rows it takes in (closes #4296)
- **Computer of a combined gateway row** — the row names the same computer in any import order (closes #4300)
- **Records of two web servers in one row** — records on the same line of two servers' logs stay two records (closes #4298)
- **Web attack row and file event stay apart** — a file path that an attacker wrote in a request no longer combines the web row with a file event (closes #4302)
- **Hours with High rows in the AI prompt** — every hour that holds High rows gets a line in the synthesis prompt (closes #4148)
- **Folded rows say what they hold** — a folded row says how many records it holds and until when, and cluster callers stay apart (closes #4149)
- **Shortened rows keep the result** — a shortened row still says whether the action failed (closes #4150)
- **Refused Key Vault call** — shown as refused, not as a success (closes #4151)
- **Refused share access** — Windows, Hayabusa, Security Onion and the Kerberoast panel say when a share refused the access (closes #4152, #4174)
- **Counted cloud alert rows** — a counted row holds one alert, operation or GuardDuty resource, and a failed Azure call says why (closes #4154, #4210)
- **Storage key use** — reads, writes and deletes are counted apart after every key listing, each operation on one row only, and a refused listing reads as refused (closes #4155, #4175, #4224, #4240)
- **Defender PowerShell rows** — the command is shown, and an exclusion, a shadow-copy delete and a SAM hive save are High (closes #4161)
- **Script that only names a security setting** — no longer High (closes #4163)
- **Linux logs through Elastic** — audit and proxy logs shipped through Elastic keep their commands and connections (closes #4164)
- **Defender's own collection scripts** — Low, not Medium (closes #4165)
- **One Entra change in both Microsoft logs** — one row, and one application's privilege path is one summary row (closes #4166, #4180)
- **Azure role grant** — one row with its role and result, and Key Vault registration is Low (closes #4167)
- **Duplicate host names** — every clear pair merges in one press, a held run says so before the backup and any paid batch, and a synthesis stops at once when Presidio is down (closes #4168, #4189)
- **One finding per attacker action** — auto-flagged rows of one action are one finding, one person's process starts and scripts are one finding, and two accounts stay two (closes #4169, #4212, #4234)
- **False-positive marks** — a mark hides only the finding it was put on, not another account's or host's (closes #4170, #4192)
- **Failed Azure call and usual addresses** — a failed call no longer makes its address usual for a later VM extension write (closes #4173)
- **Linux audit rows kept apart** — failed and later successful runs, and different addresses, ports and accounts, are separate rows (closes #4177, #4183, #4190, #4194)
- **Failed Google Takeout job and Okta results** — a failed job is stored as failed, and each Okta event keeps its result (closes #4178)
- **Rejected script uploads** — a burst is Medium in a large streamed log too, a name sent with `::$DATA` is read as the server file, and indicators lead to their own rows (closes #4179, #4205)
- **Shortened text and secrets** — a cut in an event, finding, task, paste or import no longer sends part of a password, key or encoded block to the AI (closes #4182, #4211, #4222)
- **Cron housekeeping** — routine Red Hat and quoted cron jobs are Low, and a steady service check is not a port scan (closes #4184, #4197)
- **Security Onion Sigma alerts** — each alert shows its machine, address, time and the details of the event it matched (closes #4186, #4188)
- **CrowdStrike export record places** — third-party rows cite the record's place in the uploaded file (closes #4191)
- **Program named with `.exe`** — log clearing, backup deletion, service stops, credential listing and Run keys grade the same however the program is written (closes #4193, #4203, #4213)
- **Group Policy password file** — a read is reported whatever the computer is called (closes #4195)
- **Rule names on joined rows** — a joined row names every rule that matched, and a Chainsaw title shows the whole rule name (closes #4196, #4249)
- **Password-spray record places** — a spray row of a streamed or collected sign-in log cites each record under its own import (closes #4199)
- **Google Workspace exports** — activities saved one per line, in a CrowdStrike export, or as API pages one after another are all read (closes #4200, #4206)
- **Names that are not evidence** — a computer, transcript or scan template name no longer counts as collected evidence (closes #4202)
- **Azure Linux collector records** — commands with quotes, process titles, sudo commands and failed program starts are stored and graded whole (closes #4207, #4219, #4238)
- **Source file hash on more imports** — Defender, Okta, Graph, web, gateway, storage, firewall and flow log rows name their source file by its SHA-256 (closes #4214, #4228)
- **Refused Linux sign-ins and connections** — a refused sign-in for an unknown account is Medium, and audit rows show the remote address, the right direction and readable names (closes #4215, #4231)
- **Long commands that differ near the end** — two long osquery commands are two rows (closes #4216)
- **Different web commands on one page** — different commands or SQL statements are separate rows, and adding a Windows account this way is labelled (closes #4217, #4232, #4247, #4257)
- **Notes kept through a Sigma re-grade** — Azure result, look-alike and named-location notes stay, and a lowered grade is recorded in the change history (closes #4218, #4233)
- **PowerShell console history** — typed attack commands are graded like in a transcript (closes #4220)
- **osquery command rows** — shell history, crontab and container rows show and grade their command, and history rows stand at the time the command was typed (closes #4221, #4242)
- **Numbered accounts in Linux logs** — sign-ins, new accounts, sudo and su lines of accounts that differ only in a number are separate rows (closes #4204, #4223, #4239)
- **Start-Process commands** — a command started through `Start-Process` gets the grade and label of the plain command, and an old archive no longer hides an archive-then-upload pair (closes #4226)
- **Very long command lines** — no longer hold up an import (closes #4227)
- **Velociraptor shell history** — collected Linux and macOS shell history gets the grade of the imported history file (closes #4229)
- **Key Vault reads per identity** — a large cloud import counts secret reads for each identity, and a counted GuardDuty row says when its addresses differ (closes #4235)
- **Secrets in logs** — a database address with a password, and secrets in journal or audit logs, are Medium; a PuTTY key is hidden from the AI (closes #4236, #4254)
- **Readable Linux audit export** — `ausearch -i` output is imported with whole commands and times marked as local (closes #4237)
- **Google Cloud callers behind one service account** — each federated identity, person or pipeline has its own row, and the virtual machine summary names each one (closes #4241, #4258, #4266)
- **Passwords in commands** — hidden from the AI in account, database, SSH, curl, PowerShell, share, remote, scheduled-task and archive commands (closes #4243, #4256, #4265)
- **Falcon process rows** — a CrowdStrike Falcon process record joins the same process from Sysmon, Security 4688 or Chainsaw, and starts from two disk volumes stay two rows (closes #4248)
- **Collector's own activity** — text inside a PowerShell command or a process command line can no longer mark the row as the collector's own (part of #4260)
- **Older PowerShell log** — command records show their command, are separate rows and are graded like script blocks (closes #4252)
- **Account IDs in paths** — a user's whole account ID is masked in registry and Recycle Bin paths, and Entra account IDs are listed as indicators (closes #4253)
- **Long messages are masked before they are cut** — a password piped into an account tool is no longer left readable by the Jev grader or the entry-candidate list (closes #4267)
- **Collected shell history** — different commands stay separate rows, zsh-timed web scanners are tagged, and a path on a named host no longer reads as a scan (closes #4259)
- **Secrets in logs** — private keys and secrets in osquery, sysdig and shipped logs are Medium, and passwords written after a space and cut private keys are hidden from the AI (closes #4263)
- **Sudo commands and older su and SSH lines kept apart** — lines that differ only in a number or an address no longer join into one row (closes #4251)
- **Passwords in argument lists are masked** — a command stored as a list, repeated fields or comma-joined items no longer shows its password to the AI (closes #4261)
- **Command text no longer hides a Hayabusa row** — the collector check reads the fields of the record, not words inside a command (closes #4268)
- **A web-address password is judged alone** — the parameters behind it no longer change its grade (closes #4272)
- **Separate rows for separate process starts** — two starts of one command with different process IDs are no longer merged across tools (closes #4269)
- **Three PowerShell record gaps** — the collector’s own older-log records in both Chainsaw forms, long scripts that differ near the end, and script findings on older-log rows (closes #4260)
- **Whole bundled rule names** — a dash in a rule name no longer cuts the row title, and joined rows keep the name (closes #4264)
- **Copied collector note** — a script that holds the words of the collector note is no longer skipped by the script command, C2 settings and session readers (closes #4273)
- **Linux audit sudo account and watch keys** — a collector sudo row names the account, and several watch keys show by name and not as hex (closes #4250)
- **Passwords in audit lines, YAML lists and sysdig fields** — masked before the AI sees them (closes #4278)
- **Script command finding on pipeline records** — says what a 4103 or 800 record shows and does not call it script text (closes #4279)
- **Private keys in more logs** — keys in Sysmon, endpoint and SSM commands or printed one row per line are reported, and PowerShell variables filled from a command are not (closes #4276)
- **Audit report dates and event file** — `aureport` dates are read in either order or left without a time, and an event shows the program or watched file, not the loader or folder (closes #4255)
- **One finding for a command in two PowerShell logs** — the older log’s record no longer reads the text after a command as part of it (closes #4280)
- **osquery remote shells and row times** — a remote shell in an osquery command row is High, and event and sign-in rows stand at their own time (closes #4262)
- **Hunt titles are not evidence** — only a whole-artifact query or the one-computer Collect button counts, never words in a typed title or a computer name (closes #4208)
- **Health checks are not uploads** — `curl -f` and `wget -T` no longer read as file uploads, and `ncat --exec` in shell history is High (closes #4282)
- **Printed date and file folder in Linux audit rows** — an undated row shows its date as printed, and a bare file name shows its folder when the record proves it (closes #4281)
- **Collected shell history keeps its typed time and account** — zsh and bash times date the row, and the Linux or PowerShell lines of two accounts stay separate (closes #4275)
- **Private key lines masked** — a private key that a log shipper stored one row per line no longer reaches the AI in clear (closes #4277)
- **Linux `aureport` tables from the Import button** — recognised by their heading and read by the audit reader, not as a generic log (closes #4274)
- **Passwords fed to account tools and sudo are masked** — here-strings and `echo | sudo -S` are hidden from the AI, also in shortened rows (closes #4271)
- **Private keys in imported files and Watson pastes are masked** — the lines of a key shipped one per row no longer reach the AI when the text holds its first line (closes #4284)
- **Screenshot secrets painted by line and key block** — private keys, passwords after their option or label, and names of several words are painted over before a screenshot leaves (closes #4285)
- **Cut private key lines** — the piece of a key line that a length limit leaves is hidden from the AI too (closes #4287)
- **Options read per command** — a port check is no longer a remote shell, and an option of a later command no longer makes a download an upload (closes #4283)
- **Port checks inside `sh -c`** — the `-e` of a later command no longer makes a quoted or multi-line port check a remote shell (closes #4288)
- **Passwords piped to su or given in a here-document are masked** — also in shortened Falco, sysdig and persistence rows (closes #4286)
- **Azure script lines and ssh port checks** — commands on later lines of a script are graded, and port checks over `ssh` are no longer remote shells (closes #4289)
- **Here-document passwords in collected shell history** — `chpasswd` passwords in Velociraptor and osquery shell history are hidden from the AI in new imports (closes #4290)
- **Lone private key lines masked** — a line of a private key that is promoted alone from the super-timeline no longer reaches the AI (closes #4291)
- **One request in the gateway and IIS logs** — file-transfer rows of both logs become one row when IIS logs the gateway's request ID (closes #4172)
- **Last line of a promoted private key** — it is hidden from the AI also when it looks like words or its line breaks are written out as `\n` or `#012` (closes #4368)
- **Steadier tests** — two tests no longer fail at random: the drop folder waiting list (closes #4370) and the Watson question after a restart (closes #4369)

## [0.51.0] - 2026-12-25

### Added

- **Azure `Event` table** — Sysmon, PowerShell, System and Defender logs exported from Azure Log Analytics are read and graded as Windows events (closes #4120)
- **App that reads many mailboxes and sites** — an app that goes through five or more mailboxes, drives and sites in an hour gets one summary event, graded Low to High
- **OpenAI and Anthropic keys in logs** — a key written in a log, web address or command is Medium, as for AWS, GitHub and Slack (closes #4142)
- **Domain password set with `net user`** — setting the password of a domain account from the command line is Medium
- **Secrets shown in a PowerShell transcript** — a list of the files Windows keeps saved passwords in is Medium, and the private key of a Kubernetes login file is High
- **Command burst inside containers** — many different commands run inside the containers of one node within minutes become one High event, labelled `possible-aof`
- **Rule for sensitive files a website hands out** — a database backup, settings file or private key that a web server answered with 200 is now Medium instead of Info
- **Alert for many files moved through one web page** — ten or more server files named in requests to one page within ten minutes become one row that lists them
- **Label for a possible AI-agent attack** — AWS sweeps, command bursts under a server and database servers opening a shell get the label `possible-aof`, so you can filter for them; no grade changes
- **AWS role guessing** — an identity refused on 5 or more different roles in 10 minutes becomes one Medium summary event
- **AWS startup data read from many servers** — 5 or more servers in 10 minutes become one Medium summary event; Low when it looks like Terraform
- **AWS secrets read in bulk** — 10 or more different secrets in an hour become one Medium summary event; Low when it looks like Terraform
- **IIS log import** — IIS W3C logs (`u_ex*.log`) are read like Apache and nginx logs, with IIS's detailed status and the client behind a gateway
- **AWS identity refused on many actions** — 15 or more different refused actions in 10 minutes become one Medium summary event; Low when AWS web console calls are needed to reach 15
- **AWS address checking many identities** — 5 or more identities asking "who am I" from one address in 10 minutes become one Medium summary event
- **Database server opening a shell** — PostgreSQL, SQL Server, MySQL and others starting a command shell is Medium; their own archive and replication jobs are left out
- **Command burst under a web or database server** — 10 or more different commands in 5 minutes become one summary event, High for a database server and Medium for a web server
- **Attacker addresses raise their events** — label an IP address attacker and its Low and Medium events become High; removing the label gives each its own grade back (closes #4029)
- **Entra ID Protection risk in findings** — risky-user and risk-detection CSVs import without AI, and findings show each named account's risk (closes #4012)
- **Sign-in after failures or an MFA block is High** — an interactive Entra or UAL sign-in from elsewhere within 24 hours of 3+ failures or an MFA block gets its own High row (closes #4010)
- **Conditional Access named locations** — adding or widening a trusted location is Medium, addresses carry the location's name, and an MFA skip through one after an MFA block is High (closes #4011)
- **AI Agent Forensics covers 17 coding tools** — the scan adds Aider, Windsurf, Zed, Amp, Kiro, Goose, Continue and OpenClaw, and keeps their secret stores out (closes #3976)
- **AI Agent Forensics inventory lists every scanned tool** — Zed, Amp, Kiro, Goose, OpenClaw and Visual Studio Code now show as installed when present (closes #3979)
- **AI-agent rule pack carries the KapeFiles MIT notice** — the standalone pack now ships the licence of the globs it bundles (closes #3978)
- **IP2Location as a GeoIP backend** — setting the GeoIP URL to IP2Location.io looks IPs up there, with an optional key, and flags known proxies (#3942)
- **VPNDetection** — an optional IP provider that says whether an address is a VPN, Tor or a relay, as dated context only (closes #4040)
- **NetAPI compromised check** — an optional keyless IP and domain provider: IPs as context, a domain `malicious` only when its exact name is listed now (closes #3958)
- **Key Vault reads, upload probing, GPP passwords and extension pushes graded** — unusual secret reads, rejected script uploads, SYSVOL GPP password reads and extension pushes from new addresses are above Low (closes #3827)
- **App Gateway WAF join across uploads** — access and WAF logs imported as separate files are joined in either order, with an "N of M" verdict note (closes #3718)
- **App Gateway Sigma web grading** — App Gateway access rows are graded by the web-server Sigma rules with the status veto, and can be re-graded (closes #3719)
- **Defender XDR advanced-hunting CSV import** — the portal's CSV Export is read and graded by the advanced-hunting importer instead of the AI CSV importer (closes #3714)
- **Azure StorageBlobLogs import** — one row per storage request and a graded read summary per caller and container, so a SAS read burst reaches the forensic timeline (closes #3709)
- **Azure traffic analytics import** — flows with VM names and bytes each way, graded on threat verdicts, large outbound volume and denied-then-allowed (closes #3693)
- **Azure Application Gateway access and WAF logs import** — access and firewall logs become web requests and WAF detections graded by rule, joined per transaction (closes #3692)
- **Defender XDR sign-in, email and inventory tables import** — sign-in tables grade like Entra sign-ins, email tables join on the message id, inventory tables become searchable rows (closes #3688)
- **Microsoft Graph activity logs import** — credential, role, consent and Conditional Access changes are High, routine reads are grouped, bulk mailbox and drive reads summarised (closes #3689)
- **Drop folder decompresses any `.gz`** — a gzip that is not a cloud export is decompressed beside itself and imports on the next sweep, with an 8 GB limit
- **Azure DNS query logs import** — lookups are grouped; policy blocks, alerts, threat tags and tunnelling-shaped names are graded up, and queried domains become IOCs (closes #3691)
- **PowerShell transcript import** — transcript files and Log Analytics `PSTranscript_CL` rows become one event per command, graded like 4104 script blocks (closes #3694)
- **Nuclei scan results import** — Nuclei JSONL / JSON findings become exposure findings at scan time, with Nuclei's severity, CVE ids and the scanned hosts as IOCs (closes #3637)
- **Background-loading chip** — a header chip shows how many panels are still loading after the case opens, and says when the server is short of memory and loads them one at a time (closes #3626)
- **Detection rules refreshed** — Athar web rules re-synced (8 new passive rules, incl. the Virga C2 panel) and four TrailDiscover cloud calls added as search tags (closes #3628)

### Changed

- **Defender settings that PowerShell only read** — a PowerShell pipeline (event 4103) that only reads or prints Defender settings is no longer High
- **Windows' own per-user services** — the clipboard, Bluetooth and other services Windows copies at a logon are Info instead of Medium service installs (event 4697)
- **Replication requests of a directory sync server** — the all-day requests of one server in a Defender export are one High row with a count, so a real DCSync stands out (closes #4140)
- **Fewer repeats under a command burst** — the first five single commands of a database server's burst stay Medium, the rest are Low; the burst row names network scans

### Fixed

- **Event numbers of other Windows logs** — event 1102 or 104 of another Windows log is no longer shown as a cleared log (High) (closes #4133)
- **Time span of rows the cap dropped** — the import card's span covers every dropped row when some times have a fraction of a second or a UTC offset and others do not (closes #4126)
- **New secret on an application** — the check for a sign-in with a new secret also works when the secret was added to the application itself and the sign-in names no key
- **Windows' own display logons** — the "explicit credentials" logons (4648) Windows makes for its UMFD and DWM accounts are Info instead of Medium (closes #4141)
- **Windows Security logs exported from Azure** — SecurityEvent rows show their account, program, command line and address instead of joining into a few blank events (closes #4119)
- **File name in object access rows** — Windows events 4663 and 4656 now name the file that was opened
- **Windows event log saved as XML** — the field after an empty field is no longer lost
- **Who changed an account, in Defender rows** — a password reset or other account change names both the changed account and the account that did it (closes #4118)
- **THOR findings keep their first time** — a repeated finding whose lines use different time zones or fractions of a second now starts and ends at the right moments (closes #4116)
- **One row per Azure Run Command** — the Started, Accepted and Succeeded or Failed records of one command share a row with its name, result and duration (closes #4136)
- **Event that ended before it started** — start and end of an event built from several records now follow the real time when some records hold fractions of a second and others do not (closes #4113)
- **Repeated program launches in a Defender export** — the same program run again later, or by another user, stays its own event in the forensic timeline (closes #4112)
- **Defender commands started at the same moment** — two different commands with the same recorded time stay two events (closes #4109)
- **Question chat and automatic labels** — labels that a detection rule added are no longer shown to the AI as your own judgement
- **AI Agent Forensics, rules not run** — the cloud and network rules no longer say that import handles them, because it does not
- **Database server opening bash.exe or sh.exe** — SQL Server starting a Unix-style shell on Windows is now Medium and counted for a command burst, as cmd.exe is (closes #4094)
- **Imports over 2 GB** — the import is no longer shown as failed after its rows were saved, and the steps after it run (closes #4137)
- **Different keys sent to one web address** — in Apache, nginx, IIS and Application Gateway logs each key gets its own row, up to five for one client and page (closes #4146)
- **Command-burst rows with an odd host name** — a very long or multi-line host name no longer hides the list of programs (closes #4096)
- **STIX malware objects** — only a family a source really names becomes a malware object; GeoIP, AbuseIPDB and Shodan context tags no longer do (closes #4044)
- **Velociraptor netstat addresses** — netstat rows keep their source and destination addresses, and different remote addresses stay apart (closes #4079)
- **Recovered imports grade like normal ones** — start-up re-grade and recovery now flag look-alike accounts, grade deletion handles and update the hunt summary (closes #4080)
- **Redo after a failed import** — Redo no longer switches a failed attempt's duplicate list back on (closes #4084)
- **Undo for rename-only imports** — an import that only teaches a host rename, or only changes a location or caller name, records an Undo step (closes #4085)
- **IRIS tags keep the malware family** — family and classification tags go ahead of context tags, and a tag with a comma is no longer split in two (closes #4090)
- **Resumed import re-imports** — importing the same file again after a resumed import no longer adds its rows a second time (closes #4091)
- **Netstat grading** — established connections written as ESTAB or Established to outside addresses are graded Low, and internal ranges no longer count as outside (closes #4089)
- **Resume after a restart reads an Azure traffic file again** — it no longer reports success while the rows the start-up recovery removed stay missing (closes #4092)
- **Netstat process names** — Linux and MacOS Velociraptor netstat rows name the program holding the connection when the artifact nests it (closes #4097)
- **Older Linux netstat collections** — addresses and ports are read again from collections made by Velociraptor versions that nest them (closes #4099)
- **Super-timeline notes** — rows noted by a later import or rule show the same note in the super-timeline, without duplicate rows on re-import (closes #4086)
- **The import row limit keeps what surrounds an attack** — rows of equal grade are kept by how close they are to the file's High and Critical rows, not earliest first
- **Rows cut by the import row limit are reported** — the last import line and the activity log say how many rows are in neither timeline, and what to do
- **Web server opening a shell, in every Windows log** — the High grade now also covers Security 4688 records and Defender XDR exports, which it missed
- **Planted web pages in Defender logs** — a page the IIS worker wrote under a web root or in SharePoint LAYOUTS is High, as it already was from Sysmon
- **Resumed and recovered imports follow a renamed host** — rows the case already held move to the host's current name in both timelines (closes #4073)
- **A failed large cloud import no longer hides its records** — if its records cannot be removed from the duplicate list, the analyst is told and the next start cleans it up (closes #4071)
- **Named locations on every super-timeline row** — super-only Velociraptor imports and Azure traffic over-cap groups carry the location label too (closes #4066)
- **AI cannot rewrite imported evidence** — screenshot extraction and the MCP agent no longer change imported timeline rows (closes #4064)
- **AI readings named on raised rows** — an imported row a rule raised or paired only because of an AI-read row now says so, in both timelines (closes #4077)
- **Resumed imports record their import** — a resumed import now stamps its rows with import time and batch, so a named location added later labels them in both timelines (closes #4061)
- **Undo forgets the sign-ins an upload added** — a later sign-in import no longer judges rows from evidence you undid; Redo brings them back (closes #4063)
- **One super-timeline copy, named location or not** — large Velociraptor and streamed cloud imports write the location label, and a re-import adds no second row (closes #4054)
- **Resumed and recovered imports label older rows** — a new named location or caller name now reaches the rows the case already held, after a resume or a recovery (closes #4051)
- **A synthesis answer can no longer write evidence** — timeline rows in the AI answer are ignored, so imported rows are never added or rewritten by synthesis (closes #4056)
- **The first rows of a case stay in the AI prompt** — up to 15 of the earliest rows above Info keep their seats even when attack-time Medium alerts are waiting (closes #4052)
- **Secure Score rows are configuration, not activity** — a finding that cites only these rows is Low and says why (closes #4042)
- **A named location imported later labels both timelines** — the super-timeline copies of older rows now get the label too, and Undo takes it off (closes #4049)
- **Attack-time Medium alerts keep their place in the AI prompt** — older Low rows no longer take their seats, and the run says per host when the size limit still cuts some (closes #4041)
- **Derived sign-in rows read the same in both timelines** — rows rebuilt by a later import or an Undo update the super-timeline copy too (closes #4043)
- **A derived sign-in row says when later evidence no longer supports it** — the row stays, at High, with a note giving the reason in both timelines; the note goes if it qualifies again (closes #4048)
- **Large imports with one repeated address** — import time no longer grows with the square of the row count; a 20,000-row flow file takes about 6 s, not 20 s or more (closes #4032)
- **Log Analytics service principal and managed identity sign-ins** — the flat tables read their outcome, time, resource and tenant, so a rejected credential is Medium (closes #4023)
- **Capped sign-in history is disclosed** — the import note says when the sign-in checks did not read the stored history in full, even when no row fired (closes #4018)
- **Provider sign-ins stay out of error text** — a password or key held in a provider address is redacted in enrichment and customer-exposure errors (closes #4030)
- **Health check errors no longer show a provider sign-in** — also in MISP connection messages, and for a password holding `#`, `/` or `?` (closes #4033)
- **NetAPI no longer shown as reachable** — its health check sends no request, so the enrichment window and diagnostics say it was not contacted (closes #4019)
- **AI-agent direct uploads** — a `**` inside a location pattern no longer drops the file mask after it or widens the upload to every file (closes #3986)
- **KEV coverage list updated** — the 2026.12.22 snapshot is reviewed and 13 more server products are on the watch list (closes #4028)
- **Flaky cloud collection resume test** — the test waits for the first job to end before it resumes (closes #4013)
- **Routine VM extension completions** — a completion record takes the grade of its own operation's start record instead of always Medium (closes #4014)
- **Defender for Cloud alerts keep their name and VM** — Azure Activity Log alert rows import as their own High or Medium events, and a rejected Run Command keeps its script text (closes #4006)
- **Undo brings back older sign-ins** — sign-ins that a later-dated upload pushed out of the 7-day matching window return when that upload is undone (closes #4070)
- **Resumed imports grade like normal ones** — an import resumed after a restart applies the same caps, account flags, deletion grading and hunt summary (closes #4072)
- **Collection-time rows are not incident activity** — collector snapshot rows and transcripts no longer set the busiest period, a second wave or a dwell gap (closes #4007)
- **Synthesis sends an extension write's start row** — a completion row with no caller address hands its seat to the start row, which states the outcome (closes #4009)
- **App sign-in right after a new secret is graded** — a secret or certificate sign-in from a new address within 24 hours of the credential add is Medium, High for an attacker address (closes #4008)
- **Request item limit** — a request with more than 250,000 list items is refused before it can exhaust memory; evidence imports and `/push` are exempt.
- **Server package security updates** — 12 packages with known holes updated, including `cross-spawn` and `proxy-addr`.
- **Build and docs tool security updates** — small updates with security fixes for `form-data`, `js-yaml`, `postcss`, `source-map-js`, `brace-expansion` and `certifi`.
- **Test and build tool security updates** — vitest 5, vite 8, esbuild 0.28 and typescript-eslint 8.77 clear every known hole in the tools.
- **Telegram mirror refuses before saving** — a button press from a user off the allowlist is refused and audited before anything is written, and saved mirror records get length caps (closes #3971)
- **Auto findings follow Watson at once** — when Watson dismisses or demotes an AI finding, the auto findings it covers follow immediately, and undo puts them back (closes #3832)
- **Extension pushes compared by network** — an Azure VM extension write from a new address in a network the caller already uses is no longer Medium (part of #3836)
- **NEW badge host key pinned** — a test keeps the dashboard's NEW-event host key in step with the server's (closes #3972)
- **Word report is complete** — the .docx carries custody records, the notebook, hypotheses, playbook tasks and the other Markdown report sections (closes #3897)
- **HTML report parity** — report.html applies the compliance framework filter and carries second-look leads, coverage, model performance and lateral-path dismissals (closes #3898)
- **Timesketch re-push is safe** — a non-JSON upload reply fails the push, and the old timeline is deleted only after the new one is confirmed (closes #3899)
- **ClickUp, Notion and IRIS** — a non-JSON success page is reported as a failure, never as a created item with an empty id (closes #3900)
- **Drop-folder retry for zips, tool output and .btm** — hunt-zip members, offline collections, auto-run tool output and macOS .btm files reuse their stored copy after a restart (closes #3901)
- **AI preview on a new case** — the preview of synthesis, deep pass and second opinion no longer answers the storage-upgrade error (closes #3902)
- **Tagger and Sigma regex time limit** — a slow rule regex on a long command line is stopped at a time limit instead of stalling the server (closes #3903)
- **Shipped rules keep grading on slow machines** — shipped tagger and Sigma rules get a 1.5 s regex budget on long values; analyst-written rules keep the tight one (closes #3914)
- **Synthesis on very large cases** — building the synthesis prompt no longer freezes the server on cases with tens of thousands of findings (closes #3916)
- **Analyst view keeps its layout while loading** — sections hold their last height on reload instead of jumping 3–8 s after load (closes #3917)
- **Sensitive Access sees every file** — reads of different files by one process no longer fold into one row (closes #3919)
- **Sensitive Access deletion candidates** — file-access events stay apart and handle/delete events tied to a deletion are graded up (closes #3920)
- **Web Data Exposure sees web-server requests** — access-log rows take the declared host, and fetches of listed exposed files are promoted when a served location is declared (closes #3921)
- **Kerberoast chain** — an issued AES ticket reads as issued, not refused (closes #3922)
- **Intel retirement** — an assertion past its validity counts as expired in the recommendation (closes #3923)
- **Manual: report template sections** — says which templates carry Campaign Scope, Served Exposure, Kerberoast and Sensitive Access (closes #3924, closes #3929)
- **CrowdStrike search timeout wording** — sub-minute timeouts read in seconds on the server and the Run in Falcon card (closes #3925, closes #3928)
- **Velociraptor import refusal** — names the buttons the dashboard actually shows (closes #3926)
- **Audit-log export** — an API edit that omits the name keeps the saved name (closes #3927)
- **Web Data Exposure, any import order** — file evidence imported after the access log and the served location now promotes the matching fetch (closes #3931)
- **Drop-folder crash retry** — a single file or a batch member stopped just after it finished is no longer stored and logged to custody a second time (closes #3933, closes #3936)
- **Telegram Watson questions after a crash** — a question accepted just before a hard stop is answered once instead of dropped (closes #3934)
- **Telegram proposal buttons after a crash** — a press is recorded only after its decision is saved, so a replay no longer says "Already handled." for a pending proposal (closes #3935)
- **Telegram questions queued at a crash** — every accepted question is kept; after a restart each unanswered one shows with the "answer was lost" note in the dashboard and Telegram (closes #3938)
- **Watson Apply after a crash** — a proposal whose change is already in the case completes instead of refusing with "case changed" (closes #3939)
- **Telegram button presses at a crash** — an Apply/Reject press accepted just before a hard stop is decided once after the restart instead of being dropped (closes #3941)
- **Watson audit records after a crash** — a decision, search, launch or promotion whose activity record a hard stop lost gets it back at startup (closes #3945, closes #3946)
- **Telegram double press** — a press repeated while the first is still being handled says "Still being handled." instead of "Already handled." (closes #3943)
- **Deletion grading speed** — pairing file-delete events with their handles is no longer quadratic on large Security logs (closes #3949)
- **Web Data Exposure path check** — a file path that climbs out of the declared root with `..` is no longer listed as served (closes #3950)
- **Import receipt per host** — rows with the same time and message on different hosts are counted separately (closes #3951)
- **Input checks** — wrong-typed served-location fields, finding assignees and timeline offsets, and unknown finding ids, get a clear 400 (closes #3952, closes #3953, closes #3954)
- **KEV and NSRL import-file** — a device or over-size file is refused instead of stalling the server (closes #3955)
- **AI reports on a case closed mid-run** — six kinds of AI report write nothing into a case that was closed while they ran (closes #3956, closes #3959)
- **Drop folder on a closed case** — the drop status says files are waiting because the case is closed (closes #3957)
- **Narrative kept on an empty AI reply** — Generate no longer replaces the saved narrative with nothing, and says the model returned no narrative (closes #3961)
- **Manual view table** — the Lead, Executive, Report and Deep-Dive rows list the Data leaving panel (closes #3962)
- **Shorter import stalls** — the import merge and the import receipt yield between slices; the receipt step no longer blocks for seconds on a large case (part of #3964, closes #3965)
- **Closed-case drop warning without a reload** — open dashboards show that dropped files wait because the case is closed as soon as the sweep finds them (closes #3968)
- **Support bundle no longer freezes the server** — log redaction yields while it works, and a second request waits for the first (closes #3904)
- **Cancelled hunts** — a cancelled or deleted bundle hunt shows as cancelled, not pending, in the hunt outcomes (closes #3905)
- **Evidence-safety banner** — a flagged fragment with a line break can no longer forge a heading in the report (closes #3906)
- **Non-text list entries refused** — deploy-hunt techniques, AI Agent targets, MCP servers and super-timeline labels answer 400 instead of storing "[object Object]" (closes #3907)
- **Test notification** — a malformed channel id answers 400 instead of sending the test to every channel (closes #3908)
- **Tagger clear** — clearing when there are no tagger tags writes no activity line (closes #3909)
- **STIX bidi controls** — indicator names and descriptions mark right-to-left override characters like every other export (closes #3910)
- **Watson toolbar button** — announces whether the Watson panel is open to screen readers (closes #3911)
- **No crash on an unreachable host** — an outbound fetch (KEV import from URL, webhooks) to a host that cannot be reached now fails with an error instead of stopping the server (closes #3877)
- **KEV section in every report format** — the HTML and Word reports now include the CISA KEV correlation section (closes #3878)
- **Download-execution check on shellcode lines** — the stream-reference pattern no longer backtracks on long byte-array command lines (closes #3879)
- **Hunt regex cost** — a redundant leading or trailing `.*` is dropped and long fields are time-capped, so a two-wildcard hunt no longer stalls the server (closes #3880)
- **Import detection on padded files** — whitespace-heavy uploads no longer stall format detection and description clean-up (closes #3881)
- **False-positive removal** — removing a marker that does not exist answers 404 and changes nothing (closes #3882)
- **Resumed streamed imports** — the import summary keeps its line count and its truncation disclosure (closes #3883)
- **Drop-folder retry reuses its copy** — a file retried after a restart reuses the stored copy and the activity line says it resumed (closes #3884)
- **Drop-folder retry for large and batched files** — streamed files, text batches and compressed cloud-log batches also reuse their stored copy after a restart (closes #3894, closes #3895)
- **Jira and ServiceNow push** — a non-JSON success page is reported as a failure, never as a ticket with an empty key (closes #3885)
- **One server per cases folder** — a second server on a cases folder another live server holds refuses to start, in single-user mode too (closes #3886)
- **Bundle hunt auto-collect after restart** — the collect timer is re-armed from the stored time (closes #3887)
- **Deep pass preview on an empty case** — answers "no AI call" instead of the storage-upgrade error (closes #3888)
- **Watson reaction errors** — a timed-out or cost-limited reaction gets reaction wording, with no "send your message again" and no retry promise before a pause (closes #3889)
- **Damaged case database** — super-timeline, host-scope, login-graph and Sigma-coverage answer the named "damaged file" error (closes #3890)
- **Settings keep masked secrets** — saving the settings with a masked secret unchanged keeps the real value (closes #3891)
- **Hunt label lists** — only text labels are accepted; anything else answers 400 naming the problem (closes #3892)
- **Watson reaction status** — the dashboard no longer shows a reaction as due when your message already covered its events (closes #3893)
- **History-wipe rule cannot stall imports** — the tradecraft pattern no longer backtracks on long rm/truncate chains (closes #3861)
- **Second look preview on an empty case** — answers "no AI call" instead of the storage-upgrade error (closes #3867)
- **Push token and case.json owner-only** — both are written readable by the owner only, and an older token file is tightened on first use (closes #3863)
- **Hunt Workbench time limit** — queries with three or more open-ended wildcards are refused, and the limit is checked after every row (closes #3862)
- **Resumed imports are logged** — a resumed import writes its activity-log entry and an Undo step (closes #3866)
- **Defender hunting rows with a blank time** — kept as undated and counted, and a blank first row no longer reroutes the file to generic SIEM (closes #3865)
- **App Gateway negative status** — an impossible HTTP status no longer fails the whole import (closes #3864)
- **Bundle time-scope corrections** — a wrong-shape save answers 400 and keeps the saved corrections (closes #3869)
- **Damaged state files** — six more case files answer a named "damaged file" error instead of raw parser text, and a check stops new ones (closes #3872)
- **Handoff buttons keep focus** — Save handoff note and Publish handoff return keyboard focus to the button (closes #3870)
- **Watson reaction status** — the dashboard shows a waiting reaction only when Watson will really run it (closes #3871)
- **Investigation templates** — wrong-typed template fields answer 400 instead of being saved as text (closes #3868)
- **Watson reaction errors** — a failed automatic reaction no longer asks the analyst to send a message again (closes #3875)
- **Watson add-question wording** — an unknown answer says "Watson answer … does not exist" (closes #3873)
- **Unknown server set** — temporary-artifact routes answer 404 for a server set that does not exist (closes #3874)
- **Webhook push survives a restart** — the push answers only after the evidence and a resumable import job are saved (closes #3839)
- **NG-SIEM search stops at Close** — a search still running when the case closes is cancelled or discarded, never imported (closes #3840)
- **Narrative and deep pass respect Close** — a narrative or deep pass in flight at Close writes nothing into the closed case (closes #3837)
- **Athar title cap** — Shodan page titles are capped before rule matching, so a padded title cannot stall the server (closes #3838)
- **Push token stays home** — the case push token is left out of closed-case ZIPs and .dfircase exports (closes #3842)
- **Notification and audit-export secrets** — their config files are written readable by the owner only (closes #3849)
- **Demo mode hides the AI-CLI account** — the AI-CLI status checks are refused in demo mode (closes #3843)
- **Malformed saves refused** — a wrong-shape body to the tagger rules, Case Details, source trust or exposure targets answers 400 and changes nothing (closes #3841)
- **Impossible dates are undated** — year-first impossible dates and the SQL zero date count as unreadable times in the import note (closes #3844)
- **KEV digest flattened** — feed fields are flattened and capped before they reach the synthesis prompt (closes #3845)
- **Damaged KEV catalog** — read as empty, with the file named and a reload step, instead of a bare parse error (closes #3846)
- **Faster evidence-safety check** — URL, non-ASCII domain and email IOCs are checked in one pass (closes #3847)
- **Bidi-safe download names** — right-to-left controls are removed from case-named files and headers (closes #3851)
- **Analyst edits keep the AI version** — re-saving an edited Attack Path, Narrative or key answer keeps a waiting AI version (closes #3848)
- **Taken username** — adding a user under a taken name answers 409 "that username is already taken" (closes #3850)
- **Watson after a deleted case** — a message in flight when the case is deleted answers 409, not a 500 with a path (closes #3853)
- **Athar RE2 translation** — '.', '\s', multiline anchors and lookbehind follow RE2 (closes #3852)
- **Watson Auto chain limit** — only plain whole numbers are accepted (closes #3854)
- **Steadier dashboard header** — the header reserves its settled height, so reloads at a known width no longer jump (closes #3855)
- **Owner-only secret files** — .env and existing notification/audit-export configs are tightened to owner-only (closes #3856)
- **Damaged IOC allow-list** — read as empty for matching, with the file named, and never overwritten (closes #3857)
- **SIEM unreadable times** — impossible dates and the SQL zero date in SIEM imports count as unreadable times (closes #3858)
- **Push resume without duplicates** — a resumed CSV/log push repeats only the batch that was in flight (closes #3859)
- **Busiest period stops at the attack on cloud cases** — routine build rows no longer stretch the period, and the run warning says why the window was chosen (closes #3828)
- **Azure traffic analytics fleet egress** — bulk traffic from most hosts to one external address in a day grades each host Low with one Medium summary row; a standout host stays High (closes #3829)
- **Closed case gets no background AI writes** — Close or Archive stops running AI reviews and Watson rounds, and a late result is discarded (closes #3776)
- **Hunt collects wait for reopen** — a Velociraptor hunt collect is held while its case is closed and collected after reopen (closes #3777)
- **Crash-safe import rollback** — an import a restart cut off is rolled back before any new import starts, so a re-import never doubles or silently loses rows (closes #3778, closes #3803)
- **Case-id probing closed in team mode** — create, import and role routes no longer reveal whether a case you cannot open exists (closes #3779, closes #3820)
- **Report review on missing versions** — approve, self-approve and request-changes refuse a report version that no longer exists (closes #3780)
- **JSON 404 for unknown API routes** — instead of Express's HTML page (closes #3781)
- **Bidi controls visible in the HTML report** — right-to-left override characters show as markers instead of reordering text (closes #3782)
- **Unreadable times stay undated** — a record whose time is not a time imports undated, with a count, in every cloud and platform importer (closes #3783, closes #3806)
- **Crash-safe case delete** — a delete cut off by a crash is finished at startup instead of leaving a half-deleted case (closes #3784)
- **AI pill tells the truth after a restart** — no "up to date" over evidence that was never synthesized, or whose scheduled synthesis a restart cut off (closes #3785, closes #3818)
- **Handoff brief link safety** — link and image syntax in finding text is broken in the pasteable brief (closes #3786)
- **Faster evidence-safety check** — the report output is scanned once (closes #3787)
- **Empty Watson replies flagged** — a reply with no usable content is treated as unreadable (closes #3788)
- **Second-look preview cost line** — a preview with nothing to promote reports no AI call (closes #3789)
- **Watson answer lost to a restart is noted** — the unanswered message gets a visible "lost to a restart" note (closes #3790)
- **Hunt labels never widen a hunt** — a label the safe character set would change is refused (closes #3791)
- **Re-push recovers a deleted ticket** — Jira, ServiceNow and ClickUp file a new item when the remembered one was deleted remotely (closes #3792, closes #3815)
- **Hidden-character VQL refused** — the bare run and hunt routes answer 400 (closes #3793)
- **Malformed ids get 4xx** — five routes answered 500 for malformed ids and paths (closes #3794)
- **Asset override validation** — id and name lengths are capped and unknown asset types refused (closes #3795)
- **Readable 400 messages** — one line instead of a validation dump (closes #3796)
- **Bootstrap race answers 409** — the losing concurrent bootstrap gets 409 (closes #3797)
- **Damaged case files answer 409** — a damaged side file or database gets a named 409 instead of a crash (closes #3798)
- **Dots-only host names refused** — containment check answers 400 (closes #3799)
- **Athar RE2 anchors** — `\A` and `\z` stay text anchors under multiline mode (closes #3800)
- **KEV feed object fields** — skipped or blanked instead of failing the import (closes #3801)
- **Report defang bypass** — a URL IOC with a backslash is now defanged in Markdown, HTML and DOCX reports (closes #3807)
- **Watson token limit visible in Settings** — no longer masked as a secret (closes #3808)
- **Skip TLS verify shows its stored value** — a stored 1/yes/on loads as on (closes #3809)
- **Hunt Workbench suggestion picks** — a pick replaces the word under the caret and never glues onto the query (closes #3810)
- **View sort applied** — picking a view such as Triage applies its declared sort (closes #3811)
- **Less layout shift on load** — the disk banner and toolbar badges no longer push the dashboard around (closes #3812)
- **AI-off refusals visible** — the refusal shows where the analyst clicked, without restart advice (closes #3813)
- **Timeline sort arrows accessible** — 24x24 and readable; the AI agents button name matches its label (closes #3814)
- **Report version prune cleans up** — the pruned version's review-workflow file is deleted (closes #3805)
- **Monitors and SO-CRATES wait for reopen** — a live Velociraptor monitor and SO-CRATES results are held while the case is closed (closes #3804, closes #3816)
- **Second look and rule re-scan stop on close** — nothing more is written after the case closes mid-run (closes #3817)
- **Live monitors never skip rows** — a poll window over the row or output-size limit is split instead of skipped, with a warning only if one second does not fit (closes #3819, closes #3821)
- **Both outcomes of a cloud operation reach the AI** — an operation that mostly succeeded is no longer shown to synthesis as its failed rows only (closes #3824)
- **Auto findings follow the AI finding that explains them** — an auto finding covered by an AI finding that was dismissed or rated Low follows it, and returns on reopen (closes #3826)
- **Duplicate-host hold alert after import** — the "Analysis on hold" push is sent once per set of pairs, after the import finishes (closes #3822)
- **App Gateway WAF rows keep their own row** — a WAF row no longer merges into an unrelated access row from another file with the same record number (closes #3774)
- **Defender processes started through WMI** — `ProcessCreatedUsingWmiQuery` rows are graded and shown like `ProcessCreated`, with WmiPrvSE as the parent (closes #3745)
- **Collector-held merged rows** — a merged group of collector and matching EDR readings stays held at Info, and an unmarked merged row takes no text from collector members (closes #3768)
- **Zeek/Suricata DNS pre-grade** — a lookup a tagger rule raises survives the DNS shape bound and the DNS event budget (closes #3769)
- **Zeek/Suricata flow, TLS, web and SMB pre-grade** — raised rows survive each family's limits; rows left ungraded past a cap are counted in the import note (closes #3770)
- **Collector rows no longer hide real rows** — a collector self-scan or footprint row and a different Info row on the same file stay two rows, so a matching rule can raise the real one (closes #3764)
- **Large disk reads, Azure DNS and Google Workspace summaries grade with tagger rules before their own cuts** — SIEM, EVTX XML, Hayabusa, Azure and Workspace reads no longer cut a row a tagger rule grades High (closes #3752)
- **SIEM DNS answers past the variant bound grade with tagger rules before they fold** — a lookup whose one known-bad address a rule grades High stays its own row (closes #3765)
- **THOR self-scan rows in a Velociraptor collection stay at Info** — a finding on the collector's own files, collected through Velociraptor, is no longer raised into the forensic timeline (closes #3760)
- **THOR self-scan rows stay at Info after import** — a finding on the collector's own client or Tools tree is no longer raised into the forensic timeline (closes #3754)
- **Azure traffic analytics flows keep a tagger rule's grade** — the importer's own flow grading no longer overwrites a grade a tagger rule set (closes #3753)
- **Azure traffic analytics minimum severity is one decision** — kept and over-limit flows are floored on the same rows, so a rule-raised High flow no longer gets past a Critical floor (closes #3757)
- **Azure traffic analytics graded flows survive the group limit** — past 200,000 flow groups, a group graded above Info is still held (up to 10,000 more) (closes #3758)
- **Import run records name the rules that graded** — the record names the tagger rules pack the import graded with, not the pack active when it was written (closes #3747)
- **THOR and Azure DNS imports grade with tagger rules before their own event limit** — a finding or lookup a tagger rule grades High is no longer cut by the importer's own limit (closes #3746)
- **Tagger-graded rows survive the event cap and severity floor** — imports grade with the content tagger before the row cap and the minimum severity, so a raised row is not cut first (closes #3727)
- **Defender advanced-hunting sign-ins feed spray and MFA-fatigue detection** — user sign-ins from these tables count like Graph exports, and a sign-in held in both counts once (closes #3713)
- **Defender process command lines graded** — shadow-copy or backup deletion is High; encoded PowerShell, temp paths and uncommon built-in tools are Medium (closes #3744)
- **Entra permission names stay whole** — failed, revoked and self-grant permission rows keep the whole permission name, the grantee and the consent reach (closes #3742)
- **Entra credential rows stay whole** — certificate and secret add/remove rows keep the whole key id, key name and app on every outcome (closes #3743)
- **Entra role and owner names stay whole** — eligible, failed and self-grant role rows and failed owner adds keep the whole role or owner name (closes #3723)
- **Azure DNS lookup counts read from text** — an ASIM `EventCount` of 100,000 or more given as text is counted, not read as 1 (closes #3730)
- **Same-id recreate debounce test is stable on slow runners** — the test drives the debounce on a fake clock (closes #3741)
- **S3 precursor join finds a stored change in a large case** — an access key's earlier privileged change still joins when it is stored past the first 5,000 forensic rows (closes #3739)
- **Azure configuration snapshots are skipped, not imported** — ARM resource lists are refused on upload, or moved to `_skipped/` with a line that says what they are (closes #3731)
- **Azure traffic analytics threat join across uploads** — an NTAIpDetails file imported on its own re-grades the flows already in the case, and the other way round (closes #3724)
- **Azure traffic analytics over-cap flows reach the super-timeline** — ordinary flow groups past `DFIR_MAX_EVENTS` are searchable instead of dropped (closes #3725)
- **PowerShell shadow-copy creation recognised** — CIM and WMI calls that create a shadow copy are read like `vssadmin create shadow` (closes #3728)
- **Synthesis budget favours the attack burst on large cloud cases** — the busiest suspicious period keeps half the anchor seats, and operations exported twice reach the model once (closes #3708)
- **Azure Activity operations get their own synthesis seat** — a rare Run Command, VM extension or vault-secret read is no longer crowded out by thousands of routine repeats (closes #3732)
- **Suspicious cloud sign-ins before the attack burst keep their seats** — Medium-or-higher sign-ins outside the busiest period get up to 20 seats, one per account and address (closes #3733)
- **Offensive tools and Defender detections graded up** — Defender antivirus detections and Rubeus, Certify, Mimikatz and secretsdump runs are High; SharpHound is Medium (closes #3707)
- **Entra grant rows keep who received the grant** — a role, permission or owner grant shows its target to the AI even when a Sigma title makes the row long (closes #3706)
- **Drop-folder runs of small exports merge with one save** — small Defender, SIEM and cloud activity files are saved once per batch instead of once per file, about twice as fast (closes #3676)
- **Drop folder never fills the evidence disk** — a dropped `.gz` or large hunt result is written only when the disk keeps 1 GB free (closes #3673)
- **Faster imports into a large case** — merging a file into a case with correlation-trigger rows takes about half the time, with the same results (part of #3676)
- **No freeze from the playbook, asset graph, host ranking and IOC-risk panels** — on a large case they compute in small steps, so the server keeps answering (closes #3664)
- **No freeze from the Known Unknowns panel** — its host ranking and collection directives compute in small steps instead of one long block (closes #3666)
- **Faster evidence graph** — a quadratic duplicate check is gone and the panel and playbook build it in small steps (closes #3667)
- **No freeze from the cockpit story** — the story computes in small steps on every cockpit open and card action (closes #3668)
- **Faster playbook match** — the technique sequence is indexed once, with identical results (closes #3669)
- **Sliced work no longer pays a clock read per item** — loops over many cheap items read the timer every few items, so tagging and the sliced panels finish sooner in total (closes #3671)
- **Faster timeline gap detection** — each timestamp is parsed once, with identical gaps (closes #3672)
- **KEV coverage list updated** — Broadcom-filed vCenter and ONLYOFFICE are watched; VMware Tools and Broadcom-filed ESXi are excluded (closes #3663)
- **Hunt-folder restart test is no longer flaky** — the test waits for the stopped sweep's file moves before restarting (closes #3658)
- **Live updates wait out a busy server** — a slow case read says "server busy — waiting for the case state" and keeps waiting instead of giving up (closes #3677)
- **Reconnect catch-up no longer leaves panels stale** — after a reconnect, the case-state refresh is retried if it hangs and never runs twice beside a live update (closes #3679)
- **Repetitive cloud exports no longer refused as a gzip bomb** — the streamed cloud import's decompression-ratio limit is raised from 100× to 1,000×
- **No server freeze while a large case opens** — events arrive from the database in small pieces instead of one reply that froze the server for 11-14 s (closes #3660)
- **No server freeze while a large case's IOC badges load** — the badge read now arrives in small pieces instead of one huge reply that froze the server for 10-30 s during the open (part of #3660)
- **Background-loading chip backs off on a busy server** — after its server check runs out of time it waits 10 s, then 20 s, before the next (closes #3656)
- **A large case no longer runs the server out of memory** — a case read starts only when its memory fits; if it never does, the panels answer busy (part of #3625)
- **A large case opens faster on a machine short of memory** — panels that reuse the case copy the server already holds no longer each wait 30 s for memory (closes #3625)
- **A drop file waiting for a tool no longer restarts an import every poll** — an unchanged raw file with no auto-run tool is looked at once and keeps its banner (closes #3624)
- **Clicks no longer wait behind live refreshes** — the dashboard's background reloads stay within four of the browser's six connections (part of #3620)
- **Clicks no longer wait behind the dashboard's own reads** — reads the dashboard sends by itself share four of the browser's six connections, also while a large case opens (closes #3620)
- **Panels keep loading while the server is busy** — a read told "server busy" gives its background connection back while it waits to retry, so other panels still load (closes #3623)
- **Sigma rule descriptions no longer stall the server** — the description head is stripped once per rule, not once per rule × count (closes #3616)
- **The Now panel follows the case's time scope** — its story, stage and decision cards use the active window like every other panel; "is there evidence at all" stays case-wide (#3618)
- **Unapplied scope dates are shown** — when the date fields differ from the active window, the scope chip says "new dates not applied — press Apply" and Apply is outlined (#3621)
- **The asset graph says when it failed to load** — a failed load shows an error line with Retry instead of "No assets yet"; a failed refresh keeps the last good graph (closes #3634)
- **The Word export no longer crashes on a large case** — a very large report gets a clear "too large for Word, use HTML or Markdown" answer instead of a stack overflow (closes #3633)
- **Fifteen more panels say a failed load failed** — they show "Could not load" with Retry, and never show the previous case's data (closes #3642)
- **Panels stay blank while their read is out** — the notebook, live monitors and pinned strip no longer say "nothing here" before their answer arrives (closes #3648)
- **Very large reports no longer overflow the stack** — the Markdown, HTML and Word reports and the AI agent run report build on a case with very many shared-host links (closes #3643)
- **A too-large Word export is refused at once** — the refusal comes before the report is built, not after ~2 minutes, and no longer loses to "server busy" (closes #3644)
- **A refused export stays on the dashboard** — Word, deck, CSV, ATT&CK layer and STIX exports show the server's message instead of a page of raw JSON (closes #3646)
- **Report failures show the server's reason** — HTML, Markdown and PDF report errors show the server's text, not just "HTTP 500" (closes #3649)
- **Past 200 waiting drop files, no import loop** — an idle poll no longer re-sweeps every waiting file once more than 200 wait (closes #3629)
- **A removed drop file leaves the banner** — a waiting file deleted from drop/ is dropped from the banner on the next poll (closes #3635)
- **The drop banner counts every waiting file** — "350 raw files dropped — showing the first 200" instead of a flat 200 (closes #3647)
- **"Run tools on these files" picks tools like the drop sweep** — files only SO-CRATES can take go to SO-CRATES, and an SO-CRATES-only setup no longer answers 501 (closes #3636)
- **A large case opens without seconds-long server stalls** — the customer-exposure domain scan, the account scan and duplicate asset-graph builds are cut down with identical results (closes #3619)
- **No IP fragments in breach lookups** — an asset recorded as an IP address or reverse-DNS name no longer becomes a "customer domain" sent to breach providers (closes #3650)
- **The anonymizer's account scan is faster** — it reads the word before an account with the same backward walk as #3619, output unchanged (closes #3651)
- **The Geo Map source filter follows the case** — it lists the loaded case's sources and no longer keeps the previous case's (closes #3652)
- **Switching cases mid-load keeps the loading overlay up** — picking a second case while the first is still loading no longer closes the new case's overlay before it has loaded (closes #3654)

## [0.50.0] - 2026-12-13

### Added

- **On CISA KEV in event details** — a CVE a matched Sigma rule names is marked "on CISA KEV" (with known ransomware use) in the event's details, with a small KEV badge on its timeline row (closes #3601)
- **KAPE imports carry a host** — the Import button asks once per import which machine its hostless KAPE CSVs came from, and a KAPE output folder named after a host the case already knows supplies it; USN-only webshell writes now reach Possible Entry Points (closes #3610)
- **SharePoint LAYOUTS webshell writes** — a page dropped in SharePoint's LAYOUTS folder by the IIS worker or a script host, or a ToolShell page name (`spinstall0.aspx`), is graded High/Medium, and the Possible Entry Points (KEV) panel now lists SharePoint (closes #3603)
- **KEV product coverage check** — a weekly job opens one issue when KEV entries arrive for server products the Possible Entry Points panel does not recognise yet (closes #3606)
- **Possible Entry Points (KEV)** — exploitation-shaped activity on a host running Exchange, Confluence or MOVEit Transfer lists that product's KEV CVEs as unverified candidates, with a collect-the-build step (closes #3598)
- **KEV match from Sigma CVE rules** — a matched Sigma rule written for a CVE now links it to CISA KEV in the AI digest and report, even when no log line names the CVE (closes #3597)
- **Case password in the New case dialog** — optional, typed twice; the case is created already locked and opens unlocked in the creator's browser for that session
- **GUID temp folders shortened in the Client Baseline confirm list** — `\temp\{GUID}` instead of the full random folder name
- **Client Baseline confirm list layout** — the table fits the screen with set column widths, wrapped paths and a compact Hosts cell
- **Temp-file grouping in the Client Baseline confirm list** — Group by program folds randomly named `.tmp` files under one heading per prefix
- **Client Baseline confirm list sort** — order by fewest or most hosts, or by name; Group by program no longer adds a heading for a one-file group
- **Attack Path out-of-scope labels** — hosts marked out of scope are labelled in the hop line, steps and Hosts view, with a button to hide their Hosts rows (closes #3436)
- **Bundle CPU limit** — each Velociraptor bundle carries a hunt CPU limit (10–100%), changeable per run on Fleet Collection
- **Refresh labels button** — the bundle run form re-reads the client list on demand; one "no labels" note instead of two
- **Hunt Workbench time limit setting** — `DFIR_HUNT_QUERY_TIMEOUT_MS` (default 5000, max 60000) and a timeout message that shows how to narrow the query (closes #3457)
- **Copy as VQL** — a bundle's hunt or offline collector as VQL to paste into a Velociraptor notebook, for when DFIR Companion cannot reach the server

### Changed

- **Windows bundle names** — the built-in Best Practice and Big Hogs bundles are now "Best Practice - Windows" and "Best Practice - Windows - Big Hogs", matching the Linux and macOS bundles
- **Client Baseline confirm list** — one row per file (session temp folders and evidence families folded, no `.lnk`), extension/evidence/text filters, Group by program, faster load (closes #3427)
- **Athar rules re-synced** — 92 more fingerprints for C2, offensive-tool, remote-access, AI-infrastructure and phishing hosts in Shodan enrichment; ARTEX brand lines kept (closes #3405)

### Fixed

- **KEV match from Sigma reads only the rules that matched** — text in a record that merely looks like a Sigma rule line no longer links a CVE to CISA KEV; older imports switch over on a Sigma re-grade (closes #3613)
- **KEV entry points: Exchange spelling** — the panel now lists Exchange CVEs CISA files as plain "Exchange", such as ransomware-linked CVE-2021-42321 (part of #3606)
- **Large Hayabusa timelines import from the drop folder** — a Hayabusa JSON Lines file over the size cap (such as a held Velociraptor hunt result after Import anyway) is read line by line instead of moved to `_failed/` (closes #3594)
- **Saved imports stay imported** — an import whose save landed is no longer reported failed when its notice or store reply fails, so a retry does not import it twice (closes #3587)
- **Tagger run records match their grading** — the automatic tagger takes its rules hash, rule-pack label and rules from one read (closes #3588)
- **Run tagger records match their grading** — the manual Run tagger takes its rules hash, label and rules from one read (closes #3590)
- **Tagger replay refuses changed rules** — a replay grades with the rules it records and refuses when the rules changed since the check (closes #3592)
- **Cloud-stream imports name their starting rules** — a streamed cloud import's history entry names the rules that pre-graded its rows (closes #3591)
- **Rolled-back import tag cleanup retries** — a failed batched import retries its tag cleanup, and its log no longer advises a button that clears other imports' tags (closes #3589)
- **Faster synthesis context with many flagged IOCs** — synthesis, Watson, reports and the intel-only cap search the timeline once instead of once per IOC (closes #3571)
- **Faster Duplicate hosts actions** — Merge, Dismiss and Undo read only the logon rows instead of the whole case (closes #3562)
- **Cancelling the password prompt closes the open case** — after a password is set, Cancel no longer leaves the case readable on screen
- **Panels say "Loading" on a case's first open** — Attacker Sessions and 37 other case panels show "Loading this case's data…" instead of a bare "—" while a big case loads
- **Case password asks you to type it twice** — a mistyped password can no longer lock you out of the case
- **IOC provenance on large cases** — the chain panel fetches only the IOC you open, the badges read only graded rows and stay cached until the case changes, and the all-chains answer no longer fails with a 500 (closes #3503)
- **Provenance chain for a very common IOC** — an IOC named in nearly every row opens in seconds instead of over a minute; same 25 rows and "more not shown" count (closes #3528)
- **Version numbers read as extensions** — the Client Baseline confirm list no longer shows ".37029" for an installed program named "… - 14.52.37029"
- **HijackLibs import hardening** — a forged ExpectedLocation pattern can no longer stall the import; unsafe patterns grade Medium (closes #3482)
- **Host Scope loading placeholder** — the panel shows "Not loaded" instead of "Loading scope…" forever when the first case load stops early (closes #3480)
- **Now panel refresh cost** — the Host Scope view is built once and shared with the Now panel until case data or a scope decision changes (closes #3479)
- **Host Scope decision speed** — a decision reads the case once instead of twice, and not at all right after the panel loaded (closes #3448)
- **Attack Phases loading message** — lifts under fast live updates instead of staying on "Loading this case's data…" (closes #3471)
- **Held upload names** — two held uploads whose names clash keep separate copies; a small upload no longer deletes a held one (closes #3475)
- **Import note for held uploads** — no longer says none could be imported when some uploads were only held over the size limit (closes #3476)
- **Client Baseline loading line** — shows "Loading client baseline…" instead of a blank box; the panel request queue reports running/waiting counts (closes #3450)
- **Host Scope retry** — a decision retried after a lost answer is recorded once in the decision log (closes #3449)
- **Hunt Workbench host and source lookups** — `host.name =` finds hosts known only from the event target and `event.source =` matches every source; existing cases re-index on the first such hunt, and the timeout hint suggests both again (closes #3470)
- **Now story leaves out out-of-scope hosts** — the story is built without hosts ruled out of scope and says how many events it left out (closes #3469)
- **Now story card names the right machine** — a stage card's time and host come from its headline event, not the stage's earliest one (closes #3455)
- **Hunt Workbench ioc= finds text indicators** — IPs, hashes and domains named only in an event's description or message match `ioc=` in both timelines, index-backed; older cases index them on the first such hunt (closes #3456)
- **Hunt Workbench ioc= follows IOC source events** — `ioc=` also returns the events a case IOC was extracted from when the saved text no longer names it (SIEM message past the 600-character cut), in both timelines (closes #3460)
- **Super-timeline on a big case** — draws an answer even while a newer identical request is on its way, and the list says it is loading instead of showing "—" (closes #3453)
- **Now panel: out-of-scope hosts labelled** — a host marked out of scope is labelled on the Story so far cards and span strip, AI on or off (closes #3447)
- **Settings save keeps .env lines apart** — the file now ends in a line break, so a line added later can no longer merge into the last saved setting
- **Server, storage & logs heading** — disk-space, log, bind and undo settings no longer appear under "Evidence drop folder"
- **Host Scope decisions while saving** — the pressed host shows Saving… until the board reflects it, and a second press no longer records the decision twice (closes #3443)
- **AI pill after a restart** — a job a server restart stopped (e.g. an import with AI off) no longer shows a red "AI: error"; the pill names the job and says to resume or re-run it
- **Client Baseline confirm list: one row per program name** — every folder of a program on one row, NUL-padded `.lnk` names left off (closes #3435)
- **Client answer cap** — a save or CSV import past 20 000 client answers is refused with how many were not saved, instead of silently dropping the newest; CSV rows past the read limit are reported (closes #3430)
- **Hunt export via Import** — a Velociraptor hunt export zip imported with the Import button goes to the drop folder instead of a SO-CRATES prompt (closes #3424)
- **Size holds for Velociraptor imports by id or link** — a pasted hunt id, flow id or Uploaded Files link, and a bundle hunt's uploaded reports, now hold results over the hunt artifact size limits for Import anyway / Skip
- **Athar dash before a character class** — a rule with a range dash right before a named class is now read the way the rule engine reads it, or refused, never silently narrowed (closes #3421)
- **Per-run CPU limit below 1** — over the API, any per-run CPU limit below 1 (negatives included) means no limit instead of the bundle's saved limit (closes #3422)
- **Out-of-scope hosts stay hidden** — a scope-window change or an unrelated finding no longer flags out-of-scope host decisions for review; the review badge shows why (closes #3419)
- **Run with no case** — Run and Create collector on Fleet Collection say "Connect to a case first" instead of doing nothing
- **Beacon grading with unrecorded sources** — a public destination reached by rows with no source host reads Medium "source not recorded", not High "rare" (closes #3411)
- **Installed mobile app offline** — opens offline instead of a blank page; the sanitizer script is kept with the offline shell (closes #3414)
- **Relative-time parity** — a test keeps the mobile and dashboard "how long ago" rules in step (closes #3412)
- **Dashboard at 1024 px** — no sideways scroll, long hashes wrap in timeline rows and cockpit cards, issue numbers gone from labels, raw-only uploads update the status line, no misleading restart hint in Query Translator errors (closes #3408)
- **Watson header on screen** — expand and close buttons stay reachable with Velociraptor connected (closes #3410)
- **Raw-evidence banner readable in the light theme** — its background now follows the theme instead of a fixed dark brown
- **Scope panel loading text** — Scope & Clearance says "Loading scope…" while it waits its turn, not a bare "—"

## [0.49.0] - 2026-12-07

### Added

- **LTH Linux bundle** — runs [Linux Threat Hunting with Velociraptor](https://github.com/mmrjb/linux-threat-hunting-with-velociraptor): syncs its artifacts to the server, hunts them with the usual targeting and builds its notebooks; misplaced upstream files are named in the run log and the download cache stays bounded (closes #3396, closes #3397)
- **Offline collector from a bundle** — **Create collector** on a bundle card has the Velociraptor server build an offline collector for that OS and CPU, with a random, own or no password, build history and a verified download; large bundles fall back to a Generic collector, and results over the drop-size limit still import (closes #3336, closes #3356, closes #3376, closes #3377, closes #3378, closes #3384)
- **Clean up temporary Velociraptor artifacts** — preview and remove the query artifacts finished hunts left on the server, with an optional daily cleanup (closes #3334)
- **Overlapping log exports count once** — firewall, syslog, Zeek, cloud flow, identity, EDR, detection-tool and Linux log imports skip records the case already holds, so overlaps no longer double log-in counts or Data Leaving bytes (closes #3294, closes #3361)
- **Data leaving the network** — a panel and report section that add up bytes per host, process and external destination, open the events behind each number, and say "volume unknown" without byte telemetry (closes #3235)
- **FortiGate and PAN-OS / GlobalProtect logs without AI** — VPN log-ins become logon events, traffic rows network events, threat rows keep the device severity (closes #3237)
- **Athar match raises linked events** — a suspicious Athar verdict on an IP raises its linked events to High and promotes up to 50 linked raw events, each with the reason (closes #3169)
- **Athar service fingerprints from Shodan data** — the Shodan lookup tests the Athar rules against each service Shodan saw, without contacting the host; the last two upstream rules now ship too (closes #3168)
- **Hide out-of-scope hosts** — a forensic-timeline toggle hides out-of-scope hosts' events; nothing is deleted (closes #3344)
- **Bulk decisions in Duplicate Hosts** — dismiss every pending pair, or merge every unambiguous pair, in one click (closes #3341)
- **Evidence requests with a UTC window** — a request names its period, partial imports leave the rest open and named, **Copy request** gives plain text for a third party (closes #3231)
- **Published shift handoffs** — freeze the brief and note with time and author; both shifts see one shared "since handoff" list (closes #3239)
- **Containment per host and account** — record isolated, reimaged and clean hosts and disabled or reset accounts with proof; new High+ activity after "verified clean" is flagged (closes #3230)
- **Re-scan after a rules update** — after a YARA, Hayabusa, Chainsaw or Velociraptor CLI rules update, one click re-scans earlier files and imports only new matches (closes #3175)
- **Google Vertex AI provider** — every AI role can call Gemini on Vertex AI with Google Application Default Credentials (closes #3155)
- **Faster finding triage** — assignee picker, bulk status and assignee, and keyboard triage of the findings list (closes #3219)
- **Track a collection lead** — turn a second-look lead into a linked Playbook task (closes #3212)
- **Explicit-credential lateral paths** — a 4648 on the source confirms a target network logon that records no workstation or IP (closes #3091)
- **False-positive preview** — see which questions reopen, which next steps lose support and which hypotheses change before saving a mark (closes #3233)
- **Evidence trail in event details** — Windows logons and M365/Azure events show source file hash, record locator, field origins and source records (closes #3234)
- **Finding origin in reports** — each finding says Rule-based, AI synthesis or Watson, and the disclaimer says when AI was used (closes #3227)
- **Edit the Attack Path and key-question answers** — analyst edits are marked, logged and kept by synthesis, with a newer AI version to compare (closes #3215)
- **Record hunts you ran yourself** — Found something / Found nothing / Could not run on every hunt card, counted in the Hunting Profile (closes #3222)
- **Artifact not on this server** — hunt cards calling an artifact the server lacks are marked, and Deploy waits for an edit (closes #3211)
- **Event text is evidence, never instructions** — every AI pass gets evidence in markers it cannot fake and is told to treat it as data (closes #3238)
- **AI preview leak marks follow the masking policy** — phone, card and national ID values are marked, and only categories that are masked (closes #3213)
- **Release OCR smoke test** — release builds fail if screenshot OCR cannot read a known word (closes #3257)

### Changed

- **Beacon candidates name the process; High needs rarity or bad reputation** — High now means a bad threat-intel verdict or a destination only 1–2 hosts contact (closes #3391)
- **One relative-time rule** — every "how long ago" rounds down the same way; an unreadable or future time reads "unknown" (closes #3393)
- **Collection bundles** — Best Practice runs filtered Autoruns and tunneling-tools detection and drops CondensedAccountUsage; Linux Triage adds Autoruns

### Fixed

- **Mobile time and offline banner** — rounds down, hides future times, and a bad cached time no longer hides the offline copy (closes #3401)
- **Future last-seen is not online** — a Velociraptor client seen "in the future" reads unknown and is left out by Online only (closes #3400)
- **Collector password and build** — password file owner-only, a clipboard warning on Copy, clearer password wording, Cancel on a closed case, and the import names its build (closes #3357, closes #3358, closes #3359)
- **Bundle hunts honour labels** — include and exclude labels are no longer dropped when the hunt also names the OS (closes #3387)
- **Velociraptor artifact list on large servers** — no longer exceeds the 4 MB gRPC limit (closes #3381)
- **Synthesis focus keeps severe hosts** — hosts with Critical/High events take the AI's focus slots before noisy Medium hosts (closes #3389)
- **Synthesis** — rows re-graded during a run stay re-graded, a hypothesis-step failure no longer fails a saved run, and skip-if-unchanged sees corrected fields (closes #3205, closes #3206, closes #3214)
- **Beacon jitter setting honours 0** — no longer silently becomes 20 (closes #3390)
- **False positives leave the Now story and Scope & Clearance** — a marked event no longer makes an attack-chain stage or confirms a host (closes #3342, closes #3363, closes #3364)
- **Search narrows Scope & Clearance** — toolbar search filters its host table and gap list (closes #3343)
- **Undo after import** — Undo takes back exactly its own import (same-reading, cancelled, Tools batch, MCP or external tool), keeps analyst edits, and a re-import afterwards no longer doubles super-timeline rows (closes #3339, closes #3340, closes #3352, closes #3353, closes #3370, closes #3371, closes #3372, part of #3361)
- **Import activity** — every import path writes one activity entry; a repeat import logs "already imported — nothing new" (closes #3366, closes #3367, closes #3368)
- **Resume an AI-triaged import from the committed row** — no repeated or skipped rows (closes #3293)
- **Second look** — searches the whole window instead of its first 500 rows, about 4× faster with flat memory, and previews once and only when shown (closes #3290, closes #3345, closes #3351)
- **IP- and IPv6-named hosts kept apart** — a host named by an address is that exact address in client lookups, own-infrastructure, IOC corroboration, correlation, detectors and requests; internal IPv6 is not external (closes #3311, closes #3316, closes #3317, closes #3324, closes #3331, closes #3332)
- **Same short host name in two domains** — ws01.east and ws01.west stay separate in correlation, host-pairing detectors and clock skew; dismissed Duplicate Hosts pairs are never joined (closes #3202, closes #3245, closes #3247, closes #3248, closes #3250, closes #3272, closes #3274)
- **JNDI pairing on incremental merges** — pairs as on a full merge (closes #3273)
- **Closed case refuses writes** — writes that waited for the lock are refused once the case closed; Watson history respects the deleted-case guard (closes #3191, closes #3327, closes #3347, closes #3348, closes #3349)
- **Concurrent writes wait their turn** — MCP agent merges, incident-type apply, hunt conversion, bulk assign and held-file decisions no longer overwrite each other or analyst edits (closes #3291, closes #3295, closes #3319, closes #3328, closes #3329)
- **Collection time windows** — Collect on host keeps the request's UTC window, timeouts are never time bounds, and overlapping collections never swap queries (closes #3312, closes #3322, closes #3323)
- **Hunt suggestions** — hunts already run or reported stay excluded, and only hunts that plausibly tested a hypothesis exhaust it (closes #3208, closes #3209, closes #3309)
- **Hunt workbench** — notebook note uses the run on screen, CSV name says what it covers, case switch clears the result, Cancel works after a replaced run (closes #3220, closes #3221, closes #3264, closes #3271)
- **Negative answers** — an empty hunt launched before the window end settles nothing; the re-collect step says to use All time (closes #3204, closes #3269)
- **Chain of custody** — receipts and Watson attachments hash original bytes, Verify fails unreadable artifacts and lists unrecorded files, the manifest is atomic, and SO-CRATES uploads show as sent (closes #3180, closes #3181, closes #3182, closes #3223, closes #3241, closes #3242, closes #3243, closes #3256, closes #3270)
- **Independent observations** — finding confidence, IOC risk and the Signal-only lens count independent sources, not parsers or tool names (closes #3203, closes #3244, closes #3259)
- **Merged readings** — lineage is kept with an EDR primary, and re-imported hidden readings fold onto their row (closes #3260, closes #3261)
- **Reused Windows record numbers** — no extra timeline row (closes #3201)
- **RDP-lateral 4648 note** — names the target and calls it an attempt (closes #3200)
- **Firewall IOC list keeps the threats** — allowed traffic no longer fills it (closes #3296)
- **Importer detection** — short CSVs, sshd logs and syslog excerpts are no longer read as YARA; auditd with a node= prefix is detected (closes #3240, closes #3263, closes #3369)
- **Collection sources without a broken link** — offline-collection sources show as text (closes #3365)
- **Executive Incident Brief** — each finding shows status, confidence and caution (closes #3216)
- **Tickets and exports** — dismissed findings use the effective severity, a Jira project change files a new issue, audit export waits for acknowledgment, STIX keeps its created time (closes #3192, closes #3196, closes #3198, closes #3199)
- **Backups, restores and damaged files** — failed backups and restores leave no mixed state, damaged analyst files and the case-id ledger are salvaged, migrations and retention are logged and safe (closes #3179, closes #3183, closes #3185, closes #3186, closes #3187, closes #3188, closes #3189, closes #3190, closes #3254)
- **Heavy reads** — remaining whole-case reads are gated, the capture counter reads the cached tail, Verify runs once per case (closes #3194, closes #3195, closes #3267)
- **OCR** — works in the portable build and fails at once when its worker crashes (closes #3197, closes #3258)
- **Console capture and screenshot source** — newest response wins, empty results and page changes clear old rows, a changed tab discards the source (closes #3217, closes #3218, closes #3249)
- **Dashboard errors and drafts** — red 10-second error toasts, failed finding saves revert, notebook drafts kept per case, live view survives panel errors (closes #3225, closes #3226, closes #3228, closes #3229, closes #3251, closes #3252)
- **Event selection banner clears** — after a bulk false-positive mark (closes #3346)
- **Mobile cache** — a refused or locked case is not shown from cache; sign-out clears it (closes #3224)
- **Team mode** — the wrong-case banner no longer blames your extension, and ingest pings go only to users who can read the case (closes #3193, closes #3268)
- **AI query length** — queries over 20,000 characters are dropped, never cut; Watson says so (closes #3207, closes #3266)
- **Finding tasks** — refreshed when a finding gains events, IOCs or techniques (closes #3210, closes #3265)
- **Custom-tool arguments** — an escaped quote in a quoted value is refused clearly (closes #3177)
- **Windows drop-folder file-swap check** — compares large file IDs exactly (closes #3313)
- **CI secret scanners** — retried image pulls, no false hostname hits (closes #3292)

## [0.48.0] - 2026-12-01

### Added

- **Threat-hunt mode** — hunt case type with hunt framing for the AI, "seen on N of M hosts" grading, admin-only client baselines, "new since last hunt", a hunt summary report and Convert to incident (closes #2670)
- **AI Agent Forensics** — check endpoints for tampered AI coding agents (poisoned instruction files, rogue MCP servers, hooks) with ai-dfir-toolkit YARA/Sigma rules through Velociraptor (closes #2690)
- **AI Agent Forensics run status** — Running / Finished / Stopped cards with endpoint counts, live re-check, plain-English downloads and warnings (closes #2898, closes #2924)
- **AI Agent Forensics findings filters** — filter by grade, rule and endpoint, with readable matched text and secrets redacted (closes #2911, closes #2912)
- **AI Agent Forensics picker Refresh and Online only** — re-read the client list and show endpoints seen in the last 15 minutes (part of #2898)
- **AI Agent Forensics evidence detail** — file and preserved-copy hashes, per-rule Sigma coverage, activity-log entries (closes #2722)
- **AI Agent Forensics report section** — the case report lists each run with inventory, matched text, hashes and Sigma coverage (closes #2721)
- **AWS Bedrock AI provider** — every AI role can call Bedrock over the Converse API with the AWS credential chain, a profile or a Bedrock API key (closes #3112)
- **Azure OpenAI and Claude in Microsoft Foundry** — new `azure` provider with deployment endpoints; Foundry Claude via the `anthropic` provider (closes #3111)
- **Cloud AI platforms guide** — the manual says which route works for Azure, Bedrock, Vertex AI and Claude through Claude Code (closes #3113)
- **Watson Telegram mirror** — `/dfir mirror on` mirrors Watson's case chat to a Telegram chat; allowlisted users can ask Watson from there (closes #2647)
- **Telegram Apply / Reject buttons** — decide Watson proposals from the chat, recorded as "(via Telegram)" (closes #2712)
- **Shared Telegram rate limit** — alerts, replies and the Watson mirror share one per-bot limit, alerts first (closes #2711)
- **Telegram mirror follow-ups** — shared masking tokens, replies to "Mirroring started" ask Watson, an outage-gap notice (closes #2708, closes #2709, closes #2710)
- **Import finished notifications** — one channel message per finished upload, drop batch, Velociraptor import, cloud collection or SIEM search, with counts (closes #2978)
- **Wildcards and IP ranges in custom entities** — `prod-*`, `svc_*` and CIDR ranges such as `10.20.0.0/16`, with too-broad entries refused (closes #2946)
- **Edit, archive and delete threat-hunt clients** — rename, change default server set, archive, or delete when no case is linked; all audited (closes #2941)
- **New client from New Case** — the instance administrator creates a client from the New Case Client box (closes #2735)
- **Held hunt results** — oversized Velociraptor results (over 50 MB per PC or 200 MB across PCs) wait in `drop/_held/` for Import anyway / Skip (closes #2746, closes #2753, closes #2755)
- **Velociraptor hunt exports in the drop folder** — a hunt `.zip` or folder imports one copy of each artifact with the client's host (closes #2714)
- **Cancel a running bundle hunt** — Cancel can also stop or delete the hunt in Velociraptor; pickers read include / exclude labels (part of #2863)
- **Hunt zip progress in Jobs** — files done of total, the current file and an ETA (closes #2742)
- **Sliding sign-in** — activity extends a team-mode session up to `DFIR_AUTH_SESSION_MAX_HOURS` (default 7 days) (closes #2717)
- **Hidden panels load on reveal** — panels in a hidden section skip case open and live refreshes until shown (closes #2854)
- **Clear button in the case name box** — one click empties the box (part of #2870)
- **Demo case completed** — Chain of Custody populated and a PsExec lateral movement path shown (closes #3022, closes #3024)

### Changed

- **AI Agent Forensics quieter on developer machines** — hits in the agents' own working data grade Info; instruction files and MCP configs keep their grade (part of #2719)
- **AI Agent Forensics finishes inside its time limit** — whole-disk Sigma checks are opt-in and results import once every endpoint finishes (closes #2907)
- **Lateral movement paths follow who connected to whom** — built from network logons and remote-service installs naming a source host (closes #3085)
- **Client approvals by Amcache hash and verified signer** — only unsigned enabled Autoruns entries grade Low (closes #2731)
- **Threat-hunt items** — startup items, scheduled tasks and UserAssist folder IDs group with Prefetch / Amcache as one item (closes #2748, closes #2749, closes #2750)
- **Hunt size limits per file** — held over 50 MB (one PC) or 200 MB (several PCs in one file), never summed across PCs (closes #2805)
- **Faster hunt export imports** — one hunt-wide copy per artifact instead of one file per client (closes #2810)
- **Import memory guard re-measured** — 36 KB heap per event, so a 4 GB heap holds about 115,000 events (closes #2814)
- **LiteLLM counts as external** — list on-box models in the new `DFIR_AI_LITELLM_LOCAL_MODELS` (closes #3124)
- **Blank AI key or base URL fields count as unset** — they fall back to the provider's saved value, never another vendor's key (closes #3123, closes #3132)
- **Dev heap sized from the machine** — half the machine's memory, 2–8 GB (closes #2855)
- **Upstream rule check** — watches AICodingAgents.tkape and the nine AI agent KapeFiles targets (closes #2723, closes #2866)

### Fixed

- **Anonymizer: glued values** — IPv4, IPv6, phone, card, e-mail and account values glued to words, digits, SIDs or each other no longer reach the AI in clear (part of #3088, #3163, #3172)
- **Anonymizer: seeded calls** — a call with saved discoveries no longer masks less than a fresh call (part of #3088, #3163; follow-up #3178)
- **Anonymizer: IPv6 spellings** — addresses ending in `::`, with a dotted IPv4 tail, after a label or `Evtx::`, are one token (closes #2953, closes #2990, part of #2973)
- **Anonymizer: stored credentials and secrets** — DefaultPassword in registry, reg add, PowerShell and JSON shapes, and glued vendor keys, AWS keys and JWTs are redacted (part of #3088)
- **Anonymizer: encoded commands** — glued, doubled, JSON-escaped and second blobs are read and masked (closes #3095, closes #3110, part of #3088)
- **Anonymizer: custom values and known names** — custom values, known hosts and domains with glued digits, dates or underscores stay masked and restore exactly (closes #2991, closes #3105, closes #3150)
- **Anonymizer: speed** — long domains and long runs of masked values no longer stall masking for seconds or minutes (closes #3055, closes #3152)
- **AI requests refuse redirects** — keys and evidence never go to another host (closes #3158)
- **Bad AI base URL** — refused when a call is made, fails at once, and no longer stops the server (closes #3159, closes #3170)
- **Prompt descriptions keep host names whole** — no half-name escapes masking (closes #3151)
- **Report defanging covers URL paths** — IPs and case domains in a URL path, query or fragment are defanged (closes #3118)
- **Reasoning models accept the token limit** — resent once with `max_completion_tokens` when `max_tokens` is refused (closes #3157)
- **Azure and Bedrock setup** — the wizard offers Bedrock; a blank Azure key is named before anything is sent (closes #3166, closes #3167)
- **OCR** — a stalled read stops after 5 minutes; a missing thread helper logs one warning (closes #3145, closes #3153)
- **Watson** — citation links jump to the row, reactions and the first star survive a restart, and a re-enrolled endpoint launch retries once (closes #2774, closes #2986, closes #3137, closes #3138)
- **Held Watson rows** — survive a restart and stay under their own paste (closes #2918, closes #2930)
- **Locked case asks for its password** — instead of redirecting to a missing sign-in page (closes #3129)
- **Interrupted reanalyze --reset restores the case** — Ctrl+C puts the prior case state back (closes #3146)
- **Shared short host names stay unlinked** — not merged into one fleet client (closes #3141)
- **Explicit-credential logons (4648)** — the target's address is no longer stored as the source (closes #3096)
- **Attack Path Hosts view** — a multi-host step appears under each host (closes #3082)
- **Demo case details** — PsExec event, ransomware host names and Attack Path step 9 corrected (closes #3023, closes #3086, closes #3098)
- **Notifications** — drop-folder, SO-CRATES and local-tool imports send their counts once, with the real error on failure (closes #2982, closes #3008, closes #3036, closes #3042, closes #3064)
- **Cloud Collection panel** — refreshes after account changes and shows a just-started collection (closes #3103, closes #3104)
- **Case switch shows only the new case** — no previous-case panels, filters, answers or banners after a switch or a cancelled load (closes #2894, closes #2900, closes #2904, closes #2940, closes #2943)
- **Old action answers stay out** — a cancelled load or A→B→A switch no longer paints stale results in any panel (closes #2915, closes #2929, closes #2933, closes #2937)
- **Rows always graded before demote** — rows an import, hunt or Watson paste stamped but did not tag are graded at the next import or start (closes #2852, closes #2888, closes #2890, closes #2891, closes #2909)
- **Hunt cards** — settle warnings, read-not-imported lists, interrupted and partial collects are reported correctly (closes #2817, closes #2835, closes #2838, closes #2841, closes #2849, closes #2889)
- **Hunt live check with parameters** — a `$parameter` query reports the missing value instead of a server error (closes #3130)
- **Very large client lists** — a cut Velociraptor client list is flagged, and AI Agent Run finds endpoints past 100,000 clients (closes #2880, closes #2887)
- **Hypotheses panel** — load failures say so; a switch or cancel clears the old case's cards and hunt links (closes #2840, closes #2843, closes #2847, closes #2848)
- **Large imports** — SIEM / EVTX XML over 32 MB and drop files over 512 MB stream; big Velociraptor imports no longer exhaust memory or the call stack (closes #2812, closes #2813, closes #2823, closes #2827)
- **Dashboard stays responsive during a large import** — merge, index and tagger work in slices (closes #2716, closes #2789)
- **Rolled-back bulk import keeps older raw rows** — a failed batched import no longer evicts existing super-timeline rows (closes #2816, closes #2829)
- **Archive and delete safety** — archives are on disk and verified before a delete, never overwritten, and refused for open or reopened cases (closes #2758, closes #2759, closes #2784, closes #2786, closes #2787, closes #2800, closes #2801)
- **Drop folder and import-from-path** — a file that grows mid-read or is too large gets a clear refusal; a crash-looping file moves to `_failed` (closes #2785, closes #2815, closes #2830, closes #2834)
- **Case ids are never reused** — even after a folder is removed by hand (closes #2858)
- **AI off blocks every AI button** — all model-calling actions refuse with "AI is off" (closes #2757, closes #2826)
- **Clear refusal messages** — duplicate-host holds, hypothesis changes and locked AI Agent Forensics say why instead of a raw code (closes #2798, closes #2828, closes #2832, closes #2837)
- **AI Agent Forensics runs** — find enrolled endpoints, valid artifact names and queries, keep matched files on older servers (closes #2920, part of #2876, #2877, #2879)
- **AI Agent Forensics hosts** — two clients with one host name stay separate; filed runs survive sweep retention (closes #2734, closes #2740)
- **Clearer importer titles** — renamed binaries, DetectRaptor Applications, SAM accounts, HijackLibsMFT, Hayabusa via Velociraptor, Malfind and EventData rows name what happened (part of #2862, #2864, #2869, #2871–#2874, #2878)
- **Velociraptor host suffix kept whole** — long rows keep "@ HOST" (closes #2881, closes #2885)
- **THOR via Velociraptor without scanner noise** — status lines and Debug listings are no longer imported (closes #2884)
- **Collection Plan counts THOR collected through Velociraptor** (part of #2868)
- **Diagnostics and Push menu** — Diagnostics counts AI work in flight; the Push menu refreshes after a server-set save (closes #3142, closes #3143)
- **Ask AI for similar** — says when AI is off or the search failed, and works from the false-positive dialog (closes #3032, part of #2865)
- **False-positive "also mark"** — suggests only events with the same result (part of #2859)
- **Heavy-read gate** — has a memory budget and shares queued identical reads (part of #2856)
- **Client Baseline panel** — standard layout, a clear download policy and which parts fill themselves (closes #2736, part of #2808)
- **Toolbar and layout** — full toolbar labels when they fit, View menu on screen, custody and banners fit a phone (closes #2883, closes #2919, closes #3080, closes #3149)
- **Result tables scroll from the keyboard** (closes #2923)
- **Telegram button tokens** — 128-bit, checked in constant time (closes #2897)
- **Push and MISP** — one push at a time per case; a failed MISP lookup no longer duplicates (closes #2775, closes #2776)
- **Damaged case files** — corrupt case, state, AI-switch and database files are named instead of a raw error (closes #2760, closes #2768, closes #2783, closes #2794)
- **Suzaku rules on one row in Detection rules** (part of #2809)
- **Cancelled enrichment** — no longer repaints the status pill (part of #2984)
- **Security hardening** — small fixes from the 2026-11-20 and 2026-11-21 QA rounds (part of #2780, #2791, #2796)
- **Test reliability** — flaky ENOTEMPTY, Watson mirror, Windows timing and nightly AI tests fixed (closes #2782, closes #2797, closes #2807, closes #2964, closes #3171)

## [0.47.0] - 2026-11-19

### Added

- **Watson case agent** — per-case investigation chat pinned beside every view, with a Key Questions board
- **Watson answers free-form questions** — cited answers, Add to open questions, New thread; full chat history kept and searchable
- **Watson writes findings, next steps and report text** — each waits for Apply, carries a Watson badge and the approver, and has Undo
- **Watson demotes or dismisses disproved findings** — with reason and Undo; in Auto, High/Critical changes wait for approval (closes #2682)
- **Watson manages next steps** — marks a step done or changes its priority (#2643)
- **Watson Approve and Auto modes** — per-case, audited; Auto applies writes and launches single-host collections, never fleet hunts
- **Watson Auto follow-up chain** — up to 3 safe single-host collections in a row; your next message resets the count
- **Watson Auto holds raw-cited writes** — writes resting on super-timeline or paste rows wait for approval
- **Watson runs Velociraptor** — VQL cards (Launch / Reject) for collections and fleet hunts, checked against a reviewed read-only list
- **Risky Watson queries need your approval** — a red warning and a second confirm; Auto never launches them
- **Best Practice artifacts are safe for Watson** — the built-in Best Practice bundle (not Big Hogs) is on Watson's safe list
- **Watson CrowdStrike search cards** — Watson proposes CQL searches on Next-Gen SIEM; Run or Auto imports the rows (closes #2666)
- **Watson searches the super-timeline** — up to 2 targeted searches per question; cited rows are promoted with the Watson badge and Undo
- **Watson looks up forensic-timeline events** — up to 200 by finding, event, time, host or text, never the super-timeline
- **Watson tool calling** — up to 10 lookups per question, each masked, cost-checked and listed on the card
- **Watson reads pasted files in known formats** — graded like an import; tagger promotions wait for approval
- **Watson reacts to your work** — reviews imports, notebook edits and stars after a quiet window (`DFIR_AI_WATSON_REACT_DELAY_SEC`)
- **Watson writes in ASD-STE100** — chat, cards and notes use Simplified Technical English
- **Watson question changes stand out** — changes it made on its own stay marked in yellow until you click them
- **Filter Watson's boards** — Key Questions by status, Next steps by priority, saved per browser (#2677)
- **Stop Watson** — a stop icon ends a running answer; all viewers see when Watson works; a resend is not paid twice
- **Watson model dropdown** — Settings lists the provider's models for Watson
- **Watson pinned to the right of the dashboard** — rail, open or full screen on every view
- **Watson logo on the toolbar button** — Watson's own mark; an open panel shows as a pressed button (#2680)
- **Watson timeline sent first and cached** — sized from the model window and prompt-cached across rounds (closes #2675)
- **One masking map per case** — a masked token means the same value in every AI call of the case (#2662)
- **Prompt-cache savings shown** — in Diagnostics and on each Watson reply (#2665)
- **Burst coverage question** — a system Key Question lists command lines hidden behind "+N more" until findings cite them (closes #2681)
- **Run CQL hunts on CrowdStrike Next-Gen SIEM** — Run in Falcon imports the rows as evidence, with time, row and timeout caps (part of #2666)
- **NG-SIEM connection Test** — step-by-step sign-in/Write/Read check, named failure reasons, `DFIR_CROWDSTRIKE_SIEM_CA`, Open in Falcon (closes #2685)
- **Five more main evidence sources** — Carbon Black, Wazuh, SentinelOne, Cortex XDR and QRadar get hunts in their own language (closes #2667)
- **Velociraptor re-import reads only what changed** — Import those reads only cut-short, failed or grown artifacts (closes #2700)
- **Large Velociraptor JSON Lines imports** — notebook exports detect as Velociraptor and large files stream from disk (part of #2705)
- **Server-ready banner** — an ASCII banner with the dashboard URL marks when the server is listening (#2698)
- **TrailDiscover re-port** — 12 new AWS CloudTrail operations as tag-only rules (#2650)

### Changed

- **Velociraptor hunts refuse hidden characters** — control, zero-width and text-direction characters are refused in any launched VQL
- **Velociraptor collection output limit raised to 400 MB** — new `DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT` default (#2701)
- **NG-SIEM Test capped, Open in Falcon pinned** — 5 Tests per minute; Falcon links go only to real console hosts (closes #2695, closes #2696)

### Removed

- **"Ask the LLM" retired** — Watson answers free-form case questions; `/dfir ask` and the AI preview now go to Watson

### Fixed

- **Watson Auto moves on instead of stopping** — an item idle for two rounds or waiting for a person is set aside; Auto stops only when all need new evidence
- **Watson Auto counts each search once** — no double-counting, and a search is never repeated (#2655)
- **Watson keeps the most significant events** — a full case view cuts the least significant rows, not the latest (#2660)
- **Watson toolbar button collapses to its icon** — in the icons-only toolbar, like the other buttons (#2661)
- **Watson with no case** — sending or pasting says so and keeps the text; the post-import note no longer asks to approve 0 rows
- **Watson names in exports** — the redacted export and the support bundle mask the names Watson masked
- **Watson masks hosts in raw row text** — a host named only in a raw row or paste is masked
- **Watson rechecks before every send** — the AI switch and the case-closed state are checked before each call
- **Watson fail-closed note is accurate** — it no longer claims a citation count it could not check (closes #2634)
- **Watson changes in the CSV report** — the findings CSV shows the change, prior grade, approver, reason and cited events (closes #2691)
- **Notice when a Watson verdict stops matching** — the Investigation Log notes a reworded or vanished finding (closes #2693)
- **Claude Code CLI makes one request per call** — it is offered no tools, so a Watson call no longer costs 2–4 requests (closes #2676)
- **Quiet period before collection** — a gap ending on the collector's own row is Info, with no "log tampering" finding (closes #2684)
- **Long waits before collection** — a 6h+ wait before collection no longer raises a dwell or waves finding (closes #2688)
- **Hypothesize gaps on collection gaps** — the prompt calls a collection-closed gap a quiet period (closes #2687)
- **DetectRaptor Webhistory hits** — each event names the category and domain, with URL, title, user and browser (#2703)
- **Velociraptor settings follow the open case's server set** — the label and Reconnect use the open case's set
- **Import progress strip stops** — when every file in a batch is refused (#2704)
- **SIEM settings check the case** — returns 404 for an unknown case, like the search itself (closes #2673)
- **Faster SIEM search card** — the default range reads only High and Critical events (closes #2672)
- **Stale connection banner clears** — "live updates unavailable" goes away once a state read recovers (closes #2630)
- **Live notice counters are released** — forgotten with a case's last subscriber (closes #2631)
- **AWS SDK and @smithy/core bumped** — to the current clean releases (closes #2341)

## [0.46.0] - 2026-11-13

### Added

- **Live cloud collection** — CloudTrail (S3 trails or 90-day history), Microsoft 365 audit log, Entra, Azure Activity and GCP audit logs collected as manifest-backed evidence (part of #2313, part of #2314, part of #2315)
- **Durable cloud collection jobs** — resumable Cloud Collection panel; every page SHA-256'd into an append-only manifest; complete, partial or failed results (closes #2311)
- **Cloud collection quotas and window splitting** — pre-check estimates, capped windows split, a per-tenant Microsoft query budget, disclosed cutoffs (closes #2312)
- **Cloud account vault** — AWS accounts, Microsoft tenants and GCP projects in their own Settings tab; secrets sealed with a separate key file (closes #2307)
- **Per-case cloud accounts** — in team mode only writers of the attached cases see or use an account; the public demo refuses cloud routes (closes #2308)
- **Cloud credentials end with the case** — closing offers Delete or Keep, archive and delete always remove them; held-credential list with audit and custody (closes #2347)
- **Cloud account read check and minimum policies** — Check access tests one read per source; minimum AWS, Microsoft and GCP policies shown at add time (closes #2309)
- **Cloud TLS and proxy settings** — cloud SDK traffic follows `DFIR_CLOUD_CA`, `DFIR_CLOUD_INSECURE` and `DFIR_CLOUD_PROXY_URL` (closes #2310)
- **GuardDuty findings** — collected live from every detector region or imported, graded by GuardDuty severity with MITRE from the finding type (closes #2361)
- **AWS region picker** — collection walks the account's enabled regions; untick regions, skipped ones disclosed (closes #2363)
- **Drop folder batches small CloudTrail files** — up to 100 `.json.gz` per grading pass, Undo step and analysis run; SANS 504 lab 883 s → 314 s (closes #2540)
- **Million-row cloud imports** — large and gzip cloud exports stream from disk with bounded, disclosed output (closes #2303)
- **Cloud record dedup** — re-imported or overlapping cloud exports add no duplicates; conflicts flagged; aggregates page back to source records (closes #2301)
- **Cloud export recognition** — Log Analytics, MES mailbox audit, CloudTrail console CSV, Graph audit records and Azure diagnostic exports reach the right importer (closes #2302, closes #2304)
- **Mailbox rules, OAuth grants and MFA state** — MES CSVs import as state observed at collection; forwarding, hiding rules and risky scopes grade above Info (closes #2305)
- **Cloud tool compatibility matrix** — manual page mapping MES, DFIR-O365RC, Log Analytics, Azure, AWS and GCP exports to importers (closes #2300)
- **Cloud detections graded from the record's own parameters** — audit bypass, POP/IMAP, impersonation, DLP removal, MFA cleared and more; dry runs and failures excluded (closes #2604)
- **Terraform note on CloudTrail rows** — rows whose user agent claims Terraform say so; tag-only, grades unchanged (closes #2607)
- **AWS account weaknesses** — root without MFA, routine root use, no Object Lock, S3 data-event gaps; in Cloud Coverage, a CSV and a report section (closes #2560)
- **Trusted sources: ours / responder** — label an IP, access key or principal; its routine rows get a hideable trusted-activity label, grades unchanged (closes #2561)
- **Cloud identities as IOCs, with analyst labels** — IAM users, keys and attached policies become IOCs; label IOCs attacker / ours / responder / unknown (closes #2543)
- **Collector footprint tag** — the collector's own read calls are tagged `dfir-collector`, with a Hide collector calls switch (closes #2487)
- **Failed AWS reads folded per principal** — after 10 failed read-only calls the rest fold into one Medium event; writes never fold (closes #2481)
- **One synthesis seat per distinct cloud operation** — on an over-budget cloud timeline each unseen operation gets a row before repeats (closes #2585)
- **Look-alike M365 account and app names** — a new user or app named like Microsoft, the tenant or an admin is High (closes #2557)
- **Azure caller names** — a service-principal caller shows the name learned from Entra uploads when exactly one is known (closes #2490)
- **MFA fatigue detection and cloud rule gaps** — denied MFA prompts then a success is High; new AWS/GCP and Microsoft-Analyzer-Suite rules (closes #2306)
- **Suzaku CloudTrail rules** — Yamato Security's ~740 CloudTrail Sigma rules bundled with their own switch and severity floor; Sigma gains `exists` (part of #2499)
- **Sigma grades Microsoft 365 and Azure Activity** — Suzaku M365/Azure and SigmaHQ Azure Activity rules graded at import (closes #2500)
- **Sigma grades Google Workspace** — Suzaku and SigmaHQ Workspace rules graded per event at import (closes #2522)
- **Suzaku rule updates** — check, review, install and roll back newer Suzaku rules, each file verified against GitHub (closes #2508)
- **SigmaHQ main-branch rules** — the check counts unreleased main-branch changes; an opt-in install brings them in, verified (closes #2518)
- **GCP detection rules** — SigmaHQ GCP rules bundled, plus 9 graded and 6 tag-only rules from Panther, Sentinel, Chronicle and Rhino (closes #2346)
- **AWS detection rules from TrailDiscover** — 12 graded rules and 211 more operations tagged by ATT&CK tactic (closes #2345)
- **Detection rule pack** — curated tagger rules publish as `rules-*` releases; check, install, measure and roll back without an app release (closes #2349)
- **New built-in rules for edited rules** — an edited tagger copy takes new or changed built-in rules while keeping the analyst's edits (closes #2344)
- **Detection rules box** — one line each for tagger and Sigma, with Review update… only when a newer release exists (closes #2389)
- **Detection-overlap check** — CI fails when two grading paths disagree on the same cloud sample, unless allowlisted with a reason (closes #2348)
- **Upstream rule watch** — a weekly job opens an issue when the Microsoft-Analyzer-Suite lists change (closes #2343)
- **CrowdStrike Falcon importer** — Event Search / LogScale / FDR / Next-Gen SIEM exports with host, user, IP, domain and hash IOCs and logons (part of #2592)
- **CrowdStrike Falcon alerts and Next-Gen SIEM data** — alerts keep Falcon's severity; third-party logs stored in Falcon go to their own importer (closes #2592)
- **CrowdStrike Falcon (CQL) hunt queries** — an eighth hunt language in the hunt modal and Query Translator, values escaped (closes #2558)
- **Hunts in the case's own query language** — the main evidence source picks CQL, KQL, ES|QL, SPL or VQL for hunts and next steps (closes #2559)
- **Main evidence source in New case, Settings and AI next steps** — set it at creation or in Settings → Server sets; synthesis names that tool (closes #2594)
- **Light-task AI model** — optional cheaper model for CQL/KQL/ES|QL/SPL hunts and query translation; Diagnostics names each task's model (closes #2593)
- **Preview what the AI will see** — from the Anon dialog, the first request any AI action would send, clear and masked side by side; nothing sent (closes #2491)
- **AI preview as a diff** — changed lines red and green, paired tokens, a summary by kind and a show-only-changed switch (closes #2531)
- **AI preview for imports, playbook hunts and decision-model checks** — more AI actions previewable on the shared masking step (closes #2515)
- **All my cases service tokens** — one capture token for every case its owner can edit, capped at capture + write, 90 days at most (closes #2474)
- **Skip screenshots** — a Skip button clears an AI screenshot error without a retry; the screenshots stay as evidence (closes #2498)
- **Super-timeline Group repeats** — optional view folding identical runs into one ×N row; nothing is merged (closes #2391)

### Changed

- **Sigma rules settings** — split into shared, SigmaHQ and Suzaku sections; the rules table gains a Rule set column and filter
- **Faster S3 trail collection** — each trail folder listed once, downloads overlap; about 7× faster (closes #2380)
- **Sigma "not graded" wording** — `Sigma (medium, not graded)` instead of `tag only`, with the reason on hover (closes #2386)
- **Faster large CloudTrail imports** — 400k records 693 s → 509 s, same output (closes #2362)
- **CloudTrail imports stay incremental after a summary or object-logging note** — SANS 504 lab: 3,567 full merges → 1 (closes #2544)
- **Default server set name** — "Default" instead of "Testing" on a new install

### Fixed

- **"Any address" only for a real address** — a malformed `/0` security-group source is shown as written, without the any-address claim (closes #2625)
- **Report Case Details stay on one line** — a newline in a case field no longer forges a heading or table in Markdown, HTML or DOCX (closes #2618)
- **No `[type-seed]` marker in reports** — seeded questions read cleanly in report, hand-off, Notion and IRIS (closes #2621)
- **DNS domains checked before they become IOCs** — CrowdStrike and GuardDuty DNS names that are not domains stay on the row only (closes #2620, closes #2626)
- **No IP fragments in auto-detected internal domains** — IP-literal assets no longer yield a bogus parent domain (closes #2624)
- **Narrative edit cannot overwrite a fresh generation** — Edit is locked while generating; Generate asks to save or cancel an open edit (closes #2623)
- **Second Look card refreshes after synthesis** — no reload needed to see the new record (closes #2622)
- **Folder browser explains unreadable folders** — 403 / 400 with a clear message instead of a 500 (closes #2617)
- **Faster Mark False Positive on big cases** — no longer rewrites the whole forensic timeline (closes #2616)
- **Live dashboard updates no longer send the whole case** — a small change notice, then a paged fetch; memory no longer grows per dashboard (closes #2615)
- **Cloud rows show the deciding value** — mailbox audit settings, security-group port and source, share principals; three new graded rules (closes #2605)
- **Separate cloud accounts are boundaries, not dwell** — quiet time between accounts or tenants is a Low boundary with no T1070, everywhere (closes #2606, closes #2610)
- **Synthesis fallback notice** — Findings card, run record and report say when the fallback model wrote a synthesis (closes #2603)
- **T1552.005 on instance-credential use** — instance-role calls from the remote-access source carry it, grade unchanged (part of #2607)
- **Offensive-tool sign-ins and MFA disable from UAL exports** — AzureHound-style agents grade Medium; `Disable Strong Authentication` is High (closes #2609)
- **Shares to different recipients stay separate** — EBS snapshot and S3 policy/ACL shares to different accounts no longer fold into one row (closes #2611)
- **Suggest hunts clears a stale Presidio hold** — the old hold line no longer stays on screen while it thinks
- **Playbook query cards are styled** — CQL / KQL / ES|QL / SPL cards match the Suggested Fleet Hunts cards
- **Suggested Fleet Hunts fits a phone screen** — the main-source dropdown no longer pushes the view sideways (closes #2595)
- **Large drops keep a flat per-file import time** — no per-file log re-reads, a debounced duplicate-host check; SANS 504 drop 311 s → 179 s (closes #2584)
- **Imported names can no longer forge product notes** — note-shaped text shows as ⟦ ⟧ (closes #2574)
- **M365 BEC pairings join across batches and uploads** — delete-after-forward and new-admin are raised however the export was split (closes #2570)
- **Hunt queries escape evidence values per language** — a crafted path or URL can no longer break or widen a query (closes #2572)
- **M365 audit records no longer doubled** — Splunk or overlapping UAL exports of one record are one record (closes #2548)
- **Anonymizer cannot be tricked into restoring a real value** — mask-shaped text is never reused as a token (closes #2569)
- **AI preview marks only real mask tokens** — planted `ANON_…` text is not styled as masked (closes #2566)
- **Live collection coverage row shows collection totals** — counts summed across pages, later caps listed (closes #2546)
- **Look-alike checks catch rn / vv / cl swaps** — `jsrnith` and `arnazon.com` are flagged (closes #2568)
- **EC2 instance credentials used away from the instance** — High from two or more public addresses, a Medium note for one (closes #2545)
- **US-format dates in M365 CSV exports** — read in the file's day/month order, removing a false coverage gap (closes #2552)
- **Cloud-only cases get cloud questions** — no Windows next steps on a tenant-only case, plus pinned cloud key questions (closes #2555)
- **M365 sign-in failures and permission grants read in full** — errors named, the whole grantee shown (closes #2553)
- **AI findings carry the techniques their events support** — a parent becomes the cited sub-technique; unsupported ones are dropped (closes #2556)
- **M365 BEC actions graded as attacks** — outside forwarding, FullAccess/SendAs, hiding rules and new admins grade High or Critical (closes #2550)
- **Audit logging turned on is no longer High** — only turning it off is; Microsoft's own upkeep is Low (closes #2549)
- **M365 Security & Compliance alerts named and graded** — by vendor severity, one row per alert (closes #2551)
- **CloudTrail attack steps above the AWS-service noise** — SANS 504 S3 lab rows above Info ~15,400 → 37; disproved ATT&CK tags withheld (closes #2542)
- **S3 versioning check raised across files** — High after its own admin grant or new key, in either order and in separate files (closes #2563)
- **Dated object-logging note agrees on every import** — the incremental merge matches a full rebuild (closes #2564)
- **Cloud imports stay incremental after S3, metadata, storage-key and EC2 rows** — no forced full rebuild (closes #2536, closes #2539)
- **Live collections no longer push uploads out of Cloud Coverage** — one growing row per account (closes #2538)
- **GitHub rate limits explained** — rule checks name the hourly limit and the retry time in UTC with its date (closes #2520, closes #2525)
- **Sigma Check spends less of GitHub's hourly limit** — 2 calls instead of 12 when nothing changed (closes #2526)
- **Faster live cloud collection import** — each page commits only its own rows; 20,000 AWS records 340 s → 160 s (closes #2504)
- **Coverage notes survive a High gate** — the four coverage notes stay on the forensic timeline at Medium (closes #2497)
- **One credential history per collection** — AWS lineages built once per run, no duplicate or false "no issuance" rows (closes #2482)
- **Microsoft, GCP and Azure summaries per collection** — built once, so a privilege path split across pages can reach High (closes #2493)
- **Faster large cloud imports** — compiled tagger rules reused across pages; 100k AWS records 54.7 → 36.5 min (closes #2478)
- **M365 and Azure rows cite their source record** — record id and file hash instead of a legacy citation (closes #2485)
- **Entra rows read correctly** — no "NotAgentic" targets; sign-ins show interactive or not, script agents tagged not graded (closes #2484, closes #2483)
- **Clearer cloud row wording** — Sigma rows keep their description, hidden Entra risk explained, short GCP titles (closes #2486)
- **No "[aggregated: 1 row(s)]"** — a single budgeted cloud row keeps its description (closes #2475)
- **One Azure call, one row** — Started / Accepted / Succeeded fold into one counted row; failures stay separate (closes #2476)
- **Readable AI failures** — a schema-failing AI reply shows a plain sentence in every AI action (closes #2459, closes #2495)
- **Close case dialog** — Escape no longer hides it mid-send; a never-closed case says "still open" (closes #2463)
- **Busy dialogs stay open** — delete, import and integration dialogs ignore Escape, Cancel and backdrop while running (closes #2494)
- **Settings clear and on/off fields** — Clear buttons for secrets, emptied fields remove their key, on/off settings are drop-downs (closes #2465, closes #2496)
- **Case record accuracy** — restore explains a closed case, false-positive marks name the analyst, undo/redo in "Since your last review" (closes #2466)
- **Zero-event AI import warning** — an AI import that keeps 0 of N rows says so (closes #2460)
- **Hunt Workbench grammar** — the reference and field catalogue load when a case opens (closes #2461)
- **Untrusted team-mode certificate** — the extension names it instead of saying "companion offline" (closes #2473)
- **Quiet console** — routine requests answer 200 instead of logging errors; hunt cancel is sent before the abort (closes #2462)
- **Empty states** — messages fit the case; the timeline names a view's severity floor (closes #2468)
- **Host-ranking badge contrast** — passes in light and dark (closes #2458)
- **Phone and tablet widths** — every built-in view fits at 375 and 768 px (closes #2457)
- **Screen-reader names** — view and lifecycle buttons announce their state; every select is named (closes #2469, part of #2492)
- **Manual matches the dashboard** — views, page sizes, swimlane export and the hunt-platforms setting (closes #2467)
- **Cloud audit row details** — Azure role grants name role, assignee and scope; Entra rows list changed properties (#2503)
- **Revoked service tokens show as revoked** — with the revoke time, not a live Revoke button
- **Honest cloud collection progress** — download and import steps, saved-file counts and an ETA that says how long is left (closes #2470, closes #2384)
- **Cancel imports and Second Look** — a running or queued import can be cancelled and rolled back; Second Look from the Jobs panel (closes #2425)
- **AI runs as jobs** — Sigma re-grade, Jev review and containment check show in Jobs and wait for synthesis or import (part of #2425)
- **GCP access problems named** — a missing Private Logs Viewer role or a disabled Resource Manager API is said plainly (closes #2450)
- **Cloud Check access fixes** — offered on the open case's accounts; GCP and Microsoft checks no longer show AWS-only fields
- **Settings layout** — field rows line up, checkboxes sit beside their labels, the Microsoft form shows only PEM or PFX fields
- **Case saves on newer Node releases** — no "Value is too large" when an indexed timeline row is rewritten (closes #2445)
- **Password and access changes end live dashboards** — password change, sign-out, disable, demotion or role removal close them (part of #2441, closes #2449)
- **Dashboard case switching** — late answers for a case you left are ignored; buttons refuse a case no longer on screen (closes #2442)
- **Timesketch replace keeps the old timeline until the new one is in** — deleted only after every upload succeeds (part of #2414)
- **Closed cases stay frozen** — every change outside a reviewed allowlist is refused; closing cancels running AI work (closes #2437)
- **Live case lifecycle** — another analyst's close, archive or restore refreshes every open dashboard (closes #2443)
- **Capture replay memory** — a compact digest per capture, about half the memory (closes #2446)
- **Linear-time test flake** — scan-speed tests measure CPU time, so slow runners no longer fail them (closes #2444)
- **Steady Cloud Collection form** — polls keep the analyst's edits; regions in a wrapping grid (closes #2379)
- **GuardDuty detector pagination** — every page read, bounded and disclosed (closes #2372)
- **Cloud credential release custody race** — custody matches the outcome under concurrent changes (closes #2371)
- **Cloud collection survives a briefly locked file** — a Windows rename lock is retried (closes #2370)
- **Sigma re-grade preview memory guard** — refuses with a clear message instead of risking a crash (closes #2366)
- **Cloud grading checks the service, not just the operation name** — a Transfer Family `CreateUser` is not IAM user creation (closes #2358)
- **Cloud import follow-ups** — file hashes on whole-file rows, `.gz` re-grade, no replay duplicates, early hang-up on refused uploads (closes #2353)
- **Tagger rules on Sigma-matched cloud rows** — they match again; Run tagger repairs existing cases (closes #2350)
- **Detection rule fixes** — the real `FileSyncDownloadedFull` operation; un-sharing a snapshot is Low (closes #2338)
- **Sigma and failed AWS calls** — not-found logging/Config failures keep Low; access-denied can still raise (closes #2351)
- **Streamed cloud imports** — cancellable, and rows carry the source-file hash (part of #2337)
- **Cloud collection status** — a stop before the first page is partial; resume no longer repeats members (part of #2339)
- **Empty CloudTrail S3 window** — completes with 0 files instead of failing (closes #2352)
- **Collector gaps** — empty GCP sink windows are not imported; refused Azure subscriptions are skipped and named (part of #2340)
- **Large and gzip uploads** — files over 32 MB and every `.gz` upload raw (`DFIR_MAX_UPLOAD_MB`); the drop folder streams them (closes #2336)
- **Vault temp files** — a failed vault write leaves no temp copy of secrets (closes #2342)
- **Too-large import hint on Node 22** — the size hint is shown again (closes #2316)
- **Large CloudTrail import by path** — objects over 256 KiB are detected as AWS (closes #2317)

## [0.45.0] - 2026-11-05

### Added

- **Built-in HTTPS** — on by default in team mode, from a private local CA with silent renewal; behind a plain-HTTP proxy set `DFIR_HTTPS=off` (closes #2285)
- **Per-case server sets** — each case remembers its IRIS, Timesketch and Velociraptor servers (#2274)

### Changed

- **Decision model picker** — any OpenRouter decision model for the missed-evidence review and containment check; "Jev" is now "Decision model" (closes #2224)

### Fixed

- **Writer lock across hosts** — a lock left by another container or machine is judged by its heartbeat (closes #2287)
- **Settings values with # or quotes** — read the same at restart and on Test / reconnect; re-save secrets that contain # (closes #2280)
- **"Run <tool>" keeps records added during the run** — a drop file that changed while its tool ran stays eligible (closes #2283)
- **Stuck drop file** — a file that cannot be moved out of `drop/` is held back, not re-imported (closes #2281)
- **Cross-disk drop move** — streams the file instead of reading it whole (closes #2270)
- **Outbound redirects** — follow HTTP rules; a cross-server redirect that carries headers or a body is refused (closes #2269)
- **Outbound URL guard cleanup** — unpinned helper and fetch type casts removed (closes #2271, closes #2268)
- **Team-mode Docker restart loop** — a lock left by an unclean exit no longer blocks the next container (closes #2278)
- **Docker `./data` mount** — Settings, views, templates, tagger rules, notifications and logs survive a container recreate (#2277)
- **Docker `./auth` mount** — team accounts survive a container recreate (#2276)
- **Guarded downloads** — Velociraptor, Sigma, KEV, webhooks and audit export no longer fail with `invalid onRequestStart method` (#2267)
- **Sigma re-grade guard** — one re-grade per case at a time, sized by the import memory guard (closes #2227)
- **Undo error reporting** — a failed rollback no longer hides the original error (closes #2228)
- **Decision-model review spend** — a stopped review still records its cost (closes #2235)
- **Missed-evidence model per row** — each row names the model that graded it (closes #2236)
- **Sigma "Filtered by status" pill** — has its own colour (closes #2233)
- **Decision-model spend bound** — documented and tested (closes #2242)
- **Headline-model tests** — no longer depend on reply timing (closes #2243)
- **Sigma search listeners** — reopening the tab no longer adds copies (closes #2232)
- **Import memory estimate** — an uncapped caller is not cut to the event cap (closes #2234)
- **Decision-model headline** — names the model that billed the most tokens (closes #2240)
- **Failed screenshot analysis** — retried up to 3 times with backoff (closes #2248)
- **Screenshots stranded by a restart** — analyzed after the next start (closes #2249)
- **AI catch-up safety** — stops on pause and never moves the analysis point backwards (closes #2250)
- **Unreadable screenshot** — skipped instead of failing its batch (closes #2251)
- **Corrupted capture log** — a clear "needs repair" message; the extension keeps screenshots queued (closes #2252)
- **Capture sequence speed** — numbering no longer re-reads the capture log (closes #2253)
- **Extension login errors** — refused screenshots stay queued; other cases' queues are kept (closes #2254)
- **Extension capture throttle** — triggers are rate-limited; the status badge stays accurate (closes #2255)
- **Extension queue write failure** — reported instead of lost (closes #2256)
- **Extension popup** — dead dedup field removed, 30 s timer minimum, no REC without a case (closes #2257)
- **Extension push feedback** — AI-off pushes say "not analyzed"; an uncertain push is never re-sent (closes #2258)
- **Update rules without a case** — works with no case open; team login needs a global admin (closes #2259)
- **Expired session on mobile and presentation pages** — both go to the login page (closes #2260)
- **Manual fixes** — presentation filter, preflight route and screenshot batching documented (closes #2261)
- **Small hygiene fixes** — documentation and a slow test's time limit (closes #2262)
- **Kept screenshot backoff** — re-sent with a growing wait (closes #2263)
- **Per-case Update rules permission** — needs a global admin under team login (closes #2264)
- **Held screenshot status** — the AI status shows screenshots waiting for a retry (closes #2265)
- **Archive during backup restore** — waits for the restore to finish (closes #2247)

## [0.44.0] - 2026-10-22

### Added

- **Re-grade a case with current Sigma rules** — preview then apply a re-grade of already-imported CloudTrail, Entra and web-log events; severity can go up or down, counts of raised / lowered / unchanged rows are shown, and Undo restores both timelines (closes #2206, closes #2220)
- **Measure a Sigma release against the open case** — before installing, preview how a staged release would re-grade this case; nothing is changed (closes #2209)
- **Sigma rule exclusions** — keep a rule on but skip a known-benign field value, with a reason; the exclusions are part of the provenance token shown in reports (closes #2218)
- **Sigma coverage card** — Hunt Workbench shows, per log source in the case, whether Sigma rules graded it, with a jump into the super-timeline (closes #2217)
- **Dry-run a pasted Sigma rule** — the Sigma paste card counts how many events in this case the rule would match and names every field the case cannot check (closes #2211)
- **Sigma rules for web and proxy logs** — SigmaHQ web server and proxy rules grade Apache, nginx and Squid access logs at import; unanswered requests only tag, so scanners do not flood the timeline (closes #2203)
- **Sigma rule updates and settings** — check, preview, install (or install from a file) and roll back SigmaHQ releases, choose rule statuses and the minimum level that raises severity, and switch single rules off; reports name the release that graded the case (closes #2204)
- **Sigma rules at import** — bundled SigmaHQ rules grade AWS CloudTrail and Entra ID sign-in / audit imports: high and critical rules raise the event, lower levels tag it (closes #2202)
- **Custody at receipt with SHA-1** — every import is hashed (SHA-256 and SHA-1) into chain of custody before any parser runs, rejected files included; custody manifests are now version 2 (closes #2111)
- **Presidio without the manual container** — `docker compose --profile presidio up -d` starts the analyzer, and the manual documents a Python install for machines without Docker (closes #2197)
- **More secrets redacted before AI** — anonymization now one-way redacts vendor API keys, tokens, CLI password flags and secret-named fields (logtotal-sanitizer patterns) while hashes, SIDs and IPs stay readable (closes #2198)
- **LOLBIN chains filter** — an Evidence Chain toggle shows only LOLBIN processes started by an unusual launcher or graded Medium+, with their parents and children (closes #2113)

### Fixed

- **Undo keeps host renames in step** — undoing or redoing an import that taught a host rename moves both timelines to the same host name (closes #2221)
- **API keys redacted from enrichment errors** — a key in a failed request URL no longer reaches the server log, case state or report (closes #2208)
- **Malformed ZIP entries refused** — the ZIP reader checks each entry's local header and data bounds and reports a corrupt archive (closes #2212)
- **Sigma update preview on Windows** — line endings no longer mark every rule as changed or change the rule-set content id (closes #2215)
- **Mac-made Sigma release zips** — `__MACOSX`, `.DS_Store` and `._*` entries no longer break Install from file (closes #2214)
- **Oversized Sigma zip refused early** — a file over 32 MB is refused before the browser reads it (closes #2213)
- **Re-run no longer goes dead** — a held job's Re-run stays usable when the start is cancelled or refused (closes #2196)
- **Sigma buttons in the public demo** — rule Enable/Disable, Exclude and Install are disabled with a reason instead of failing (closes #2216)
- **Presidio skips AI-written text** — values found only in the case summary, attacker path or finding text the AI wrote no longer stop the next run; events and analyst notes are still scanned
- **Presidio "not local" warning** — the Settings and setup-wizard warning now checks only the URL's hostname, so a remote analyzer with `localhost` in its path or user name no longer passes as local (part of #2197)
- **Re-run a held job** — once the Presidio or duplicate-host gate clears, the held job row reads "was held — gate cleared" and offers Re-run for synthesis, deep pass and second opinion
- **Geographic Map tiles at high zoom** — the map basemap loads at every zoom level instead of going gray from zoom 10 (closes #2188)
- **High-zoom tile tests** — regression tests pin the tile-coordinate limits at every zoom level, so the gray-map bug cannot return unnoticed (closes #2190)
- **Case-password guessing capped per client** — one client gets at most 20 wrong case-password guesses a minute across all cases, on unlock and on evidence writes; correct passwords never use up the budget (closes #2184)
- **Derived-note clip caps shared** — the event-history check reads the same description caps the detection passes use, so changing a cap can no longer write false "changed after first recorded" entries (closes #2186)
- **Locked queued captures shown** — when queued screenshots wait for another, locked case, the extension badge turns amber and the popup names the locked case and asks for its password (closes #2185)
- **Case lock gates imports** — a locked case refuses imports without the case password; extension screenshots for a locked case wait in the queue for the password instead of being discarded; push keys still work (closes #2135)
- **Changed-after-recorded marker** — when a merge changes an event's description or severity, the event keeps a capped history shown on the timeline, in reports and as a CSV column (closes #2141)
- **Re-import keeps tagger grades** — re-importing the same file no longer drops a tagger-raised severity to Info and out of the forensic timeline; an MCP agent can still lower it (closes #2182)
- **Whole-case import receipt names the archive** — the custody `received` entry for a .dfircase or ZIP import records the real file name instead of a generic label (closes #2176)
- **Notification targets guarded** — webhook URLs and the email server host refuse cloud-metadata and link-local addresses, and webhook redirects are not followed; LAN targets keep working (closes #2146)
- **Audit-export targets guarded** — Splunk, Elastic and syslog destinations refuse cloud-metadata and link-local addresses, and redirects are not followed; LAN and loopback keep working (closes #2147)
- **Velociraptor download pinned and verified** — the "Download latest" button accepts only GitHub release hosts over https and checks GitHub's SHA-256 digest before making the file executable (closes #2133)
- **Killercoda lab exposure** — the lab now declares `public-demo` instead of the loopback-only value, and the intro warns that a pasted AI key is usable by anyone holding the live session link (closes #2137)
- **Super-timeline keeps distinct records** — rows sharing a time, description and host but with different source record ids are no longer folded into one (closes #2140)
- **Graceful shutdown** — SIGTERM/SIGINT now drain the server and flush logs within 5 s; `docker stop` no longer waits out the grace period and SIGKILLs (closes #2142)
- **Analysis-run ledger and backups** — documented that the ledger is never pruned and is not part of backup/restore, and pinned that with tests (closes #2143)
- **Import resume holds the import lock** — a concurrent import's rows are no longer credited to a resumed file's summary and run receipt (closes #2144)
- **Evidence route vs case moves** — an evidence link opened mid-move answers 404 instead of a false security 403; delete and restore wait for a running archive or export (closes #2145)
- **Enrichment SSRF guard tested** — tests pin the internal-address filter and that an indicator never becomes the host a provider connects to (closes #2148)
- **Custody tail truncation detected** — the chain head is pinned on every append, so a shortened custody log reports a head-regression break (closes #2150)
- **Excluded-IOC references in findings** — findings drop references to IOCs removed by the exclude list and keep a marker naming the removed value, also when a rule is added later (closes #2151)
- **Analysis failure marker** — written atomically, and a failed marker write no longer hides the error status from the analyst (closes #2152)
- **AI pause cannot be undone** — concurrent per-case AI control writes are serialized, so turning AI off is never overwritten (closes #2153)
- **Backup trust boundary documented** — SECURITY.md states that whoever can write the cases folder is trusted and why backups are not signed (closes #2154)
- **Container hardening** — no-new-privileges in the entrypoint, SUID bits stripped from the image, and compose drops all but five capabilities (closes #2155)
- **GitHub Actions pinned to commits** — third-party actions use commit SHAs, and only the release and chocolatey jobs get write permission (closes #2156)
- **Pinned docs toolchain and verified downloads** — mkdocs deps pinned, appimagetool and betterleaks checked against SHA-256 before use (closes #2157)
- **Release checksums and signing disclosure** — releases ship SHA256SUMS.txt, and the notes and docs say the EXE and AppImage are not code-signed (closes #2158)
- **Read-only token for secret scans** — both secret-scan workflows declare `contents: read`, enforced by a test for every workflow (closes #2159)
- **Compose healthcheck honours the port** — probes PORT/DFIR_PORT like the image healthcheck (closes #2160)
- **Unauthenticated-remote startup warning** — accepting a no-login remote opt-out logs a warning, and the startup line shows the real bind address (closes #2161)
- **Corrupt IOC row no longer breaks imports** — a stored IOC with a non-string value no longer makes every IOC-bearing import throw (closes #2162)
- **SECURITY.md posture** — scoped "no built-in authentication" to single-user mode and named team mode and the documented opt-outs (closes #2165)
- **Public demo and network exposure documented** — the manual explains the remote-bind refusal, `container-loopback-proxy`, `public-demo` and what demo mode blocks (closes #2166)
- **Stored-password cost documented** — SECURITY.md explains the scrypt cost for team-mode and case-lock passwords (closes #2167)
- **Team-mode unauthenticated sweep** — a test calls every route without a session and requires 401 outside a fixed public list (closes #2168)
- **Backup tamper tests** — restoreBackup's refusals of tampered manifests and sidecars are covered (closes #2169)
- **Importer tests** — direct tests for five importers and image-format detection, plus a malformed-input matrix over 18 parsers (closes #2170)
- **Extension content-script tests** — the page-message boundary, size cap and site-access wiring are covered (closes #2171)
- **Stricter test assertions** — rate-limit, push-route and timing-dependent tests now assert exact outcomes with deadlines (closes #2172)
- **Encoded traversal test** — the evidence route is tested against encoded, double-encoded and Unicode traversal payloads (closes #2173)
- **Screenshots kept on a 429** — the extension retries captures throttled by the case-password lockout instead of discarding them (closes #2174)
- **Screenshot event ids** — a later capture window no longer overwrites an unrelated earlier timeline event (closes #2175)
- **Backup restore in the activity log** — a successful restore is recorded in the case activity log and the audit export (closes #2177)
- **Corrupt IOC values repaired at load** — a non-string stored IOC value is loaded as text instead of crashing views, reports and synthesis (closes #2178)
- **Failed screenshot catch-up reported** — a failed backfill writes the failure marker and AI error, so diagnostics count it (closes #2179)
- **Case-open panels behind the busy gate** — the 19 panels a case open fires queue behind the heavy-read gate and drop work for a departed analyst (closes #2121)
- **Lighter loads for findings-only panels** — compliance, handoff and intel retirement skip the forensic timeline they never read (closes #2127)
- **Departed analysts stop indirect panel loads** — host scope, host duplicates, second look, known unknowns and the TLS graph scan stop for a closed tab (closes #2128)
- **One shared case read per case open** — case-open panels share one full read and keep it for 5 idle minutes, cleared by any change (closes #2126)
- **Whole-case imports in chain of custody** — .dfircase and ZIP case imports record the archive's SHA-256, SHA-1 and size as a received entry on success (closes #2124)
- **Super-timeline reads keep the case-open share** — reading a settled super-timeline no longer counts as a change, so case-open panels share one load (closes #2129)
- **IOC provenance reads keep the case-open share** — provenance lookups on a built index no longer count as a change or wait behind imports (closes #2131)
- **Spread-out busy retries** — dashboard retries after a server-busy refusal back off and add random delay instead of retrying in lockstep (closes #2123)
- **Hunt event budget keeps detections** — the hunt-wide event cap counts only rows that stay in the forensic timeline, and once spent later artifacts still import their Medium-and-above rows instead of being skipped
- **THOR repeats keep the highest grade** — a THOR finding reported several times takes its most severe copy's grade, not the first one's
- **Login redirect stays on the companion** — a `returnTo` with a backslash, tab or newline can no longer send a signed-in analyst to another site (closes #2107)
- **Sentinel Linux respects the event cap** — a multi-host export is cut to the event cap by severity, so later High rows survive (closes #2108)
- **Defender hunting keeps apostrophe values** — AdditionalFields with an apostrophe or quote no longer vanish, so AD FS DKM and Domain Admins rules fire (closes #2109)
- **Zeek TSV import uses less memory** — large classic Zeek logs are read line by line instead of split whole before the row cap (closes #2110)
- **Report tables keep backslash-pipe evidence in its cell** — a value like `alice\|x` no longer shifts Markdown, HTML and DOCX table columns or drops the last cell, chain of custody included (closes #2117)
- **Velociraptor "Download latest" works again** — the downloader picks and unpacks the gzip-compressed binaries official releases now ship (closes #2118)
- **Synthesis no longer freezes the server on large cases** — finding grounding and the asset graph stop rescanning the whole timeline, and synthesis yields between steps (closes #2058)
- **Small report panels open fast on large cases** — gaps, swimlane, IOC blocklist, STIX and the interactive report reuse the case's filtered state until the case changes (closes #2057)
- **Heavy reads cannot starve the server** — whole-case reads run behind a bounded queue, a full queue answers "busy" at once, and requests the analyst abandoned never run (closes #1915)
- **Graph, export and AI-summary panels share the busy gate** — about twenty more whole-case reads queue behind it and stop for analysts who left (closes #2119)
- **Dashboard state fetches share one read** — concurrent state requests for the same case and page read the case once, never older than the last change (closes #2120)
- **Broad super-timeline searches answer fast** — a search matching more than 10,000 rows shows "10,000+" instead of counting every row (closes #2069)

## [0.43.0] - 2026-10-10

### Added

- **Zeek classic TSV import** — Zeek's default `#fields` logs (conn, dns, http, files, ssl) import like Zeek JSON (closes #2094)
- **Defender XDR advanced-hunting import** — advanced-hunting exports import with hosts and accounts; replication from a non-DC and AD FS DKM LDAP reads are High (closes #2097)
- **Sentinel Linux telemetry** — Sentinel Syslog-wrapped auditd/AUOMS and Sysmon for Linux, plus VMConnection flows, import with full command lines (closes #2098)
- **Log4Shell shape** — a JVM LDAP/RMI lookup followed by the JVM spawning a shell is raised to High with T1190/T1203 (closes #2099)
- **Synthesis checks before 'unknown'** — synthesis reads the earliest attacker event's parent command line before calling initial access unknown, and checks a host's events before calling it not compromised (closes #2080)
- **Persistence executed** — a process that runs a Run/RunOnce value already in the case is raised (High for script and proxy hosts such as rundll32, Medium otherwise) with T1547.001 (closes #2082)
- **PowerShell session seats** — PowerShell rows record their session at import, and synthesis sends the other commands of a session that has a High row; re-import existing cases to gain it (closes #2078)
- **Tagger rules for quiet tradecraft** — alternate-data-stream execution is High; anti-VM WMI checks, AV-product and installed-software discovery are Medium, a deliberate exception to tag-only discovery; netapi32/advapi32 lookups gain T1082/T1033 (closes #2079)
- **Safety-stop fallback for more AI steps** — the default referee, Explain event and view summaries fall back to the fallback model on a safety stop and name the model that answered (part of #2083)
- **Referee no-call deltas listed** — after "follow the referee" the second-opinion panel lists each delta the referee made no call on, with accept and reject (closes #2081)
- **JEV cap warning** — a capped missed-evidence review shows how much of the archive it read and what a full read may cost, prominently when it found nothing (closes #2077)
- **Safety stops on every API provider** — Anthropic, OpenAI-compatible and Gemini refusals take the safety retries and fallback instead of a blind retry (part of #2083)
- **Capture refused prompts** — opt-in `DFIR_AI_CAPTURE_SAFETY_STOPS` saves a safety-stopped prompt into the case folder for replay (part of #2083)
- **Packet captures documented** — the manual explains importing .pcap/.pcapng through the Suricata tool and that raw flows stay in the super-timeline (closes #2095)

### Fixed

- **Defender start-up policy load** — Defender's own engine changing its settings within 10 minutes of start-up, with no attacker tool on Defender, is capped to Medium; turning protection on is never tampering (closes #2084)
- **Defender 5001/5007 in a start-up window** — a writer-less Defender 5001/5007 row counts toward the start-up cap only beside a stamped engine write on the same host and window (part of #2104)
- **Codex safety stops** — a Codex refusal or usage-policy rejection is a safety stop, so it is captured and falls back instead of being retried (closes #2105)
- **Log4Shell pass speed** — the JNDI-injection pass indexes the timeline once instead of rescanning per pair, with identical results (closes #2102)
- **Severity rank maps typed** — every local severity rank map is checked by the compiler for all five severities (closes #2101)
- **Sentinel timestamps** — Sentinel/Log Analytics exports (SecurityEvent, OfficeActivity) are dated from `TimeGenerated` (closes #2096)
- **Sysmon clock dispute** — a Sysmon row whose UtcTime is over an hour from the record time is dated by the record time and flagged (closes #2089)
- **Exfiltration chain tagging** — renamed 7-Zip archiving and scripted FTP/BITS uploads are tagged, so the archive → upload pairing fires (closes #2090)
- **Script-host child rule** — script hosts spawning a shell no longer carry T1566.001, and Windows' own System32 scripts are excluded (closes #2091)
- **Dismissed clusters stay dismissed** — High rows under a dismissed process cluster fold onto that dismissal, and dismissed auto findings stay dismissed across re-synthesis (closes #2092)
- **Second-opinion deltas** — findings either model already dismissed no longer appear as added or removed (closes #2093)
- **Deep pass falls back on a safety stop** — a stopped deep-pass batch is read on the fallback model instead of being lost, and the second-opinion record names the model that actually wrote model A (closes #2076)
- **Custody appendix paths escaped** — an artifact path with a line break or backticks can no longer forge a heading or break its code span in the report (closes #2052)
- **Word report links restricted** — only absolute http, https and mailto links stay clickable; javascript:, file:, ms-msdt: and similar targets render as plain text (closes #2053)
- **HTML report blocks share links** — `//host` and `\\host\share` links and images no longer pass the report's link filter (closes #2072)
- **Short host names redacted** — the short name of every known full host name is masked in the redacted package and in text sent to the AI (closes #2056)
- **Admin-share paths redacted** — the server in `\\HOST\C$`-style paths is masked as a host, and share names are no longer learned as user names (closes #2073)
- **Closed cases refuse imports** — every per-format import route answers 423 for a closed or archived case (closes #2054)
- **Closed cases refuse other ingest** — Velociraptor bundle, external import and collect, tool runs, IRIS import and the manual drop-folder run refuse closed and archived cases (closes #2071)
- **Server-path imports in chain of custody** — a file imported by server path gets a custody record with its SHA-256 (closes #2055)
- **Impossible syslog dates rejected** — syslog, Cisco ASA and Apache dates such as Feb 31 or hour 24 are left unparsed instead of rolling into the next day (closes #2061)
- **Hayabusa JSON recovers after a bad record** — one unterminated record in a pretty-printed timeline no longer drops every record after it (closes #2064)
- **Hayabusa bad timestamps left empty** — an unparseable Hayabusa time is no longer used as the event time (closes #2063)
- **Chainsaw bad timestamps left empty** — an unreadable Chainsaw time falls back to the detection time or stays empty (closes #2074)
- **THOR stray lines dropped** — a `null`, array or empty JSON line no longer crashes the THOR import or becomes a phantom event (closes #2062)
- **Cockpit story follows host merges** — hosts confirmed as the same host count as one in the story, under the chosen name (closes #2066)
- **Filter chip names what hides rows** — a stage, anomaly or session filter that shows fewer rows says how many the severity floor, the ⊕ lens or the load cap holds back (closes #2065)
- **Timeframe range checked first** — saving a named timeframe with an empty or reversed From/To says so before asking for a name (closes #2067)
- **Deep pass shows its time** — a deep pass that just finished shows its timestamp without a reload (closes #2068)
- **Codex model errors classified correctly** — only a 4xx refusal of the model counts as a model error, so transient failures are retried (closes #2051)
- **Bidi marker brackets guarded** — the escape helper rejects empty or bidi-bearing brackets, and markers are documented as display-only (closes #2050)
- **Manual event and IOC adds are fast** — adding one event or IOC no longer loads and saves the whole case (closes #2060)
- **Synthesis no longer blocks the server** — the post-synthesis playbook and session-command passes no longer grow with the square of the case (closes #2058)
- **Lighter loads for small exports** — timeline gaps, swimlane, IOC blocklist, STIX and the interactive report skip unused provenance data (closes #2057)
- **Tag list is analyst tags only** — automatic tag labels now come with each timeline page, so the tag list stays small and dashboards reload it once per burst (closes #2059)
- **Super-timeline search is prefiltered** — a text search reads only candidate rows instead of every row in the window (closes #2069)
- **Super-timeline paging is faster** — label filters and facets are read from the tag table instead of loading every tag per page (closes #2070)

## [0.42.0] - 2026-10-08

### Added

- **Right-to-left override file names** — a process, parent or created file whose name hides a bidi control (real or mojibake `â€®`) is High with T1036.002, and descriptions show it as `<RLO>` (closes #2027)
- **Host activity spikes for the AI** — synthesis gets the hosts far busier than their peers or their own usual rate, as leads with the rows to check
- **Remote-access tools reach the AI** — AnyDesk, ScreenConnect, TeamViewer, Atera and similar tools in Prefetch or Amcache are graded Medium (T1219)
- **Webshell writes graded** — the IIS worker writing an ASP.NET page into a web root is High; any other script created under a web root is Medium (T1505.003)
- **Eval cases for the new detections** — host-spike staging, AnyDesk persistence and IIS webshell-write golden cases
- **Restore a capped finding** — a finding lowered by a grading check shows the cap and a Restore button that lifts it on that one finding, logged and kept through re-synthesis (closes #1973)
- **Reopened second-opinion decisions** — when the main model makes a new call on a finding you already decided, the panel marks it reopened with Keep and Drop (closes #1972)
- **Entry candidates for the AI** — synthesis gets the programs started just before the first script write on each host, plus console-history downloads marked time unknown (closes #1968)
- **Attack-tool store folder** — three or more attack tools in one user-writable folder on one host raise each tool to Medium with a note naming the folder (closes #1970)
- **Reconnaissance tactic** — recon rows such as web scanning show in a Reconnaissance stage, first in the kill chain, instead of Uncategorized (closes #1974)
- **Look-alike of a case account flagged** — a new account or group member one edit from an account already in the case is graded High (closes #1971)
- **Transfer-tool Amcache rows reach the AI** — rclone, restic and MEGA Amcache rows are graded Medium (T1567.002), as their Prefetch rows are (part of #1970)
- **ClickFix download cradle graded High** — a PowerShell fetch from a bare-number or raw-IP host into a temp script or iex is graded High (closes #1947)
- **Web-scanner detection** — sqlmap, dirsearch, xray, vulmap and WebLogicScan runs grade Medium as T1595.002, exploit modes High with T1190 (closes #1964)
- **Emulation framework agent** — Caldera sandcat agents are tagged, and synthesis gets a context block to weigh exercise against real compromise (closes #1957)
- **C2 settings in script blocks** — a logged script block that defines beacon-style C2 settings becomes a prompt fact and, when no finding names them, a Medium finding (closes #1959)
- **Transfer tool staged with its config** — a transfer tool and its config in one folder within 10 minutes are raised, and their execution record goes High (closes #1955)
- **Look-alike admin accounts flagged** — a new account or group member named close to a built-in account is graded High (closes #1956)
- **THOR content versus name** — a THOR hit whose file type contradicts its name is noted and graded up one level (closes #1966)
- **Nitrogen playbook** — Playbook Match recognises the Nitrogen malvertising-to-BlackCat chain (closes #1963)
- **Lab-setup file transfers capped** — files dropped through a hypervisor drag-and-drop folder are capped at Medium, with `DFIR_LAB_SETUP_PATHS` for more folders (closes #1946)
- **Duplicate hunt import warning** — importing a hunt or flow already in the case imports nothing until the analyst chooses Re-import anyway (closes #1965)
- **Initial access finding** — synthesis records the earliest observed attacker entry as an Initial access finding even when its origin is unknown, with confidence capped when source telemetry is missing (closes #2015)
- **Timesketch tag rules** — 61 community Timesketch rules for Windows registry persistence, AWS/GCS and M365/Entra audit logs join the tagger (#2021, #2022)
- **Case picker tooltip** — hovering the case box shows the full case name and id, and the open case is marked Current in the list (#2033)
- **Jump to a finished 2nd opinion** — a finished run opens its panel, or warns when the analyst is typing, and keeps a "Run finished" note (#2013)
- **Interactive data-flow map** — a self-contained docs page traces every input through grading and analysis to each output, with a dashboard panel guide (#2009, #2010)

### Changed

- **Newest rows kept when no incident window is known** — a Velociraptor read cut short by the row cap, with no time scope or case window, is re-read newest-first by the artifact's own time (closes #1983)
- **Web Data Exposure panel** — the Served Exposure panel is renamed, with a plainer subtitle (#2035)
- **T1059 only for interpreters** — Sysmon, 4688 and auditd process rows carry T1059 only when a shell or script host ran; run Clear tagger tags, then Run tagger, on existing cases (#2019, #2020)
- **Synthesis waits on duplicate hosts** — synthesis stops at the gate while Scope & Clearance shows an unmerged, undismissed duplicate host pair (#2018)
- **Faster cockpit and asset graph on large cases** — story grouping and IoC matching run in linear time, so a 20k-event case no longer freezes the server (#2037, #2045)

### Fixed

- **Re-issued findings keep their citations** — a finding the model re-sends without events keeps its prior citations, so the referee no longer calls it ungrounded (closes #2047)
- **Second opinion folds contained findings** — a second-model finding whose citations sit inside a larger live finding folds into it and no longer shows as a duplicate (closes #2046)
- **Codex errors show the real cause** — warnings are dropped and the API refusal is shown first, so an unsupported model reads "model is not supported… change Model (synthesis and imports) in Settings" and is not retried (closes #2042)
- **Button actions behind a reverse proxy** — the server keeps idle connections open 95 s, longer than Tailscale/nginx/Traefik, so a proxied POST no longer fails with an empty 502 ("Unexpected end of JSON input") (closes #2038)
- **Lateral-chain dismiss/restore failures shown** — a failed request in a grouped dismiss or restore now reloads the list and warns "Dismissed X of N chains - Y failed" (closes #2029)
- **PowerShell housekeeping no longer graded Medium** — `__PSScriptPolicyTest_*` probe files and 4103 cmdlets of an encoded-launch session drop to Info; real 4103 tradecraft still graded (closes #2025)
- **Benign process access no longer graded High** — Azure guest agents, wininit opening lsass, JIT frames in PowerShell/WinRM hosts and kernel-callback frames on Explorer stacks grade on their rights (closes #2026)
- **Flat NXLog / Mordor Windows exports** — event fields at the top level of each record are read, so process, account and command line separate events instead of collapsing per host, and Sysmon UtcTime sets the time (closes #2023)
- **Domain Admins add graded High in every form** — the privileged-group add is now matched when Sysmon logs it as `"net"`, `net.exe` or `net1`, so the event no longer stays Medium (closes #2016)
- **Second attacker account reaches the AI** — a few prompt seats now go to explicit-credential logons of distinct accounts, so an account the attacker used is no longer dropped from the sample (closes #2014)
- **Build window needs a real rename** — three build-looking command lines no longer open a "routine build" window that lowers attacker rows to Low; a window opens only when this host's own rename sits inside the burst (closes #2004)
- **Plain follow-up lines no longer block a simulation verdict** — a line such as "if the exercise repeats, collect memory" beside a stated simulation summary no longer vetoes the verdict; any other hedged exercise line still does (closes #1979)
- **Referee tagged-line contract stated correctly** — the code comment now matches what the tagged event line does, pinned by a test (closes #1980)
- **Capped reads keep the incident window** — a Velociraptor read cut short by the row cap is re-read once inside the incident window, and the warning says to collect again with a time scope (closes #1969)
- **Fair share of the super-timeline cap** — a super-only hunt splits the row cap across its artifacts, and the coverage note names what the cap cut (closes #1982)
- **Collector note no longer hides a Critical row** — a Critical row that carries the collector note stays in the forensic timeline and can be promoted (closes #1977)
- **Failed manual synthesis marks conclusions out of date** — a failed Re-synthesize, Generate hypotheses or replay keeps the AI status on out of date (closes #1976)
- **No silent unmasked AI paths** — every outbound AI path now applies masking, stops with a clear reason, or asks before sending (closes #1952)
- **Presidio fails fast** — an unreachable Presidio stops the AI call after one attempt, with Retry and Continue without Presidio for this case (closes #1945)
- **Command line in the synthesis prompt** — a row whose 240-character cut hid the command line now carries the arguments as a capped tag (closes #1951)
- **Program-name citation check** — a High finding that names a program none of its cited rows carry is marked as a citation mismatch (closes #1954)
- **Absorbed High row gets its own finding** — a High row in another folder that its citing finding never names gets its own finding (closes #1943)
- **Self-disclaimed findings capped** — a finding that says its subject is not in the evidence and guesses at it is capped at Medium (closes #1944)
- **Defender-tamper timing cap** — a Defender-tamper finding built only on console history or on events days before the incident is capped at Medium (closes #1941)
- **Coverage gaps graded by evidence** — a complete silence is High only next to a Medium-or-higher event or a log clear; a reboot at the edge explains it (closes #1942)
- **Simulation verdict from the summary, echo-only caps** — a plainly stated simulation summary caps the attack findings, and echo-only commands no longer make High findings (closes #1948)
- **Jev review skips collector rows** — the missed-evidence review and promote set aside the collector's own footprint, domain-joined hosts included (closes #1949)
- **Generic Sysmon registry alerts demoted** — routine Sigma registry-write rows go to Info before the tagger, while persistence keys keep their grade (closes #1958)
- **Referee sees the same tags** — the second-opinion referee reads each cited event with the same structured tags as synthesis (closes #1960)
- **Row-cap line names the kept span** — a capped collection states which time span it kept and that later rows were not collected (closes #1950)
- **Failed synthesis marks conclusions out of date** — a failed background synthesis no longer lets the AI pill return to up to date (closes #1953)
- **Graph panels CSP warning** — the graph panels no longer trigger a CSP style violation (closes #1961)
- **Case box stops per-keystroke requests** — typing in the case box sends one saved-hunts request per case change (closes #1962)
- **Rule-like folder names no longer hide a file** — a file under a folder named sigma, rules or signatures keeps its IOC and grades Low instead of Info (closes #1998)
- **Lab-setup cap needs the real hypervisor folder** — a payload in a plain VMwareDnD folder is no longer capped to Medium (closes #2002)
- **Hayabusa emergency level graded Critical** — the Velociraptor route grades emergency rows Critical, as the Hayabusa importer does (closes #1997)
- **Flat rule grade honoured** — a Velociraptor row with RuleName and a top-level Criticality or Severity keeps that grade (closes #2005)
- **Short Hayabusa channel names expanded** — Sysmon and Sec rows keep their act envelope and cross-parser dedup (closes #1996)
- **RFC 5424 times without a zone** — a syslog time with no zone no longer shifts by the server's time zone (closes #2003)
- **All-Info imports keep the newest rows** — a KAPE or Plaso import cut by the row cap keeps the newest groups, not the oldest (closes #1995)
- **Changed re-read keeps its super-only rows** — a re-collect with a different window or order appends its rows instead of dropping them (closes #1993)
- **Synthesis lists say what they cut** — hypotheses, assets, intel verdicts and IOC lists rank first and show a "showing X of Y" line (closes #1999)
- **Finding detail keeps its tail** — a long finding description sent to synthesis keeps its end, not only its start (closes #2001)
- **Findings echo ranks by severity** — the 150-finding echo lists the severest first and says when it is cut (closes #1994)
- **Prompt trimming survives a tight budget** — a prompt whose fixed part exceeds the token budget still trims the timeline (closes #2000)
- **Window re-read reason shown** — the collection inventory says why an incident-window re-read was not used (closes #1992)
- **Blank-key restore record fails safe** — a Restore record with no key no longer lifts the cap on another finding (closes #1991)
- **Reopened Keep reads fresh findings** — Keep on a reopened second opinion reads the findings inside the record lock (closes #1990)
- **Unshown findings survive synthesis** — a finding past the 150-finding echo cap is kept, and replaced only when the model re-emits a match (closes #2006)
- **Bidi controls shown as markers everywhere** — a right-to-left override in a finding shows as `<RLO>` in the dashboard, HTML, CSV, DOCX and notifications and `‹RLO›` in Markdown, instead of reversing the text (part of #2027)
- **Tagger false positives** — encoded PowerShell needs PowerShell, temp-folder executables are temp-staging only, network logons are lateral movement only for RDP or a named source, and event ids inside hashes no longer match (#2018)
- **Defense Evasion not guessed from a program name** — regsvr32, rundll32 and mshta count only when they fetch or run a script (#2020)
- **Scheduled-task persistence tag** — matches only the task register and update messages, not every task start (#2019)
- **Hayabusa write and launch kept apart** — a file write and its launch milliseconds later stay two rows, so the AI sees the binary ran (#1940)
- **Second look without re-synthesis** — promoting rows with re-synthesis unticked now marks conclusions out of date (#1939)
- **Story so far lines link to full text** — each clipped cockpit line links to its full summary or path (#2011)
- **Deep Pass progress text** — reads "reading batch 2 of 3" without the off-by-one done count (#2012)

## [0.41.0] - 2026-10-02

### Added

- **Containment check on findings** — Jev answers eleven narrow questions about a finding's cited evidence, a tested rule suggests containment steps, and ticked steps go to the Playbook with their attribution (closes #1925)
- **Missed-evidence grading style setting** — `DFIR_JEV_GRADING` picks one-question (default) or experimental narrow-question grading, with the trade-off explained in Settings (relates to #1924)

### Changed

- **Missed-evidence review confidence floor** — the panel's confidence filter starts at 40% instead of 0 (part of #1924)

### Fixed

- **Jev actions refresh conclusions** — promoting Jev rows or attaching a remediation plan now marks the conclusions out of date (closes #1923)
- **Missed-evidence review respects the anonymizer** — rows sent to Jev now pass through the case anonymizer (closes #1934)
- **Network connections stay separate** — two connections from one program to different destinations no longer merge into one row, so a C2 connection is no longer hidden; re-import an affected case to recover lost rows (closes #1922)
- **Clearer filtered partial-load label** — the Forensic Timeline label now says "of the first N loaded events … case holds M" when a filter is on (closes #1928)
- **Archive wait hardening** — the archive wait ignores an invalid wait setting and checks less often while an import finishes (closes #1927)
- **Ingest-reservation guide for contributors** — code comments now say which reservation a new import route needs (closes #1929)

## [0.40.0] - 2026-10-01

### Added
- **Import memory guard** — an import that would exhaust the server's memory on a very large case is refused with a message naming the case size and memory needed; the file stays saved (`DFIR_IMPORT_MEMORY_GUARD`, part of #1874)

### Changed
- **Enrichment no longer reloads the whole case** — the background IOC enrichment after each import reads and writes only the case overview unless process-chain validation is enabled, so the next import no longer waits seconds behind it on a large case (part of #1887)
- **Faster imports into large cases** — an import merges, settles, tags and checks only the rows it changed; the 10th of ten imports into one case takes about 1.6× the first instead of about 5×, and peak memory fell from about 3.2 GB to 1.4 GB (closes #1874)
- **Cheaper import merge in large cases** — the importer merge reads each row's order and version from an index instead of the stored row; about 0.27 s less per import at 20,000 rows (part of #1887)
- **Small import receipts, fingerprint v3** — an import's run record lists only the events and IOCs it added or removed, with counts (about 67 KB instead of 3 MB at 60,000 events); the case fingerprint is now `investigation-state/v3` (LtHash), which no longer covers stored row order; the undo checkpoint reads its id lists faster (part of #1887)
- **Delta undo** — an import's undo level stores only what it changed (about 34 KB instead of 58 MB for 2,000 rows) and keeps later edits to rows it did not touch (part of #1874)
- **Smaller stored events** — shared field provenance is stored once per event, about 42% less per event; canonical schema 1.1.0 (part of #1874)
- **Tags in the case database** — tags move from `tags.json` into the case database; old files migrate once and are kept (part of #1874)
- **Run-record fingerprint v2** — new run records fingerprint the case as `investigation-state/v2`; older records keep their original fingerprint (part of #1874)
- **Scope ledger cache** — per-host totals are cached until the super-timeline changes (#1883)

### Fixed
- **Report prose cannot change report structure** — a one-dash underline, an unclosed code fence or a raw-HTML block opener in finding text no longer forges a heading or hides later sections (closes #1898, #1918)
- **Fast, complete defanging** — indicator defanging runs in linear time and now covers domains with underscores or wrapper characters (closes #1907, #1909)
- **Geo-map CSV coordinates stay numeric** — negative latitude and longitude no longer get a formula-guard apostrophe (closes #1899)
- **Empty-matching IOC rules refused** — an exclude or whitelist regex that matches the empty string is rejected instead of purging or hiding every IOC (closes #1900)
- **Parallel false-positive marks kept** — concurrent mark and unmark requests no longer lose markers (closes #1902)
- **URI scraper on hostile text** — a URL followed by a long run of closers is trimmed in linear time (closes #1908)
- **Numbered hosts stay separate** — Hayabusa, Velociraptor and SIEM imports no longer merge events from hosts that differ only by digits (closes #1905, #1917)
- **No phantom case folders** — reads on a missing case answer 404 and create nothing on disk (closes #1901)
- **Archive waits for ingest** — archive refuses while any import, push, MCP, tool or Velociraptor ingest is in flight, and ingest refuses while an archive runs (closes #1903, #1920)
- **Creation-time investigator in reports** — the investigator entered at case creation fills Case Details and reports until the analyst saves a list (closes #1913)
- **Manual events keep their provenance** — manual events added during an import are not stamped as the import's, not copied to the super-timeline and not removed by its undo; below-floor manual events stay in the forensic timeline (closes #1904, #1919)
- **Import by path is logged** — an import by file path writes its activity-log entry (closes #1906)
- **Dashboard fixes** — Explain Event shows the server's error text, Clear time keeps the super-timeline Origins and Hosts filters, and a hunt autocomplete pick re-validates (closes #1910, #1911, #1912)
- **Large-case reads** — concurrent whole-case report loads are shared and capped, so a dashboard load on a 70k-event case no longer exhausts memory (closes #1915)
- **Fast forensic-timeline search** — search on a 70k-event case answers in about 0.4 s instead of 5–10 s with identical results (closes #1914)
- **True forensic-timeline total** — the timeline shows the case's real event count, says how many are loaded, and offers Load more events (closes #1916)
- **Import replay settles like an import** — a replayed import now crosses the same settle step as a live import (super-timeline write, content tagger, then demote), so rule-promoted events are kept and kept rows reach the super-timeline (closes #1891)
- **Tagger replay keeps concurrent writes** — replaying a tagger run now reads, tags and saves inside the case's state lock, so evidence written meanwhile is no longer overwritten (closes #1892)
- **Import replay waits its turn** — replaying an import run now holds the case's import lock, so it no longer overlaps a live import (whose counts and undo would absorb the replay's rows) and a memory-guard refusal says to replay the run again (closes #1890)
- **Setup wizard saves provider keys** — the AI step writes the key and base URL to the provider, so Settings → AI no longer asks to move them after a fresh setup (closes #1870)
- **Velociraptor hunts keep their evidence** — hunt and external imports store fetched rows before the memory guard runs, so a refused import loses nothing (part of #1874)
- **Second look without AI** — with no AI provider, Second look refuses before it promotes any rows instead of changing the timeline and reporting failure (#1872)
- **Word report with control characters** — a NUL or other control byte in evidence no longer makes report.docx unopenable; it shows as a visible symbol (#1872)
- **Gap findings stop piling up** — the gap-finding cap counts gaps already in the case, so re-synthesis no longer adds five more each run (#1872)
- **Tagger hints and Hayabusa rules** — a zero-match tagger preview names empty fields, and three bundled rules also match Hayabusa descriptions (#1872)
- **Request validation** — deep links keep `?caseId=`, malformed URLs answer 400, and blank case names and bad hypothesis, narrative and AI-toggle bodies are refused (#1872)
- **MITRE techniques named in findings** — a finding's own text adds the techniques it names (closes #1873)

## [0.39.0] - 2026-09-29

### Added
- **Saved-hunt execution history** — selecting a saved hunt in the Hunt Workbench lists its runs newest first (time, analyst, status, matches, duration, parameters), or "Not run yet" (closes #1833)
- **Block-list says why nothing matched** — the IOC block-list dialog shows the match count and the TXT header adds "# Matched N of M IOCs" with a count per exclusion reason (closes #1807)
- **Import a ZIP case archive** — Import case accepts the ZIP from Archive to ZIP, checks paths, case identity and manifest hashes before it writes, and Archive to ZIP shows where it saved the file (closes #1784)
- **ATT&CK matrix** — Navigator-style offline matrix in the MITRE panel and the interactive HTML report, with platform filter, hits-only view and per-technique findings and events (closes #1764)
- **Importer debug detail** — every import records the columns it used, skipped-row reasons, fallbacks and parse-failure location to the debug log and the support bundle (closes #1736)
- **Redacted support bundle** — Diagnostics downloads one zip of redacted logs, an always-on capped debug log and failed-import layouts for bug reports (closes #1735)
- **Per-model AI keys become overrides** — per-model key and base-URL fields move to the full Settings view, and a one-click notice moves saved values into the provider fields (#1722)
- **Per-provider API keys and base URLs** — save one key and base URL per AI provider and switch any model between providers without typing them again (#1720)
- **Case ID in the case list** — the case dropdown shows each case ID under its name (#1725)
- **Synthesis safety-stop fallback** — a synthesis the model's safety filter stops is retried, then falls back once to a fallback model picked in Settings, shown in Essential mode (closes #1734, closes #1740)
- **Text size and fonts** — choose the dashboard text size, body font and code font (#1723)
- **Attack Path swimlanes** — show the Attack Path as a step list or as one lane per host (#1731)
- **Readable Executive Summary and time-rail Narrative Timeline** — a clearer Executive Summary layout and a Narrative Timeline on a time rail (#1728)
- **Narrative per phase** — synthesis writes one narrative paragraph per attack phase and adds scoping next steps (part of #1579)
- **Jobs chip always shown** — the jobs chip stays visible and shows times on every job (#1732)
- **Referee model in Essential mode** — Settings shows the 2nd-opinion referee model in Essential mode (#1724)
- **Scripting & API manual page** — the manual lists the script-friendly endpoints (#1805)

### Changed
- **Extraction prompt gives plain reasons** — the extraction prompt states reasons instead of pressure words (part of #1579)
- **Steadier dashboard under load** — every panel request shares one four-lane cap, and a reconnect makes one bounded catch-up (closes #1713, closes #1709)

### Fixed
- **SIEM audit export restarts for a reused case id** — deleting a case clears its export position, so a same-id new case's first activity records are no longer skipped (closes #1868)
- **Windows team-mode MCP delivery checks folder permissions** — on Windows the cases root and `.mcp-delivery` are refused when Everyone, Authenticated Users, Users, Anonymous or Guests can write them, and when the permissions cannot be read (closes #1863)
- **Property and attribute-node writes follow the safe-dom policy** — `a.href =`, `img.src =`, `iframe.srcdoc =`, URL-part setters, SVG `href.baseVal`, `setAttributeNode` and `Attr.value` are judged like `setAttribute`; downloads, map tiles and graph glyphs keep working (closes #1858)
- **The last HTML and script doors go through safe-dom** — `createContextualFragment`, `setHTMLUnsafe`, `parseHTMLUnsafe`, `DOMParser`, XSLT and XHR documents, `document.write` and `execCommand("insertHTML")` are sanitized; script text, script URLs and inserting a script element by script are refused; script-built SVG animations cannot rewrite a link (closes #1864)
- **A deleted case's late work stays out** — each case incarnation has a generation, and a late write from a deleted case recreates no folder and never lands in a new case with the same id (closes #1855)
- **A re-created case id starts clean** — queued OCR, pending synthesis, cached AI settings, open dashboards, log files and `npm run ocr-index` from a deleted case never reach a new case with the same id (closes #1866)
- **Local tool runs read the checked file** — a tool refuses a linked, piped or hard-linked target; in team mode it reads a private copy whose hash goes into custody (closes #1857)
- **MCP shared-path delivery in team mode** — hands the analysis host a private copy on the share, records its hash and deletes it after the run, so a swapped case file cannot reach the host; single-user mode still copies nothing (closes #1856)
- **Seeding the demo case runs the id-reuse checks** — a new demo case id waits out a deleted case's jobs, refuses a part-deleted folder and clears stale roles, like New case (closes #1853)
- **Crashed exports no longer leave copies behind** — export staging folders older than a day (a case database or evidence copy) are removed at startup and before each export (closes #1851)
- **A FIFO no longer hangs a drop-folder read or SO-CRATES upload** — the guarded open refuses any non-regular file at once instead of blocking a worker thread (closes #1849)
- **MCP SCP delivery sends the file that was checked** — scp sends a private snapshot of the judged file under a unique remote name, custody records the hash of the bytes sent, and any failure after scp starts removes the remote copy (closes #1847)
- **Case files that leave the host are read from the file that was checked** — Archive to ZIP, the .dfircase export, evidence and report downloads, the redacted package, the support bundle and AI screenshot analysis refuse a file or folder swapped for a link, a hard link or a FIFO (closes #1846)
- **Stale anonymization saves refused** — a second window's Save can no longer erase a value just hidden from the AI or turn masking off under it; the modal reloads with your unsaved edits kept (closes #1839)
- **Hide reaches AI calls already under way** — an AI call masks again when a value is hidden while it is being prepared, and a Jev review stops sending (closes #1840)
- **Reused case id starts clean** — creating a deleted case's id clears its stale roles, and is refused while its old jobs still stop or a half-deleted folder remains (closes #1831)
- **Non-AI clicks keep the AI budget** — second-opinion apply, anonymization toggles and AI routes that answer without a model call no longer count toward the per-case AI limit (closes #1832)
- **Custody verify cannot be pointed at a protected file** — verify, export and transfer re-open recorded paths through the server-path guard; a path swapped for a link or FIFO reports "refused" with no hash (closes #1841)
- **Case import refuses zip bombs** — both case imports stream each file to disk with per-file, total and compression-ratio caps, so a crafted archive can no longer fill memory (closes #1828)
- **AI-provider warning no longer moves the page** — the pre-flight banner is a strip fixed to the bottom of the window, so a late answer does not push the dashboard down (closes #1827)
- **Import-from-path and custody read the file they checked** — a path swapped for a link after the check, a hard-linked alias of a case file, or a FIFO is refused instead of read (closes #1834)
- **Hide from AI always wins** — "Leave visible" from another window or the bulk action can no longer unmask a value the analyst hid; refused values are counted in the panel (closes #1822)
- **Refused requests keep the AI budget** — a malformed request, a refusal or a skip answer no longer uses one of the case's 20 AI requests a minute (closes #1825)
- **Reusing a deleted case ID keeps its roles** — creating a case whose ID is still being deleted answers 409, and the delete's role cleanup can no longer revoke a new case's access (closes #1826)
- **Report diff names text and Case Details changes** — version and release diffs flag a changed report text and list changed Case Details fields instead of saying "no differences", and a meta-only change now mints a version (closes #1779)
- **Bare usernames redacted** — a username found as CORP\\user, a UPN or a profile path gets one token and is replaced wherever it appears, in the redacted package, AI anonymization and the support bundle; common words are spared (closes #1780)
- **Re-synthesize locks while it runs** — the button stays disabled until the run ends, and a superseded run no longer reports "synthesis failed" (part of #1799)
- **Presidio stops flagging tool names as people** — tool and malware names, timestamps, flags, file names and ATT&CK ids are no longer held as PERSON, and the approval panel offers one-click Leave all visible (closes #1799)
- **Gate holds are not user cancels** — a Presidio or duplicate-host hold records its job as held for the analyst, not as a ✕ Cancel, on every AI route (closes #1801)
- **No page jump when a case opens** — the Now cockpit holds its space while it loads, so the panels under it no longer jump down (load CLS 0.33 → 0) (closes #1791)
- **Import failures say why** — the status line names each failed file with the server's reason (size cap, busy, budget, no AI provider), for data files and screenshots (closes #1786)
- **Host prompt no longer looks like a hang** — while the "which host did this file come from?" prompt waits, the status line says it is waiting for your answer (closes #1772)
- **Readable grey IOC badges** — the "low" risk and "telemetry-only" badges meet 4.5:1 contrast in dark and light (closes #1789)
- **Empty panels say what is missing** — Executive Summary, Attack Path, Narrative, MITRE, Investigation Log, Findings and Forensic Timeline show a short sentence instead of a bare "—" on a new case (closes #1765, #1766, #1767, #1768)
- **Presidio hold is not a failure** — Executive Summary, Narrative and every other AI button show "held for Presidio approval — review in Anonymization" instead of a red "failed … restart the server" (closes #1782)
- **Run ledger never hangs on "loading…"** — the run list shows as soon as it arrives, and a stalled list or integrity check says so after 15 s (closes #1783)
- **CSS image functions blocked** — the style sanitizer drops `image-set()`, `-webkit-image-set()`, `image()` and `src()`, which fetch an external URL like `url()` (closes #1811)
- **Backslash URLs blocked** — a link or image source starting with `/\` or `\` no longer passes as same-origin; browsers read it as another host (closes #1812)
- **One attribute policy for script and markup** — `setAttribute` and `setAttributeNS` now drop `action`, `formaction`, `srcset`, `ping` and remote SVG references, the same as rendered markup (closes #1813)
- **Sanitizer checked in Firefox** — the nightly browser run now also runs the safe-dom sanitizer spec in Firefox (closes #1814)
- **No ghost case after a delete race** — a status or password change during a delete no longer recreates a nameless case or reports the delete as failed; a case reopened mid-delete is kept (closes #1808)
- **Archived cases refuse a status change** — setting an archived case to open or closed answers 409 "restore the case first" instead of stranding it (closes #1809)
- **No Related Cases 404s with cross-case off** — /health reports the cross-case flag and the dashboard skips the related-cases request when it is off (closes #1770)
- **Retry-After on AI rate-limit refusals** — the AI-route and CSV/log-import 429s now say how long to wait, in the header and the body (closes #1794)
- **2nd opinion on an empty case is a refusal, not an error** — answers "not run: nothing to review", fails no job and leaves the AI pill idle (closes #1769, closes #1771)
- **Import-from-path refuses the Companion's own files** — `/import-file`, `/import-mac-login-item` and custody recording refuse relative paths, the `.env` config and the cases root (except this case's drop folder or own files) (closes #1792)
- **Unrecognised JSON is flagged** — JSON no importer recognises still imports as generic SIEM events, but the import answer and the Import summary now say the format was a guess (closes #1795)
- **Unrecognised JSON is flagged on every import path** — the drop folder, push and Velociraptor uploads now say when JSON was imported as generic SIEM (closes #1824)
- **AI switch honoured by CSV/log API imports** — `/import-csv` and `/import-log` save the file but send nothing to the model while the case's AI is off, like the Import button (closes #1806)
- **Binary files refused at import** — an .exe or other binary sent to Import or Import-from-path is refused with a reason instead of landing as a CSV/log, and UTF-16 exports with a BOM now parse cleanly through Import-from-path (closes #1802)
- **Hunt Workbench keeps the saved hunt after Run** — Delete, Save and a second Run act on the selected hunt again; Delete with nothing selected says so (closes #1776)
- **Settings saves a select put back to its blank option** — "not set", "default" and "same as …" now remove the key instead of reporting no changes; a blank AI provider or image detail value counts as unset (closes #1785)
- **Hunt Workbench status line** — a late query check no longer overwrites a Run or Save result (closes #1777)
- **Evidence text no longer rewritten on screen** — the sanitizer stops deleting text like ` onload=1`, ` only=`, ` OneDrive=` or ` style=` from timeline rows, comments, tooltips and the exported deck (closes #1787)
- **Missed-evidence review skips duplicates** — a second tool's copy of an analyzed event is no longer graded, offered or reported as refused, and the timeline note counts what landed (closes #1761)
- **2nd-opinion keeps staged-kit techniques** — no technique delta when model B's findings still tag it; the referee reads the tagged findings and no longer drops a technique only because a staged tool never ran (closes #1757)
- **AI findings keep their cited events** — synthesis keeps the events findings cite, and asks again when most findings cite none (closes #1754)
- **Cited evidence survives decoration, grouping and folding** — a finding keeps a decorated citation, covers the whole burst a grouped row stood for, and keeps every citation of a folded event (closes #1693, closes #1702, closes #1714)
- **Analyst work follows a folded event** — tags, stars, comments and hypothesis links move with an event that correlation folds (closes #1715)
- **Build-window fixes** — a build-time note travels with its record, the missed-evidence review sets build-window rows aside, and a user named vagrant, routine Windows Update or the collector's klist no longer open one (closes #1695, closes #1698, closes #1699, closes #1700)
- **Hayabusa results take the Hayabusa importer** — a Hayabusa result or artifact map pulled from Velociraptor imports through the Hayabusa importer (closes #1726, closes #1756)
- **Hayabusa Full bundle** — runs from Low severity up and says when to run it (#1696)
- **Second opinion runs as a job** — the AI pill and the jobs chip stay truthful while it runs, and its status line clears when it ends (closes #1753)
- **Accepted technique removal holds** — a technique removal accepted from the 2nd opinion is hidden everywhere and can be undone (closes #1742)
- **Event jumps reveal the Forensic Timeline** — a jump to an event opens the Forensic Timeline when the current view hides it (#1730)
- **Drop-import job lists every file** — a drop-folder import job names each file, and long names wrap (#1733)
- **Live socket skips stray frames** — the dashboard ignores a socket frame that is not a live message (closes #1707)
- **Jobs chip contrast** — jobs chip text meets contrast on every theme (closes #1749)
- **Finding row actions** — no longer overlap the confidence meter (#1745)
- **One tooltip per toolbar control** — Undo, Redo, Case lifecycle and Dashboard view show one tooltip, not two (#1694)

## [0.38.0] - 2026-09-26

### Added
- **Missed evidence review** — an analyst-pressed fast model (Jev) grades the Info rows the tagger left behind; tick rows and promote them with the model's grade; off until `DFIR_JEV_ENABLED` is set (closes #1540, closes #1568)
- **Second look is a button and a panel** — it waits to be pressed, previews what it would promote, and re-runs the conclusions afterwards (closes #1554)
- **Story so far** — one card per kill-chain stage in the Now cockpit, with intrusion shape, greyed missing stages and a copy-as-brief button (closes #1487, closes #1493)
- **2nd-opinion referee** — models labelled A/B; a configurable referee (default: model A) judges each disagreement from the cited events (closes #1466)
- **Follow the referee in one click** — accept or reject every pending delta the way the referee said
- **Negative answers name their evidence** — a per-host collection inventory reaches synthesis, so a "not observed" answer says what was collected (closes #1588)
- **Other commands in this session** — each finding lists the session's command lines and file writes that no finding names (closes #1594)
- **Prompt seats for session commands** — quiet Low/Medium command lines near Critical/High rows on the same host reach synthesis (closes #1622)
- **Discovery commands in script blocks** — `nltest`, `Get-AD*`, `ntdsutil … ifm` and similar are read out of 4104/4103 records with ATT&CK tags and a Medium finding (closes #1531)
- **"Which host did this file come from?"** — a log export with no collector asks for its host; a drop-folder `asset=<HOST>` subfolder does the same (closes #1496)
- **Promoted rows show in the forensic timeline** — a `✓ Promoted` badge at any severity, and a count of the rows the filters hide
- **Execute-assembly traces in CLR usage logs** — a .NET usage log named after rundll32, mshta or a similar host grades High (T1620) (closes #1559)
- **Egg-Cellent Resume playbook** — the playbook matcher can name the more_eggs → Cobalt Strike → Pyramid intrusion (closes #1560)
- **Hayabusa Full bundle** — a built-in Velociraptor bundle that runs every Hayabusa rule except the noisy ones
- **Case picker shows case names** — same-name cases show as `name (id)`; the id stays in the URL and exports (closes #1523)
- **Toolbar cluster labels** — Case / Modes / AI / Evidence / Report / View labels under the buttons, at no extra height
- **Model version on job rows** — the jobs popover shows the model each AI job ran on, not only the alias (closes #1601)
- **Deep pass says when it has nothing new to read** — Run stays off unless you tick *Run anyway* (closes #1457)
- **Deliberately set-aside rows outlive the super-timeline cap** — ordinary telemetry is evicted first, and the import card reports what the cap dropped (closes #1535)

### Changed
- **Synthesis starts only when asked** — AI-on, Re-synthesize, import completion and the last duplicate-host resolve start a run; other changes mark conclusions out of date (closes #1599)
- **A host's build history is not dwell time** — rows before a renamed host's first rename are set aside from gap analysis; dwell findings need attacker activity on both sides (closes #1503)
- **AI eval gate averages three runs** — a no-regression attestation needs three real runs per section, with a 5-point tolerance (part of #1579)

### Fixed
- **The case's own collector is not evidence** — Velociraptor downloads, installs, spawned PowerShell, PersistenceSniper sessions and rule files grade Info with `origin: collector` (closes #1460, closes #1477, closes #1486, closes #1488, closes #1500, closes #1555)
- **Loopback is never the collector server** — a Companion on the Velociraptor server keeps local connections at their grade (closes #1471)
- **Mentioned is not observed** — an indicator read from free text is *mentioned* or *referenced*, earns no risk or corroboration points, and draws no network line (closes #1459, closes #1461, closes #1474)
- **VM provisioning stops becoming the top findings** — rows in a build window cap at Low with a `build-time` note (closes #1529)
- **Vendor updater traffic is not C2** — OneDrive, Edge and Defender traffic to Microsoft ranges grades Info (closes #1530)
- **A renamed host is one asset** — a case-wide rename ledger; bare log exports, flow exports and the super-timeline follow it (closes #1458, addresses #1489, closes #1495, closes #1508)
- **Facts the prompt cut dropped ride as tags** — rclone destination, fetched URL, `ip:port` and a renamed-shell flag reach the AI (closes #1502)
- **Web-server → shell chains grade High with T1190** (closes #1501)
- **Run-key grading** — enumerated PersistenceSniper Run keys stay Info; a message-less 4657 Run-key write grades Medium (closes #1666, closes #1670)
- **Stock Store apps and OneDrive tasks stay Info** on a clean Windows 11 image (closes #1665)
- **Collector scripts and ordinary OS behaviour no longer become findings** (closes #1593)
- **Own-child EID 10 and AppX firewall churn rules cover Hayabusa and evtx XML imports** (closes #1621)
- **DNS joins** — Event XML DNS joins to connections; a split query links IOCs to every row; DNS Server analytical records stay out (closes #1636, closes #1642, closes #1643)
- **Import timestamps** — a copied file is dated by creation time; Autoruns compact time reads as UTC; an unreadable Velociraptor time is missing, not stored (closes #1603, closes #1618, closes #1631)
- **Copied binaries are not timestomping** (closes #1558)
- **Correlation keeps distinct events** — a write and its launch, renamed copies, and separate launches stay separate rows (closes #1476, closes #1557)
- **Correlation stays linear on big hash and path groups** (closes #1483)
- **No duplicate auto findings** (closes #1556)
- **Batched Velociraptor import** — a full `$MFT` imports in batches instead of running out of memory (closes #1439)
- **No route loads the whole super-timeline** — IOC provenance, TLS graph, tagger and Timesketch push stream it in batches (closes #1444, closes #1447)
- **IOC provenance is indexed at write time** — 1.4 s instead of 75 s on a 900k-event case (closes #1452)
- **The dashboard stays live during a big import** — read-only workers and WAL; the jobs chip rides the socket (closes #1453, closes #1454)
- **A failed bulk import leaves nothing behind** (closes #1480)
- **Every import logs start, progress, outcome and failure** (closes #1438)
- **One import run at a time** (closes #1511)
- **Archiving tolerates an in-flight write** (closes #1442)
- **An empty hunt settles only what it covered** — per-client counts; only finished hosts; never a time-scoped or filtered hunt (closes #1604, closes #1612, closes #1625)
- **An unread artifact is never "no rows"** — partly read or unresolved sources are recorded as not read (closes #1635, closes #1645, closes #1651)
- **Hunt parameters** — sent byte for byte; a bundle parameter the hunt cannot send is refused (closes #1606)
- **A re-collect is not read as done** (closes #1662)
- **A cleared log demotes only steps on its own host** (closes #1605)
- **Synthesis reads what the review promotes** (closes #1586)
- **Re-synthesis keeps finding ATT&CK tags** (closes #1684)
- **A failed synthesis answer is kept and retried** with what it missed (closes #1602)
- **An automatic kick waits for a running synthesis** instead of paying twice (closes #1608)
- **Scenario findings are capped** once a case is judged a simulation (closes #1595)
- **"Conclusions out of date" only when true** — never before the first synthesis; an empty case says "nothing to synthesize" (closes #1676)
- **Output-limit failures say so** — one failure naming the limit; Ollama asks for low reasoning unless 🧠 is ticked
- **Deep reasoning works on Claude Code and current Claude models** — recorded per run, greyed out where unsupported (closes #1468)
- **Cancelling a CLI provider call kills its process tree** (closes #1627)
- **Drop-folder imports name their model on the job row** (closes #1629)
- **Deep-pass result card** — sits under the verdict, names its question, and says when a later synthesis replaced it
- **Second opinion pairs findings by cited events** — accepting B lowers A's severity instead of adding a duplicate (closes #1682)
- **Accepted 2nd-opinion decisions follow their finding** — they survive new runs and show when they no longer apply (closes #1590)
- **The referee cannot dismiss the only evidence for an open question** (closes #1596)
- **A failed referee is shown** — with a `↻ re-run referee` button (closes #1587)
- **Missed evidence review hardening** — rate-limited, 404 on an unknown case, 409 on a second run, server-kept grades, 15-minute cap with *Stop waiting* (closes #1549, closes #1551, closes #1552, closes #1577, closes #1578)
- **Missed evidence review key hint and counts** — they refer only to what the analyst can see; the own-tooling filter no longer hides collected rows (closes #1547, part of #1554)
- **Second look spends its budget on new rows** — no double run; repeats held back after three (closes #1576, part of #1554)
- **Live updates survive sleep and reconnect** — backoff reconnect; every push-driven panel re-reads its data (closes #1675, closes #1681)
- **Confidence filter and report-template picker update live** (closes #1691)
- **Session-command notes skip ordinary system activity** — at most 12 per finding (closes #1683)
- **Pagers keep your page across a background refresh** — forensic timeline and IOCs (closes #1649, closes #1652)
- **Jump-to-event lands on the right page** — under a severity floor, a lens, and after clearing a search (closes #1658, closes #1663)
- **A slow IOC answer for the previous case no longer repaints the current one** (closes #1653)
- **The status pill shows ingest, not AI, during an import** (closes #1525)
- **Story so far cards** — headline drops importer labels; contrast meets 4.5:1 (closes #1616)
- **Demo case button keeps its icon when collapsed** (closes #1581)
- **No write creates a case by accident** — a write to an unknown case gets a 404 (closes #1570)
- **`assetHost` refused where it is ignored** (closes #1509)
- **Path redaction closes two leaks** (closes #1512)
- **Nightly e2e races** — `import-aws` and origin-lens tests are deterministic (closes #1445, closes #1448)

## [0.37.0] - 2026-09-20

### Added
- **Handoff Brief** — a shift-change panel: findings by owner, open questions, hypotheses, next steps, unchecked IOCs, the outgoing analyst's note; copy as Markdown, opt-in report section (closes #1406)
- **Now — Next recommended step** — the cockpit shows the top three playbook steps after Open hypotheses (closes #1424)
- **Playbook finding cards are tasks** — each Critical/High finding becomes an imperative, evidence-named task with steps and a Done-when line (closes #1418)
- **Ask the Case sees your decisions** — hypotheses, host-scope decisions, dwell windows, hunt outcomes and notes reach the prompt; a three-turn thread; trimmed timelines are disclosed (closes #1411)
- **Attack outcome on two axes** — each finding records execution (observed / not) and control (blocked / remediated / failed / allowed / none) separately, analyst-set and synthesis-proof (part of #930)
- **Import progress bar** — every job row with progress draws a bar with rate and ETA; an external hunt/flow import is a cancellable job (closes #1428)
- **Fleet Collection panel** — running a bundle, importing a GUI hunt/flow and live monitoring moved from Settings into a case-scoped panel
- **Pre-export evidence-safety check** — every human-readable export is checked for live indicators and unescaped evidence; a hit ships with a banner and a status warning (closes #1006)
- **Audit-log export to a SIEM** — forward each case's activity log to Splunk HEC, Elasticsearch or syslog, opt-in per destination, replay-safe (closes #929)
- **Related Cases** — a panel that lists other investigations sharing an indicator; off unless `DFIR_CROSS_CASE=on` (closes #679)
- **Sigma → VQL hunts** — paste a Sigma rule, compile it deterministically, launch it as a recorded fleet hunt; `process_creation` rules also hunt Sysmon/4688 history; mixed-category drafts compile to one hunt with several sources (part of #764; closes #796, #797, #798, #802)
- **Chainsaw as a built-in tool** — runs on raw `.evtx` beside Hayabusa; a parser run is recorded in custody with version, arguments and rule hash; the raw upload is kept; one record read by two parsers is one row (#688)
- **Intel assertion history and retirement review** — every provider hit is a dated assertion; expired and revoked ones are marked and kept; the **Intel Retirement Review** panel lists findings whose intel is no longer actionable (part of #933, addresses #1024)
- **A threat-intel verdict says when it applies** — VirusTotal and AbuseIPDB dates are compared with the case time on every surface; every enrichment record says where its claim comes from and distinct origins count, not providers (part of #933)
- **Post-remediation recurrence checks** — declare a remediation boundary and Verify returns facts only, with coverage stated; a **Remediation Checks** panel and report section (part of #930, addresses #969)
- **Phishing campaign scope** — per message who was addressed, what was delivered, which attachments, and per host what its own rows establish about execution and control (part of #930)
- **Served exposure** — declare a web root and read, per file, suspected exposure → retrieval requested → response size recorded → corroborated disclosure (part of #930)
- **Kerberoast chain** — per service account the 4769 requests, the baseline, later use by the exact account and first-seen-host use; panel and report section (part of #930)
- **Sensitive access** — declare the files that matter and read 4663 / 4656 / 5145 / 4660 per object with the process and logon session as candidates; panel and report section (part of #930)
- **Defender episodes** — a process start from a path Defender acted on, dated after that action, is annotated and raised; a same-digest start after remediation is a High finding (part of #930, addresses #964)
- **Defender detections say what Defender did** — 1116–1119 rows lead with the control disposition and name the threat and file (part of #930)
- **Web access logs decode the request and name the attack shape** — traversal, command, expression and SQL injection graded Medium + T1190; the status is stated, never read as an outcome (part of #930)
- **A web-log line says what its own fields establish** — Squid result and hierarchy codes, `CONNECT` tunnels, 3xx and 304 semantics, byte counts on bodiless responses (part of #933)
- **Injection and hollowing sequences by process GUID** — Sysmon 10 / 8 / 25 / 1 joined only through a matching GUID; injection-shaped and hollowing sequences graded High + T1055 (part of #932, addresses #987)
- **Process access and remote threads graded by the record** — a Sysmon 10 handle by its rights, call trace and target; a Sysmon 8 thread by where it starts; the blanket T1003 is gone (part of #932)
- **A download mark corroborated by execution** — a `Zone.Identifier` row is read against Prefetch, process starts and presence records of the same file and raised only when execution is dated after it (part of #932, addresses #985)
- **A hidden stream payload is not a download mark** — ADS rows graded by content, not name; download marks carry no technique until execution is corroborated (part of #932)
- **Copied-binary lead on MFT rows** — a file whose `$SI` modified time predates its created time was copied here; DetectRaptor MFT rows get the timestomp check (addresses #1422)
- **Mobile rows say where the content came from** — every iLEAPP / ALEAPP row carries an origin tag (recorded / synced / received / not established) from a pinned registry; an infection window opens on a malicious app-inventory row (part of #932, addresses #988)
- **iOS app-identity corroboration** — an app named by two or more independent iLEAPP artifacts is noted on its earliest row (part of #932)
- **Mobile evidence with no clock is kept** — LEAPP tables without a time column import as undated rows that sort last (part of #932)
- **Sandbox reports are lab evidence** — CAPEv2 and Falcon Sandbox rows go to the super-timeline only; the verdict reaches the AI as a tag on host events; a "Sandbox reports" report section (part of #932)
- **Memory run envelope** — a JSON envelope written by the script that invoked Volatility imports beside the export and states what the run establishes (part of #933, addresses #1016)
- **A memory export says what it establishes** — a zero-row export is one Low row; `windows.info` / `crashinfo` become an image row every row carries (part of #933)
- **A memory socket record says what it establishes** — `netscan` / `netstat` rows keep the stored state, scan vs traversal, and a consistency note against the upload's process rows (part of #933)
- **Intact (trimmed VolWeb) import** — `memory_payload.json` and `yarascan_results.jsonl` read deterministically with the two YARA sets deduped (closes #776)
- **TLS Relationships** — Zeek `ssl` / `x509` and Suricata `tls` records become one row per relationship and per certificate; a case-wide graph with JA3S nodes and decoded chain members; a dashboard panel (part of #933, addresses #997)
- **DNS answer → connection lead** — Zeek and Suricata DNS answers are joined to the same client's later connections inside the answer's TTL window (part of #933, addresses #996)
- **A DNS record says what it establishes** — Sysmon 22 and the DNS Client log read the query, status and returned values, never "resolves to" (part of #933)
- **Web request chains** — Zeek `http` / `files` and Suricata `http` / `fileinfo` joined only through identifiers both carry; partial digests are no indicator (part of #933, addresses #993)
- **macOS quarantine chain** — the LSQuarantine record reads as a download event; the xattr is decoded by its own form; database ↔ file attribute, download → launchd persistence, origin page ↔ browser visit and marked file ↔ process start are all joined (part of #933; closes #1037)
- **macOS launchd persistence** — plists read as configuration, never as a run, with `# target:` and `# launchctl:` collection lines carrying what the plist cannot (part of #908, #933)
- **macOS login items from every container** — classic `loginitems.plist`, `SessionLoginItems.sfl2` and both BTM generations; binary files upload as bytes (closes #1301)
- **Linux persistence artifact analysis** — SSH keys, cron, systemd units, shell profiles, SUID listings and PATH from one collection (part of #908)
- **Instance-metadata credential access, cloud bulk-read summaries, rclone / MEGAsync evidence, Docker container escape, Shellbag user attribution** — five detections (part of #908)
- **Ransomware precursor correlation, certutil transfer explanation, Squiblydoo and obfuscation-resistant command matching** — four Windows detections (part of #908)
- **Memory cross-view, deobfuscation layers, malfind context, WER reports, process lifetime, USN lifecycle, timestomp corroboration, SRUM network totals and Prefetch resource leads** — ten evidence and correlation passes (part of #909)
- **Cloud logging changes read as states** — CloudTrail, GCP and Azure logging deltas read for the state their request establishes (part of #931)
- **GCP identities and policy deltas** — principals typed, delegation chains whole, one row per `SetIamPolicy` binding delta (part of #931)
- **Google Drive sharing, Takeout and job lifecycle** — sharing direction, `visibility_change`, one row per Takeout job (part of #931)
- **Google Workspace OAuth rows and lifecycle** — which app, which scopes, what it called; one summary row per client whose export records form a lifecycle (part of #931, addresses #983)
- **AWS rows say which credential, role and account** — every CloudTrail row carries the caller's kind, key class and issuer; STS issuance rows are findable by the key they issued (part of #931)
- **AWS credential lineage and compute lifecycle** — one summary row per credential and per EC2 instance whose upload records form a lineage (part of #931, addresses #979)
- **IAM changes say what the record says** — a verb, every identity changed, the policy document's words, who a role trusts (part of #931)
- **Cloud remote execution graded with its evidence** — SSM `SendCommand` / `StartSession` and Azure Run Command; "requested", never "ran" (part of #931)
- **Mailbox records and the mailbox chain** — inbox rules, forwarding, permissions and MailItemsAccessed read per record; one summary row per session whose Exchange records form a chain (part of #931, addresses #975)
- **Entra application changes and privilege path** — every credential, grant, consent and role assignment as a row; credential → grant → sign-in → consistent action as one path (part of #931, addresses #973)
- **An observation says whether it distinguishes the explanations** — every hypothesis carries an evidence assessment across the set; a frozen judgment whose footing changes is flagged for review (part of #933)
- **Attribution gap leads** — beside each attribution assertion, the techniques that group is documented to use that this case has not shown (closes #1405)
- **An imported `.dfircase` is checked against its own manifest** — each entry verified, the manifest kept, the arrival recorded in custody (closes #904)
- **A bare VQL run or fleet hunt is on the activity log** — with the query, the hunt id and how it ended (closes #832)

### Changed
- **A renamed host is one host** — Velociraptor, Chainsaw and Hayabusa rows take the asset from the collector's identity; a differing `Computer` is the former name (addresses #1417)
- **Process command lines keep their tail** — Sysmon / 4688 command lines render in full up to 400 chars, so a C2 `ip:port` reaches the timeline and the AI (addresses #1416)
- **Copied binaries dated at the drop** — nested MFT columns prefer `$FN` Created, then `$SI` Created, before LastModified (addresses #1415)
- **A failed Entra sign-in is not automatically brute force** — T1110 only on codes that mean credential validation failed; an absent status is unknown, not success (part of #931)
- **A ROPC sign-in no longer claims an observed MFA bypass** — the legacy-auth observation stays, the bypass claim goes (part of #931)
- **The scope presets mean the last N hours from now** — matching the Velociraptor collection presets (closes #738)
- **The dead CloudTrail `PassRole` rule is gone** — AWS has no PassRole API (part of #931)

### Fixed
- **Popup and hotkey captures reach the case** — the companion accepts the extension's `manual` trigger (closes #1434)
- **Hayabusa emergency rows import as Critical** (closes #1433)
- **A row promoted from the super-timeline stays promoted** — the demote pass keeps stamped rows (closes #1432)
- **Super-timeline first page in milliseconds on a big store** — count, facets and page from indexed SQL (100k rows: 92 s → 0.03 s) (closes #1429)
- **Live monitor enables its artifact in Velociraptor** — and Poll flags an artifact removed behind its back (closes #1409)
- **Boundary figure no longer committed** — ARCHITECTURE.md drops the pair that made every concurrent PR conflict (closes #1368)
- **Binary plists refused on the text path** with the byte-native hint (closes #1392)
- **Static-report attestation reads forensic ∪ super-timeline** (closes #1389)
- **Cloud flow-log hardening** — bounded ids, bracket-stripped text (closes #1388, #1371, #1370)
- **Bulk-read truncation count travels with its groups** (closes #1372)
- **Severity floor keeps IOCs** — across all 35 remaining importers, and capa / olevba (closes #1353, #1337, #1366)
- **Host attribution restored on older cases** — logons persisted before the edge-observed stamp are re-stamped on read (closes #1352)
- **Gated logon samples are disclosed on the host-identity match routes** (closes #1345)
- **sqlite Row ID forgery guard** (closes #1330)
- **Drop-folder reads are cap-bounded on the descriptor** (closes #1329)
- **Client-reported IOCs are documented and marked in the CSV exports** (closes #1354, #1333)
- **Duplicate-host panel hardening** (closes #1281, #1282, #1284)
- **Alias-record unicode names use one spelling** (closes #1358)
- **A cloud bulk-read summary keeps its own id and words** (closes #1356)
- **Container-escape pass no longer clips long descriptions** (closes #1340)
- **A collection request is satisfied only by evidence imported after it** — the Sigma hits that prompted a request no longer mark it satisfied
- **Every `esc()` copy escapes both quote flavours** — all nine copies, tested (closes #1050, #1004)
- **Sysmon file events name the file** — a FileCreate / FileDelete row's path is the TargetFilename
- **Team-mode auth resolves a session once per request** — ~76 µs → ~10 µs (closes #1003)
- **The live feed strips absolute paths from AI-status errors** (closes #1029)
- **An Elastic export auto-detects as SIEM, not Velociraptor** (closes #1022)
- **An edit that omits `enabled` keeps the saved state** (closes #998)
- **Every dedicated import route runs the import spine** — all 22 `import-*` endpoints lock, snapshot, dual-write, tag, demote, record and checkpoint (closes #956)
- **An undated row never acquires a time** — and Timesketch exports count the rows they omit (closes #957)
- **The typed event envelope survives a merge** (closes #965)
- **The AI reads the whole description** — head and tail of every long row (closes #959)
- **A starred or tagged raw row survives the super-timeline cap** (closes #958)
- **Super-timeline cap keeps the most recently imported rows** (part of #932)
- **MISP and DFIR-IRIS pushes drop false positives** (closes #951)
- **A raised event always states its reason** — no pass can clip another's note (closes #939)
- **Cloud rows that differ only past a clip stay two rows** (closes #940)
- **A MITRE technique no longer cites a finding the analyst confirmed benign** (closes #938)
- **Import-from-path classifies a JSON-array export larger than 256 KB** (closes #953)
- **Switching cases cannot filter the new case through the old case's false-positive markers** (closes #937)
- **A redaction beside a secret no longer hides it** (part of #930)
- **A hung SO-CRATES request cannot stall an analysis job forever** — every request has a deadline (closes #927)
- **A web access log records which client made the request** (part of #930)
- **Hunt audit-write failures are visible to the analyst**
- **Every standard Settings control has an associated label** — all 348 fields
- **Presidio's environment settings are documented**; the playbook-match manual uses the real default
- **An OIDC `returnTo` cannot redirect off-site after login** (closes #839)
- **A Velociraptor result filter cannot smuggle a second statement** (closes #843, #853)
- **Case-lock and `.dfircase` scrypt derivations no longer block the event loop** (closes #862, #863)
- **A Slack/Teams `response_url` is matched in the resolver's spelling** (closes #840)
- **An MCP scp identity file must be an absolute path** (closes #850)
- **A deleted case is evicted from the cross-case IOC cache** (closes #822)
- **An oversized VQL body is refused with a 400** (closes #825, #828)
- **Report, STIX and release-pack downloads build `Content-Disposition` through the shared helper** (closes #845, #849)
- **The opencode review workflows pin the action to a commit** (closes #817)
- **SECURITY.md names the trust boundaries that are deliberate** (closes #824)
- **A symlink or hardlink in a case directory is no longer served as evidence** (closes #818)
- **Sigma compiler fixes** — unused selections no longer shape the hunt, a missing path root refuses, `CommandLine` stays with its category, RE2 named groups are accepted, an empty live-snapshot result is not a miss, an AI-suggested hunt can be deployed as a snapshot (closes #803, #808, #809, #810, #815, #816)
- **A new automatic detector cannot lose its findings in silence** — an unregistered id fails the build (closes #758)
- **Intact import fixes** — every injected region is its own row, a service's file IOC is its executable, `N/A` is not a file, registry rows keep their time, a large payload imports from a path, a one-hit YARA scan is kept, the matched string survives either import order (#776)
- **The filter box visibly reaches the super-timeline** — and only the newest request may paint
- **Lynx ransomware impact is detected** — a word-like family tag counts when the victim file kept its own extension; widen with `DFIR_RANSOM_EXTS_STRICT`
- **A collecting Velociraptor hunt says what it is doing** (closes #770)
- **The command palette reaches every panel again**
- **An AI-imported event's year no longer depends on the server's timezone** (closes #757)
- **A markdown-style link in evidence text yields both of its URLs** (closes #755)
- **One C2 URL is the same indicator whichever tool collected it** (closes #756)
- **A recorded timestamp is never re-dated to match the rest of an import** (closes #739)
- **A clock months out of true is no longer invisible** (closes #740)
- **Two hosts on one subnet are no longer treated as one machine** (part of #740)
- **Concurrent edits no longer overwrite each other in team mode** — tagger rules, analyst decisions, dwell windows, playbook tasks, ticket references, hunts, monitors, second-look results and more (closes #682 and follow-ups)
- **Expired team-mode sessions are swept every six hours** (closes #676)
- **The timer-lifecycle test suite no longer flakes** (closes #685)
- **Switching a webhook channel to another provider requires the new provider's URL** (closes #683)
- **`"false"` disables a notification channel or event toggle** (closes #684)
- **A detection seen on two machines is two findings again** — Sigma, YARA, download, task, persistence and renamed-binary keys keep the host (closes #670)
- **The bundle hunt label picker stays responsive on a large fleet** (closes #665)

### Security
- **First-administrator setup cannot be brute-forced and always needs the bootstrap token** — lockout after five guesses, a short token stops the server, no loopback fallback (closes #920, #945)
- **Two whole-file reads that could crash the companion are capped** — `DFIR_DROP_MAX_BYTES` bounds the SO-CRATES upload and `DFIR_MAX_IMPORT_FILE_MB` bounds Import-from-path (closes #921)
- **A crafted `.dfircase` cannot plant paths outside the drop folder** (closes #919)
- **Teams and Telegram webhook secrets cannot be brute-forced** — lockout per platform, a short secret stops the server (closes #944)
- **The production HTTP query parser is pinned to patched `qs` 6.16.0**
- **The AI cannot sign its own findings as deterministic** — an id that names no finding is renamed on the way in (closes #787)
- **The KEV feed URL cannot be pointed at the host's own network** — `https` to a public address only, redirects re-checked, DNS pinned; `DFIR_KEV_ALLOW_INTERNAL_URL` for a mirror (closes #760)
- **A coding-agent run cannot grow its output buffer without end** (closes #762, #763)
- **A hostile "NSRL export" cannot suppress evidence** — identifiers are escaped (closes #761)
- **The cross-case pivot is off unless a deployment asks for it** (closes #723)
- **Importing an old `.dfircase` archive warns that its encryption is weaker** (closes #672)
- **The EVTX parsers fail closed** — a non-zero exit rejects the run (#688)
- **A failed OIDC sign-in no longer shows the identity provider's error text** (closes #674)
- **Case unlock tokens carry a payload version** — older unlock cookies stop working (closes #671)

## [0.36.0] - 2026-08-29

### Added
- **YARA hits show the matched string; Amcache flags a spoofed binary name** — tagged T1036.005 on a filename/compiled-name mismatch.
- **Bundle hunt label filter is a picker, not free text** — ticks against the cached client inventory instead of typing a label that could match nobody.
- **The Geographic Map opens fullscreen**.
- **Every AI job names its model** — pinned at queue time, so it survives a later Settings change.
- **USB device history reaches the forensic timeline** — new Best Practice artifact + tagger rule grades removable-media mounts Low (T1091/T1052.001). Applies to imports from here on.
- **`Custom.Windows.EventLogs.Network.Share.Access`** added to the Super-Timeline Triage bundle.
- **A blocked bundle hunt now names the missing tool** and where to upload it.
- **`Windows.EventLogs.CondensedAccountUsage`** added to the built-in Best Practice bundle.
- **Every integration in Settings has a connection test** — Timesketch, Notion, ClickUp, Velociraptor, MISP, YETI, OpenCTI, Jira and ServiceNow join DFIR-IRIS/Presidio.
- **Every "Skip TLS verify" flag is in Essential settings**, plus a new global `DFIR_TLS_ALLOW_INSECURE_EXTERNAL` opt-in.
- **Setup wizard configures self-signed DFIR-IRIS and Timesketch**.
- **Firefox add-on versions submit to Mozilla automatically** on a `v*` tag, alongside the Chrome Web Store.
- **Every documented setting is visible in Settings** — 48 `.env`-only fields now render, read-only where unwritable.
- **Setup wizard configures Presidio and Telegram**.
- **Ransomware note / renamed-file detection (T1486)** — extend the family list with `DFIR_RANSOM_EXTS`. (part of #700)
- **Contextual YARA severity** — cut High+Critical findings 74–86% across four evaluated intrusion scenarios, zero new false positives. (closes #700)
- **Lateral movement, drive-by download and cloud-exfil detection** — RDP (T1021.001), drive-by (T1189), cloud-exfil tooling (T1567.002). (part of #701)
- **IOCs are classified as threat indicators or observations**, broken out separately in the dashboard and reports. (part of #701)

### Fixed
- **Velociraptor's own detection content no longer reads as an intrusion** — Sigma rule files, sample event logs and cdxml PowerShell modules demote to Info; High file-system findings fell 58→11 on a real collection.
- **The same attacker action on two machines is now two events, not one** — Windows events group by host, so lateral movement no longer collapses to one machine. (closes #659)
- **A PowerShell script block yields its IOCs however it was collected** — natively parsed EVTX rows now extract the same indicators as DetectRaptor's flattened shape. (closes #652)
- **A long script block no longer hides its C2 table** — the 4,000-character import cut now names what it removed.
- **Velociraptor imports now yield bare C2 domains**, not just URLs/IPs/hashes, from script blocks and command lines.
- **IOC provenance no longer points at the wrong event** — network addresses stay distinct through timeline merging. (closes #640, #643, #646, #649)
- **The Geographic Map draws its world again** — tiles are proxied through the companion instead of being blocked by CSP.
- **The dashboard stops running yesterday's code after an update** — scripts/stylesheets revalidate instead of caching 24h.
- **Enrichment no longer stops at 100 IOCs and says nothing** — the cap now bounds a batch, not the case, and chains up to `DFIR_ENRICH_MAX_BATCHES`.
- **The Anonymization panel no longer reports a dead Presidio analyzer as on** — opening the panel now probes it live.
- **A Velociraptor collection can no longer start without a case** — every route 404s an unknown case before launching.
- **Essential settings no longer strands a lone field at a third of the line**.
- **A rejected Timesketch certificate now names the settings that fix it**.
- **The extension privacy policy says where evidence goes after the companion receives it**, and stops calling the companion "local".
- **The Firefox install instructions say what the add-on collects**.
- **The Firefox add-on can be submitted to AMO again** — the manifest now carries `data_collection_permissions`.
- **The capture extension keeps the team service token** — every field saves as you leave it, not only on Start.
- **A rejected token no longer reads as "companion offline"**.
- **Exporting a case on Windows no longer fails as a security refusal**.
- **`docker compose pull` fetches the current release again** — a gate now fails when any of the six version files disagree.
- **Detection-noise suppression reaches three more importers** (THOR, ThorZIP, native-Hayabusa) and closes an attacker-forgeable path-match gap. (part of #700)
- **Bulk artifact imports no longer starve on the AI request budget** — deterministic imports draw from their own rate limiter, `DFIR_IMPORT_RATE_MAX`. (part of #700)
- **IOC extraction and "confirmed exfiltration" are more precise** — octet-validated IPv4, fewer code-token false IOCs, an attributable-transfer requirement. (part of #700)
- **A capped import now says how much evidence it dropped**. (part of #701)

### Changed
- **The analyst walkthrough starts with the Velociraptor hunt bundles** — Best Practice sweep and optional Super-Timeline Triage.
- **AI requests now wait 15 minutes before giving up** (was 3) — sized for CLI-backed providers (Claude Code, Codex).
- **The Firefox add-on now requires Firefox 140** (was 128) — the first release with the data-collection consent screen.

## [0.35.1] - 2026-08-22

### Fixed
- **The release ships downloads again** — v0.35.0 published with no binaries at all. One platform's failure discarded every other platform's artifacts: the attach step needed the Windows job, so the Linux AppImage and both extension zips were built, uploaded and thrown away with it.
- **Windows CI resolves filesystem paths natively** — three architecture suites and both dashboard scripts built paths with `new URL()`/`.pathname`. On Windows that yields `/D:/a/…` (resolved as `D:\D:\a\…`), and an absolute `C:\…` argument makes the drive letter parse as a URL scheme. Fixing it took the Windows suite from 8 failing files to 3.

### Changed
- **Release binaries no longer gate on the Windows test suite** — the build still gates, the suite runs advisory. Producing binaries and policing test health are different jobs.
- **The Windows suite runs on every PR** — it previously ran only on a release tag, so it rotted for a whole release cycle and surfaced when it did most damage. Advisory until the last three failures are fixed.
- **A release publishes what built, and never half an extension** — the two extension zips ship as a pair or not at all, enforced on the published release rather than only on what is uploaded. Nothing built at all still fails.
- **Query Translator and Investigation Log join the Analyst view** — v0.35.0 made them reachable via Deep-Dive only; they now also sit in the analyst's densest workspace, where the rest of the panels are.

## [0.35.0] - 2026-08-21

### Added
- **Internal Hunt Workbench and typed query language** — indexed, cursor-paged search over an explicitly chosen timeline, with saved hunts, pivots and resource limits (closes #376).
- **Authenticated team investigations** — optional OIDC/local sign-in, case RBAC, signed analyst attribution and single-writer protection, with zero-config localhost preserved (closes #382).
- **Controlled report review and immutable release** — draft, peer-review and approval states, evidence and integrity gates, identity-bound sign-off and frozen report packs (closes #383).
- **Reproducible analysis-run ledger** — every import, tagging, enrichment and synthesis run leaves an immutable hash-chained manifest an analyst can inspect, replay and compare (closes #377).
- **Restart-safe background jobs** — durable import and Deep Pass checkpoints, deterministic cancellation and retry, and reconnect-safe progress recovery (closes #380).
- **Production AI quality and calibration gates** — a versioned synthetic corpus grades grounding, recall, calibration, cost and clean-case abstention against pinned baselines (closes #378).
- **Local observability and safe support bundles** — evidence-free parser, storage, job, AI and capacity diagnostics with preview-before-download (closes #389).
- **Host scope & clearance ledger** — evidence-derived host status, analyst clearance with an eligibility checklist, flag-don't-revert staleness, and a ranked list of hosts named but never collected.
- **Duplicate hostnames are confirmed before the AI reasons about them** — synthesis stops on an unresolved short-name/FQDN pair and a header badge offers "Same host — merge" or "Different hosts" (closes #572).
- **Okta and Google Workspace importers** — IdP account-takeover tradecraft graded from the event type, not the vendor's own operational grade.
- **Hindsight browser-artifact importer** — Chrome, Edge and Brave history, downloads and interpretations from JSON or CSV.
- **macOS artifact importer** — unified log and LSQuarantine download provenance, carrying both the data URL and the referring origin.
- **iLEAPP / ALEAPP importer** — iOS and Android extraction artifacts from LEAPP TSV exports.
- **Two finding-origin lenses in the Findings panel** — "Hide auto-flagged" and "Hide coverage-gap" separate AI conclusions from deterministic backfill.
- **Per-case Presidio switch** — stand the anonymization layer down for one case without clearing the URL and restarting the server.

### Changed
- **Six panels are now visible in the built-in views** — Geo Map, Hunting Profile, Suggested Fleet Hunts, MCP Analysis, Query Translator and Investigation Log were registered but in no view profile, so no analyst saw them.
- **Milestone notifications now default to on** — a blocked case's only push is a milestone, and the default fills any alert kind a saved channel never set (closes #574).
- **`createApp` decomposed into per-service factories** — `server.ts` drops from 4,077 to 623 lines across 24 composition modules (closes #416).
- **Background poll timers are now covered by tests** — a timer-lifecycle suite pins arming, re-arming, cancellation and restart resume (#416).
- **The Velociraptor collection row cap is settable from the dashboard** — `DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS` joins its sibling caps in Settings.

### Fixed
- **A hunt's THOR results now reach the case** — three faults hid a completed scan and each reported success.
- **A hunt's THOR findings now reach the forensic timeline, not just the super-timeline** — the payload un-wrap that grades a THOR Alert as Critical never ran on a real hunt read.
- **THOR findings collected by a hunt are graded by THOR's own levels** — the same scan no longer gets two different verdicts depending on how it was imported.
- **A THOR finding collected by a hunt now says WHAT it found** — the row named the artifact plumbing twice and the finding not at all.
- **A THOR scan's warnings stop collapsing into a handful of rows** — the aggregation key now hashes the whole subject, so 40 warnings no longer arrive as 27.
- **A THOR scan's findings stop collapsing into two timeline rows** — correlate merged on fields that belonged to other things.
- **THOR's scan-lifecycle notices keep the grade THOR gave them** — case totals now reconcile with THOR's own Alert/Warning/Notice summary.
- **A collect no longer truncates evidence at the dashboard's row limit** — the table cap and the ingest cap are now separate numbers.
- **An external hunt or flow import reads one artifact at a time** — reading every artifact into one object exhausted the heap at the raised collection cap.
- **A merged multi-source read obeys the row cap** — two capped reads concatenated could exceed the ceiling and still report `truncated: false`.
- **A tool the analyst has uploaded is no longer treated as missing** — pre-flight judged availability from the artifact YAML, not from what was actually uploaded.
- **One unconfigured tool no longer kills a whole triage bundle, and a refused hunt says why** — the built-in bundle collected nothing wherever THOR Lite was absent.
- **A failed launch names the permission that call actually needs** — one shared message told every path to grant `START_HUNT`, which cannot fix a refused client collection.
- **An import's "+N events" counts only that import's own work** — the diff baseline was taken at request time rather than when the job's turn came.
- **A Velociraptor hunt collect reports its super-timeline count, and waits its turn to write** — it snapshotted the case before minutes of result fetches.
- **A superseded background job disappears instead of reporting itself cancelled** — it shared a status with the analyst's own cancellations.
- **The AI status pill is derived from the case, not remembered from the event stream** — its state existed nowhere else and nothing reconciled it.
- **The AI status pill no longer claims to be synthesizing while the case is held** — the header and the cockpit disagreed on an unresolved duplicate pair.
- **A gate is no longer painted as a crash** — a held run reported as an error and a failed job, turning the header pill red for work never allowed to start.
- **The duplicate-host merge decision is reachable, and no longer reported as an AI failure** — the cockpit hid the panel carrying the only way to release the hold.
- **A host spelled two ways no longer inflates a finding's corroboration** — a short name and its FQDN counted as evidence on two hosts.
- **Turning AI on for a text-only install now synthesizes the imported evidence** — an OCR-less deployment hit a guard that asked for a vision model.
- **Clearing the last Presidio approval restarts the analysis it was holding** — the chip went away but nothing kicked the held run.
- **Presidio scans no longer time out against a healthy analyzer** — the per-request budget is now 60s and the prompt is chunked like the import path.
- **A timed-out Presidio scan is no longer retried** — aborting does not cancel the analyzer's work, so each retry queued behind an abandoned scan.
- **Presidio scans no longer miss PII split across a chunk edge** — a line longer than the chunk was cut mid-value.
- **A very large `DFIR_PRESIDIO_TIMEOUT_MS` no longer means "fail instantly"** — values above Node's timer ceiling silently became 1ms.
- **A Presidio timeout says it timed out** — the error names the budget, the payload size and the setting instead of reporting the analyzer unreachable.
- **A Presidio timeout no longer claims the analyzer is reachable** — the message no longer asserts a fact it cannot know.
- **The Presidio approval buttons are one size on every row** — a long finding no longer squeezes them.
- **The case-loading overlay can be cancelled** — a Cancel button from the first frame, replacing a 15-second stall timer.
- **Cancelling a case load retires the case, not just its fetches** — the WebSocket and the capture-count poll survived cancellation.
- **Cancelling a case load no longer accuses a healthy server** — abandoned requests reached error handlers that reported a missing endpoint.
- **A loading case no longer locks the dashboard** — secondary panel loaders run on the case's abort generation, at most four at a time.
- **The panel-load cap now counts connections, not loaders** — a lane is held per request until its body is read.
- **The dashboard no longer opens the last case by itself** — a bare `/dashboard` leaves the choice to the analyst; an explicit `?caseId=` still opens.
- **A deleted case's background jobs no longer haunt the next case** — re-creating a case with the same id inherited its predecessor's jobs.
- **Imports into a non-existent case are rejected** — all 24 import routes now 404 an unknown case id instead of orphaning the evidence.
- **Panels that could not be switched on** — six sections were offered as checkboxes but missing from the view section registry, so every save was silently dropped.
- **Cockpit import counts** — forensic- and super-timeline additions are shown separately after an import.
- **Two timeout budgets that were still too small to survive the load they were raised for** — the login-limiter and drop-watcher tests now get 60s.
- **Three tests that failed at random under a loaded parallel run** — fixed-turn waits replaced with the watcher's real completion signal.

### Security
- **Strict browser rendering policy** — dashboard views and HTML exports sanitize untrusted content under nonce-based CSP and Trusted Types (closes #387).
- **Least-privilege capture extension** — zero host access at install, one console origin at a time, revocation, and locally recorded permission changes (closes #388).

## [0.34.0] - 2026-07-31

### Added
- **Now investigator cockpit** — focused default dashboard ranking next leads, gaps, and blockers (closes #375).
- **Canonical forensic event schema** — versioned structured event identities/provenance across importers (closes #374).
- **Indexed SQLite case storage** — worker-backed, cursor-paged database replaces flat JSON case state (closes #373).
- **One-click Jira / ServiceNow push** — push findings from the panel individually or in bulk (#297).
- **Chain of custody** — automatic per-artifact custody chain with a signed manifest (#231).
- **Collection plan** — incident-type evidence checklist as a self-updating dashboard panel (#347).
- **Incident-type auto-playbooks** — picking an incident type seeds key questions and next steps (#236).
- **Attack-sequence / playbook matching** — checks technique order against known ransomware chains (#230).
- **Clock-skew detection & timeline alignment** — flags host clock drift, can align timelines (#228).
- **Attacker session / story reconstruction** — timeline re-threaded into per-host session chapters (#229).
- **Compliance Impact mapping** — findings mapped to NIST/PCI/HIPAA/GDPR/SEC/ISO obligations (#234, #336).
- **`DFIR_ALLOWED_HOSTS` / `DFIR_ALLOWED_HOST_SUFFIXES`** — name hostnames a hosted deployment answers to.
- **Command palette (Ctrl+K / ⌘K)** — fuzzy-search every dashboard action (closes #238).
- **Three new local PII detectors** — credit cards, phone numbers, Israeli Teudat Zehut IDs.
- **Optional Presidio layer** — `DFIR_PRESIDIO_URL` adds NLP name detection on top of the built-in patterns.
- **Essential / All view in Settings** — opens on a curated 43-control view instead of all ~257 fields.
- **Signed custody manifest in the redacted package** — a redacted export gets its own signed manifest (#362).
- **Firefox build for the capture extension** — `npm run build:firefox`, zipped into every release (#270, #366).

### Fixed
- **The "port already in use" message now tells Linux/macOS users how to stop the other companion.**
- **A Jira ticket link no longer opens raw JSON** — now links to the browse page instead (#297).
- **MCP analysis reports survive import** — previews, verdicts, and totals no longer lost on re-import (part of #296).
- **Correlation no longer merges one artifact across hosts** — hash/path/duplicate steps now stay host-scoped (#345).

### Changed
- **Public IP addresses are now tokenized on the AI wire**, not just internal ones (`ANON_EXTIP_n`).
- **Actionable oversized legacy-state recovery** — startup explains how to recover when a JSON case exceeds V8's decode ceiling.

### Security
- **Closed a DNS-rebinding hole** — the API now refuses requests to any hostname it doesn't recognise (#280).

## [0.33.0] - 2026-07-24

### Added
- **Claude Code CLI as a text AI provider** — subscription auth, no API key needed; drives synthesis, ask, deep pass and every other text-AI feature.
- **Codex CLI as a text AI provider** — ambient auth, no API key needed; alternative to Claude Code CLI for text-AI work.
- **Deep Pass — full AI coverage of large, multi-host cases** (#204) — analyst-triggered batched read of every graded event at a chosen severity floor, with a per-case cost/coverage preview before spending, run/cancel controls, and a dedicated dashboard section.
- **Help icon in the toolbar** — opens the online user manual in a new tab.
- **Time scope for Velociraptor triage bundles** — bound collection at the source to All time / last 24h-7d-30d-90d / a custom UTC range (#186).
- **Assignment & workflow status for findings** — assign an analyst and set a triage status (New/In progress/In review/Resolved) per finding, survives re-synthesis (closes #87).
- **Hashed manifest in redacted report exports** — `export-manifest.json` with per-file sha256 for integrity verification (closes #79).
- **Time-bound graph filtering** — Assets & IoC Graph / Evidence Chain honour the active timeline time filter (closes #83).
- **Kill-chain overlay on the Evidence Chain graph** — recolour nodes by dominant ATT&CK tactic along the kill chain (closes #93).
- **Structured uncertainty ledger** — synthesis separates confirmed/inferred/speculated/unknown claims; new dashboard section + report table (closes #73).
- **Login Graph** — interactive Timesketch-style account→host logon graph from the super-timeline (#144).
- **Entity merging for duplicate assets/IOCs** — fold duplicates onto a canonical node/indicator, reversible (closes #82).
- **Starred-events review workflow** — server-side stars, whole-timeline starred filter, AI "Starred report" and "Summarize view" buttons.

### Changed
- **Synthesis groups repeated detections; default event cap raised 300→600** (`DFIR_AI_SYNTH_MAX_EVENTS`) — full AI coverage of a detection-heavy import instead of just its first 300 rows; tunable via `DFIR_SYNTH_GROUP`, `DFIR_SYNTH_GROUP_GAP_SECONDS`, `DFIR_SYNTH_GROUP_MIN_REPEATS`.
- **Info-severity events no longer take synthesis prompt seats** — frees budget for graded detections (`DFIR_SYNTH_INCLUDE_INFO=1` restores the old behaviour).
- **Assets & IoC Graph and Evidence Chain now share the Login Graph's interactive Cytoscape view** — same 5 layouts, live filter, fullscreen, PNG export, replacing the old static/bespoke layouts.
- **Velociraptor artifact catalog cached for 45s** — avoids spawning the CLI on every interactive picker read.
- **Screenshot/vision AI vars renamed `DFIR_AI_*` → `DFIR_VISION_*`** — legacy names still work as a fallback.
- **User manual documents every AI run separately** — one page per AI feature: what it's for, when to use it, which env vars control it.

### Security
- **Web pages could drive the companion API via wildcard CORS** (#211) — now trusts only the capture extension, loopback, the dashboard's own origin, or `DFIR_ALLOWED_ORIGINS`.
- **Live WebSocket subscriptions bypassed the case password** (#212) — upgrades are now authorized before the handshake completes.
- **Template/view/bundle ids could escape their folder via path traversal** (#213) — ids are now allowlisted and resolved paths verified to stay inside their store.
- **A malicious IP in imported evidence could run code in the dashboard (XSS)** (#217) — IPs now travel as data attributes, not inline `onclick` strings.

### Fixed
- **One unsendable capture no longer blocks every later one** (#215) — the extension's offline queue now discards permanently-rejected captures instead of stalling on them.
- **The extension can be type-checked again, and CI now does it** (#218) — `@types/node` added as a direct dependency; `npm run typecheck` runs in CI.
- **Concurrent ingestion no longer overwrites evidence** (#214) — sequence-number allocation is serialized per case; evidence writes are create-exclusive.
- **Comments, tags, notebook entries and pins no longer vanish under concurrent edits** (#216) — each store now serializes its own per-case critical section.
- **The AI status pill now says a deep pass is running**, with live batch progress instead of reporting idle.
- **Claude Code provider: a long answer that hit the output cap no longer poisons the JSON parse** — the continuation is stitched from the stream (not parsed as the tail alone), and an abandoned-and-rewritten retry is told apart from a valid continuation by which one actually parses.
- **A deep pass on a closed or archived case is refused instead of rewriting it** (#204), matching the existing `/synthesize` lifecycle guard.
- **A MISP connectivity failure now names the likely cause** (bad scheme, DNS, TLS, cert, auth) instead of just the raw HTTP status.
- **"Collect now" on an already-collecting hunt is coalesced into a follow-up pass** instead of being silently discarded.
- **Saving an integration setting now takes effect without a restart** — `/settings/reload` and Settings → Save rebuild the live client, not just the environment.
- **Synthesis no longer sends an anchors-only prompt when Critical/High events exceed the event budget** — earliest activity stays represented so the story keeps a beginning.
- **`POST /bundles` was silently dropping several fields on save** (`timeoutSeconds`, `expirySeconds`, `params`, `filters`, `superTimelineOnly`), which could misroute a bundle's output.
- **Very large cases no longer fail with an opaque error, and save ~26% smaller** — `investigation.json` is now written compact, with an actionable error past the ~512MB load ceiling.
- **Text AI features no longer require the screenshot/vision provider** — they now run off any configured synthesis provider (`DFIR_AI_SYNTH_PROVIDER`).

## [0.32.0] - 2026-07-16

### Added
- **Cross-tool command-line correlation** — merges same process-creation events reported by different tools that share a command line, parent process, and host (closes #68).
- **SSH brute-force-success detection** — flags a successful login following a burst of failures from the same IP (T1110.001).
- **Windows logon-type risk grading** — grades risky logon types (external RDP, network-cleartext, `runas /netonly`) on 4624 events.
- **Lookalike / typosquat domain detection** — offline enrichment flags domains impersonating common brands (T1566/T1583.001).
- **NTFS timestomp detection** — flags MFT $SI/$FN timestamp mismatches indicating timestomping (T1070.006).
- **IOC list pagination** — client-side paging for the IOCs section, matching the timelines.
- **AI-assisted content-tagger rules** — describe a tagger rule in plain English; AI drafts, previews, and adds it.
- **Right-click "Send to DFIR-Companion"** — send selected text, a table, or a link from any page, not just recognized consoles.
- **VolWeb adapter + manual tool override** — extension auto-detects VolWeb and lets you force a different adapter per tab.
- **Live progress for Velociraptor imports** — large imports stream progress instead of blocking silently.
- **Structured, deployable collection directives** — one-click deploy and auto-detected satisfaction for "collect X from host Y" recommendations (investigation-guidance #8).
- **Evidence Gaps dashboard panel + report section** — structured, deployable collection directives for uncovered kill-chain phases (investigation-guidance #9).
- **Zero-yield import warnings** — flags large AI-triaged files that produced zero events (investigation-guidance #10).
- **Second-look loop** — bounded raw re-query against the full super-timeline plus one re-synthesis (investigation-guidance #11).
- **Immediate false-positive cascade** — synchronously re-evaluates dependent questions/next-steps/hypotheses when a finding is marked FP (investigation-guidance #12).
- **Rabbit-hole detection** — flags findings disconnected from the main evidence graph as possible rabbit holes (investigation-guidance #13).
- **ACH-style hypotheses** — tracks contradicting evidence, a discriminator, and hunt-exhaustion (investigation-guidance #14).
- **Per-case prevalence baseline + FP-pattern propagation** — rarity-biased event selection and one-click bulk-dismiss for recurring FP patterns (investigation-guidance #15).
- **Content-based event tagger** — Timesketch-style `tags.yaml` rule engine tags events, raises severity, and unions MITRE techniques.
- **Composite IOC risk score** — weighted critical/high/medium/low/benign tier per indicator (closes #63).
- **KEV / tool-confirmed / unconfirmed-lead confidence badges** — new corroboration signals on findings (closes #61).
- **Synthesis coverage audit** — shows how many in-window events a synthesis run considered vs. omitted (closes #62).
- **Per-source noise/trust scores** — weights sources by reliability in correlation and confidence scoring (closes #66).
- **Learn from dismissed findings** — repeated FP patterns lower (not zero) confidence on similar new activity (closes #65).
- **On-demand hypothesis falsification review** — focused for/against pass over open hypotheses (closes #71).
- **`DFIR_MAX_EVENTS`** — configurable event-ingestion cap, overriding the hardcoded 2000 default (closes #110).
- **Case Statistics panel** — per-case totals, source breakdown, and import velocity in Diagnostics (closes #36).
- **Prompt regression / eval harness** — CI-safe and real-provider golden-output testing for AI extraction/synthesis quality.

### Changed
- **CSV/log AI extraction now uses the text model, not the vision model** — `DFIR_AI_SYNTH_MODEL` handles CSV/log/synthesis; `DFIR_AI_MODEL` is vision-only.
- **Velociraptor timeline events now describe the action, not just a filename** — MFT/USN/browser/shellbags/UserAssist/Shimcache/Amcache/Prefetch/LNK all render human-readable descriptions.
- **Forensic Timeline redesign** — bordered-card rows matching the Findings/IOCs styling.
- **Second-opinion deltas now keyed by semantic content, not exact title** — a stable `semanticKey` prevents reworded findings from showing as spurious new deltas (closes #69).

### Fixed
- **Work-log filter could drop real detections that merely named a tool** — now honours a structured-field gate (closes #67).
- **Large deterministic imports could peg the CPU for an hour** — forensic-timeline dedup is now O(n) instead of O(n²).
- **Large imports could fail with `EPERM` on state-file rename** — atomic-write retry budget widened, tunable via `DFIR_ATOMIC_WRITE_RETRIES`.
- **Evidence drop-folder auto-imports were invisible in the Jobs panel** — now register a background job like manual imports.
- **Tagger rules file wasn't created on first write** — directory is now created on demand.
- **Extension content script failed to load on every page** — content.js/pageHook.js now build as isolated, non-module bundles.
- **`caseId` wasn't validated on lock-status/unlock routes** — closed the gap with the standard case-existence guard.
- **Renaming a manually-added asset was lost** in the asset-graph view.
- **The enrich endpoint falsely reported acceptance when no providers were enabled.**
- **A partial dwell-window update could fail validation instead of merging.**
- **An empty `{}` JSON body on the generic push endpoint was imported instead of rejected.**
- **Notion push didn't normalize env-configured database/parent page IDs.**
- **Dashboard UI cleanups** — fixed synthesis job/status races and a drag-order regression.

## [0.31.0] - 2026-07-10

### Added
- **Case password protection** — lock a case with a password (🔒 in the case lifecycle menu); optional "remember on this computer", enforced server-side via an unlock cookie.
- **Expandable Host & Account Ranking rows** — click a ranked row to see its events/IOCs inline and jump to a cited event in the timeline.
- **DFIR-IRIS push case-name override** — the push dialog shows and lets you edit the target case name, remembered for future pushes.
- **Per-case AI cost tracking** — Settings → Diagnostics shows real per-call cost/tokens by Vision/Synthesis/Other and by model.
- **Per-case IOC exclude list** — exact/suffix/regex rules purge matching IOCs immediately and block their re-import.
- **Import upload-only Velociraptor artifacts** — paste the GUI's "Uploaded Files" tab URL to import THOR/report-only uploads (now also `.csv`/`.txt`/`.log`/`.jsonl`).
- **Timesketch export (Super Timeline)** — push/download the full super-timeline alongside the existing Forensic Timeline export, into separate timelines.
- **Vim-style keyboard navigation for the Forensic Timeline** — `j`/`k`/`f`/`i`/`p`/`n`/`?`; toggle in Settings → General, default on (closes #33).
- **Permanently delete a case** — 🗑️ Delete… in the lifecycle menu, with an optional pre-delete ZIP/encrypted archive.
- **Authoritative IOC-to-event provenance for 5 priority importers** — IOCs tagged with their exact source-event row, shown as "linked" vs "approximate" (closes #26).
- **Evidence drop-folder audit log (`drop-log.txt`)** — every auto-processed file's outcome (imported/failed/pending + reason) is logged.

### Changed
- **Findings and IOCs panels redesigned as dense tables** — grid columns, icon action buttons, and expandable evidence with a real cited-event timeline.
- **Full case export/import is now an encrypted archive, not a JSON snapshot** — `.dfircase` zips the whole case directory under AES-256-GCM.
- **Pinned Findings folded into the Findings panel** — no longer a separate dashboard section.
- **Analyst is now the default dashboard view** — for any case with no saved per-case choice; Custom still sticks once chosen.

### Fixed
- **A case's password wasn't asked for again unless you fully closed the browser** — setting/changing a password no longer auto-unlocks the setter, and a not-remembered unlock is now forgotten on switch-away/refresh/close.
- **"Remove password" always worked even with no password set** — Save/Remove now reflect the case's real lock state.
- **Timeline Anomalies and other deterministic panels didn't refresh on scope change** — they now reload immediately instead of waiting on the next AI re-synthesis.
- **Customer Exposure never auto-discovered a domain from the case's own FQDN hosts** — now added as an "auto" chip, same as auto-discovered emails.
- **DFIR-IRIS push could silently land in an unrelated case** — now only reuses a case on an exact name match.
- **Dotted config/artifact identifiers misclassified as domain IOCs** — the last label must now be a real, commonly-registered TLD.
- **Timeline coverage-gap findings survived a scope change** — gap findings are now back-linked to their bounding events.
- **Structured hostname/fqdn/domain columns skipped internal-zone filtering** — `.lan`/`.local`/`.corp`/etc. are now excluded, matching free-text scraping.
- **Cited-event badges couldn't be right-clicked to open in a new tab** — they now carry a real deep link.
- **Timesketch push failures logged a bare `fetch failed`** — the real network cause (`ECONNREFUSED`/`ENOTFOUND`/TLS error) is now surfaced.
- **A hunt deleted in Velociraptor showed a misleading "collect again later"** — now flagged `stoppedEarly` when terminal well before its scheduled expiry.
- **Duplicate-looking playbook items** — a next step citing a finding that already has its own auto-task is folded into that task instead of duplicated.
- **Marking a finding false positive didn't hide it until the next AI re-synthesis** — it now disappears from the Findings panel instantly.
- **Key Investigative Questions kept a stale "answered" status after their finding was marked false positive** — now force a re-answer or reset to "unknown".
- **Timeline row timestamps stuck to the top instead of centering** — now vertically centers against the full row height, including multi-line rows.

## [0.30.0] - 2026-07-07

### Added
- **IOC provenance chain panel** — per-IOC 🔗 timestamped chain of extraction/enrichment/citing findings, JSON export (part of #247).
- **Per-case activity log** — chronological record of every security-relevant action on a case (closes #238, supersedes #224).
- **Cited AI answers** — findings, Ask-the-case, Explain Event, and AI-suggested hunts show clickable citations to their supporting evidence (closes #222).
- **Background-job registry + cancel** — toolbar badge tracks running imports/synthesis/enrichment; Cancel hard-aborts a stuck job (closes #225).
- **Pinned findings** — pin key findings to a sticky top strip, drag-to-reorder (closes #220).
- **Timeline event-density heatmap** — severity-colored activity bar above the Forensic Timeline; click to zoom (closes #219).
- **Confidence reasoning + persistent min-confidence floor** — findings show a one-line reason for their score; the floor now survives reload (closes #226).
- **Inline IOC quick-actions** — click any detected value to copy, mark benign/malicious, or suggest a hunt (closes #221).
- **Windows account SIDs** — now a detected IOC type.
- **Multi-select bulk actions on Findings** — checkboxes + bulk tag/mark-FP bar, matching IOCs/timeline.
- **Select-all on the false-positive AI candidate list.**
- **Synthesis model config in the setup wizard** — no longer Settings-only.

### Changed
- **Merged the two case-export options** into one shareable-JSON download.
- **2nd-opinion panel gets its own collapse toggle**; "Ask AI for more" renamed "Ask AI for similar".

### Fixed
- **robocopy/xcopy now always grade High (T1074.001)**, so bulk-copy staging/exfil no longer gets buried under noise.
- **Sysmon EID 8 false positives from routine shell/UI brokers** exempted alongside the existing core-OS/Defender list.
- **Concurrent imports for the same case could silently drop events** — now serialized per case via `StateLock`.
- **Swimlane click didn't jump to the event** when it was off-page/filtered/collapsed — now jumps like every other link.
- **Compromised-assets graph truncated long asset/IOC names** — added hover tooltips, stopped truncating in horizontal layout.
- **IOC/chain re-enrichment ran needlessly on every false-positive mark** — skipped when nothing is actually un-enriched.
- **IOC provenance chain panel UI polish** — width, artifact name, jump-to-event/finding links.

## [0.29.0] - 2026-07-04

### Added
- **Chainsaw importer: flat Sigma-mapping JSON** — recognizes the flattened Chainsaw output shape (top-level verdict fields) from tools/Velociraptor artifacts that shell out to Chainsaw.
- **Severity-gated forensic timeline** — Info telemetry now routes to the super-timeline only, configurable via `DFIR_FORENSIC_MIN_SEVERITY` + a per-case override.
- **IOC provenance** — each IOC classed detection-linked vs telemetry-only, with a dashboard badge + filter.
- **Super-Timeline full message + Velociraptor deep-link** — a `[details ▶]` toggle reveals the full event message, plus a `↗ Velociraptor` link back to the originating hunt/flow (closes #8, closes #9).
- **Super-Timeline** — a Timesketch-style complete record of every imported event (filter/label/promote to the forensic timeline) + a "Super-Timeline Triage" Velociraptor bundle.
- **External tool runner (Settings → Tools)** — run local Hayabusa / Velociraptor CLI / Suricata / Snort / YARA against raw files and auto-ingest the output, with a per-import confirmation banner (closes #211).
- **Import external hunt/flow** — pull results from a Velociraptor hunt/collection launched in the GUI by id or URL.
- **Custom tools (Settings → Tools)** — add unlimited user-defined tools beyond the five built-ins, auto-routed by output/extension.
- **YARA CLI output importer** (`yara -s -m`) — rule matches → file-match events + file/hash IOCs.
- **Velociraptor hunt expiry** — hunts launch with a relative expiry (default 1 hour) instead of Velociraptor's week-long default, overridable per bundle/run.
- **Velociraptor hunt status polling** — 30s background poll reflects live hunt state and auto-collects on completion (closes #210).
- **Plain syslog importer** — deterministic RFC 5424/3164 parser, replacing AI log-triage for Linux/Unix syslog.
- **Kerberoasting / AS-REP roasting event verdict** — RC4 TGS-REQ/AS-REQ to user accounts now grades Medium + T1558.003/.004.
- **AWS CloudTrail priv-esc actions** — `PassRole`+Lambda `CreateFunction` (Medium) and STS `GetSessionToken` (Low, T1078.004) added to the severity table.
- **Kubernetes audit-log importer** (`k8sAuditImport.ts`) — deterministic parser, severity derived from the (verb, resource) tuple.
- **osquery result-log importer** (`osqueryImport.ts`) — deterministic differential/snapshot log parser, Info-by-default.
- **IOC list noise-reduction controls (dashboard)** — three composable display-only filters (Hide FP/no-intel, Hide OS system paths, 🎯 Signal only), default on.
- **Exclude filter (dashboard)** — chip-list control hides timeline/IOC/finding rows matching any exclude term (closes #216).
- **Velociraptor deep-link on the forensic timeline** — mirrors the super-timeline's `↗ Velociraptor` link.
- **`Windows.EventLogs.Chainsaw` added to the built-in Best Practice bundle.**
- **Origins filter on the forensic timeline** — filters by producing artifact, matching the super-timeline's Origins filter.
- **False-positive feedback loop** — "Mark Legitimate" renamed "Mark False Positive" with structured reason + attribution, find-similar-items suggestion, one-click IOC whitelist promotion (closes #227).

### Changed
- **Forensic + super-timeline row redesign** — compact plain-weight title line; description/MITRE/related findings/raw message now collapse into one shared `[details ▶]` panel per row.
- **Super-timeline toolbar merged** — the time-scope bar and the origins/hosts/tags/starred-only bar are now one row.
- **Forensic timeline severity filter drops "Info"** — redundant since `forensicGate` already excludes Info server-side.
- **Forensic timeline pagination moved above the event rows.**

### Fixed
- **Correlated events could show a different tool's artifact as their origin** — `artifactName` now always comes from the same event as the shown description.
- **Dashboard main filter now applies to the super-timeline** (search term, exclude terms, time range).
- **IOC panel header always showed only the flagged count** — now shows "N of M IOCs" when a filter narrows the list.
- **Super-timeline rows showing the tool/origin name twice** — the duplicate leading prefix is now stripped.
- **Forensic timeline's Velociraptor deep-link never appeared** — `importVelociraptor` now accepts `veloUrl` on the forensic-timeline-bound branch too.
- **"Import external hunt/flow" pasting a notebook URL silently imported unfiltered raw rows** — now rejected with guidance to use the extension's "Push rows" button instead.
- **Duplicate clear (✕) icon in the filter / OCR search boxes** — inputs switched from `type="search"` to `type="text"`.
- **`cleanIp` accepted any colon-bearing free text as a "valid" IPv6 IOC** — now validated against a real IPv6 shape.
- **Velociraptor "grpc: received message larger than max" — corrected fix (2nd pass)** — the real setting is `max_grpc_recv_size` in the client's `api_client.yaml`, not a CLI flag or server config.
- **IOC list: duplicate rows and unstable order in the dashboard** — now deduped by id + sorted deterministically; `mergeDelta` dedup is case-insensitive; `npm run dedupe-iocs` cleans up already-corrupted cases.
- **Velociraptor bundle-hunt collection surfaces per-artifact failures** instead of silently dropping them.
- **Velociraptor DetectRaptor hits on `.yms` Sigma-rule files graded Info, not extracted as IOCs.**
- **Combined access-log importer captures the HTTP Referer** — no longer silently dropped.
- **Combined access-log importer captures the HTTP User-Agent** — anomalous UAs now emitted as `other` IOCs.
- **`.env` config resolution unified across read/save (Chocolatey)** — Settings → Save now writes to the exact `.env` the server loaded.

## [0.28.0] - 2026-07-01

### Added
- **Cisco ASA firewall syslog importer** — deterministic Built/Teardown/Deny parsing, replacing AI log-triage for ASA logs.
- **Apache/Nginx/Squid combined access-log importer** — deterministic parsing for web-server and forward-proxy access logs.
- **Deterministic attacker-tradecraft rules** (`tradecraftRules.ts`) from ~95 DFIR Report + 18 Huntress "Rapid Response" intrusions — Defender/AV disable, recovery inhibition, LSA/UAC tampering, credential dumping, reverse-tunnel C2, Impacket lateral movement, cloud exfil, RMM tooling, NTDS.dit/browser-cred theft, hidden accounts, log wipes, ROPC legacy-auth bypass, and more, each graded to the correct ATT&CK technique.
- **Recon-burst ATT&CK tagging** — discovery/credential-access commands now tagged with techniques across Windows/Sysmon, ECAR and bash importers so the enumeration phase shows in the MITRE table (`reconTechniques.ts`).
- **Exfiltration correlation → dedicated "Data Exfiltration" finding** — archive staging (T1560.001) followed by an upload (T1041) on the same host is stitched into one High "confirmed exfiltration" chain (`analysis/exfilCorrelate.ts`).
- **Exfiltration detection (grading + IOC promotion)** — web-client uploads (`irm`/`iwr -InFile`, curl/wget) graded Medium+T1041; command lines now scraped for embedded URL/domain/IP IOCs.
- **Host & account ranking + auto-scope** — signal-weighted host/account ranking panel with a one-click suggested scope window (`analysis/hostRanking.ts`; closes #202).
- **Phishing → host initial-access correlation** — a host later contacting a phishing-linked domain is tagged initial access (T1204.002) and raised to ≥Medium (`analysis/initialAccess.ts`; closes #201).
- **Snort/Suricata IDS alert import** — deterministic `alert_fast` parser, severity from rule Priority.
- **Corroboration filter (lens)** — per-section control (Timeline/IOCs/Findings) to show only items seen by 2+/3+ distinct tools.
- **ECAR (EDR telemetry) import** — deterministic NDJSON mapper for process/flow/logon/registry/module/file/remote-thread events.
- **SIEM import — IOCs scraped from free-text message content**, not just dedicated ip/hash/url fields.
- **Hypotheses — on-demand ✨ Generate button** to force-regenerate from the current timeline (part of #140).
- **Evidence drop folder (auto-import inbox)** — per-case `drop/` folder auto-imports anything copied in, images included (default on; `DFIR_DROP_ENABLED`).
- **Timeline anomalies — self-baseline detection** alongside the existing peer baseline; new Type column (part of #175).
- **Remember import severity** — dialog checkbox to skip the minimum-severity prompt on future imports.
- **Timeline row display toggles** — Settings → General control for which row sub-elements show.
- **Linux shell history import** — `.bash_history`/`.zsh_history` deterministic mapper with tradecraft-aware severity.
- **Windows Event Log XML import** — deterministic parser for Event Viewer/wevtutil/PowerShell XML exports.
- **Screenshot OCR full-text search** — local Tesseract OCR indexing of captures, searchable from the filter bar (closes #176).
- **Presentation / timeline-replay mode** — read-only step-through slide deck for handoff briefings, offline export (closes #177).
- **Actionable mitigations** — MITRE ATT&CK Mitigations checklist ranked by coverage, plus ✨ Generate remediation plan (part of #178).
- **D3FEND defensive countermeasures** — action-first checklist per ATT&CK technique, offline dataset (closes #178).
- **Startup pre-flight diagnostics** — non-blocking self-test of AI/enrichment/Velociraptor on boot (closes #179).
- **Automatic state backup / rotation** with one-click restore from Settings → Diagnostics (closes #180).
- **Setup wizard** — guided first-run config for AI, Velociraptor, IRIS, Timesketch, Notion, ClickUp, push ingest, NSRL, enrichment and notifications (closes #181).
- **Declared Node engine requirement** `>=20` (NSRL SQLite backend needs 22.5+) (closes #185).
- **Full-pipeline integration test** covering capture → import → synthesis → enrichment → report → snapshot (addresses #182).
- **10k-event performance/load test** benchmarking the hot synthesis/report paths (closes #183).
- **Timeline Anomalies panel** — deterministic per-asset event-rate spike detection (closes #175).

### Changed
- **Timeline "⛏ Sources" filter button now shows with a single source too** (was hidden until 2+ tools contributed events).
- **Synthesis anchors on connective IOCs** — context now leads with IOCs ranked by cross-host reach + multi-tool corroboration (`analysis/iocAnchors.ts`; closes #200).
- **Process/command severity is now content-, path- & exfil-aware** — renamed LSASS dumpers, staging-path execution, and DB dumps/uploads now graded correctly (closes #199).
- **Drop-folder banner suppressed** in the dashboard; auto-import itself is unaffected.
- **Global search filter now spans Kill Chain and Attack Phases** too, not just timeline/IOCs/findings.
- **Kill Chain — T1078 credential-reuse logons now bucket under Lateral Movement**, not Initial Access.
- **Timeline anomalies default bucket dropped to 15 min** (was 60) so short bursts aren't diluted.
- **Timeline host de-duplication** — redundant trailing `@ <host>` stripped from descriptions when the host chip is shown.
- **Chocolatey package** — removed unneeded `tools/LICENSE.txt`/`VERIFICATION.txt` per moderator feedback.
- **Demo case** — added an AD-enumeration burst so Timeline Anomalies shows a spike out of the box (part of #175).

### Fixed
- **Bash-history uploads now also tag T1567.002**, not just T1041 (was mislabeling cloud uploads as C2 exfil).
- **Threat-intel verdicts on the case's own infrastructure flagged as a conflict** instead of driving false findings.
- **`logAggregate` truncation now keeps rare/unique lines** instead of silently dropping one-off attack lines.
- **AI log-triage no longer escalates routine sudo/auth activity into a fake "campaign" finding.**
- **Ransomware impact phase now surfaces (Meridian benchmark)** — pid-based process correlation, `vssadmin delete shadows`→T1490, and a ransomware-encryptor heuristic→T1486.
- **Benign Defender CreateRemoteThread no longer escalated to High.**
- **Benign LSASS access from Windows-native processes no longer escalated to High** (closes #198).
- **Zeek per-stream JSON (no `_path`) now routes to the network importer** instead of the generic SIEM mapper (closes #197).
- **Cross-tool process correlation (host+pid)** collapses EDR+Windows-log duplicates into one corroborated event.
- **Mis-dated events re-anchored to the dominant year** when one year clearly dominates (`timeYearClamp.ts`).
- **Timeline coverage gaps now robust to mis-dated strays**, preventing false multi-hundred-day silence findings.
- **Timeline Anomalies "view N events" now shows all N**, not just the first (part of #175).
- **IOC "Flagged only" / timeline "Starred" filters no longer collapse their section.**
- **AI status badge always visible** in the tight/icons-only toolbar.
- **Import into a non-existent case now 404s** instead of orphaning the uploaded bytes.

## [0.27.0] - 2026-06-24

### Added
- **Timeline brushing + evidence-graph filters** — drag a time-range on the swimlane to scope correlated events; evidence graph gains a severity floor + SVG export to declutter/share large graphs (#122).
- **Dashboard view presets** — toolbar ⊞ menu of Analyst/Lead/Executive (role) + Triage/Report/Deep-Dive/Hunt-Prep (phase) layouts that reorder panels, apply a severity floor + top-N cap, and link a report template; per-case, fully editable in Settings → Dashboard Views (closes #142).
- **Persistent case memory** — synthesis logs each run to a durable Investigation Log; a *known-unknowns* block (gaps, uncovered ATT&CK phases, lookalike actors' next techniques) grounds synthesis + hunt suggestions; opt-in `DFIR_SYNTH_ADVERSARY_HINTS` feeds candidate actors as hypotheses (closes #165).
- **Skip AI for disabled report sections** — executive-summary + narrative generators no longer spend tokens when their section is disabled in the report template (409 with the reason); saved content preserved (closes #168).
- **IOC filter by type** — IOC panel "▾ Types" facet (ip/domain/url/hash/file/process/other) with per-type counts, composing with the flagged-only + search filters (closes #169).
- **Geographic IP map** — dashboard 🌍 Leaflet panel plotting geo-located IP IOCs (severity colors, victim→attacker flows, country stats, timeline sync, CSV export) + report §4.10; from GeoIP enrichment, no new auto-calls (closes #133).
- **Geo country-centroid fallback** — IPs with a country but no city coords fall back to the country centroid, shown as a faint dashed "country-level (approx)" marker; regenerate via `npm run data:update-geo` (part of #133).
- **Hypothesis-driven investigation mode** — Hypotheses panel for status-tracked hypotheses (open/supported/refuted/unknown), auto-generated + analyst-authored, with evidence/technique links + report section; open ones steer synthesis, notebook notes promote in, survive synthesis + snapshots (closes #140).
- **Supporting events & IOCs per finding** — each finding lists the events that back it (click to jump, even across pagination) plus its supporting IOC values, derived client-side (part of #139).
- **Hunting feedback loop** — deployed hunts record their outcome per case (new evidence + counts, survives restart); suggestions skip an already-run VQL and pivot on what hit, with a "Hunting Profile" panel of hunted/hit/missed + auto-collect + per-hunt re-collect (closes #157).
- **Regenerate a suggested fleet hunt** — per-card ↻ Regenerate on AI fleet-hunt cards for a fresh VQL when one won't compile (part of #57).

### Fixed
- **Asset↔IoC over-linking on IP substrings** — the asset-graph scan now matches IP IOCs with a digit/dot boundary, so `1.1.1.1` no longer links inside `11.1.1.10`, preventing inflated associations (#133).
- **Hunt VQL `hash()` signature** — fleet/playbook hunt prompts now teach the real `hash(path=…).SHA256` form (no invented `hashselect=` arg) and avoid full-disk globs, cutting "did not launch the hunt" errors (part of #57/#70).
- **`spawn EPERM` launching a hunt** — the velociraptor launch retries a transient Windows lock (`DFIR_VELOCIRAPTOR_SPAWN_RETRIES`, default 6); a persistent EPERM/EACCES (AV/EDR blocking a credential-dump-flavored VQL) now reports an actionable message (add an AV exclusion, or run from the GUI).
- **Corrupted `investigation.json` on concurrent saves** — `atomicWrite` now uses a unique per-call temp file (was a fixed `.tmp`), so two concurrent saves no longer interleave into a malformed file that 500'd every state-loading endpoint; worst case is a lost update.
- **Lost-update on manual add during synthesis** — a per-case `StateLock` serializes load→save critical sections and synthesis re-reads the latest state before persisting, so an event/IOC added mid-synthesis is no longer clobbered.

## [0.26.0] - 2026-06-21

### Added
- **Chocolatey package** — `choco install dfir-companion` installs the portable Windows build and bundles the capture extension on disk for offline "Load unpacked"; `packaging/chocolatey/` template + `build-choco.mjs` fill in both download URLs + SHA256s, data is redirected to `%LOCALAPPDATA%\DFIR-Companion`, and a CI `chocolatey` job packs + attaches the `.nupkg` and pushes once `CHOCOLATEY_API_KEY` is set (part of #137).
- **Chrome Web Store packaging (extension)** — static store icons (16/32/48/128 from the Companion logo) wired into the manifest, a `PRIVACY.md` policy, and a CI `chrome-webstore` job that publishes the built zip on each `v*` tag once OAuth secrets are set (part of #138).

### Changed
- **Extension manifest (extension)** — renamed to "DFIR Companion — Evidence Capture & Push" with a description that discloses the DFIR-console data push, for the listed Web Store submission (part of #138).

## [0.25.0] - 2026-06-20

### Added
- **Demo mode** — `DFIR_DEMO_MODE=true` blocks all mutating API routes (new cases, imports, AI calls, deletions), seeds the demo case on startup, and auto-resets it every hour (`DFIR_DEMO_RESET_HOURS`); `railway.toml` added for one-click Railway deployment.
- **Timeline source filter** — faceted dropdown beside the severity legend to show/hide forensic-timeline events by the tool/source that produced them (built from the distinct `sources`); a multi-source event stays visible unless all its sources are hidden, and the filter respects pagination/search (#131).
- **Enhanced redaction** — tokenize PowerShell encoded-command blobs (`-enc <base64>`/`FromBase64String`) + victim user SIDs (`S-1-5-21-…`) before the AI; new `CMD`/`REG` anon categories, well-known SIDs preserved (closes #128).
- **Draggable push button (extension)** — injected button can be dragged anywhere on the page; position remembered and always clamped on-screen.
- **Security Onion adapter (extension)** — recognizes SOC event views (Alerts/Hunt/Dashboards) and SO's bundled Kibana; one-click Push of individual events (Detections/Cases excluded).
- **Security Onion importer (companion)** — deterministic: `severity_label`→severity, ECS threat→MITRE, source/dest/dns/url/hash→IOCs; detected ahead of Velociraptor/SIEM to fix `_Source` mis-routing.
- **SO-CRATES adapter (extension)** — recognizes the SO-CRATES `socrates.html` page; one-click Push of its network/file events (`/api/events`) and Sigma detections (`/api/sigma-alerts`).
- **SO-CRATES importer (companion)** — deterministic: Suricata `alert` (reuses the network importer), YARA `filealerts`→file-match events + hash IOCs, Sigma→verdict-first severity/MITRE overlaid on the matched Sysmon event (CommandLine/ParentImage/ParentCommandLine + process/hash IOCs via `mapWindows`); tagged `SO-CRATES`, detected ahead of Velociraptor's `_Source` catch-all.
- **Linux AppImage** — single-file build attached to every release; `DFIR_ENV_FILE` override for `.env` outside a read-only mount (#127).
- **Update notice** — opt-in dashboard banner for newer GitHub releases; `DFIR_UPDATE_CHECK` env + Settings toggle, never auto-installs (#127).
- **CI build + test gate** — `.github/workflows/ci.yml` runs `build + test` for `companion/` and `extension/` on every PR and push to master (#126).
- **Scheduled-task mapper** — Velociraptor `TaskScheduler/Analysis` artifacts → `taskscheduler` kind with well-known SID expansion (SYSTEM/LOCAL SERVICE/NETWORK SERVICE).
- **MFT detection `InUse` field** — `DetectRaptor.Windows.Detection.MFT` rows append `[deleted]` when `InUse` is false.
- **Evidence-of-download mapper** — Velociraptor `BrowserDownloads`/`EvidenceOfDownload` → `download` kind; `HostUrl` + `ReferrerUrl` added as URL IOCs.
- **Startup-items mapper** — Velociraptor `StartupItems`/`Autorun` → `startup` kind with T1547; enabled=Low, disabled=Info.
- **CIRCL hashlookup enrichment** — keyless known-file lookup (NSRL-derived + distro packages); `external` scope, `DFIR_HASHLOOKUP_URL` override (closes #154).
- **Timeline pagination** — 100/250/500/all rows per page, user-selectable (#125).
- **Correlation profile** — per-case Strict/Moderate/Aggressive merge-window setting; `PUT /cases/:id/correlation-profile` (#125).
- **Synthesis performance metrics** — `synth-meta.json` records `durationMs`/`eventCount`/`iocCount`; dashboard banner shows them with ⚠ advisory above 5 000 events (#125).

### Fixed
- **Large Plaso import OOM** — files over 200 MB now streamed line-by-line via `import-file` route + `parsePlasoFromLines`; a 555 MB file imports at ~1.3 GB peak RSS instead of OOMing.
- **`DFIR_DISK_WARN_PCT=0` ignored** — setting to 0 now correctly disables the disk-space warning.
- **Import progress bar** — thin strip at the top of the dashboard shows browser-read then server-side import progress.
- **Playbook task flood from burst detections** — `backfillHighSeverityFindings` groups uncovered Critical/High events by short title before creating auto-findings.
- **Velociraptor pslist/pstree import** — NDJSON exports without `_Source`/`Artifact` now route to the Velociraptor importer via `CallChain`+`Pid` presence.
- **Velociraptor netstat import** — `Windows.Network.Netstat` exports now route to a dedicated `mapNetstat` formatter; ESTABLISHED external IP added as IOC.
- **WebSocket over HTTPS** — dashboard now uses `wss://` when served over HTTPS (KillerCoda/Railway proxy); constructor errors caught so a blocked WebSocket doesn't surface as a modal alert.
- **Extension offline message** — Refresh Cases now shows "companion offline — check URL" instead of always reporting success when the companion is unreachable.
- **Enrichment picker** — all 13 known providers always listed; unconfigured ones dimmed with `(key missing: ENVVAR)` hint instead of being hidden.
- **KillerCoda scenario** — switched to pre-built Docker image (~1 min setup); suppressed bash verbose echo; corrected hamburger icon; added port-access instructions.

### Changed
- **Consistent event-field separator** — extension-pushed imports (SIEM/Sysmon, Velociraptor, Security Onion, SO-CRATES, Suricata/Zeek) now join description fields with a single ` - ` (no more mixed `|`/em-dash/space); `ParentCommandLine` added to the standard Windows subject fields.
- **Graph-grounded fleet-hunt suggestions** — `suggestHunts` feeds the causal evidence graph so hunts target relationships fleet-wide, not just leaf indicators (#124).

## [0.23.0] - 2026-06-17

### Added
- **Mattermost & Discord notifications** — two new webhook channels alongside Slack/Teams/Telegram/SMTP; test button + secret redaction (closes #136).
- **Explain This Event** — 💡 button per timeline row fires a focused AI explanation with ATT&CK mapping and 1–3 pivot queries; ephemeral, copy buttons per query (closes #141).
- **IP-infrastructure enrichment** — four IP-only providers: Reverse DNS (keyless), WHOIS/RDAP (keyless), GeoIP (`DFIR_GEOIP_URL`), Shodan (reuses key); all opt-in, `unknown`-verdict badges (closes #134).
- **Chain-of-Thought synthesis** — opt-in extended thinking on synthesis via `DFIR_AI_SYNTH_THINKING_TOKENS` or the 🧠 deep dashboard checkbox; applies to primary + second-opinion passes (#121).
- **Adversary emulation — likely next techniques** — techniques matched groups use that the case hasn't observed, ranked by TF-IDF distinctiveness; ⌖ hunt this generates VQL; `DFIR_ADVERSARY_NEXT_MAX` (closes #121).
- **Case lifecycle & archiving** — open/closed status, ZIP archive with SHA-256 manifest, disk-space banner, toolbar lifecycle menu (closes #119).
- **Custom declarative importers** — drop a JSON importer spec to auto-detect + import like a built-in; LLM-authorable via a built-in prompt, user-selectable precedence.
- **Health / Diagnostics page** — Settings → Diagnostics: disk usage, case count, queue, AI config, importer stats, live AI connectivity test (closes #118).
- **OpenCTI enrichment** — local-scope IOC lookup against a self-hosted OpenCTI instance via GraphQL (closes #152).

## [0.22.0] - 2026-06-15

### Fixed
- **Extension push button on remote / modern Kibana** — handles async-search strategy envelope, bfetch shapes (NDJSON, bfetch compression), and React re-renders via MutationObserver.
- **Pushed Elastic rows from `_source`-disabled indices** — flattens `fields` arrays; SIEM mapper now reads `desc` and summarizes salient fields instead of Elasticsearch metadata.
- **MemProcFS `timeline_all.csv` Net IOCs** — fixed invalid `"network"` IOC type (now correctly `ip`).

### Added
- **Second LLM opinion** — on-demand non-destructive re-synthesis by a second model; per-item analyst accept/reject; accepted deltas survive re-synthesis; `DFIR_AI_SECOND_OPINION_MODEL` (closes #116).
- **Velociraptor data from Elasticsearch** — `detectImportKind` routes `artifact_*` indices and `Detection.*` CSV columns to `importVelociraptor`; normalizes ES-reshaped rows + Kibana display-format timestamps.
- **MemProcFS `timeline_all.csv` importer** — deterministic: ShTask/Net/PROC/WEB rows → severity + ATT&CK; auto-detected by unified Import.
- **MemProcFS `findevil` importer** — deterministic: finding types → severity + ATT&CK (YR_HACKTOOL→Critical/T1588.002, etc.); bulk PRIVATE_RWX pages grouped; auto-detected.

## [0.21.0] - 2026-06-15

### Added
- **GraphRAG for "Ask the case"** — evidence-chain graph serialized as causal edges grounds multi-hop answers; `DFIR_ASK_GRAPH_MAX_EDGES` (closes #98).
- **Memory-forensics "Next-Step" agent** — AI reads Volatility evidence and proposes the exact next `vol` command; ✨ button in a *Memory Next Steps* panel (closes #101).
- **Volatility 3 text-output import** — default `vol <plugin>` TEXT/grid renderer ingested alongside `-r json`; hexdump continuation lines skipped (#101).
- **Natural-language Query Translator** — plain-English → VQL/KQL/ES|QL/SPL/Sigma/YARA/Suricata; VQL one-click deploys via hunt flow (closes #100).
- **One-click artifact push from the browser extension** — MAIN-world fetch/XHR hook on recognized DFIR consoles POSTs to `/import`; cross-case dashboard warning on mismatch (closes #102).
- **Timeline-gap hypotheses & shadow-artifact hunting** — AI hypothesizes silent periods; catalog of shadow artifacts (USN/SRUM/Prefetch/…) each deployable as a Velociraptor collection (closes #96).
- **Sort timeline by date or severity** — per-column ▲/▼ sort arrows; client-side, persisted across reloads (closes #104).
- **Payload deobfuscation** — auto-decodes base64/`-EncodedCommand` PowerShell; extracts hidden IOCs; expandable [Decoded] block per event (closes #97).
- **CISA KEV integration** — cross-reference CVEs against the CISA KEV catalog; surfaces in synthesis context + report §4.5.1; opt-in (closes #99).
- **Import from DFIR-IRIS** — pull IRIS assets/IOCs/timeline into a Companion case; toolbar chooser + `npm run iris:import`; Settings reconnect without restart (closes #88).
- **Webhook push ingest** — `POST /cases/:id/push` with token auth; same import→diff→synthesize pipeline, 202-async (closes #84).
- **Velociraptor live monitoring** — CLIENT_EVENT artifact stream, one endpoint or all; auto-monitor; persisted cursor; 🔴 LIVE badge (closes #84).
- **Velociraptor reconnect** — Settings → Reconnect re-reads `DFIR_VELOCIRAPTOR_*` without restart; startup retry with backoff (#84).
- **IOC block-list export** — plain TXT/CSV/STIX-indicators; min-severity + type filters; `GET /cases/:id/export/ioc-blocklist` (closes #87).
- **Wazuh importer** — `rule.level`→severity, MITRE, asset, IP/hash/URL IOCs; auto-detected (closes #85).
- **TheHive importer** — TheHive 5 case/alert/observable exports; severity from 1–4 scale, MITRE from ATT&CK tags (closes #86).
- **Log gap analysis** — complete all-source silences flagged High, single-source gaps Medium; derived on read; `DFIR_GAP_MIN_MINUTES` (closes #83).
- **Beacon / C2 detection** — median/MAD periodicity check on outbound connections; High for public destinations; `DFIR_BEACON_MIN_COUNT` (closes #82).

### Changed
- **Customer Exposure shows found results only** — hides clean "no breach" rows; providers/targets summary still shown.
- **Demo case enriched** — `seed-demo` adds a ~16h complete-silence gap + seeded narrative/notebook entries for demo coverage.

### Fixed
- **Extension case selection saves without pressing Start** — case dropdown auto-saves on change; floating Push button hides when no case is connected.
- **Demo Customer Exposure rows rendered half-empty** — `seed-demo` rewritten to current `StoredCustomerExposureResult` schema.
- **Velociraptor live-monitor discovery on real servers** — artifact type filtering moved to TypeScript; auto-monitor uses correct VQL `get_client_monitoring()`; new `/velociraptor/diag` endpoint.
- **`seed-demo` now honours `DFIR_CASES_ROOT`** — seed script now loads `.env` before writing the demo case.

## [0.20.0] - 2026-06-13

### Added
- **Import undo/redo** — roll case state back to before an import; per-case stack (`DFIR_IMPORT_UNDO_DEPTH`, default 10); Undo/Redo buttons next to Import (closes #76).
- **AI-suggested playbook hunts** — propose a Velociraptor hunt per endpoint-related Playbook task; host-specific → single-client collection, else fleet hunt (closes #70).
- **Velociraptor client inventory** — enrolled fleet snapshot at startup/on-demand; single-endpoint collections resolve by hostname (#70).
- **Collection results in the dashboard** — single-endpoint collection rows rendered inline with auto-poll, like fleet hunts (#70).
- **Dedicated Velociraptor hunt model** — `DFIR_AI_VELO_PROVIDER`/`_MODEL` for VQL generation, separate from analysis model; configurable in Settings → AI (#70).
- **Persistent + incremental hunt suggestions** — generated hunts survive refresh; re-generate sends only new/changed tasks; `force:true` regenerates all (#70).
- **Playbook task short IDs** — stable `T001`/`T002` display IDs stored in the task record; existing tasks back-filled.
- **Telegram notifications** — Telegram bot channel for findings/playbook/milestone notifications (closes #75).

### Fixed
- **Playbook delete button for auto-derived tasks** — delete now marks task `skipped` instead of silently removing it (closes #78).
- **Playbook-hunt VQL grounded in real artifacts** — prompt lists the server's actual CLIENT artifact names; correct plugin args; no SQL JOIN; `DFIR_PBHUNT_MAX_EVENTS` (#70).
- **Endpoint-side collection errors surfaced** — flow `ERROR` status now shown in the dashboard instead of polling forever (#70).

## [0.19.0] - 2026-06-12

### Added
- **Linux evidence importers** — deterministic auditd, journald, and sysdig/Falco ingest, auto-detected by the unified Import button (closes #62).
- **Mobile companion** — installable read-only PWA at `/mobile` (findings, timeline, IOC verdicts); `/cases/:id/mobile-summary` endpoint, `DFIR_MOBILE_MAX_*` caps (closes #59).
- **AI-suggested fleet hunts** — generate proactive Velociraptor VQL hunts from case findings; review + one-click deploy across all endpoints (closes #57).
- **Memory forensics import** — deterministic Volatility 3 (JSON) + Rekall: pslist/pstree → process tree, netscan → connections, malfind → injected code (T1055), cmdline/svcscan → evidence (closes #61).
- **Investigation snapshot** — one shareable JSON exports/imports the full case (timeline, findings, IOCs, analyst decisions) with no AI keys or machine config (closes #56).
- **Redacted case export** — shareable ZIP: report/CSVs/state tokenized, secrets redacted, screenshot EXIF stripped + PII blurred (closes #54).
- **Dark / light theme** — full-coverage theme toggle; follows OS preference by default, manual choice persists (closes #53).
- **Custom report templates** — global branded layouts (accent colour, header/footer, section reorder); built-ins editable; selected per case; flows to Markdown/HTML/Word (closes #60).
- **Notifications** — Slack/Teams webhooks + SMTP for findings/playbook/milestones; per-channel severity thresholds + event toggles; opt-in (closes #58).
- **NSRL known-good hash checking** — auto-marks matching events + IOCs legitimate on import. Two backends: flat hash set and direct NSRL RDS SQLite query (`DFIR_NSRL_DB`); keys on sha256/md5 (closes #63).

### Changed
- Dashboard: removed **Mobile** toolbar button — navigate to `/mobile` directly.
- Dashboard: finding tag chips reordered; case ID input fixed-width; removed ellipsis from Import button labels.

## [0.18.0] - 2026-06-11

### Added
- **MITRE ATT&CK Navigator layer** export — JSON layer, techniques colored by severity (closes #43).
- **STIX 2.1 bundle** export — report + IOC indicators + ATT&CK + malware/identities; deterministic ids, no library (closes #45).
- **Email / `.eml` / `.msg` import** — deterministic phishing/BEC importer: event at `Date:`, severity from SPF/DKIM/DMARC + spoof heuristics, IOCs (T1566) (closes #44).
- **Adversary group hints** — known ATT&CK groups ranked by technique overlap, offline; sub-technique-aware; dashboard panel + report §4.6.1 (closes #46).

## [0.17.0] - 2026-06-11

### Added
- Dashboard warns when screenshots arrive for a different case than the one you're viewing.
- Anonymization auto-discovery learns entities from screenshots (OCR), grouped by type; each removable.
- Leveled logging to file — global session log + per-case audit trail; `DFIR_LOG_LEVEL` + live Settings toggle.
- Timeline events show affected host chip and clickable finding links; report §3.1 gains a Host column.
- Local OCR screenshot anonymization — Tesseract redacts matching text before sending to the vision model (closes #19).
- Timeline Swimlane view — interactive asset/time chart with selection, scope-to-view, PNG/SVG export (closes #33).
- Global full-text filter + time-range filter behind a toolbar icon.
- Analyst Notebook entries record their author; multi-investigator real-time sync over WebSocket (closes #29).
- IOC bulk select + batch actions, IOC whitelist (auto-mark known-good), and "⊕ N sources" corroboration badges (closes #35).

### Changed
- Anonymization modal: clearer auto-detected panel + dropped the stray scrollbar.
- Dashboard "Search" relabelled "Filter"; responsive toolbar — settings gear pinned top-right, action buttons auto-collapse.

### Fixed
- Duplicate detection now uses exact SHA-256 content hash (was fuzzy perceptual hash); `DFIR_DEDUP=off` disables it.
- OCR redaction was a silent no-op — screenshots had been sent un-redacted.
- "AI on — catching up…" status no longer hangs when there's nothing to analyze.

### Security
- Added `SECURITY.md` (localhost posture, reporting, and deferred dev-only `vitest` audit advisories).

## [0.16.0] - 2026-06-11

### Added
- Response Playbook — turns AI next steps + Critical/High findings into a trackable checklist; optional IR-templates expansion (closes #36).
- Push the Playbook to DFIR-IRIS and to ClickUp (idempotent re-push).

### Changed
- Every `DFIR_*` env var is now configurable from Settings.
- The Playbook takes the prominent dashboard slot; Recommended Next Steps is hidden by default.

### Fixed
- Hunt-pivot VQL uses `OSPath` instead of the deprecated `glob()` `FullPath`.

## [0.15.0] - 2026-06-10

### Added
- Velociraptor triage bundles — pick artifacts → run as a fleet hunt → auto-import + synthesize (closes #30).
- Export a case to Notion, new or existing page (closes #31).
- IOCs: "⚠ Flagged only" filter (show only malicious/suspicious verdicts).

### Changed
- Analyst Notebook section is now reorderable/hideable and sits after Confirmed Legitimate.

### Fixed
- Velociraptor bundle collection survives a too-large artifact (skips it, larger collect cap) and supports concurrent hunts; deep links include `?org_id=`.

## [0.14.0] - 2026-06-09

### Added
- Anthropic prompt caching for the extraction system prompt (closes #18).
- Analyst Notebook — per-case scratchpad for hypotheses/notes/questions, optionally fed to synthesis (closes #8).
- Narrative Timeline — prose story-mode view of the incident.
- Case templates — start a case pre-loaded with investigation questions + artifact hints.
- Per-provider enrichment throttle (`DFIR_ENRICH_DELAY_MS_<PROVIDER>`).
- Configurable companion host/port in the extension Options page (closes #12); `_execute_action` popup shortcut.
- Manual editing of assets and asset ↔ IoC links (persisted, survives synthesis).
- Settings → General: drag-to-reorder dashboard sections; added the missing TLS skip-verify fields.

## [0.13.0] - 2026-06-09

### Added
- Settings modal — all configuration (general, AI, enrichment, exposure, integrations) in one tabbed place.
- Attack Phases — temporal burst detection over the timeline, labelled by dominant ATT&CK tactic.
- Confidence scoring on findings (badge + min-confidence filter).
- Evidence Chain graph phase 2 — file-lineage and network-flow edges.
- MISP export — push IOCs + MITRE techniques to a MISP instance (idempotent).

## [0.12.0] - 2026-06-08

### Added
- Evidence Chain graph — the causal view (process trees + lateral movement), derived deterministically.
- Drag-to-reposition nodes in the asset ↔ IoC graph (positions persist per case).

## [0.11.0] - 2026-06-08

### Added
- Customer exposure / credential-leak check — LeakCheck, HIBP, DeHashed, Shodan; strict customer-only boundary, no raw passwords stored.
- CrowdStrike Falcon threat-intel enrichment provider (Threat Intelligence only).
- Hunting.ch (abuse.ch) enrichment — one key fans out across MalwareBazaar / ThreatFox / URLhaus / YARAify.
- Import change tracking — "📥 last import N ago / +N events / +N IOCs" banners + `NEW` row highlights.
- Hunt-pivot generator adds Elastic ES|QL, YARA, and Suricata; `DFIR_HUNT_PLATFORMS` trims the platform list.
- Safety-net periodic flush so a lone screenshot still gets analyzed.
- Timeline triage controls — star, multi-select, and bulk actions.

### Changed
- Velociraptor pivot offers a runnable notebook query alongside the hunt; asset-graph nodes show a type icon.
- Findings moved above the Forensic Timeline; Kill Chain tactics open in a full-width panel.

### Fixed
- Sub-millisecond timestamp precision preserved through UTC conversion.
- Hunt-pivot harvests indicators from network/IDS event text.
- CSV/log import respects the per-case "AI off" toggle.
- Hayabusa `json-timeline` (concatenated JSON) now imports; relative paths no longer mis-read as accounts.
- Triage-tag icon visibility, "Mark legitimate" button on rows, and bulk-tag race fixed.

## [0.10.0] - 2026-06-06

### Added
- Run hunts across all endpoints via the Velociraptor API.
- Hunt-pivot query generator (Velociraptor VQL, Defender/Sentinel KQL, Splunk SPL, Sigma) — deterministic, offline.
- AI executive summary (management-facing) for the report.
- Synthesis freshness + what-changed diff ("🧠 last synthesized N ago").
- Analyst triage tags on any entity.
- Kill Chain tactic-phase view.

### Fixed
- Asset-graph labels no longer clip at the canvas edge.

## [0.9.1] - 2026-06-06

### Fixed
- `GET /` redirects to the dashboard; Docker image starts on Node 22.
- Windows portable EXE starts correctly (bundled `sharp` runtime deps) and shows the app icon.

## [0.9.0] - 2026-06-06

### Added
- Native Anthropic API provider; per-provider model recommendations in `.env.example`.
- Cyber Triage timeline import.
- Portable Windows EXE (Node SEA) + Docker / Docker Compose install options.
- One-click PDF and Word (.docx) report export; optional company name + logo branding.
- Forensic Timeline: live event count, severity filter checkboxes, and a severity colour legend.

### Changed
- Terminology "Attacker Path" → "Attack Path"; "Synthesize" → "AI Re-synthesize"; "Ask the AI" → "Ask the LLM".
- Velociraptor importer: verdict-first detection mapping with cleaner descriptions/timestamps.
- README: explicit "as-is" / no-liability disclaimer.

### Fixed
- Deterministic imports work without an AI provider; imports don't run synthesis when AI is off.
- Anonymizer auto-detection no longer floods "internal domains" with generic words.
- Velociraptor exports no longer mislabel as "SIEM event"; no `[enrich] health … DOWN` spam while off.

### Security
- [P1] Path-traversal guard on case IDs; markdown link/image injection blocked in the HTML report.

## [0.8.0] - 2026-06-05

### Added
- New deterministic importers: Chainsaw/EVTX, Hayabusa, Velociraptor native JSON, Suricata/Zeek, KAPE/EZ Tools, Microsoft 365 / Entra ID, AWS CloudTrail, GCP/Azure activity, Plaso, and malware-sandbox (CAPEv2 / Falcon Sandbox).

### Changed
- One "Import" button (server auto-detects the file type); one "Export" menu and one "Push" menu.

## [0.7.0] - 2026-06-05

### Added
- AI-input anonymization (reversible tokenization; default on).
- SIEM / EDR JSON import; LiteLLM / any OpenAI-compatible endpoint.
- Timesketch timeline export & push.
- Case creation moved to the dashboard; new-case dialog auto-suggests the next `INC-YYYY-NNN`.
- Enrichment reachability gate (skip a down MISP/YETI).

### Changed
- All forensic timestamps normalized to UTC; AI analysis defaults to OFF per case; captures to an unknown case are rejected.

### Fixed
- Large imports no longer fail with HTTP 413; AI prompts no longer overflow the context window; manual event time no longer shifted by local timezone.

### Removed
- The extension no longer creates cases.

## [0.6.0] - 2026-06-04

### Added
- License: GNU AGPL-3.0; project logo + favicons.
- Manually add an event or IOC the AI missed.
- Push a case to DFIR-IRIS; MITRE techniques link to attack.mitre.org.
- `npm run yeti` CLI lookup; timestamped server log with per-call enrichment audit lines.

### Changed
- Per-source enrichment selection (OPSEC — local-only by default).

### Fixed
- YETI v2 tag parsing; failed enrichment no longer cached as "checked"; `EPERM` on state save in a synced folder.

## [0.5.0] - 2026-06-04

### Added
- Investigator comments; drag-to-reorder dashboard sections; "Ask the AI about the case"; import external screenshots; customizable AI prompts.

### Changed
- Synthesis is cheaper and smarter (skip-if-unchanged, stratified event selection).

## [0.4.0] - 2026-06-04

### Added
- Compromised assets + asset ↔ IoC graph; keyboard shortcut to toggle capture; self-hosted TLS trust for MISP/YETI; full incident-report template.

## [0.3.0] - 2026-06-04

### Added
- Threat-intel IOC enrichment; process-chain validation (RockyRaccoon); cross-source correlation & duplicate collapsing; THOR (Nextron) scanner import.

### Changed
- Bounded AI requests (fixes spurious OpenRouter HTTP 402); synthesis preserves IOCs.

### Fixed
- EDR/XDR and SIEM detections reliably enter the timeline & findings; tolerate truncated AI JSON; no bogus "2 sources" / "unknown source".

## [0.2.0] - 2026-06-02

### Added
- Mark a forensic event legitimate; severity-aware findings; configurable server port; captured tab title in screenshot filenames.

### Changed
- Log import is deduplicated + AI-triaged; extraction prompt rebalanced.

### Fixed
- Analyst-workflow / tool-navigation narration kept out of the timeline; real threats are never dropped.

## [0.1.0] - 2026-06-01

### Added
- Localhost companion server; evidence-first ingest; two-phase AI analysis; provider abstraction; investigation scope; CSV (Velociraptor/EDR) import.

[Unreleased]: https://github.com/hasamba/DFIR-Companion/compare/v0.52.0...HEAD
[0.52.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.51.0...v0.52.0
[0.51.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.50.0...v0.51.0
[0.50.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.47.0...v0.48.0
[0.47.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.44.0...v0.45.0
[0.44.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.42.0...v0.43.0
[0.42.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.40.0...v0.41.0
[0.40.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.35.1...v0.36.0
[0.35.1]: https://github.com/hasamba/DFIR-Companion/compare/v0.35.0...v0.35.1
[0.35.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.23.0...v0.25.0
[0.23.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/hasamba/DFIR-Companion/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hasamba/DFIR-Companion/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hasamba/DFIR-Companion/releases/tag/v0.1.0
