# Advanced Features

## Anonymisation

Enabled by default for external AI providers. Tokenises PII and IOC values before sending to the model. The mapping is maintained per-case, so your timeline and findings always show real values.

Categories tokenised: IPs, hostnames, usernames, domains, file paths, hashes, PowerShell encoded blobs, Windows SIDs (well-known ones like SYSTEM are preserved).

Toggle: **Settings → AI → Anonymisation**, or the per-case AI control panel.

---

## Investigation Scope

Set a time window for the investigation. Only events within the scope window are fed into synthesis. Events outside scope are preserved in the timeline but grayed out and excluded from findings/attacker path.

**Set scope:** the scope bar at the top of the forensic timeline (date pickers), drag on the swimlane, or `POST /cases/:id/scope`.

!!! tip
    Use scope when a case has pre-incident background noise, or you're narrowing focus to a specific attack window.

---

## Correlation Profile

Controls how aggressively the system deduplicates events from multiple tools.

Settings → Per-case → Correlation Profile:

| Profile | What it does |
|---------|--------------|
| **Strict** | Only exact duplicates are merged (same timestamp + description) |
| **Moderate** (default) | Also merges events with the same hash or path within a short time window |
| **Aggressive** | Wider time windows for path/hash matches |

Use Aggressive when you have many tools all logging the same events differently. Use Strict when tools legitimately report the same artifact at different times for different reasons.

A path or hash match never merges two network connections to different destinations; a file record found at the same time (Amcache, Prefetch) attaches to one of them.

**Cross-tool command-line correlation** — process-creation events that describe the *same* creation but come from different tools (e.g. Sysmon and an EDR) with no shared file hash are merged into one timeline row when they share a normalized command line + parent process + host within a window (default 60s, `cmdlineWindowSeconds`). Two process starts with different process IDs are always two rows, also when their command line is the same; the same process ID still joins. This applies to the starts that the import reads as process starts (for example Sysmon, Windows 4688, Chainsaw, CrowdStrike Falcon and ECAR). A row that carries no process ID, such as a Hayabusa row, can still be merged. Rows that an older version already merged stay merged; import the files into a new case to see them apart. A same-tool corroboration guard keeps genuinely distinct commands from one tool separate, so kill-chain steps are never collapsed into each other. Deterministic, no AI.

CrowdStrike Falcon writes the program path of a process with the disk volume name (`\Device\HarddiskVolume3\Windows\…`), and most other tools write a drive letter (`C:\Windows\…`). When process rows are joined, the two spellings are read as the same file, and the joined row shows the drive letter. Two different drive letters, or two different volume numbers, stay two rows.

A merged row shows the text of one row. When other detection rules matched the same process or the same file, the row names each of them in a note at the end: `[also matched rule: …]`. This covers Sigma rules (from Chainsaw, Hayabusa, Velociraptor, Security Onion or SO-CRATES), YARA rules, the YARA and Sigma rules in a THOR finding, DetectRaptor rules, and the bundled Sigma rules that grade cloud, web server and proxy rows. Two YARA rules of one scan that matched the same file are therefore one row with both names. Importing the same file again does not repeat a name. A name that was lost in a case merged by an older version does not come back; import the files into a new case to see it.

---

## Content-Based Event Tagger

For a list of every rule set the Companion uses, see [Detection Rules](detection-rules.md).

A Timesketch-style rule engine (`tags.yaml`) that matches events on any real field (`contains` / `equals` / `regex` / `exists`) and, on a match, tags the event, raises its severity, and unions in MITRE techniques. Runs automatically after every import, or on demand from **Super-Timeline → Content tagger**.

**Slow regular expressions** — a `regex` condition with open-ended parts, such as `powershell.*-x.*-enc`, can take seconds on one long command line. Each test of such a pattern on long text (over about 2,000 characters with two or more open-ended parts, over about 4,000 with one) has a time limit. A pattern you write yourself (a custom rule, the rule preview) gets 50 ms with two or more open-ended parts and 150 ms with one. A pattern that ships with the Companion gets 1.5 seconds, so its grade does not depend on how fast the machine is: the rules bundled in `tags.yaml`, and the patterns of a rule pack downloaded and checked against GitHub. The shipped limit is judged per pattern: in your edited copy of the rules, an unchanged shipped pattern keeps 1.5 seconds and your own patterns get the short limit. A normal long event such as a 16 KB PowerShell script block finishes well inside either limit. When the limit runs out, the rule does not tag that event. After three such events, the rule skips its long events for the rest of that run; short events are always checked. Every event a rule did not grade this way is counted and stated: the server log and the tagger run line say, for example, `rule "x" stopped on 12 long event(s) (regex too slow) — those events were not graded by it`, and the rule preview shows the same note. The severity rules an import applies before its event cap and severity floor log the same sentence, and a streamed cloud import adds it to its timeline note. A leading or trailing `.*` costs nothing: it is removed before the rule runs (a leading or trailing `.+` becomes one `.`). Sigma rules have the same limits: the bundled Sigma and Suzaku rules and a Sigma release downloaded from GitHub get 1.5 seconds; a Sigma release you install from a zip file, the Sigma dry-run of a rule you paste and your exclusion values get the short limits. A row on which a Sigma pattern runs out of time is not graded by that rule. After three such rows, the Sigma rule answers "not decided" on long text without trying for the next 1,000 long values, then tries again; short values are always checked. The import's timeline note names each such Sigma rule and how many rows it did not grade, and the server log says the same.

**Emulation framework agent** — the bundled rule `emulation_framework_agent` tags a MITRE Caldera sandcat agent as `emulation-framework-agent`. It matches the agent's file or process name (`sandcat`, any extension), the `-server … -group …` launch arguments, and a `/file/download` fetch that sends a platform or file header. It reads names and command lines only, never descriptions, so a note that mentions sandcat does not fire. It does not change severity. Like every tag rule, it applies at import only.

**PowerShell tradecraft rules** — running a script out of an NTFS alternate data stream (`Get-Content … -Stream x | IEX`) grades **High** with T1564.004. Three discovery shapes grade **Medium** so the AI sees them: one script that queries `Win32_BIOS` together with `Win32_PnPEntity` or `Win32_ComputerSystem` (anti-VM, T1497.001), a `root\SecurityCenter2` `AntiVirusProduct` query (T1518.001), and a script walking `CurrentVersion\Uninstall` through the registry API (T1518). These are a deliberate exception: plain discovery is normally tagged but not graded. A `DllImport` of a netapi32 / advapi32 / secur32 lookup function (`NetWkstaGetInfo`, `GetUserNameEx`, `LookupAccountSid`, …) adds T1082 / T1033 without changing severity. A lone `Win32_BIOS` query, `Get-Item -Stream *`, and the `Host Application` line that 4103 records repeat do not match.

**Log clearing, backup deletion and journal deletion** — `wevtutil cl` (or `clear-log`) grades **High** with T1070.001, `wbadmin delete backup` **High** with T1490 and `fsutil usn deletejournal` **High** with T1070, whether the program is written as a bare name, with `.exe` or as a full path in double or single quotes. These three also grade High when a script starts them through `Start-Process` with the action in `-ArgumentList`, as one text or as a list, and so do `vssadmin delete shadows` and `bcdedit … recoveryenabled no`. Any other command a script starts through `Start-Process` (or `saps`) also gets the grade and the label of the plain command: with the arguments as one text, a list with or without quotes, over several lines, or written before the program. This covers, for example, deleting the backup catalog or a system-state backup, turning off recovery at boot, `net stop` of a database service and `net view`. A program or an argument list held in a variable is not read. The same spelling rule holds for commands that are only suspicious and grade **Medium**: stopping a backup or database service (`net stop`), listing saved credentials (`cmdkey /list`) and adding a Run key (`reg add`, also with the key in quotes and when it was typed in a PowerShell console). The technique labels on discovery commands (`net view`, `net group /domain`, `arp -a`, `route print`), on archive tools (`7z a`, `rar a`, `zip -r`) and on `ssh` and `scp` also do not depend on how the program is written; they are labels only and change no grade. In a memory image, the program a service starts is graded by these checks too. These built-in command checks read a long command line whole, also a chain of many `net stop` commands; the text is not cut to save time. Routine backup rotation (`wbadmin delete backup -keepVersions:N`) looks the same, so check who ran it and when. Rows imported by an older version keep their grade until the log is imported again.

**Shells spawned by Office and script hosts** — Word, Excel, PowerPoint or Outlook starting cmd, PowerShell, rundll32 or regsvr32 grades **High** with T1566.001 (malicious attachment) and T1059. wscript, cscript or mshta starting the same programs also grades **High**, but with T1059.005 only, because a script host does not by itself mean a phishing document. A script host that is running a script from `C:\Windows\System32` or `SysWOW64` is Windows running its own tooling (for example netsh's `gatherNetworkInfo.vbs`), so the rule skips it and the row keeps its import severity. This check reads the parent command line in the row's description. When a very long row has lost that part, the row still grades High. Like every tag rule, it applies at import only.

**AI-assisted rule authoring** — describe a rule in plain English and the AI drafts a valid `tags.yaml` rule you can preview (live match count against the open case), edit, and add. Includes per-rule remove (including shipped defaults) and a reset-to-defaults button. Uses the ejectable prompt `tagger-rule.txt` (`npm run prompts:eject`). AI-gated — falls back cleanly with no provider configured.

### New built-in rules for edited rules

The rules come from one of four places, in this order: a `TAGGER_RULES_FILE` file, your edited copy (made the first time you save in **Edit rules**, add a suggested rule, or remove a rule), an installed [rule pack](#detection-rule-pack), or the built-in `tags.yaml` bundled with the app. The first one found is used alone. An edited copy therefore does not get rules added or changed in a later release or pack on its own. When a rule pack is installed, the review below compares your copy with the pack instead of the bundled rules, and the notice names the pack.

When your copy is older than the built-in set, **Super-Timeline → Content tagger** shows a notice: *Your detection rules are older than the built-in set: N added, M changed since your copy.* There is no notice while the built-in rules are active, or when your copy already holds every built-in rule.

- **Review changes** lists each added and changed built-in rule with its description and grade. A changed rule shows your version and the built-in version.
- **Changed on both sides** — when you edited a rule that the built-in set also changed, both versions are shown. Pick **Keep mine** or **Use built-in**. Nothing is applied for that rule until you pick.
- **Removed by you** — a built-in rule you deleted is never brought back on its own. It is listed with a **Restore** box, one rule at a time.
- **Add new rules** applies your selection to your copy. Your edited rules and your own rules are always kept. When someone else changed the rules after you opened the review — or the rules your copy is compared with changed, because a rule pack was installed or rolled back — nothing is applied and the review reloads with a message.
- **Dismiss** hides the notice on this server until the built-in set changes again.
- **Open cases keep their grades.** Adding rules does not re-grade anything. Press **Super-Timeline → Content tagger → Run tagger** to apply the current rules to an imported case; the note shown after adding rules has a button for it.

The server records which built-in rules your copy was taken from each time it writes the copy. A copy saved before this release has no record. Its review compares rules by name: a built-in rule missing from your copy is shown as *new, or removed by you* (not pre-selected), and a rule that differs is shown as *changed — unknown which side*, for you to pick. After you apply once, the record exists and later reviews are exact.

With a `TAGGER_RULES_FILE` source the server never writes the file. You get the notice and the review, and **Download merged rules** gives you the merged YAML to put in place yourself. The download is refused, and the review reloads, when the rules changed since you opened it.

In team mode, only the instance administrator can see the notice and apply it, the same as editing rules.

### Detection rule pack

The built-in tagger rules are also published separately from the app, as a *rule pack*: a GitHub release of this project tagged `rules-YYYY.MM.DD` (or `rules-YYYY.MM.DD.N` for a second pack on one day). A pack is published on its own every time the rules change on `master`, so a lab can take new and fixed rules without upgrading the app. A pack holds the rules file and a manifest with its version, the minimum app version that can load it, the upstream sources its ported rules came from (with the upstream commit of each port), and the SHA-256 of every file. Pack releases never replace the app release as GitHub's "latest", and the app's "new version available" notice ignores them.

The AI Agent Forensics rules (the vendored ai-dfir-toolkit YARA and Sigma rules) ship as a **separate** pack, tagged `aiagent-rules-YYYY.MM.DD`, so a change to them never changes the tagger pack and older apps never see it. Check, install and roll it back from the [AI Agent Forensics panel](dashboard.md#ai-agent-forensics); an install takes effect on the next run.

**Super-Timeline → Content tagger → Detection rules** (expand the box; collapsed, it shows only its title) shows which rules are in use — bundled with the app, an installed pack (downloaded or installed from a file), your edited copy and the rules it is based on, or an operator file — and offers:

- **Check for updates** — finds the newest pack this app can load and downloads it. A pack is accepted only from this project's GitHub releases, from GitHub's release hosts, under a size limit, and only when its files match the SHA-256 GitHub publishes for them **and** the SHA-256 in the pack's own manifest. It then shows the rules the pack adds, changes and removes compared with the rules a pack replaces. **Nothing is installed until you click Install.** A pack that needs a newer app is refused with a message naming the version it needs.
- **Install from file** — for an offline lab: choose the pack's `tags.yaml` and, if you have it, its `rule-pack-manifest.json`. You get the same review. The pack is marked *not checked against GitHub*, and its file SHA-256 is recorded. With the manifest, the rules must still match the manifest's SHA-256 and the minimum app version still applies.
- **Measure against this case** — counts the rows of the open case the pack would grade or tag differently: raised, entering the forensic timeline, no longer raised, staying out of it, and tagged differently. It changes nothing. The tagger only raises grades, so a rule the pack removes or narrows does not lower a grade already in the case; *no longer raised* counts rows a new import graded with the pack would leave lower.
- **Install** — makes the reviewed pack the installed one. The pack it replaces is kept for roll back.
- **Roll back** — to the previous pack, or to the rules bundled with the app.

After you install or roll back, **open cases keep their grades** until you press **Run tagger**; the message after installing has a button for it.

Which pack is used:

- The order is `TAGGER_RULES_FILE` > your edited copy > installed pack > bundled rules. An installed pack does not replace your edited copy: its added and changed rules are offered through the [review above](#new-built-in-rules-for-edited-rules), and your own edits are kept. **Reset to defaults** in the rule editor drops your copy and falls back to the installed pack, if there is one.
- A pack built for an older app version than the one you run is *superseded*: the rules bundled with your app already contain it. It is not offered, and an installed one stops being used after an app upgrade — the bundled rules take over, and the panel says why.
- A pack whose file was changed on disk after installing is not used; the bundled rules are used and the panel says so.
- Installing or rolling back switches packs in one step: an import running at that moment uses the old pack or the new one, never the bundled rules by accident, and an install that fails part-way leaves the pack in use unchanged. If the server's record of which pack is installed is missing or cannot be read, the bundled rules are used, no installed pack is deleted, and the panel says so; installing a pack again fixes it.

Every import's tagger run records which rules graded it (for example `rule pack rules-2026.11.20 (downloaded from GitHub)` or `bundled with the app (0.45.0)`) in the case's analysis-run record, and the Markdown and HTML reports list them under **Tagger rules**. A case graded by two packs over time names both.

An optional startup check, `DFIR_RULE_PACK_UPDATE_CHECK=on` (off by default), looks for a newer pack once when the server starts and shows a notice in the panel. It never installs. In team mode only the instance administrator — the users who may edit tagger rules — can check, install or roll back. The public demo does not download or install packs.

---

## Detection Passes

Deterministic, no-AI passes that run automatically during import and grade or tag matching events:

- **SSH brute-force-success detection (ATT&CK T1110.001)** — the syslog importer correlates sshd auth lines and flags a successful login (`Accepted password/publickey`) that follows a burst of failures (default ≥5 within 60 minutes, `DFIR_SSH_BRUTEFORCE_MIN_FAILS` / `DFIR_SSH_BRUTEFORCE_WINDOW_MIN`) from the same source IP as **Medium**, with the failure count and source IP in the description.
- **MFA fatigue (ATT&CK T1621)** — an M365 / Entra sign-in import flags **3 or more denied or timed-out MFA prompts** for one user in one tenant **within 60 minutes**, followed by a successful sign-in by that user in that tenant, as one **High** event: `Possible MFA fatigue: 3 rejected or timed-out MFA prompts for <user>, then a successful sign-in`, with the denied / timed-out counts, the prompt source addresses, the success's address and the source sign-ins it rests on. A prompt counts only when the record's own MFA detail says *denied* or *did not respond / timed out* — a `50074` "MFA required" interruption is normal and never counts, and a `500121` whose detail does not say how it failed does not count either. Prompts and the success may sit in different imports or in different batches of one large streamed file: the companion joins them through its internal sign-in store, never the super-timeline, so the success still counts although an ordinary successful sign-in is Info. Prompts in one tenant never pair with a success in another; a success resets the count. Each episode is one event with a fixed identity (tenant, user and the success's second) — importing the same file again, or an overlapping export, updates that event instead of adding a second, and an import that failed or whose severity floor hid the event is recovered by importing again. Sign-ins stored by a version before this detection never count as prompts, because their MFA detail cannot be confirmed; import those exports again into a new case to include them. It is a pattern, not a verdict: the success's address is shown, never claimed to be the attacker's.
- **Sign-in after failures or an MFA block (ATT&CK T1078.004)** — an M365 / Entra or Defender XDR sign-in import flags an interactive successful sign-in that follows, within 24 hours on the same account and tenant, **3 or more failed sign-ins** (bad password, unknown account, lockout) or **one MFA block** (`50074`, `50076`, `50079`, `50158`, `500121`) from a **different address or client**, as one **High** event naming the earlier failures: their count, first and last time and addresses. It reads Entra sign-ins and Unified Audit Log `UserLoggedIn` / `UserLoginFailed` records, joined through the internal sign-in store, so failures and success may come from different uploads, in either order. It stays quiet for a mistyped password followed by success from the same place, for an MFA prompt answered in the same sign-in flow, for non-interactive sign-ins, and for an address and client the account had already signed in from in the 24 hours before the failures. The UAL does not say whether a logon was interactive, so every UAL logon is read as one. Sign-ins stored by an earlier version count as failures but never as the success; import into a new case to include them.
- **Server opening a command shell (ATT&CK T1190 / T1059)** — a web-server worker on Windows (IIS, Tomcat, Apache, nginx, PHP) that starts a shell or a discovery command is **High**, and a database server (PostgreSQL, SQL Server, MySQL, MongoDB, Redis, Oracle) that starts a shell is **Medium**. Read from Sysmon, Security 4688 (when the record names the parent process) and Defender XDR process rows. The database rule leaves out PostgreSQL's own log archiving and Galera's replication scripts. A page the IIS worker writes under a web root or into SharePoint LAYOUTS is **High**, from Sysmon or Defender XDR. A `web.config`, or an `.asa`, `.asax`, `.ascx`, `.cshtml`, `.svc`, `.soap` or `.rem` file, that the IIS worker writes under a web root is **Medium**: it can make an upload folder run code, but a website that installs or updates itself writes such files too. The temporary folders of IIS and ASP.NET are left out.
- **Upload filter probing, and an upload filter passed (ATT&CK T1505.003)** — read from a web application's own upload log, imported as a SIEM export, when each record has a file name, the client and the application's decision. **3 or more rejected script uploads from one client within a minute** are each **Medium**. When the application then **accepts** a file that the web server runs or reads as configuration (`.aspx`, `.php`, `.shtml`, `web.config`, `.htaccess` and similar), and the same client had **3 or more rejected script uploads in the 60 minutes before**, one more **Medium** row says so: `Upload filter passed: <client> had 1 server script or configuration file accepted after 3 rejected script uploads [files: web.config] …`. The name is read as the server stores it: URL-decoded, cut at a null byte, without trailing dots and spaces and without the NTFS suffix `::$DATA`, so `web.config.` and `x.aspx::$DATA` count and `x.aspx.jpg` does not. The row's details list each file with its time and the name as it was sent. There is one row per client and clock hour (UTC), at most 64 per import. An indicator from a rejected upload, such as the client address, leads to the row of that upload, also when the row is marked as part of a burst. Only a decision word such as *accepted*, *allowed* or *saved* counts, never an HTTP status. Limits: the rejected and the accepted uploads must be in one import; the client is usually the forwarded-for address, which an attacker can change to look like several clients; and a tester, or a portal that takes such files on purpose, looks the same.
- **Command burst under a server (ATT&CK T1059)** — **10 or more different commands, using at least 3 different programs, within 5 minutes**, all started under one web or database server program on one host, become one summary event: **High** for a database server, **Medium** for a web server. It names the server, the time span, the number of commands and the programs, never the command text. Bursts less than 10 minutes apart are one event; at most 64 are reported per import. Several processes of the same server program on one host, such as IIS application pools, are counted together. If an import holds too many commands to check them all, a **Low** row says how many were not checked. It is counted before the event limit, so it appears even when the limit cuts the commands themselves. Read from Windows event logs, Sysmon for Linux and Defender XDR exports. It counts inside one import only, and it leaves out Linux web servers, where running helper programs through a shell is ordinary. The row says when commands **scanned the network**: a scanner, a loop of port tests, or three or more single port tests (this adds ATT&CK T1046). For a database server, only the **first five** single commands inside the burst stay **Medium**; the others are **Low**, and the first line of their details says why. A command that another rule grades higher keeps that grade.
- **Command burst inside containers (ATT&CK T1609 / T1059)** — **10 or more different commands, using at least 3 different programs, within 5 minutes**, run inside the containers of one node become one **High** summary event. This is how somebody works through a pod with `kubectl exec`, `docker exec` or direct access to the kubelet. It is read from the process log of the node (Defender XDR, Sysmon for Linux), where the container runtime starts each command; the log does not say which pod, so all containers of a node are counted together. Two things are left out: the program each container starts with, so a node restart or a rollout stays quiet, and a command that runs five or more times within an hour, such as a health check. A very short log can end before a health check has run that often. An administrator's script that runs many different commands with `kubectl exec` can look the same. Commands typed inside one open shell are not counted.
- **Port tests from a Linux host (ATT&CK T1046)** — **3 or more commands that only test a port**, such as `nc -z` or `echo >/dev/tcp/<host>/<port>`, by one account on one machine with less than 10 minutes between them, become one **Medium** row in place of the single rows. It gives the time span, the number of commands, and the addresses and ports; the row's details hold the longer list. It works for raw auditd, the Azure `Syslog` table and audit records shipped through Elastic. A reverse shell, a command that does more than the test, and a script that tries one address and port again and again keep their own row. So does a **service check**: up to 5 addresses and ports, each tried 10 or more times over at least 30 minutes at a steady pace. Each checked service then has its own counted row with the grade of its command (`nc -z` is **Low**, a `/dev/tcp` test in a shell is **Medium**), and a scan by the same account is still reported, with its own times.
- **Port scan (ATT&CK T1046)** — **15 or more different ports on one address within 5 minutes**, from one computer and one account, become one **Medium** summary event. It names the source computer, the account, the scanned addresses, the ports, the first and last time and the programs; the details list the ports of each address. Addresses scanned less than 10 minutes apart are one event; at most 64 events are reported per import, and a row says when there are more. Read from **Defender XDR exports**. The row says what it was counted from: **outgoing connection records**, or **command lines** that hold an address and a port (for example `nc 192.0.2.5 22`). One command that lists 15 or more ports is enough (`nmap -p 21,22,80,...`, `nc 192.0.2.5 21 22 80 ...`, or a PowerShell or Python loop over a list of ports), and a port tested with a PowerShell or Python TCP client (`TcpClient('192.0.2.5',445)`, `TcpClient -ArgumentList '192.0.2.5',445`, `connect_ex(('192.0.2.5',445))`) counts too. Port ranges such as `1-1000` are not read from command lines. The two are counted apart, so one scan can give two rows. The port count is a minimum, because Defender does not record every connection. Left out: loopback, link-local, multicast and broadcast addresses and the cloud platform addresses. All ports from 32768 up count as one. The single connection rows stay as they are. **An approved vulnerability scanner looks the same**, and so can a file transfer (FTP) server that uses many low ports: check who ran it. It counts inside one import only, and a scan of many computers on one port is not reported. If an import holds too many targets to check them all, a **Low** row says how many records were not checked.
- **Website that hands out a sensitive file (ATT&CK T1190 / T1552.001)** — a `GET` answered **200** or **206** for a database backup (`.sql`, `.bak`, `.bacpac`), an archive in a `backup` folder, a settings file (`.env`, `web.config`, `appsettings.Production.json`, a copy of `wp-config.php`), saved credentials or a private key is **Medium**. It works for Apache, nginx, IIS and Azure Application Gateway logs. A request that was refused, redirected or answered 404 does not count, so a scanner that finds nothing stays quiet. A site that answers 200 to every address causes false rows: compare the sizes, which are then all the same. `appsettings.json` alone is left out, because every page of a Blazor site loads it.
- **Many files moved through one web page (ATT&CK T1505.003, with T1005 or T1105)** — **10 or more different server files named in requests to one web page, by one client, within 10 minutes**. This is how the upload or download page of a web shell looks in an access log. It works for Apache, nginx, IIS and Azure Application Gateway logs. Only a full path on the server counts (`C:\Data\report.xlsx`, a network share, or a path under a Linux system folder such as `/etc`), and only a request the server answered with a 2xx status. Each session is one **Medium** row; sessions less than 30 minutes apart are one. The row names the most telling files first, and its details list the files with the time each was first asked for, so a search for a file name finds it. A list that is too long says how many files it left out, and password files are kept first. A listed password dump raises the row to **High**. If the log gives no client address, the row says that it can be more than one client. The log shows which files were **named**, not that their content was sent. A web file manager or a server admin panel can cause the same row. **Later requests to a page that has such a row** are reported too, because one download hours later is no burst: each is a **Medium** row that starts with `Request for a server file through a page already reported for web file transfer`. It names the files and the largest answer size, if the log has one (an IIS size includes the headers). There is one row per page, method and client; requests up to 30 minutes apart are one row. A page gets at most 10 of these rows, and one more row counts the rest. A large answer does not raise the row. The page is remembered inside one import only: a later request in another log file is not reported. Requests before the first burst are not reported, and the same page under another host name counts as another page. **When an Azure Application Gateway log and the IIS log of the server behind it both hold the same requests**, they are one row: the gateway row stays, because it names the real client, and it ends with `[also in the web server log: 12 requests on WEB01]`. This needs the gateway's request ID in the IIS log (see [IIS logs](importing.md#iis-logs)). Two requests are matched only when the request ID, the method and the server address and port are all the same, never by time or file name. If only some of the requests in an IIS row are in the gateway log, the row stays and says so: `[also in the gateway log: 9 of 12 requests, matched by request ID]`. A direct request that did not pass the gateway keeps its own row, and without the ID in the IIS log both rows stay.
- **AWS refused-action sweep (ATT&CK T1580, T1526)** — one AWS identity refused on **15 or more different actions within 10 minutes** becomes one **Medium** summary event. It names the identity, how many different actions were refused, the first few of them, the source addresses and the client program. Repeats of one action count once. A role counts as one identity across its sessions; people who share an AWS single sign-on role are counted one by one. It is **Low** when it takes calls from the AWS web console to reach 15, because one console page asks for many things at once. An approved security scanner can look the same.
- **AWS identity-check sweep (ATT&CK T1078.004, T1087.004)** — one address that asks AWS "who am I" (`GetCallerIdentity`) as **5 or more different identities within 10 minutes** becomes one **Medium** summary event: a sign of someone testing a set of stolen keys. The same role name in several accounts counts once. It is **Low** when it takes calls that look like Terraform, or like the login check of an EKS cluster or a Vault server, to reach 5; the row says so, because a user agent can be forged. A build server, or an office behind one address, can look the same.

- **AWS role-guessing sweep (ATT&CK T1078.004, T1087.004)** — one AWS identity refused on **5 or more different roles within 10 minutes** becomes one **Medium** summary event with the role names. One role name tried in many accounts counts once, because an administrator's script does that. An approved security scanner, or a script missing its permissions, can look the same.
- **AWS startup-data sweep (ATT&CK T1580, T1552)** — one AWS identity that reads the startup data (user data) of **5 or more different servers within 10 minutes** becomes one **Medium** summary event. Startup data often holds passwords. It is **Low** when it takes calls that look like Terraform to reach 5. An approved security scanner or an inventory script can look the same.
- **AWS secret-read sweep (ATT&CK T1555.006)** — one AWS identity that reads **10 or more different secrets from Secrets Manager within an hour** becomes one **Medium** summary event with the secret names, never their values. Refused reads are not counted. It is **Low** when it takes calls that look like Terraform to reach 10. A deployment, or a program that copies secrets to another system, can look the same, so check whether the identity does this every day.

    The limits of the last three come from one real intrusion. The ordinary users in that data made none of these calls, so how often they fire on normal work is not known yet.

    All five sweeps are read from CloudTrail and counted before the event limit. Calls made by an AWS service are left out. Each counts inside **one upload or one live collection**: CloudTrail often arrives as many small files, and a sweep that is split over several files can stay below the limit. For a file above 32 MB, or a live collection, they cover the first 25,000 records. At most 64 of each are reported per import.
- **App that reads many mailboxes and sites (ATT&CK T1114.002, T1213.002, T1530)** — in the Microsoft Graph request log, an application that signs in **as itself, without a user,** and reads **5 or more different mailboxes, drives and SharePoint sites within one hour** becomes one summary event per application. It is **Low** when it reads only mail or only files, because mail, backup and e-discovery services do this all day, and **Medium** when it reads both. It becomes **High** when a new secret or certificate was added to the application in the 24 hours before; this needs the Entra audit log in the same case, and the two files can come in any order. An application that already read this way before it got the secret is not raised, because services change their secrets regularly; look at the credential event itself. It counts inside one import only, and requests that are already in the case do not count again, so import an older export into a new case to see it. The event names the application, its addresses, the time span and how many of each it read. One drive can be counted twice, when the app asks for it by its owner and by its own id. The older rule for 50 or more messages or downloads by one reader works as before.
- **Domain password set from the command line (ATT&CK T1098)** — `net user <name> <new password> /domain` is **Medium**. It is found in any import that carries the command line, also when the program, the name or the password is in single quotes, as PowerShell accepts, or when PowerShell runs it directly after `-Command`. A lookup (`net user <name> /domain`), a local account, and creating or deleting an account do not match. A help desk that resets passwords this way looks the same, so check who ran it.
- **Secrets shown in a PowerShell transcript (ATT&CK T1555.004, T1552.001, T1552.004, T1552.006, T1558)** — a transcript records what appeared on the screen, not only what was typed. A listing of the files Windows keeps saved passwords in gets its own **Medium** event with the folders and the number of files, wherever it stands in the transcript. A Group Policy password, or a listing of the policy files on the domain share that can hold one, gets one **High** event per transcript with the files and the number of different values. An administrator's check or a backup of that share looks the same. A printed access token, Entra application secret, vendor key, private key (as text or in base64) or PFX certificate file gets its own **Medium** event. A printed Kerberos ticket, or the client key of a Kubernetes login file (kubeconfig), gets a **High** one; a key that `kubectl` itself hides does not count. These events name the kind of secret and never show the value, and a printed secret is found wherever it stands in the transcript. A script that prints its own token looks the same, so check who ran it. Import the transcript again to get these events in an existing case.
- **Secret written in a log (ATT&CK T1552.001, T1552.004)** — a key or token in plain text in a log line, web address, referrer or command is **Medium**: AWS, Google, GitHub, Slack, Stripe, **OpenAI** and **Anthropic** keys, signed web tokens (JWT), and database addresses that hold a password, with or without a user name in front of it (a Redis address usually has none). Encrypted forms of an address and addresses that also name a driver, as Python programs write them, count too. A **private key** written in a line or a command counts too, also with its line ends written as `\n`, `#012` or the PowerShell `` `n ``. A key printed to a log one row per line gives **one** report, on the row that is only its first line; the rows after it are not joined to it. With AI masking on, those rows are hidden from the AI (see [Anonymization](ai-analysis.md)). Private keys are also read in PowerShell script blocks and in Sysmon, ECAR, CrowdStrike and AWS SSM commands (an SSM request is already High, so it only gets the technique). A PowerShell variable named like a secret and filled from a command (`$secret = Get-AzKeyVaultSecret …`) is not a secret; a password written out after `ConvertTo-SecureString` still is. These are read for all of this: syslog, systemd journal, Linux audit log, shell history, osquery command lines, sysdig and Falco events, and log messages sent on by a shipper such as Filebeat. Import old evidence into a new case to see it. With AI masking on, a word after `password`, `secret`, `passphrase` or a similar word and a space is also hidden from the AI, when it has 12 or more characters, upper and lower case, and either a sign such as `!` or a digit and no `-`, `.` or `_`. Other words there stay readable, so that names and ordinary sentences do; a weak password in that form can therefore reach the AI. Masked values, placeholders, a variable name in place of the password (`$DB_PASSWORD`, `${DB_PASSWORD}`, `{{password}}`) and names that only start like a key do not count. The key can be old or a test key, so check whether it still works. In a web server log (Apache, nginx, IIS, Azure Application Gateway), each different key that one client sent to one page has its own row, up to **5**. Further keys share one row that says so; look in the log for the others, because each exposed key must be changed. Sign-in tokens and passwords, also those in a database address, are not separated like this.
- **Possible AI-agent attack (label `possible-aof`)** — an agentic offensive framework (AOF) is an AI agent that runs an attack by itself. Events that fit how such an agent works get the label `possible-aof`: the five AWS sweeps, a command burst under a web or database server or inside containers, and a database server opening a command shell. Use the **Tags** filter of the super-timeline to see them together. It means **possible**, never proven: a person with a script, or a scanner, leaves the same traces. The label changes no grade, and the AI analysis and the question chat do not read it.
- **AI attack tool named in the User-Agent (label `aof-user-agent`)** — some of these tools send their own name with each request, for example HexStrike, RedAmon, ARTEX and its renamed copies, and CLPZ. A web server, Azure Storage, AWS or Entra row with such a name gets this label and `possible-aof`. The sender writes the User-Agent, so it can be forged, and many tools send a normal browser name instead: a row without the label proves nothing. The label changes no grade.
- **Cloud actions that expose data or access** — graded **Medium**, because deployment pipelines do them too: in Azure, a storage access token (SAS) created, a web app's publishing profile or secret settings read, and an SQL server firewall rule written; in AWS, the S3 public access block removed from a bucket or the account, a role attached to a running server, and a DynamoDB table exported. Import old evidence into a new case to see the new grades.
- **Windows' own per-user services** — when a user logs on, Windows makes copies of about twenty of its own services (clipboard, Bluetooth, notifications) and logs each one as a service install (Security event 4697). These rows are **Info**, so they stay in the super-timeline and do not fill the forensic timeline. A row is lowered only when all four hold: the name is one of the known Windows services plus the ending Windows adds, the program is the Windows one in `System32`, the service type says it is a per-user copy, and the SYSTEM account made it. If one is different or missing, the install keeps its grade. A System 7045 event does not show the per-user type, so it always keeps its grade.
- **Directory replication in a Defender export (ATT&CK T1003.006)** — a replication request from a machine that is not the target domain controller is **High**, because DCSync, the theft of all passwords, looks like this. A server that syncs the directory (for example Microsoft Entra Connect) sends the same request every few minutes. **20 or more requests over at least 2 hours** from one server to one domain controller, with the same account and address, are one row with a count, a time range and the note `[steady replication: …]`. The row stays **High**: check that the server really is a sync server, because an attacker on it looks the same. A request from another server, account or address keeps its own row. So does each request of a burst (10 or more within 10 minutes), also when the server is a known sync server, because tools that take all passwords ask many times in a row. If you import a longer export later, the time range grows but the count can stay at the first number.
- **Windows' own display logons** — at each start and desktop sign-in, Windows signs in two accounts of its own (`UMFD-n` for fonts, `DWM-n` for the desktop) and logs each one as a logon with explicit credentials (Security event 4648). These rows are **Info**, so they stay in the super-timeline. A row is lowered only when all of this holds: the account is in its own Windows domain (`Font Driver Host`, `Window Manager`), SYSTEM made the logon, the program is `winlogon.exe` or `wininit.exe` in `System32`, the target is `localhost`, and no address is recorded. Every other 4648 event keeps its grade.
- **Defender's own collection scripts** — Microsoft Defender for Endpoint starts its own PowerShell scripts, and the programs around them, many times a day. The switch `-NoProfile` or the `ProgramData` folder alone made each start **Medium**. These process starts are now **Low** in a Defender export, Sysmon event 1 and Security event 4688. They stay in the forensic timeline. A row is lowered only when all of this matches: the program and its folder, the whole command line, the full path of the parent process, and the SYSTEM account. If one part is different or missing, or if another rule also finds something, the row keeps its grade. These also stay as they were: PowerShell transcripts (they record no parent process), starts by LOCAL SERVICE, and the scripts of the cloud extension handler, because they can be the only sign of a remote command. A 4688 event does not record the parent's command line, so Defender's `OpenHandleCollector.exe` stays Medium there. Import a file again to get the new grade.
- **Defender settings that PowerShell only read** — PowerShell event 4103 lists the commands a script ran, with their arguments. A script that only looked at a Defender registry setting is no longer reported as Defender tampering (**High**). The row says `[setting only read: …]` and stays in the super-timeline. This needs proof: every command in the event must be one that reads or prints. A command that writes, a script's own function, an alias, or a very long event keeps the **High** grade, and so does a read of the exclusion list, because it shows where Defender does not look.
- **Security settings that a script only names** — a logged PowerShell script (events 4103 and 4104) that names a security setting is **High** only when the same script also holds a write. This covers the Defender off switches, UAC, WDigest, LSA protection and restricted admin. A write is, for example, `Set-ItemProperty`, `Set-MpPreference`, `reg add`, a registry or WMI method, a policy cmdlet, or the setting given its weakening value directly. Baseline scanners and installers read these settings all day, and such a read alone is no longer High. Windows cuts a long script into several records: it is judged over all its parts, and it stays **High** when a part is missing from the import. A text over 30,000 characters also stays High, because it may not be whole. A script that names a Defender registry path can still be **High** through another rule. Process command lines keep their grade. Import a file again into a new case to get the new grade.
- **Windows logon-type risk grading** — successful-logon (4624) events decode the logon-type code into a readable name (e.g. "RemoteInteractive/RDP from 203.0.113.9") and grade the risky shapes: external RDP (type 10 from a public IP) and internet-facing network logons (type 3) → **Medium** (T1021.001/T1078), plus NetworkCleartext (8) and NewCredentials/`runas /netonly` (9) → **Medium** (T1078/T1550.002). Internal interactive logons stay Low. Applies across the SIEM/EVTX, Chainsaw, and Velociraptor import paths.
- **Refused and allowed share access** — Windows uses the same event number for a share access it allowed and one it refused; only the audit success or failure mark in the record tells them apart. With a failure mark the row now says **Network share access refused** (Security 5140) or **Network share access check denied** (5145). A 5140 with a success mark says **Network share connection allowed**: the account could connect to the share, which does not show that it opened a file. File-level checks are event 5145, which Windows logs only when the audit setting "Detailed File Share" is on. A record without the mark keeps the neutral text. Refused and allowed accesses are never counted in one row, and the grade is the same for both. Applies to the SIEM/EVTX, Chainsaw and Velociraptor import paths. Cases imported from these before this wording keep the old text until the file is imported again. Security Onion alerts and the Hayabusa rows that Velociraptor collects keep the rule title and add the refusal in brackets, for example **[Network share access refused]**; rows already in a case keep their text. A timeline that Hayabusa itself wrote does not hold the mark, so its rows cannot say if the access was refused; check the event log. Wazuh's own rules already give a refused access a different text (**Windows audit failure event**).
- **Lookalike / typosquat domain detection** — an offline "Lookalike Domain" enrichment provider flags domain IOCs that imitate a bundled list of commonly-impersonated brands (Microsoft, Google, Okta, PayPal, banks, crypto exchanges…) via homoglyph-skeleton matching (including IDN/punycode and Cyrillic/Greek confusables), edit distance, and brand-token impersonation → `suspicious` verdict (T1566/T1583.001). Runs entirely on-box — nothing is sent anywhere — so it's on by default. Add your own domains via `DFIR_LOOKALIKE_EXTRA_DOMAINS`.
- **NTFS timestomp detection (ATT&CK T1070.006)** — MFT imports (`Windows.NTFS.MFT` via Velociraptor, MFTECmd via KAPE) compare a file's `$STANDARD_INFORMATION` and `$FILE_NAME` creation times on the same row and flag likely timestomping as **Medium**: when `$SI` is backdated more than the threshold before `$FN` (default 10 minutes, `DFIR_TIMESTOMP_THRESHOLD_MINUTES`), or `$SI`'s sub-second precision is zeroed while `$FN`'s isn't. The tag shows on the event in the Forensic/Super Timeline. DetectRaptor `*.Detection.MFT` rows get the same check.
- **Copied-binary lead** — an MFT row whose `$SI` last-modified time is earlier than its `$SI` created time (by more than the same threshold) is a file that was **copied** here: NTFS gives the copy a fresh created time but keeps the source's modified time. A renamed `cmd.exe` or a dropped tool looks exactly like this. The row carries `copied file, not timestomp ($SI Created = $FN Created; modified time inherited from the source): modified <t>, created <t>`, but only when the same row shows no timestomping. It changes no grade and adds no technique — the location and name rules already grade attacker tools. When two or more copied files in one import share one modified second, each also carries `[shared source mtime: N copies of one source file, not timestomping]`: they are copies of one source file, such as several tools renamed from one `cmd.exe`.
- **Ransomware note / renamed-file detection (ATT&CK T1486)** — MFT/USN and file-listing imports flag a ransom-note filename or a file renamed with a known ransomware family's extension, aggregated per host and guarded against system-directory false positives so a single note or a mass-renamed share reads as one finding, not thousands. Graded above Info so it survives the most-severe-first event cap. Extend the built-in extension list with `DFIR_RANSOM_EXTS`.
- **RDP lateral-movement detection (ATT&CK T1021.001)** — the `Custom.DFIR.RDPLateralMovementDetection` Velociraptor artifact's explicit-credential logons (EID 4648) are graded **Medium** only when a real user presents explicit credentials to a genuinely remote target; local `UMFD-0 → localhost` session-manager noise stays Info so it never manufactures lateral movement that didn't happen. The event's note calls it an attempt, not a confirmed session, and the address it shows is the target's (`(target address …)`), never the source. Cases imported before this wording keep the old text until the file is imported again.
- **Drive-by download and cloud-exfil tool detection (ATT&CK T1189 / T1567.002)** — an internet-zone (ZoneId 3) runnable or container download is tagged T1189 alongside T1204.002, and `rclone`/`restic`/`megasync`/`megacmd` execution recorded in Prefetch is graded **Medium** with T1567.002 from the process name alone, catching cases where no command-line argument survived collection.
- **Execute-assembly traces (ATT&CK T1620)** — the CLR writes `CLR_v*\UsageLogs\<host>.exe.log` the first time a process loads .NET. rundll32, regsvr32, mshta and similar hosts never load .NET on their own, so a usage log named after one of them grades **High**. The row tells the AI that the trace is typical of Cobalt Strike execute-assembly. Disable the `clr_usagelog_lolbin_host` rule in `tags.yaml` to turn off the grade and the note together.
- **C2 settings in script blocks** — when a logged PowerShell script block (EID 4104) defines a beacon-style configuration, the synthesis row carries a `<script-c2-config:…>` tag that lists the settings. A block qualifies only if it has a beacon-only key (watermark, sleep, jitter, spawnto, c2, beacon, callback, lhost, x86Get, x64Get or maxGet), at least two config keys, and a domain or non-loopback address. If no linked finding names that infrastructure, the companion adds one Medium finding per host, configuration and day. The finding lists the values and repeats the script's own status notes. It states that script content is not a proven connection. The collector's own script blocks are ignored.
- **Contextual YARA severity** — a YARA hit is graded by where and what it matched, not a flat High: a hit inside the scanning tool's own binary reads as Info, a page-file or memory-dump string as Low (aggregated per host), a broad heuristic rule as Medium (Low on a signed OS binary), and only a named malware family matched on a real on-disk path stays High.
- **Mentioned vs observed indicators** — a hash, IP, domain or URL scraped from free text (a PowerShell script block, a command line, a log message) carries a *mentioned* mark. A value read from a structured column (`Hashes`, `SHA256`, `DestinationIp`, netstat, DNS) is *observed* and wins when both arrive. A mentioned hash is never a file on the host — the synthesis context, the risk score and the STIX label say `mentioned … no file with this hash was observed`; a mentioned address is *referenced*, never *contacted* — no geo flow line, a dashed `referenced` edge in the asset graph, and `referenced in free text; no network record` on every network surface. A Cyber Triage *Active Connection* and a Plaso browser-history or firewall row are network records, so their addresses are *observed*. A mentioned hash or address never counts as behaviourally corroborated in the synthesis context or the risk score — nor does the event that mentions it add severity or cross-tool points (the factors read *mentioned in a High-severity event* / *referenced in events from N tools*), and the IOC table's ⊕ corroboration badge and lenses treat such a value as referenced, not corroborated — and the dashboard IOC table, Notion, MISP and IRIS exports carry the same `mentioned` mark.
- **The case's own collector is not evidence** — a download from the Velociraptor server named in Settings (`DFIR_VELOCIRAPTOR_GUI_URL` / the API config), the client's MSI install and `Velociraptor Service`, tools the client runs from `Program Files\Velociraptor\` (THOR, Hayabusa, …), and a Sysmon *file creation time changed* by `msiexec.exe` (an MSI artifact, not timestomping) are annotated `[DFIR collector …]` and graded Info. Matching is root-anchored; a bare `velociraptor.exe` elsewhere is untouched, and only the system `msiexec.exe` (`\Windows\System32` or `SysWOW64`) counts as the installer. Text inside a PowerShell command (events 800, 4103 and 4104) never counts as one of these program paths. A loopback server address (`localhost`, `127.0.0.1`, `::1`) is never treated as the collector server — from a client's point of view loopback is itself — so a Companion that runs on the Velociraptor server keeps every local connection at its grade. The rules read Hayabusa rows as well as native Windows event rows. When another tool, such as an EDR, reports the same collector launch (same process id or command line), the merged event stays Info and keeps the collector mark, whichever tool's wording is shown. An event that merges with a collector row and is not held never takes that row's message, command line or process names, so the tagger grades it only on its own text.
- **Collector-tool and sample-corpus noise suppression** — detection content a tool unpacks to run itself (Sigma rule files, attack-sample event logs it ships, PowerShell modules Windows generates from cdxml) is demoted to Info across the YARA, THOR, ThorZIP, Chainsaw and native-Hayabusa import paths instead of reading as an intrusion on the case host. The collector-root check matches only the collector's own root path, never an attacker-forgeable path component. A row that carries the collector's own identity (a Velociraptor `Fqdn`) is never treated as a sample: a differing `Computer` name on it is the machine's **former hostname** (Vagrant-built images log their provisioning under the box's build name, `WIN-UK1GV882OK6`), noted on the row and summarised once per import as `Host X was named Y until <time>`. The sample-hostname demotion applies only to rows with no collector identity; extend that list with `DFIR_SAMPLE_HOSTS`.
- **Persistence executed (ATT&CK T1547.001)** — some imports record what a Run or RunOnce key stores: Sysmon *registry value set* rows from a SIEM, NXLog or EVTX-JSON export, and ECAR. When a later process start on the same host runs exactly that stored command, the start is marked `[persistence executed: runs the Run value '<name>' …]`. It gets T1547.001 and is graded **High** when the command runs a script or proxy host (rundll32, regsvr32, mshta, PowerShell, …), otherwise **Medium**. The Run row gets a note with how many starts ran it. The commands must match exactly, after `%APPDATA%`, `%LOCALAPPDATA%` and `%WINDIR%` are written the same way on both sides. If the stored value gives a full path, the start must use that path. If it gives a bare program name, it must also give arguments. The stock OneDrive `/background` and SecurityHealthSystray values are ignored. The match works across imports, but only on events still in the forensic timeline. Hayabusa, Chainsaw and Velociraptor registry rows do not record the stored command, so they cannot be matched.
- **Same short name in two domains** — the detectors that pair events on one host (download then run, ransomware precursors, certutil transfer legs, process injection, the JNDI join, collection requests already satisfied, second-look host restrictions, a transfer tool beside its config, an attack-tool folder, a macOS quarantine record against the visits before it and the runs after it) treat two different full names (`ws01.east.example.test`, `ws01.west.example.test`) as two machines. A short name (`ws01`) pairs with a full name only when the case holds one machine with that short name; with two, the short-name row pairs with neither. A precursor group is labelled with the full name when one is known.

---

## Investigation-Guidance Passes

Automated passes that steer the investigation itself, not just grade individual events:

- **Second-look loop** — when you press **Run second look** after a synthesis, open hypotheses/questions plus a model-issued list of evidence requests are resolved against the *complete* super-timeline (not just the sampled window), promoting matching not-yet-analyzed events and triggering one bounded re-synthesis — reaching raw rows the sampler never showed the model. It runs as a job you can cancel from the jobs badge while it waits, searches or re-synthesises; Cancel is briefly unavailable while promoted rows are being written, so a stop never leaves a half-written promotion. If rows were promoted but the re-synthesis then fails, is cancelled or is held for an analyst decision, the rows stay in the case, the search is recorded so they are not promoted twice, and the conclusions are marked out of date until you re-synthesise.
  - It reads every archive row in the case window, up to 100,000 rows. If the window holds more, the panel, the run summary and each collection lead say how many rows were searched out of how many, so a search with no match is not read as proof that the evidence is missing.
- **Immediate false-positive cascade** — marking a finding/IOC/event false positive synchronously re-evaluates every key question, next-step, and hypothesis that depended on it, badging them "stale — re-synthesis queued" / "needs review" instead of waiting for the next async synthesis run.
- **Rabbit-hole detection** — findings are scored connected / disconnected / undetermined against the main corroborated evidence-graph component. A disconnected finding (a planted red herring, an unrelated benign event) is demoted and badged "possible rabbit hole" in the Findings panel instead of ranking alongside real leads.
- **ACH-style hypotheses** — hypotheses (see [Hypothesis-Driven Mode](#hypothesis-driven-mode)) now track contradicting evidence, a discriminating host+artifact, and an "exhausted" flag (set once enough linked hunts come back empty; a hunt is linked when it was deployed for that hypothesis, or when it shares at least two of the hypothesis's techniques, or its only one; the reason names up to three of those hunts), and are ranked fewest-contradictions-first — the classic Analysis-of-Competing-Hypotheses fix for a red herring winning unopposed.
- **Diagnostic evidence** — each hypothesis says which of its observations actually *distinguish* it from a named alternative and which fit every explanation; a supported conclusion names its distinguishing evidence, the alternatives considered and what is unresolved; an analyst can exclude an observation from one assessment with an audit trail, and a frozen judgment whose footing changes is flagged for review with the reason (see [Evidence assessment](#evidence-assessment-does-an-observation-distinguish-the-explanations)).
- **Per-case prevalence baseline + FP-pattern propagation** — the case tracks how often each normalized activity pattern occurs across its timeline, so rare events earn a selection seat over common noise during synthesis. After each import, new events that reproduce an already-dismissed false-positive pattern are flagged for one-click bulk dismissal.
- **Learn from dismissed findings** — repeated reasoned dismissals of the same activity pattern accumulate into a per-case ledger; new activity resembling a repeatedly-dismissed pattern surfaces with lowered (not zero) confidence unless independently corroborated. Shown in the **False Positives** panel.
- **Negative answers name their evidence** — before synthesis, the code builds a collection inventory from what the case actually holds: per host, which evidence (execution, file activity, network, persistence) was collected raw, which sources are only detection feeds, which logs were cleared and when, and what recent Velociraptor hunts returned (no rows, failed, read but not imported, partial, archive only). An artifact that was held over a size limit, or that you skipped, is listed as read but not imported, not as a failed fetch. A collect that stopped part-way is still listed with what it imported, and an artifact of it that returned no rows settles nothing. A collect cut off by a server restart is not listed as a hunt, because the companion does not know which of its artifacts finished; the hunt card says that some of its rows may already be in the case. A computer name, the file name of a PowerShell transcript or the name of a Nuclei scan template never counts as collected evidence: a transcript from a computer called `PROXY01` is not network evidence. The title of a hunt or collection that you start with your own query never counts either: the query decides. Only a query that collects one whole artifact with no filter, such as `SELECT * FROM Artifact.Windows.Forensics.Prefetch()`, counts, as that artifact. Velociraptor then shows it under an artifact name that contains `Whole__`. Your title stays in the hunt description; for one computer, it stays in the description of the temporary artifact. A filtered query, a query with parameters, a hand-written query or more than one query in one launch counts as nothing. The **Collect `<artifact>`** button for one computer still counts, with or without a time window. This applies to new launches. Rows already in a case under a typed title stop counting, so a refuted conclusion can become unknown. If you run the same query again in such a case, its rows can be listed a second time. The model judges every "not observed" answer against it. A key-question answer that denies an activity the case could not have seen is saved as **partial**, says so in its own text, and gets one collection step naming the Velociraptor artifact — or a search-and-promote step when the evidence sits in the archive. When the case's main evidence source (see *Suggested Fleet Hunts* in the dashboard reference) is CrowdStrike Falcon, Microsoft Defender / Sentinel, Elastic or Splunk, that step tells you to search that tool instead and names the events, tables or fields to search, for example *Search CrowdStrike Falcon for file-activity evidence (#event_simpleName file-write events such as PeFileWritten and NewExecutableWritten) on WS01*. Such a step has no Velociraptor collect button. On a mixed case, the question's own findings decide the tool. Velociraptor, host tools with no query language and cloud logs keep the Velociraptor step. A case with only tenant logs still gets no host step at all. Changing the main source does not change existing steps at once: the next synthesis runs again (it is not skipped as unchanged) and writes the step for the new tool. A next step that asks for a log the case shows as cleared is demoted and flagged with the clear time. A Velociraptor hunt that came back empty settles an evidence class only when it went to every client (no label, OS, time-window or result filter), and only for the hosts on which it finished without error. Each collect records those hosts, and the hunt's scheduled, finished and failed client counts. A client that never checked in is never scheduled, so the hunt says nothing about it: a "not observed" answer about that host stays partial. A Windows artifact settles only on Windows clients. When the case scope window has an end, an empty hunt settles only if it was launched at or after that end: a hunt launched earlier could not have seen what came later, so the answer stays partial with a step to hunt that artifact again. For that new hunt to settle the answer, send it to every client after the window end and set its time scope to **All time**: the hunt run form fills the time scope from the case scope window, and an empty hunt with a time window settles nothing. An empty collection on one host settles nothing either; only its rows count. A hunt collected before this release has no host list, so it settles nothing: collect it again, then re-synthesize. When an artifact hits the collection row cap, its inventory line names the time span of the rows that were kept, for example `partial — first 100000 rows kept (dated 2026-09-29T00:00:00Z to 2026-09-29T19:00:00Z), later rows in read order NOT COLLECTED`. The cap keeps the first rows the artifact returns, which on a busy USN journal or MFT is the oldest data, not the incident. When an incident window is known, the companion reads that artifact once more inside the window. It uses the hunt's own time scope, or else the case scope window, and keeps the rows from that window. The line then names the window instead of the first rows. An empty or failed second read keeps the first rows. An artifact that the hunt already scoped by time is not read again. When no incident window is known, the companion reads an MFT, USN journal or event log artifact once more, sorted newest first by its own time. For the MFT that time is the $FN created time, else the $SI created time. The line then says how many of the newest rows were kept, and that rows with no valid time were sorted last. For a hunt, the newest rows across all hosts win, so some hosts can have no rows kept. The second read costs about as much as reading every row: on a 276,000-row MFT the two reads took about 51 seconds together. A failed second read keeps the first rows. When the second read is not used (the artifact has no time column, the read returns no rows, or the server returns an error), the line ends with `re-read not used: <reason>`, so you can tell a first-rows read from a read that could not be improved. Rows outside the kept span were not collected. For a hunt with no time scope, the line tells you to collect again with a time scope set to the incident window; the run form fills that scope from the case scope window. You can also raise `DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS`. A hunt or flow imported from outside the companion is not read again. Hunts collected before this change show the line without dates. A super-timeline hunt shares one `DFIR_SUPERTIMELINE_MAX` cap across all its artifacts. The cap is split by row count, smallest artifact first: each artifact gets the rows it needs, up to an equal share of what is left. An artifact that the cap cut shows `N of M mapped events (from R rows) in the super-timeline`, not "archive only", because the rest is stored as evidence and is not in the archive. The count is in events because one row can give several events: an MFT entry gives one event for each different time. When the same artifact also hit the collection row cap, the inventory shows both lines. To get the rest, raise `DFIR_SUPERTIMELINE_MAX` and collect again.
- **Cloud-only cases** — a case with no host, at least one tenant-log row (Microsoft 365 UAL, Entra ID, Google Workspace, Okta, cloud audit logs) and no host process data is treated as cloud-only. On such a case the negative-answer check above adds no Windows collection step (no Sysmon, EVTX or Autoruns), the Evidence Gaps panel names the tenant logs that would answer each uncovered phase (sign-in logs, inbox rules, OAuth consents, role grants, MailItemsAccessed) and leaves out host Execution and the "collect endpoint detections" line, and synthesis adds six pinned cloud key questions: inbox and forwarding rules, mailbox delegate access, OAuth consent, admin role changes, new accounts, and sign-in IPs and user agents. They are added once and are not repeated when the BEC incident type asks the same question. A case with even one host keeps the host steps. The AI can still write its own host step from the evidence it reads.
- **Other commands in this session** — a synthesis names findings by theme, so a lone discovery or staging command (`net view /all`, `tasklist /v`, a dropped `!start.cmd`) can fit no finding. After each synthesis the code lists every such command on the closest finding. It reads only the forensic timeline. A command qualifies when its row is graded Low or higher, carries a command line (or writes a script or binary file), and falls inside an attack session: on a host, the time span of the rows that Medium-or-higher findings cite, split where two cited rows are more than 2 hours apart and widened by 15 minutes on each side. A command that a finding already names is skipped. The closest finding is the one on the same host whose cited rows are nearest in time, then the one that shares the account. The note is not evidence the finding claims, and an entry is hidden while its row is outside the scope window or marked a false positive.
- **Commands and requests beside the event text** — when an event's text does not show its stored command line, the AI reads it next to the text, at most 300 characters. A web event of Medium or higher with an attack label also carries its decoded request, at most 600 characters, start and end. Synthesis, the deep pass, the second-opinion referee, the narrative, Watson and *Explain this event* get both. A case that already holds such web events runs its next synthesis again instead of skipping it as unchanged.
- **Prompt seats for session commands** — the synthesis prompt holds a limited number of events. Before synthesis, a share of those seats is kept for quiet commands: at most a tenth of the cap, never more than 40 rows. A row qualifies when it is graded Low or Medium, carries a command line, and falls inside a session on its own host. Here a session is the span of that host's Critical/High rows and of the rows that Medium-or-higher findings from an earlier run cite, split and widened as above. Each command line gets one seat per host, nearest to a session row first, and hosts take turns so one busy host cannot use every seat. These rows are shown as ordinary rows, not as background context. The evidence mix line reads `N session commands`. When the budget is tight, the seats come first from the context and spread fills, then from the earliest rows, and last from the lowest-ranked Critical/High rows — which still become findings through the high-severity safety net.
- **Findings past the prompt cap are kept** — the synthesis prompt shows the model the 150 severest findings. A finding it was not shown stays in the case exactly as stored, with its event links, unless the model writes a new finding with the same key or title. The synthesis log line says how many findings were kept this way.
- **Entry candidates** — before the AI writes its conclusions, the companion finds the first script file written on each host and lists the few programs started in the 15 minutes before it, with their row ids. It also lists PowerShell console-history lines that download from a URL, marked *time unknown*, because the history file does not record when each command ran. The AI is told to weigh these as possible entry points, not to treat them as proof.
- **Per-source noise/trust scores** — every event source carries a trust weight (CrowdStrike/Defender detections > Sigma-engine hits > raw Velociraptor artifacts > generic logs), used to pick the canonical wording when correlating duplicate detections and to cap confidence on findings supported only by low-trust sources. Analysts can override a source's trust per case in the dashboard.

---

## Finding Severity Caps

Deterministic checks read each finding after synthesis. Each check can lower or cap a finding and mark it with the reason. No check raises a finding. To lift one cap on one finding, click **Restore** on its card (see [Dashboard → Findings](dashboard.md#findings)). For the simulation-verdict and echo-only caps, see [AI Analysis → Synthesis](ai-analysis.md#3-synthesis-the-normal-run).

- **Program-name mismatch** — a High or Critical finding that names a program (`name.exe`) that none of its cited events carry is marked *Citation mismatch*, the same as an IP mismatch. Severity drops to Medium and confidence is capped at 40. The reason line names the program, and the image the cited rows show when there is only one. A name the text negates or gives as an example ("unlike svchost.exe", "tools such as procdump.exe") is not checked.
- **Subject not in evidence** — a finding whose own text says its subject is not in the evidence, and that guesses at it ("probably", "likely", "may have"), is capped at Medium. The report marks it *Subject not in evidence*. It is an open question, not a confirmed finding. A finding that only notes missing records about an event that is in the evidence (for example, the lost records of a cleared log) keeps its severity.
- **Defender-tamper timing cap** — a finding about Defender tampering is capped at Medium when its evidence cannot place it in the incident. When the only evidence is PowerShell console history, the finding is marked *Date unknown*. That file has no time for each line, so the time shown is the file's time. When every cited event is dated more than 48 hours before the busiest 24 hours of High/Critical activity, the finding is marked *Before the incident*. When every cited change was written by Defender's own engine within 10 minutes of that host starting up, and no attacker tool (a Defender PowerShell cmdlet, reg.exe, sc.exe and the like) touched Defender on that host in the same window, the finding is marked *Defender loading its own policy at start-up — kept as a lead*. Start-up times come from the host's own boot records in the same import. A Defender Operational 5001 (real-time protection disabled) or 5007 (configuration changed) event names no writer, so it counts only when the same finding also cites one of the engine's own start-up changes on that host and the 5001/5007 event falls in that same start-up window; a finding that cites only 5001/5007 events stays Critical. A change that only turns protection on is never counted as tampering. Event severity does not change, so the events stay in the timeline as leads.
- **Lab setup (hypervisor file transfer)** — in a lab, the operator copies scenario files into the VM through the hypervisor's drag-and-drop folder. At import, after the tagger and before demote, each row whose file sits in such a folder is capped at Medium. The row gets a `[lab-setup: …]` note that the analyst and the AI both read. The row stays in the forensic timeline. A manual **Run tagger** cannot raise it above Medium. Running the file is not capped. A finding whose every cited event is lab setup is capped at Medium and shows a *Lab setup* badge. Add more folders with `DFIR_LAB_SETUP_PATHS` (see [Settings → General](settings.md#general)). Cost: a real intruder who uses a drag-and-drop folder is graded Medium, not High. The row and the finding stay visible, and you can raise them.

---

## Synthesis Grouping & Budget

How the AI synthesis prompt decides which events earn one of its limited row seats, on a detection-heavy or multi-host case where the raw event count can outrun any reasonable per-call budget.

- **`DFIR_SYNTH_GROUP`** (default on) — repeated hits of the same detection collapse into one prompt entry with hit count/host spread/time span instead of one row per hit; `DFIR_SYNTH_GROUP_GAP_SECONDS`/`DFIR_SYNTH_GROUP_MIN_REPEATS` tune the collapse window/threshold. Affects the AI prompt only — the case, timeline, and findings are untouched.
- **`DFIR_SYNTH_INCLUDE_INFO`** (default off) — Info-severity events no longer compete with graded detections for prompt seats; set to `1` to restore the old behaviour.
- **`DFIR_AI_SYNTH_MAX_EVENTS`** (default 600, raised from 300) — the per-run synthesis event cap; grouping roughly halves the row count, so 600 now covers about what 300 used to.
- **Rows that stand alone** (always on) — a Medium or High row gets a line when no other sent row shows its detection rule, technique or event type. It takes the place of a much-repeated row, so the cap does not change. At most 20% of the cap is used this way. A row with none of the three (no rule, no technique, no event type from the importer) gets no such line. With the places left inside the same 20%, a row also gets a line when it shows an action or result no sent row shows (a successful secret read next to a refused one), a flagged file the web server handed out, or a cloud or Kubernetes account that no sent row shows doing that action. When several equal rows could stand for the same evidence, one from the busiest suspicious period is chosen. See [Synthesis](ai-runs.md#synthesis).

See also [Deep Pass](dashboard.md#deep-pass) for the analyst-triggered batched run that reads every graded event regardless of this per-call budget.

### Hidden lines in a grouped burst

When one program runs many different commands in a short time (for example a renamed `cmd.exe`), the
burst becomes one grouped row in the synthesis prompt. That row shows at most 12 of the different command
lines and counts the rest as "+N more". The AI does not see the counted lines.

So that these lines are not forgotten, synthesis adds a Key Question for each burst that hid different
command lines:

- The question says how many lines were hidden, and which program and host ran them. It does not copy
  the command text.
- It lists the hidden events that no finding cites yet by id, up to 50, so Watson (or you) can open
  them. After each synthesis it lists the next ones that are still not cited. Watson reads them from
  the forensic timeline, not from the super-timeline.
- It is pinned and has a **System check** badge in the Key Questions panel and on Watson's board. In the
  Markdown report, the shift hand-off and the IRIS and Notion exports it starts with **[System coverage check]**. It is not listed as
  an investigation goal, and **Save as template** leaves it out.
- **Watson Auto** works it like any other open Key Question.
- It is marked **answered** only when findings cite every hidden event of the burst, also when there
  are more than 50. It is **partial** when they cite some. Automatic findings and dismissed findings do not count. An answer that you applied from Watson
  stays.
- It is removed when a later synthesis no longer hides lines for that burst, unless you applied an
  answer to it from Watson. An applied answer stays.
- A case gets at most 3 of these questions. The bursts with the most hidden lines come first, and a
  question that is already on the board keeps its place.

A burst that repeats one command gets no question, because no different lines are hidden.

---

## State Backups & Restore

The server automatically backs up the case's investigation state (findings, timeline, IOCs, playbook, analyst decisions, etc.) before each synthesis run and every hour.

A backup holds the timeline and findings, your decisions and declarations (finding outcome, assignment, restored severity and tasks, merged IOCs, dismissals, remediation boundaries, attribution assertions, source trust, clock offsets, served and sensitive locations, and so on) and the cloud coverage read from the evidence. A restore does not roll back what records something outside the case (containment actions, exported tickets, launched hunts), secrets, anonymization lists, cost totals or settings. A backup made by an older version lacks some of these files; a restore leaves those as they are.

The hourly backup copies only cases that changed since their newest backup, and it stays in the background: the server spends at most about a tenth of its time on it. If a case is so large that one copy takes 18 minutes, its hourly backup runs about every three hours instead. Changes to any case wait while a copy is running.

The [analysis-run ledger](dashboard.md#analysis-run-ledger) is not in these backups, and a restore does not roll it back. The ledger is an append-only audit record, so it keeps the record of every run — including the one you are rolling back.

View and restore backups in **Settings → Diagnostics → Per-case backup list**. One click restores to any saved state.

A restore overwrites the live state wholesale, so it is refused while an import, synthesis, enrichment, or deep pass is running for that case — the job would save over the restored state moments later. Cancel the job from the **jobs badge in the top toolbar** (or let it finish), then restore.

Each restore is written to the case's activity log with the backup file name and the files it restored, and is included in the audit export. A refused restore writes no entry. A restore that fails is undone, so the case stays as it was. If it cannot be fully undone, a *backup-restore-failed* entry lists the files that were and were not restored. The activity log is not in the backups, so a restore cannot erase it.

On a large case the backup before a synthesis can take many minutes. To skip it, set **Back up before each synthesis** (`DFIR_STATE_BACKUP_BEFORE_SYNTH`) to *off* in the same tab. It applies from the next synthesis, with no restart. While it is off, you cannot go back to the state just before a bad synthesis.

Configure in the same tab: `DFIR_STATE_BACKUP_RETAIN` (max backups kept per case, oldest pruned; default 24 — 0 asks for no limit but is capped at 100, since each backup is a full copy of the case state and an uncapped dir will fill the disk), `DFIR_STATE_BACKUP_PRE_SYNTH_RETAIN` (how many pre-synthesis backups are preserved on top of that cap, so interval backups can't crowd them out; default 10), `DFIR_STATE_BACKUP_INTERVAL_MS` (time-based backup interval; default 1h, 0 = off), `DFIR_STATE_BACKUP_MAX_BYTES` (disk budget for one case's backups; default 10 GiB, 0 = no byte cap).

The two retention numbers bound how *many* backups a case keeps, not how much disk they take — a single bundle can run to hundreds of megabytes, so 34 of them is tens of gigabytes. `DFIR_STATE_BACKUP_MAX_BYTES` bounds the total: once a case's backups exceed it, the oldest are evicted until they fit. Two are never evicted — the newest backup, so a case always keeps a recovery point, and the newest pre-synthesis backup, so the rollback path survives. That means a case whose newest snapshot alone exceeds the budget stays over it; **Settings → Diagnostics → State backups** reports the budget and flags any case in that position. The budget is per case, not per host: a global one would delete one investigation's snapshots because a different case grew. For host-level disk pressure see `DFIR_DISK_WARN_PCT`.

A backup that fails partway leaves nothing behind, and the next prune removes any database copy a crash left without its backup file. If a backup fails because one of the case's state files is damaged, the server log names that file.

### Damaged analyst files

Comments, finding assignments and outcomes, pins, the notebook, hypotheses, saved hunts, playbook tasks and host-duplicate dismissals each live in their own file under the case's `state/` folder. If one entry in such a file is damaged (a hand edit, a sync conflict, or a file from another version), only that entry is skipped; the others still load. Before the next edit saves the file, the server keeps a copy of the damaged file beside it as `<file>.corrupt-<date-time>`, so you can recover the skipped entry by hand. These copies are not in the state backups. The same copy is kept for the other state files, also when a file does not parse or has the wrong shape, and each copy is written to the case activity log.

---

## Restart-safe Background Jobs

The jobs badge in the top toolbar is always shown (**⚙ 0 jobs** when idle) and is rebuilt from a durable ledger whenever the dashboard connects.
It shows queued and running work plus recent outcomes, progress, speed, ETA, warnings, and the last
committed checkpoint.

A row that an AI model drives also names that model — synthesis, Deep Pass, and CSV/log imports,
all of which run the text model (`DFIR_AI_SYNTH_MODEL`, falling back to the vision model). The name
is recorded when the job is queued, not read back from Settings when the row is drawn, so a finished
run still names the model that produced it after you point synthesis somewhere else. Rows with no
model named run none: enrichment is HTTP lookups, a non-CSV/log import parses locally, and an MCP
run uses whatever model the Claude Code CLI defaults to unless `DFIR_MCP_MODEL` sets one.

An alias such as `sonnet` can map to a newer model without any Settings change. When the provider
reports the model that answered, the row shows it after an arrow: `sonnet → Sonnet 5`. A queued or
running row that has no answer yet shows the version this alias answered with most recently:
`sonnet (last run: Sonnet 5)`. Today only the Claude Code provider reports this. Other providers show
the alias alone, because nothing is guessed. Model IDs the dashboard does not recognise, such as an
OpenRouter `vendor/model` path, are shown exactly as the provider sent them. Each synthesis run record
also stores this served model as `resolvedModel`, so a later review of the case can tell which model
version wrote its conclusions.

If the server stops during an import or Deep Pass, the old running row becomes **interrupted** on
startup instead of disappearing. A **Resume** button appears only when that job saved restart-safe
parameters and still has retry attempts left. CSV/log imports continue after the last evidence batch
that reached durable case storage; Deep Pass continues after its last saved observation batch.
Resuming reuses the same job ID and does not append a second custody receipt for the evidence.

Cancellation is final for that attempt. Work already committed before a cancellation remains in the
case; queued work is cancelled before it can start. Other failures explain whether they are retryable.
Use `DFIR_JOBS_CONCURRENCY` and `DFIR_JOBS_PER_CASE` under **Settings → Diagnostics** to tune capacity;
the default per-case limit reserves room for other investigations.

---

## Preflight Diagnostics

On startup, the server runs a self-test and logs OK/WARN/CRITICAL for:

- AI provider (live probe)
- Velociraptor (live probe)
- Local enrichment instances — MISP, YETI, OpenCTI (live probe)
- Other configured providers (reported as "configured" but not probed — OPSEC: no automatic third-party calls)

A red banner appears in the dashboard if a critical check fails (typically: AI not configured or key invalid).

Re-run on demand: Settings → Diagnostics → Pre-flight check.

Disable permanently: Settings → Diagnostics → disable pre-flight (for setups without AI).

---

## Exfiltration Correlation

A deterministic pass stitches archive **staging** (Compress-Archive/zip/tar/7z, including a renamed 7-Zip recognised by its `a -t7z`-style switches) to a subsequent **upload** (web-client upload, scripted `ftp -s:<script>`, or a `bitsadmin /upload` job) on the same host within a bounded window (6 hours by default). Each upload is compared with the archives made on that host in the window before it, so an older backup archive does not hide a later pair. A backup job that packs files and then uploads them looks the same, so check who ran it. A scripted FTP or BITS upload on its own is graded **Medium**. The sequence — not the destination — is the signal: a lone upload to routine SaaS/cloud infrastructure is never escalated, but staging followed by upload anywhere raises the upload to **High** and tags it `[confirmed exfiltration: …]`.

Synthesis is told to give a confirmed staging→upload pairing its own dedicated **"Data Exfiltration"** finding (with T1041, plus the named cloud service's technique if applicable) instead of folding it into a generic C2/beacon finding.

**Transfer tool staged with its config.** Operators often drop a bulk-transfer tool and its config file side by side before an upload, for example `rclone.exe` and `rclone.conf` in `C:\Users\Public\Music`. When a known transfer tool (rclone, WinSCP, MEGAcmd, MEGAsync, megatools) and its config file appear in one folder on one host within 10 minutes of each other, both file rows are raised to Medium and tagged T1567.002. A Prefetch, Amcache or process-start record for the same tool path on that host is raised to High. Each raised row carries a `[transfer tool staged: …]` note that names the folder and the partner rows. This proves the kit was staged and recorded. It does not prove that data left the host.

An Amcache entry for rclone, restic, MEGAsync or MEGAcmd is graded Medium (T1567.002), the same as its Prefetch entry, so the AI sees the tool even when Amcache is its only trace. The rule applies at import: re-import an older case, or press **Run tagger**, to grade its rows. An edited or custom tagger rules file does not get this rule on its own: bring it in from the [built-in rule review](#new-built-in-rules-for-edited-rules).

**Attack-tool store folder.** Operators often keep their whole kit in one folder that any user can write to. When one such folder (for example `C:\Users\Public\Music`, Temp, ProgramData or Downloads) holds three or more different attack tools on one host, the companion raises one record per tool to Medium. Each raised record carries an `attack tool store` note that names the folder and every tool. The tool list combines the named offensive tools, remote-execution and transfer tools (PsExec, rclone, MEGA), AD recon tools (AdFind, SharpHound, PingCastle) and portable archivers (rar, WinRAR, 7-Zip). Tools under Program Files never count. This is a lead to check, not a verdict: an administrator's tool folder in a public location can also trigger it.

Import the file listing (MFT) and the execution artifacts (Prefetch / Amcache) in the same import, or the execution artifacts after the file listing. An Info Amcache row imported earlier is demoted before the pair exists.

---

## Phishing → Initial-Access Correlation

When a host later contacts a domain that a phishing email linked to, that contact event is tagged as initial access (upgraded from T1566.002 to **T1204.002**) and raised to at least Medium severity. This gives synthesis a real entry-vector root instead of concluding "began via an unknown vector."

The correlation uses only the link domains extracted from the email — never sender or recipient domains — and is conservative and idempotent.

---

## JNDI Injection (Log4Shell) Correlation

A Java process that makes an outbound LDAP or RMI lookup and then, within 60 seconds on the same host, starts a shell or downloader (bash, sh, cmd, PowerShell, curl, wget, Python, Perl, nc) is the Log4Shell exploit shape. Both rows (the lookup and the shell) are raised to at least **High**, tagged T1190 and T1203, and carry a `[jndi injection: …]` note. The note names the lookup address and port, the delay, and any other port the JVM reached on the same address (the class download). The Java process can be java, javaw, Tomcat or Catalina. Ports 1389, 1099 and 1098 count for any address except loopback, so a lab or insider attacker on an internal address is still caught. The ordinary directory ports 389 and 636 count only for a public address, because a Java service talking to a domain controller is normal. A shell child whose image the sensor recorded as `<unknown process>` is read from its command line. This shows the exploit's shape, not that the payload was a JNDI string. The network row must be graded above Info by its importer for the pass to see it. Sysmon network connections and Azure VM Insights (VMConnection) flows are graded Low, so they qualify.

---

## Hypothesis-Driven Mode

The **Hypotheses** panel lets you track explicit investigation hypotheses. Open hypotheses are fed into synthesis as context, steering the AI to look for supporting or refuting evidence.

Auto-generated hypotheses come from: synthesis conclusions, timeline-gap analysis, and adversary-hints next-technique suggestions.

Analyst-added hypotheses: click **+ Add hypothesis** in the panel.

Hypotheses survive synthesis (unlike findings, which are replaced each time) and are included in the encrypted case archive export.

### Evidence assessment — does an observation distinguish the explanations?

Each hypothesis card carries an **evidence assessment**, read across the whole set of hypotheses
from the supporting and contradicting links alone. Every linked observation has one bearing:

- **separates this from '…'** — it supports this hypothesis and contradicts a named alternative.
  This is the only bearing that argues for one explanation over another, and it always names the
  alternative.
- **consistent with the alternatives that assessed it** — it supports this hypothesis and every
  alternative that assessed it. It fits them all and chooses none. Ten of these do not outrank one
  observation that separates.
- **contradiction — supports '…'** — it contradicts this hypothesis and supports a named alternative.
- **contradiction — against every explanation that assessed it** — no hypothesis that assessed it
  accounts for it; the set of explanations may be incomplete. It still counts as a contradiction of
  each hypothesis that lists it.
- **not assessed against the alternatives** — only this hypothesis assessed it. Silence about the
  others is not a judgment about them, so it is never called distinguishing.
- **assessed both ways** — the same hypothesis lists it as support and as contradiction; it counts
  for nothing until you settle it.

The alternatives are every live (not refuted, not exhausted) hypothesis, or the ones you name with
**name the alternatives** on the card when a title is not a real competitor (a different kill-chain
phase, a duplicate). A supported hypothesis with no distinguishing observation, or with no
alternative offered, says so next to its status word — in the panel and in the report, which lists
the distinguishing evidence, the alternatives considered and what is unresolved (a conclusion resting on
one observation names that observation's own recorded uncertainty: an inferred year, a clock
adjustment, no named source artifact).

Ranking within a status group is by fewest active contradictions, then by distinguishing support;
support that fits every alternative ranks nothing. Every number is a count of observations. Nothing
here is a probability that the explanation is true, and nothing should be read as one.

**Exclude** an observation from one hypothesis's assessment when it does not bear on that question
(the reason is required — it is the audit trail). The event stays in the timeline, the link stays
on the hypothesis, every other hypothesis reads the observation as before; **restore** puts it
back and the exclusion stays as history. Unlinking an excluded observation closes the exclusion;
relinking it later needs a new one.

A hypothesis you have edited is frozen against synthesis rewrites. When its footing changes — an
excluded observation now separates it from a new alternative, the observations a supported
conclusion rested on stop distinguishing, a contradiction now supports an alternative, or the
latest synthesis withdrew a support or added a contradiction the frozen copy does not carry — it is
flagged **review required** with the reason. A status change or **✓ reviewed** clears the flag;
editing the notes or the assignee does not.

---

## CISA KEV Cross-Reference

Enable in **Settings → KEV**. CVEs mentioned in findings and events are cross-referenced against the CISA Known Exploited Vulnerabilities catalog. KEV-listed vulnerabilities are highlighted and mentioned in synthesis context, nudging the AI to treat them with appropriate urgency.

---

## Public Demo and Network Exposure

Single-user mode has no sign-in. So when `DFIR_HOST` is anything other than a loopback address
(for example `0.0.0.0`, which the Docker image uses) and `DFIR_AUTH_MODE` is not `team`, the server
refuses to start with:

```text
refusing to bind without authentication in single-user mode to 0.0.0.0; set DFIR_AUTH_MODE=team, bind to 127.0.0.1, or set DFIR_ALLOW_UNAUTHENTICATED_REMOTE to the documented container-loopback-proxy or public-demo value
```

There are three ways out:

1. **Use team mode** — see [Team Accounts and Case Roles](team-authentication.md). This is the
   right choice whenever another person or machine can reach the Companion and the data is real.
2. **Bind to `127.0.0.1`** — the default for a local install.
3. **Set `DFIR_ALLOW_UNAUTHENTICATED_REMOTE`** to one of exactly two values. Any other value is
   ignored and the server still refuses to start.

### `container-loopback-proxy`

Use this only when the container port is published to the host's loopback address
(`-p 127.0.0.1:4773:4773`), as in the supplied `docker-compose.yml` and the
[Getting Started](../getting-started.md) Docker example. The server binds `0.0.0.0` inside the
container, but nothing outside your machine can reach it.

!!! warning
    This value is a claim about your network. If you publish the port as `-p 4773:4773` (without
    the `127.0.0.1:` prefix), the claim is false: you expose a server with no sign-in to your whole
    network. For a deployment that is really reachable from other machines, use team mode or
    `public-demo`.

The server cannot see how Docker publishes the port, so it cannot check this claim. Instead, every
start with this value logs an `[auth] WARNING` line that names the bind address and says that no
sign-in is enforced. The startup line also shows the real bind address, for example
`http://127.0.0.1:4773 (bound to 0.0.0.0)`. The warning is a reminder, not an error: the
`127.0.0.1:` prefix in `-p 127.0.0.1:4773:4773` is what makes `container-loopback-proxy` true.

### `public-demo`

Use this when the exposure is real and you accept it on purpose: anyone who has the URL can use the
server with no sign-in. Pair it with `DFIR_DEMO_MODE=1` for a read-only public demo. Without demo
mode, every visitor has full single-user access, so put only throwaway data behind it.

At every start with this value, the server logs an `[auth] WARNING` line that says the exposure is
real. If `DFIR_DEMO_MODE` is off, the warning also says that anyone with the URL can import, change
and delete cases. The server still starts. The warning does not stop it.

### Demo Mode

Set `DFIR_DEMO_MODE=true` (or `1`) in `.env`. Demo mode:

- Blocks every mutating request **except** `POST /cases/seed-demo`. That one stays open so visitors
  can seed and reseed the demo case — and it takes a case name and a force flag from the caller, so
  a visitor can create and reseed cases with a name they choose.
- Blocks the server-filesystem browser in **Settings**.
- Does not show the Claude Code or Codex sign-in status. The status cards in **Settings → AI** and
  the setup wizard say "AI CLI sign-in status is not shown on the public demo", so the host's
  account email and plan stay private.
- Has no cloud features at all. Every cloud-account and cloud-collection request is refused with
  403, reads included, the **Cloud accounts** panel is hidden, and interrupted cloud collection is
  not picked up again at startup.
- Seeds a demo case at startup and resets it every `DFIR_DEMO_RESET_HOURS` hours (default and
  minimum 1).

Never put real case data on a demo deployment. A deployment that holds real cases uses team mode.
Demo mode is useful for training and public demonstrations.

### Which setting do I need?

| I am running … | Set |
|---|---|
| The Companion on my own workstation | Nothing — the default `DFIR_HOST=127.0.0.1` |
| Docker on this machine, port published to `127.0.0.1` only | `DFIR_ALLOW_UNAUTHENTICATED_REMOTE=container-loopback-proxy` |
| A public demo anyone may use | `DFIR_ALLOW_UNAUTHENTICATED_REMOTE=public-demo` with `DFIR_DEMO_MODE=1`, throwaway data only |
| A shared server for my team with real cases | `DFIR_AUTH_MODE=team` (see [Team Accounts and Case Roles](team-authentication.md)) |

---

## Mobile Companion

A read-only installable PWA (Progressive Web App) at **http://127.0.0.1:4773/mobile**.

Add it to your phone's home screen for a quick-glance view of the active investigation:

- Findings (worst first)
- Recent forensic events (most severe / most recent)
- IOCs (flagged first, with worst threat-intel verdict)
- Severity and entity counts

Lists are capped for mobile performance but the totals are shown. No editing, no AI calls — read only.

The page keeps the last loaded copy of each case on the phone and shows it, marked **Offline**, only when the Companion cannot be reached; when the server refuses a case (password-locked, no access, or deleted) you see the server's reason instead and that copy is dropped, and every cached case is dropped when your session ends or you sign out.

---

## Missed Evidence Review

The deterministic content tagger gets one chance to raise an imported row above `Info`, and it only
raises what its rule set names. Anything it does not recognise stays `Info`, leaves the forensic
timeline, and never reaches the AI — and a tagger rule written next week cannot reach back for it.

This review grades those left-behind rows with a **decision model**, a model that returns a grade and a
confidence instead of prose. It is fast and cheap enough to read a whole case's archive: about a
thousand rows in a few seconds, for roughly a penny (measured with Jev 1.13, the default model's predecessor).

**Grading writes nothing.** Running the review changes no case data; the run's cost is the only
thing it records. A review that stops on an error still records the cost of the requests that
already ran. What you tick is another matter — see *Promoting what it finds* below.

**Run it:** the *Missed evidence review* panel. The table is ranked by grade, highest first.

**Read it with the confidence column.** The grade says what; the confidence says whether to trust it.
A Medium at 0.9 is worth your time; a Medium at 0.3 is the model telling you it is guessing.
The confidence filter starts at **40%**: on seven lab cases, the rows below it held 4 of 306 attack
rows and about a quarter of the false alarms. The caption counts the rows it hides. Drag the slider
to 0 to see every row.

**Filter the tooling.** The most common false positive is your own collection kit: the agent's
binary and service, and the detection packs' rule files, whose names read like the tools they hunt
(`proc_access_win_pypykatz_cred_dump_lsass_access.yml` is a rule, not Mimikatz). The panel scores
each row for this and hides the obvious ones by default.

**Coverage is always stated.** The caption gives the true number of matching rows, how many were
read, how many were skipped as already analysed, and how many were graded. Each is a separate fact,
because only some of them have a single cause — a shortfall is not evidence the cap was reached. A
row counts as already analysed when its event is in the forensic timeline, even under another id:
when two tools report one event (Chainsaw and Hayabusa reading the same log), the case keeps one
event, and the other tool's row is not graded again. The review also sets aside rows that the
importer marked as the collector's own footprint, such as Velociraptor's PersistenceSniper run.
Graded blind, the investigator's own tooling reads as the intruder. The caption counts these rows
separately, so the sum still closes. Promote refuses them too. To promote one, promote it yourself
from the super-timeline.

**Promoting what it finds.** Tick the rows worth keeping and promote them into the forensic
timeline — the record the AI reads. A promoted row takes **the severity the model gave it**, because
an `Info` row is invisible to synthesis and a promotion that kept the old grade would change
nothing. The row is stamped with the review, the grade, the confidence and the model that gave it,
so a model's severity can never be mistaken for a tagger rule's or an analyst's own. A promotion can
only raise a severity, never lower one. Rows already in the timeline are skipped rather than
refused, and the reply says what was skipped and why. A row that turns out to be a copy of an event
already there is named with that event's id. If a promoted row takes the place of an event the case
already held, the reply says so too. Sandbox rows are refused outright. The case timeline note
counts only the rows that landed. Promoting
does not re-run the AI — press **AI Re-synthesize** when you have finished picking.

**Read every row** when you want a full pass. An ordinary press stops at `DFIR_JEV_MAX_ROWS`; the
panel offers an uncapped run that pages through the whole archive and says so in the caption. On a
large case that costs more and takes longer, so the panel estimates both before it starts.

When the cap stops a review, the panel says how much of the archive it read and how many rows it
did not: for example, "Reviewed 2,000 of 81,385 archive rows (2%). 79,385 archive rows were not
read." Next to that it shows the estimated cost of reading every row, as a range. The low end
assumes the unread rows need grading as often as the rows read did. The high end assumes every
unread row needs grading. Both are worked out from this run's cost per graded row, and neither is
a quote. If the capped review found nothing above Info, the warning appears in a bordered box at
the top of the results, ending "An empty result here is not evidence that nothing was missed."
Otherwise it appears as one line under the caption. Either way the **Read every row** button sits
next to it.

!!! note "Masking applies"
    Row text goes through the same anonymisation gate as every other model call. There is no
    un-masking step and none is needed — a decision model's answer is a number, so no real value can travel back
    inside it. Tokenising paths and addresses barely affects the grades, because what makes a row
    suspicious is the action, not the hostname.

### Settings

| Setting | Default | What it does |
|---|---|---|
| `DFIR_JEV_ENABLED` | off | Turns the panel on. |
| `DFIR_JEV_PROVIDER` | `openrouter` | `openrouter` or `typesafe`. |
| `DFIR_JEV_MODEL` | `typesafe/jev-1.14` | On `openrouter`, pick from a list of OpenRouter's decision models (see below). On `typesafe` it is blank by default, which means `jev-latest`. |
| `DFIR_JEV_KEY` | blank | Blank on OpenRouter inherits your existing OpenRouter key. Required on `typesafe`. |
| `DFIR_JEV_MAX_ROWS` | 2000 | Rows one ordinary press reads. A default, not a ceiling — the panel can read every row. |
| `DFIR_JEV_BATCH_SIZE` | 40 | Rows per request. |
| `DFIR_JEV_GRADING` | `single` | How a row is graded. See *Grading style* below. |

### Choosing the model

Jev (by TypeSafe) is one decision model among about thirty that OpenRouter offers. On the `openrouter`
provider, Settings → AI → *Missed evidence review (Decision model)* shows the Model field as a
dropdown of OpenRouter's decision models only, each with its price per million input tokens or
"free". Pick *Enter model ID manually…* to type an id, and press **Refresh** to reload the list; if
the list cannot load, type the id yourself. On the `typesafe` provider the list hides, because
TypeSafe serves Jev only (blank means `jev-latest`). A model you already saved is kept.

Every result names the model that produced it: each graded row records the model that answered for
it, the containment card shows `Decision model <model id>`, and promoted rows carry
`[missed-evidence: … by <model id>]`. In the review table, a row answered by a different model than
the one in the panel's header shows `graded by <model id>`. If the chosen model rejects a question, the whole run stops so
no more paid requests go out, and the error names the model, for example
`Decision model perplexity/pplx-decider-v1.2: HTTP 400 …`. Only Jev 1.13 has been benchmarked.

A live check on 2026-10-22 sent every listed model the app's real questions: 24 of 30 answered them
all. ScaleDown Classify-1 cannot read the events the app sends, so it is left out of the list. A few
others (Respan, the free Mercury) were offline at OpenRouter that day; they stay listed, and a run on
one while it is down stops with an error naming it.

### Grading style

Settings → AI → *Grading style* picks one of two ways to grade a row. Both read the same rows.

- **One question** (`single`, the default). The decision model grades each row Info to Critical in one step. On 10
  lab cases Jev 1.13 caught every attack row, but half or more of its flags were false alarms. The 40%
  confidence filter removes many of them.
- **Narrow questions** (`narrow`, experimental). The decision model answers three small questions per row: is this
  attacker activity, how strong is the evidence, and how much damage does it do. A fixed rule turns
  the answers into the grade, and the panel shows those answers under each row. With Jev 1.13 it raised fewer
  false alarms, but it missed up to 1 in 4 attack rows and cost about 40% more. Other models are not benchmarked.

The panel's caption says when a review used the narrow questions. A promoted row's tag ends in
`· d1` when the narrow questions graded it, so the record always shows which method set its
severity. Use the default unless you are comparing the two on a case you know.

!!! warning "The model id is versioned"
    On OpenRouter the default id is `typesafe/jev-1.14`, and any OpenRouter decision model id works.
    A versioned id is safest: it does not change under a case mid-investigation. The alias
    `~typesafe/jev-latest` (with the `~`) works on OpenRouter and follows Jev's newest version; the
    bare `typesafe/jev-latest` does not exist there.

## Containment Check

A per-finding check that states what the evidence says about the incident's **state** before you
pick containment steps. "Generate remediation plan" writes a whole plan in one pass and never says
whether it believes credentials were stolen, whether the activity survives a reboot, or whether data
is leaving. This check asks.

**Run it:** the **Containment check** button (the shield icon) in a finding's action row. It shows only when the decision model is set up
(Settings → AI → Missed evidence review). One press is one decision model call.

**What the decision model reads:** the finding and the forensic-timeline events it cites — never the super-timeline.
Everything is masked like every other AI call, and the attacker's text is marked as data, not
instructions. A very large finding is cut at a size limit; the panel says how many cited events were
sent and how many were left out.

**The questions.** Nine yes/no questions — credentials reached someone unauthorized, an attacker
session or token was in use, malicious mail was delivered, persistence, a malicious process or task
ran, traffic went to an attacker destination, the attacker changed configuration that persists,
the activity was still in progress, it reached beyond the flagged host or account — and two choices:
the reach (one entity / a workgroup / the whole organization) and the attack type.

**Read the answers with their numbers.** A yes/no answer of 60% or more counts as yes, under 15% as
no, and anything between is shown as **unsure**. Each choice shows its confidence. A low number means
the model is guessing: look at the finding's evidence yourself before you act on it.
"In progress" means *still in progress at the end of the collected evidence* — it is not a live status.

**Suggested steps** come from a fixed, tested rule, not from the model: block the attacker
destination (org-wide or this host), disable the account, revoke sessions, reset exposed credentials,
block the sender and purge the mail, isolate the host (persistence) or kill the process, remove
forwarding rules, delegations or consents — or escalate for manual review when nothing applies. Each
step lists the answers that led to it, so a step that rests on an unsure answer or a low-confidence
choice shows that number. When the activity is still in progress, the steps are Critical.

**Nothing runs.** The check is advice. Tick the steps you accept and press **Add to Playbook**; each
becomes a Playbook task linked to the finding, recording that the containment check suggested it and
the answers behind it. A step already in the Playbook is marked **in Playbook** and cannot be added
twice. The result is not saved until you add a step: after a server restart, run the check again.
