# Detection Rules

The Companion uses its own detections and several outside rule sets. This page lists them: what each one checks, whether it can
change a grade, where it comes from, and how it is updated. Each entry links to the full description.

All of these rules work without AI. The same file and the same rules always give the same result.

## Overview

| Rule set | Checks | Can raise a grade? | How it is updated |
|---|---|---|---|
| [Tagger rules](#tagger-rules) | Every imported event | Yes | New app version, or a rule pack |
| [Built-in detections](#built-in-detections) | Imported evidence, also across several events | Yes | New app version |
| [SigmaHQ](#sigmahq-rules) | Cloud audit logs, web server and proxy logs | Yes, high and critical rules | Settings → Sigma rules |
| [Suzaku](#suzaku-rules) | AWS, Microsoft 365, Azure Activity, Google Workspace | Only critical rules; the others label | Settings → Sigma rules |
| [Athar](#athar-rules) | Shodan data about an IP address | Yes, on events linked to a suspicious IP | New app version |
| [AI Agent Forensics](#ai-agent-forensics-rules) | AI coding tools on the endpoints you pick | Adds graded events | Its own rule pack |

**During an import, a matching rule never lowers a grade.** Only **Re-grade this case** can lower one, when the
Sigma rules or their settings changed since the import.

## Tagger rules

The main rule set. It runs after every import, and on demand with **Super-Timeline → Content tagger**. A
rule can add a label, add MITRE ATT&CK techniques and raise the grade. Many rules only add a label, so
that you can find the event in the super-timeline.

The rules come from two places: the Companion's own rules, and rules based on public projects.

### The Companion's own rules

About 80 of the roughly 200 tagger rules are our own, based on our own DFIR knowledge. Almost all of them
raise the grade. They cover:

| Group | Examples |
|---|---|
| Persistence | New services and scheduled tasks, Run keys, WMI subscriptions, Startup folder files, registry hijacks |
| Credential theft | LSASS dumps, copies of `NTDS.dit` and the SAM hive, passwords in Group Policy files |
| Known attack tools | Mimikatz, Rubeus, Certify, SharpHound, secretsdump |
| Lateral movement and remote access | Remote logons, RDP sessions, admin shares, PsExec-style services |
| Suspicious execution | Encoded PowerShell, Office or a script host that starts a shell, ClickFix downloads |
| Attacks on servers | A web or database server that starts a shell, web shell uploads, web scanners |
| Defence evasion | AMSI bypass, firewall switched off, audit policy cleared, Defender switched off in the registry |
| Privilege escalation | Token manipulation, Potato-family tools, PrintSpoofer |
| Staging and ransomware preparation | Programs in temp folders, bulk-transfer and remote-access tools, deleted shadow copies |
| Possible AI-agent attacks | Bursts of commands, AWS sweeps, names of known AI attack tools |

### Rules based on public projects

These are adapted to the way the Companion shows an event:

| Source | Used for | Licence |
|---|---|---|
| [Timesketch](https://github.com/google/timesketch) and a community rule list for it by FlorianGross | AWS, Google Cloud, Microsoft 365 and Entra labels | See the source |
| [TrailDiscover](https://github.com/adanalvarez/TrailDiscover) (Adan Alvarez) | AWS calls that attackers used in real incidents | CC BY 4.0 |
| [Panther](https://github.com/panther-labs/panther-analysis) | Google Cloud audit logs | Apache 2.0 |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | Program names of remote-access tools in Prefetch and Amcache | Apache 2.0 |
| [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel) | Google Cloud audit logs | MIT |
| [Google Chronicle](https://github.com/chronicle/detection-rules) | Google Cloud audit logs | Apache 2.0 |
| [GCP IAM Privilege Escalation](https://github.com/RhinoSecurityLabs/GCP-IAM-Privilege-Escalation) (Rhino Security Labs) | Reference for risky Google Cloud permissions | BSD 3-Clause |
| [Microsoft-Analyzer-Suite](https://github.com/evild3ad/Microsoft-Analyzer-Suite) (Martin Willing) | Suspicious Microsoft 365 operations, app permissions and user agents | MIT |
| [Agentic Attack Detections](https://github.com/ThreatDefence/agentic-attack-detections) (ThreatDefence) | Names of AI attack tools (label `aof-user-agent`) | MIT |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) (SakshamInABox) | Names of AI attack tools (label `aof-user-agent`) | MIT |

The grades and conditions are the Companion's own judgment, not that of these projects.

**Updates.** The rules come with the app. They are also published as a
[detection rule pack](advanced.md#detection-rule-pack) (`rules-YYYY.MM.DD`), so you can take new rules
without a new app version. You can also edit the rules or use your own file.

**See what is in use:** **Super-Timeline → Content tagger → Detection rules**.

**Details:** [Content-Based Event Tagger](advanced.md#content-based-event-tagger) ·
[Settings](settings.md#content-tagger)

## Built-in detections

These detections are also our own, based on our own DFIR knowledge. They are part of the app, not of a rules
file. Many of them do what one rule on one event cannot: they count events, compare times, or connect records
from different sources.

| Group | Examples | Details |
|---|---|---|
| Sign-in attacks | SSH brute force that succeeded, MFA fatigue, a sign-in after many failures | [Detection Passes](advanced.md#detection-passes) |
| Scans and bursts | Port scans, many commands in a short time under a server or in containers | [Detection Passes](advanced.md#detection-passes) |
| AWS sweeps | Refused actions, role guessing, mass reading of secrets or startup data | [Detection Passes](advanced.md#detection-passes) |
| Cloud activity | Remote commands on cloud servers, logging switched off, mailbox access and forwarding | [Remote execution](importing.md#cloud-remote-execution-aws-systems-manager-azure-run-command), [logging changes](importing.md#cloud-logging-changes-the-state-the-request-establishes), [mailboxes](importing.md#mailbox-access-and-forwarding-what-one-record-says) |
| Process injection | One process that opens or starts a thread in another | [Process access and remote threads](importing.md#process-access-and-remote-threads-what-the-record-establishes) |
| File evidence | Changed file times (timestomping), ransom notes and renamed files, hidden data streams | [Detection Passes](advanced.md#detection-passes), [data streams](importing.md#ntfs-alternate-data-streams-a-download-mark-is-not-a-hidden-payload) |
| Theft of data | Files packed into an archive and then uploaded | [Exfiltration Correlation](advanced.md#exfiltration-correlation) |
| Kerberos | What happens to a service account after a ticket request | [Kerberoast Chain](dashboard.md#kerberoast-chain) |
| Beacons | Connections that are too regular to be a person | [Beacon Candidates](dashboard.md#beacon-candidates) |
| Web attacks | Attack patterns in web server logs, Log4Shell | [Web access logs](importing.md#web-access-logs-decoded-requests-and-attack-shapes), [Log4Shell](advanced.md#jndi-injection-log4shell-correlation) |
| macOS | A downloaded file that later starts by itself | [Download → persistence](importing.md#macos-quarantine-the-download-persistence-link-across-uploads) |

This table shows the main groups, not every detection. Some of them, such as beacon candidates, are leads for
you to check and do not change a grade.

**Updates.** Only with a new app version. You cannot edit them in the rule editor.

## SigmaHQ rules

Rules from [SigmaHQ](https://github.com/SigmaHQ/sigma), used without changes. They run during the import of:

- AWS CloudTrail
- Entra ID sign-in and audit logs
- Azure Activity Log
- Google Cloud audit logs and Google Workspace
- Apache, nginx, Squid, IIS and Azure Application Gateway access logs

By default, a **high** or **critical** rule raises the event, and lower levels only label it.

The Companion does not use the whole SigmaHQ collection. Windows event logs, for example, are not checked with
these rules at import. The [Sigma coverage](hunt-workbench.md#sigma-coverage) card shows which sources of
your case are checked.

**Updates.** Settings → **Sigma rules** → **Check for updates**. You see the changes before you install, and you
can roll back.

**Licence:** Detection Rule License (DRL) 1.1. Each match names the rule's author and links the rule.

**Details:** [Sigma rules for cloud imports](importing.md#sigma-rules-grade-cloudtrail-microsoft-365-entra-azure-activity-gcp-and-google-workspace-imports) ·
[Sigma rules for web logs](importing.md#web-access-logs-sigma-rules) · [Settings](settings.md#sigma-rules)

You can also turn any Sigma rule into a hunt on your endpoints. That is a separate function: see
[Sigma Rule → Fleet Hunt](threat-hunting.md#sigma-rule-fleet-hunt).

## Suzaku rules

Sigma rules from [Suzaku](https://github.com/Yamato-Security/suzaku-rules) (Yamato Security), used without
changes. Most are for AWS CloudTrail, usually one rule per AWS call. Smaller sets cover Microsoft 365, the
Azure Activity Log and Google Workspace.

By default they only label events, because most of these calls are also normal administration. Only a
**critical** rule raises a grade. You can change that level, or switch the rules off.

**Updates.** Settings → **Sigma rules** → **Check for Suzaku updates**. They are updated separately from SigmaHQ.

**Licence:** Detection Rule License (DRL) 1.1. Each match names the rule's author and links the rule.

**Details:** [Settings](settings.md#sigma-rules)

## Athar rules

Rules from [Athar](https://github.com/Athar-HQ/Athar), used without changes. They recognise what runs on a
server: command-and-control servers, malware panels, phishing kits, attack tools, and also ordinary products
such as web servers and databases.

They run only on data that Shodan already has. **The Companion never connects to the server.** You need the
Shodan enrichment for them.

A strong match for a command-and-control server, malware panel or phishing kit marks the IP address as
suspicious and raises the events linked to it. Every other match is only information.

**Updates.** With a new app version. You can also use your own folder of rules (`DFIR_ATHAR_RULES_DIR`).

**Licence:** Detection Rule License (DRL) 1.1. Each match names the rule's author and links the rule.

**Details:** [Service fingerprints from Shodan data](ioc-enrichment.md#service-fingerprints-from-shodan-data-athar-rules)

## AI Agent Forensics rules

YARA and Sigma rules from [ai-dfir-toolkit](https://github.com/depalmar/ai-dfir-toolkit) (Raymond DePalma), used
without changes. They answer one question: has an AI coding tool on this endpoint been tampered with?

They run only when you start them. Velociraptor runs them on the Windows endpoints you pick. Matches
become events in the case.

**Updates.** With a new app version, or with their own rule pack (`aiagent-rules-YYYY.MM.DD`) from the AI Agent
Forensics panel.

**Licence:** Apache License 2.0. The list of file locations also uses the toolkit's catalogue (CC BY 4.0) and
[KapeFiles](https://github.com/EricZimmerman/KapeFiles) (MIT).

**Details:** [AI Agent Forensics panel](dashboard.md#ai-agent-forensics)

## Results from other tools

When you import results from tools such as Hayabusa, Chainsaw or Velociraptor, their own rules have already
matched. Those rules belong to the tool. They are not part of the Companion, and this page does not list them.

## Good to know

- **New rules do not change an existing case on their own.** For tagger rules, press **Run tagger**. For Sigma
  rules, use **Re-grade this case** (Settings → Sigma rules), or import the evidence again into a new case. For
  Athar rules, check the IP address again.
- **No match does not mean that nothing happened.** It means that no rule in use recognised the event.
- **The project checks its sources every week.** An automatic check looks for changes in most of the sources
  above. It only reports them: a person decides what to take.
- **Full credits** and exact source versions are in the
  [NOTICE](https://github.com/hasamba/DFIR-Companion/blob/master/NOTICE) file.
