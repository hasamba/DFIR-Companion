# Hunt Workbench and Query Language

The **Hunt Workbench** runs structured searches inside the open case. It is for questions that are
awkward or impossible to answer with the dashboard's text filter: failed logons for one account,
rare destination addresses, the busiest source hosts, or all high-severity activity in a time
window.

Choose the dataset explicitly before every run:

| Dataset | Contains | AI boundary |
|---|---|---|
| **Forensic timeline** | Graded, in-scope investigative events | Results can be attached to findings or added to the notebook |
| **Super-timeline** | The complete raw imported record, including Info telemetry | Results remain analyst-only; promote individual rows before they can support a finding or enter synthesis context |

Queries read SQLite indexes in bounded cursor pages. The workbench does not load a complete timeline
into browser or server memory. Conditions that can use the time, host, source, severity, event-ID,
IOC, or MITRE indexes are pushed down first; the explanation shown before and after a run says which
indexes are used. Other conditions are checked as each bounded page arrives.

## First queries

Failed authentication for an account during the last two hours, counted by source address:

```text
event.category=authentication
AND user.name="jdoe"
AND event.outcome=failed
AND timestamp during "last 2h"
| group by source.ip
| count
| sort count desc
```

Okta stores a refused request (`DENY`) as denied, not as failed. To find every Okta event that did not
succeed, ask for both. An Okta row from an import made before outcomes were stored has none: undo that
import and import the file again, or use a new case.

```text
event.source=Okta AND (event.outcome=failed OR event.outcome=denied)
```

High or Critical activity on either of two hosts:

```text
severity>=High AND (host.name=DC01 OR host.name=WEB01)
```

Rare destinations in the selected dataset:

```text
destination.ip exists | rare destination.ip limit 20
```

Safe regular-expression search:

```text
process.command_line matches /power(shell)?\s+-enc/i
```

Parameterized hunt template:

```text
event.category=authentication
AND user.name=$account
AND timestamp during $window
```

Enter its values in **Parameters** as `account=jdoe, window=last 24h`. Parameter values are stored
with a saved hunt and each execution-history record. They are values, not query fragments, so they
cannot change the grammar. The live check under the Query box uses the Parameters field too: until
every `$parameter` has a value it reads "Missing required parameter $account", and it checks again
as you type in Parameters.

Commas separate the parameters. Put a value in double quotes when it holds a comma, or starts or
ends with a space: `command="net use, then copy"`. A quoted value is always text. Inside quotes, write
`\"` for a quote and `\\` for a backslash. An unquoted `true`, `false` or `null` keeps its meaning,
and a number is a number, except one with a leading zero: `007` stays the text `007`. This
means `id=007` does not find a text value `7`; type `7` for that.

## Grammar

```text
filter     := expression ( "|" stage )*
expression := NOT expression
            | "(" expression ")"
            | expression AND expression
            | expression OR expression
            | predicate
predicate  := field operator value
operator   := = | != | > | >= | < | <=
            | contains | matches | exists | between | during
value      := quoted string | number | boolean | null
            | bare keyword | $parameter | /safe-regex/flags
stage      := group by field
            | count
            | stats function(field) [by field]
            | rare field [limit N]
            | prevalence field [limit N]
            | sort field [asc|desc]
            | limit N
sequence   := sequence by field within N(s|m|h|d) "(" expression ")"
              ( [without "(" expression ")"] then "(" expression ")" )+
```

`NOT` binds more tightly than `AND`, and `AND` binds more tightly than `OR`. Parentheses override
that order. Inside quotes, a Windows path is written as it is: `file.path contains "C:\temp\tool.exe"`. Type a
backslash twice only at the end of a value (`"C:\Temp\\"`) and for each of the two that start a network path
(`"\\\\server\share"`). Doubled backslashes elsewhere mean one. Equality and ordering are typed: severity uses
`Info < Low < Medium < High < Critical`, numbers compare numerically, and timestamps compare as
time. `contains` is case-insensitive. Equality is exact.

### Time windows

Use `during` with `last` or `past`, followed by a number and unit:

- `timestamp during "last 30m"`
- `timestamp during "past 2h"`
- `timestamp during "last 7d"`

Units are `ms`, `s`, `m`, `h`, `d`, and `w`. An absolute window uses two parseable timestamps:

```text
timestamp during "2026-07-01T00:00:00Z to 2026-07-02T00:00:00Z"
```

The first page fixes the relative-time anchor. Following its **Next page** cursor uses the same
anchor, so a long review cannot shift the result window between pages.

### Pipeline stages

| Stage | Result |
|---|---|
| `group by host.name \| count` | One row per host with a `count` column |
| `count` | One total matched-row count |
| `stats count(), min(destination.port), max(destination.port) by source.ip` | Typed statistics per source address |
| `rare destination.ip limit 10` | Ten least-common non-empty values, counted in events |
| `prevalence process.name limit 20` | Twenty values on the fewest DISTINCT HOSTS: columns `hosts`, `of_hosts` (the distinct hosts in the matched rows) and `events` — "seen on 3 of 287 hosts" |
| `sort count desc` | Descending order by the named output column |
| `limit 50` | At most 50 returned rows |

Statistics name their output columns predictably: `count`, `min_destination.port`,
`max_destination.port`, `sum_count`, and so on. `sum` and `avg` count only numeric values; over a field with no numeric values they are empty, not 0.

## Ordered hunts

An ordered hunt finds "this, then that": two to five steps, one field that must be the same in every
step, and a maximum time from the first step to the last.

```text
sequence by user.name within 1h
  (event.action=UserLoginFailed)
  then (event.action=UserLoggedIn)
  then (event.action="New-InboxRule")
```

```text
sequence by host.name within 15m
  (process.name="winword.exe")
  then (process.name="powershell.exe") without (process.name="msiexec.exe")
  then (destination.ip="203.0.113.9")
```

- Each step is a filter in brackets, written like any other query, `$parameters` included.
- `within` takes `s`, `m`, `h` or `d`, up to 30 days. The limit itself is included.
- `without (filter)` before a `then` means no matching row with the same value in that gap.
- `|` stages (group, sort, limit and so on) cannot follow an ordered hunt.
- It runs on the forensic timeline or the super-timeline, and a saved hunt keeps it as it is typed.

**Which chain you see.** One chain for each row that matches the last step, built from the closest
earlier rows. 500 failed sign-ins followed by one success give one chain, not 500. The first 100
chains are shown in time order, and the status line gives the total.

**The shared value.** It is compared without letter case. For `host.name`, a short name and the full
name of the same machine are one host. `ACME\alice` and `alice@acme.example` are different values.
A field with several values (such as `event.source`) is tried with each, up to 16 per row. Rows with
no value, or with no usable time, are left out, and the status line says how many.

**Marks on a chain.**

| Mark | Meaning |
|---|---|
| order unknown | Two rows have the same time, so either could have come first |
| row covers a time range; gap not exact | A grouped row holds many occurrences. Only the first and last times are known |
| a grouped excluded row covers this gap | A grouped `without` row spans the gap; whether one of its occurrences fell inside is not known |
| year guessed | The source wrote no year |

A grouped row still counts when the next step happens inside its time range: failed sign-ins grouped
from 08:00 to 12:00, then a success at 10:00, is a chain. The time on each line is the time the chain
used; a grouped row also shows the first and last times it covers.

**Clock corrections.** When timeline alignment is on for the case, rows are ordered by the corrected
host clocks, and a moved row shows both times. When it is off, recorded times are used and the status
line says so. A `timestamp` condition inside a step still tests the recorded time.

**A stopped hunt is not "no match".** When the time limit, the matching-row limit (200,000 rows that
match any step or `without` filter), the open-chain limit (200 overlapping chains for one value) or
**Cancel** stops the run, the results box is cleared and says
**Hunt incomplete**. No partial chains are shown, because a partial read cannot prove them. Narrow
the steps and run again. A finished run with nothing to show says **No chain found**.

**Promote chain.** On a super-timeline result, each chain has a **Promote chain** button. It promotes
that chain's rows into the forensic timeline, the same as promoting ticked rows. Nothing is promoted
unless you press it. **Export CSV** writes one line for each step of each chain.

## Typed field catalogue

The autocomplete menu is generated from the same catalogue the server validates. Aliases are
accepted, but explanations and saved plans use the canonical name.

Clicking a suggestion replaces the whole word the caret is in, and adds a space on either side
where the pick would otherwise run into the text next to it. Before you click into the query box
the caret is at the start, so a picked field goes in front of the existing query, followed by a
space; finish the clause (for example with `AND`) yourself.

| Field(s) | Type | Indexed | Meaning / aliases |
|---|---|---:|---|
| `id` | keyword | yes | Stable event ID; alias `event.id` |
| `timestamp`, `original_timestamp` | timestamp | `timestamp` | Normalized time and original pre-alignment time; alias `@timestamp` |
| `description`, `message` | string | no | Summary and retained full source message |
| `severity` | keyword | yes | Critical, High, Medium, Low, or Info |
| `host.name` | keyword | yes | Affected host; alias `asset` |
| `event.source` | keyword | yes | Artifact and source tools; aliases `source`, `artifact` |
| `event.category`, `event.type`, `event.action`, `event.outcome` | keyword | no | Canonical event classification; `outcome` is an alias |
| `user.name`, `user.id`, `user.domain` | keyword | no | Canonical account; `account.*` aliases are accepted |
| `source.ip`, `destination.ip` | keyword | yes | Canonical or legacy network addresses |
| `source.port`, `destination.port` | number | no | Network ports |
| `source.hostname`, `destination.hostname`, `network.protocol` | keyword | no | Network endpoint names and protocol |
| `process.name`, `process.parent.name` | keyword | no | Subject and parent process names |
| `process.pid`, `process.parent.pid` | number | no | Subject and parent process IDs |
| `process.executable`, `process.parent.executable`, `process.command_line` | string | no | Process paths and command line; `process.commandline` is accepted |
| `file.path` | string | yes | File path; alias `path` |
| `file.name` | keyword | no | File name |
| `file.sha256`, `file.md5` | keyword | yes | File hashes; aliases `sha256`, `md5` |
| `registry.key`, `registry.value_name`, `registry.value_data` | string / keyword | no | Registry activity |
| `service.name`, `service.display_name`, `service.executable` | keyword / string | no | Service activity |
| `task.name`, `task.command` | keyword / string | no | Scheduled-task activity |
| `authentication.session_id`, `authentication.protocol` | keyword | no | Authentication context |
| `authentication.logon_type` | number | no | Windows logon type |
| `session.id`, `session.interactive` | keyword / boolean | no | Session identity and interactivity |
| `cloud.provider`, `cloud.principal_id`, `cloud.tenant`, `cloud.region` | keyword | no | Cloud identity and location |
| `cloud.resource` | string | no | Cloud resource |
| `mailbox.sender`, `mailbox.recipient` | keyword | no | Email participants |
| `mailbox.subject` | string | no | Email subject |
| `actor.*`, `subject.*`, `object.*`, `target.*` | keyword / number | no | Canonical entity `kind`, `id`, `name`, `domain`, `address`, and numeric `port` |
| `mitre.technique` | keyword | yes | MITRE ATT&CK technique; alias `mitre` |
| `related.finding_id` | keyword | no | Finding IDs linked to the event |
| `evidence.screenshot` | string | no | Source screenshot paths |
| `count` | number | no | Collapsed occurrence count; defaults to 1 |
| `ioc` | keyword | yes | Any event IP, hash, domain, or path in the IOC index, including IPs, hashes and domains named in the event's description or message |

Canonical fields may be absent on an older or less-structured record. Use `field exists` when a
missing value matters. Legacy event rows are upgraded on read where a deterministic mapping is
available; no prose is invented to fill a field.

## Errors and resource limits

Errors identify the line and column and use stable codes:

| Code | Meaning |
|---|---|
| `empty_query` / `invalid_query` | No usable expression, or the request was not query text |
| `unknown_field` | Field is outside the typed catalogue; nearest valid names are suggested |
| `expected_token`, `expected_operator`, `expected_value` | Grammar is incomplete at the reported location |
| `invalid_operator` | The operator does not apply there, such as `during` on a non-time field |
| `sequence_stage`, `too_many_steps`, `invalid_duration` | An ordered hunt has a `\|` stage, more than five steps, or a `within` time that is not 1 second to 30 days |
| `unsafe_regex` | Pattern is too long or uses lookarounds, backreferences, nested quantifiers, or repeated wildcards |
| `missing_parameter` | A `$parameter` was not supplied |
| `invalid_time_window` | A relative or absolute time window could not be parsed |
| `invalid_cursor` | Cursor is malformed or belongs to different query text, parameters, or dataset |
| `resource_limit` | Execution exceeded its time, group, sorted-row or matching-row budget |
| `cancelled` | The analyst pressed **Cancel** or closed the request |

A hunt has no row limit: it can read every row the case keeps, also when the super-timeline event
cap is `0`. The time limit is what stops a slow query: 5 seconds by default. A query with no indexed
condition has to read every row. In a test with 110,000 short alerts the server read about 12,500
rows per second: about 60,000 rows in 5 seconds and about 750,000 at the 60-second maximum. Your
disk and row size change this. For a larger case, narrow the query as shown below.

The other server limits are 5,000 groups, 10,000 rows for a sort without groups, and 250 rows per
storage page. A single response is limited to 1,000 rows. These limits make an expensive query fail
visibly instead of degrading the case server.

The time limit is checked between storage pages and after every regex test, so a query can run
slightly past it. A regex test on a long field (over 2,000 characters, such as a PowerShell script
block or a path list) is also stopped inside the field when the time runs out, so one slow match
cannot freeze the companion. A leading or trailing `.*` adds nothing to a `matches` search and is
ignored, so `/.*\\temp\\.*evil\.exe/i` runs as fast as `/\\temp\\.*evil\.exe/i`. Change the time limit with
`DFIR_HUNT_QUERY_TIMEOUT_MS` (Settings → Hunt Workbench → Query time limit): whole milliseconds from
1000 to 60000, larger values are capped at 60000, and anything else uses the 5000 default. Restart
the companion to apply it. When a query runs out of time, the message tells you how
to narrow it: add an indexed condition joined with `AND` — a `timestamp` range, `host.name =`,
`event.source =`, `severity =`, or `mitre.technique =`. Put an `OR` search in parentheses first, and put the condition before any `|`
stage:

```text
(description contains "198.51.100.23" OR message contains "198.51.100.23") AND timestamp >= "2026-07-31T00:00:00Z"
```

To find an IP, hash or domain anywhere in an event, `ioc = "198.51.100.23"` is index-backed and
replaces the `contains` search entirely.

Regex patterns are limited to 256 characters and deliberately reject constructs with poor
worst-case behavior. That includes three or more `.*`-style wildcards that can all run over the same
characters, such as `/.*\\.*\\.*evil\.exe/i`: on a long path list one such test can take seconds.
Drop the leading `.*` (`matches` already searches anywhere in the field), or use `[^\\]*` instead
of `.*` between path parts — `/\\[^\\]+\\[^\\]+\\evil\.exe/i` is accepted. A saved hunt with
the refused shape shows the same `unsafe_regex` message when it runs; edit its pattern.

## Saved hunts and result actions

**Save hunt** stores the name, exact query, selected dataset, author, and parameters with the case.
Each executed run adds its time, analyst, status, parameters, match/scan counts, and duration. The
history keeps the newest 50 runs. Saved hunts travel with investigation snapshots and survive
synthesis.

A new name always saves a new hunt. To update the selected hunt, keep its name; if the query or
dataset changed, the workbench asks before it replaces the saved one.

Select a saved hunt to see its **Execution history** under the saved-hunt list. Each row shows one
run, newest first: time (UTC), analyst, status (completed, cancelled, limited, or failed), match
count, and duration. Hover the match count to see how many rows the run scanned. Open
**Parameters** under a row to see the parameter values that run used, and the error text of a run
that did not complete. A hunt that has never run shows "Not run yet". The history refreshes when a
Run finishes, and the saved hunt stays selected. A request that the server refuses before the query
starts (for example, a case with no indexed store) is not a run, so it adds no row.

Results can be:

- viewed as a table, chronological timeline, or chart;
- cursor-paged without changing the query's relative-time anchor. **Next page** continues the
  query that produced the results on screen, not the current text of the query box;
- exported as formula-safe CSV. **Export CSV** writes the results on screen, and the file name and
  status line say what that covers. A complete result is `<case>-hunt-results.csv`. A paged result
  is named by page, for example `<case>-hunt-results-page2.csv`; use **Next page** and export each
  page to get all matches. A sorted or grouped result with more than 100 rows exports its first 100,
  named for example `<case>-hunt-results-first100.csv`;
- added to the analyst notebook with selected event links. The note records the query, dataset
  and parameters of the run on screen, even if you edited the query box afterwards. For a paged
  result it also says which page it is and whether more pages exist, because the match count then
  covers that page only;
- attached as evidence to an existing finding; or
- opened from one-click pivot buttons on event, IOC, finding, and asset rows.

Notebook and finding-evidence actions are disabled for super-timeline results. Select and promote
the individual raw rows first; the promoted forensic copies can then be queried and used normally.

## Check an indicator list

A client or a vendor sends a list of bad addresses, domains, hashes or file names. Open **Check an indicator
list** in the Hunt Workbench, paste the list (or upload a text or CSV file), and press **Check**. Companion reads
every forensic row and every super-timeline row once, whatever the list size. No AI is used.

It recognises IP addresses, network ranges (`198.51.100.0/24`), domains, MD5/SHA1/SHA256/SHA512 hashes, file
names and paths, and URLs. Defanged values (`203[.]0[.]113[.]5`, `hxxp`) are accepted. A URL line is checked as
two values: the URL and its host. A URL matches only the complete URL, with or without a trailing slash: a
longer path, a port, a query string or a fragment is another URL, which the host value still finds. A listed
domain also matches its subdomains, and the result says "subdomain". **Preview** shows what was recognised and the lines that could not be read. Limits: 1 MB,
5,000 values, 512 characters for one value.

Each value gets one result: the number of rows (forensic and super-timeline only), hosts, first and last time.
**Show rows** opens them. Common values (private addresses, public DNS servers, known vendor ranges, IOC
whitelist matches, very frequent values) are tagged and listed last. A value seen only in sandbox reports says
**Seen only in lab (sandbox) rows**.

Nothing is promoted and no IOC is added by the check. Tick super-only rows and press **Promote ticked rows**, or
tick values and press **Add ticked values to case IOCs**. If auto-enrichment is on, adding an IOC sends it to the
configured lookup services. The confirmation names the values. Ticks and open rows belong to one check: when a
newer check replaces the result, they are cleared and an older add or promote is refused.

The check is a background job in the Jobs panel. While it runs, imports and synthesis of the same case wait for
it, as they wait for each other. **Cancel** stops it.

The list and the result are kept with the case. Press **Check** again after a new import; the card says when the
case changed. On a large case that look can take a few seconds: the result opens at once and the notice follows. A closed case can be checked, but the result is not kept. The list is part of an exported case
archive, not of backups or reports.

### What "Not found" means

- **Not found in N rows** - every row the case holds was read and none matched.
- **This is not a clean result** - the same, but some rows were never there to read: rows removed by the
  super-timeline limit, groups cut at the import row limit, or files that are waiting or failed to import. Not
  every importer records its cuts, so this list can be incomplete. An import status file that cannot be read is
  reported here too.
- **Not fully checked** - the check was stopped or failed, the server stopped, or the case changed while it ran.

An aggregated row keeps the text of one sample, so a value held only by another of its occurrences is not seen.

## Hunt library

A saved hunt belongs to one case. The **hunt library** holds hunts that every case can use. Only the
name, description, dataset, query and variables are shared. Results, run history, the case and the
author name stay where they are.

### Save a hunt to the library

Select a saved hunt and press **Save to library**. Companion shows the hunt's text and marks the
values that look specific to a client. Read the text, then confirm.

| What is marked | Ticked for replacement |
|---|---|
| The value of a host, user, domain, mailbox, account, tenant or resource field | yes |
| An event, finding, session or credential ID | yes |
| A host, account, domain or client name that this case knows, and your own masking terms | yes |
| An internal address, an email address, `DOMAIN\user`, a Windows user profile folder, a Windows account SID, a name ending in `.local` or a similar internal suffix | yes |
| A public address or domain (it is often the attacker's) | no, only marked |

A ticked value becomes a `$variable`. You can change the variable's name. The value is not saved, and
the hunt matches the same rows when you type the value again. A value inside a `matches` pattern cannot
be a variable. A value inside a longer text cannot be a variable on its own: you can replace the whole
text, edit the hunt, or keep it. An unquoted number with a leading zero cannot be a variable: put it in
quotes first. A saved parameter value that is a client value is not kept as a default. If a marked
value stays in the text, the name or the description, you must tick **I checked the marked values**.

Invisible control and formatting characters are removed before the hunt is read, shown and saved. A
`matches` pattern is also read with its escapes decoded. A pattern that may hide a value is listed as
**check this pattern** and needs the tick.

The marks are a help, not a guarantee. The known names come from the forensic timeline, the IOCs and
the case's masking lists. The super-timeline is not read, so a host name that exists only there, inside
a command line, may not be marked. Read the text before you save it.

A hunt on a closed or archived case cannot be saved to the library: reopen the case first.

### Use a library hunt

Open **Hunt library** in any case and type a value for each variable.

- **Run** fills the query box, the dataset and the Parameters box, and runs it in the open case. The
  run is not added to a saved hunt's history.
- **Copy into case** makes an ordinary saved hunt in the open case, with your values. Change it as you
  like. Later changes to the library do not change the copy, and deleting the copy does not change the
  library.
- **Delete** removes the hunt from the library. Copies in cases stay. Deleting a case never deletes a
  library hunt.

A library holds at most 500 hunts and 5 MB of text, so that every export imports again (when it is full, export the
library, then delete old hunts), and two hunts cannot have the same name. When the name is taken,
type another one, or press **Replace the library hunt**.

### Export and import

Replace and delete name the version you looked at. When someone else changed the hunt in the meantime,
nothing is changed and you are asked to look again.

**Export library** downloads `hunt-library.json`: names, descriptions, queries and variables, with no
author and no case data. **Import library** reads such a file (at most 5 MB and 500 hunts). Each hunt is
checked, and a bad one is rejected with the reason. Import never replaces a hunt: a hunt that is already
there is skipped, and a different hunt with a taken name is added as "Name (2)".

The library is not part of a case backup or a case ZIP. Use **Export library** as its backup. In team
mode, see [who may change the library](team-authentication.md#the-hunt-library). The public demo shows
the library and allows export only.

## Sigma coverage

The **Sigma coverage** card at the bottom of the Hunt Workbench shows which of the case's ingested
sources the import-time Sigma rules grade. Use it to find blind spots before you trust a quiet
result.

The headline reads "N of M ingested sources have Sigma rules running". The table has one row for
each origin in the case's super-timeline:

- **Origin** and **Events** — the source label and the number of rows the super-timeline holds for it.
- **Coverage** — one of four states:
    - *Sigma rules running* — at least one rule is loaded for this source.
    - *No loaded rules* — the source is graded, but every rule for it is switched off, refused or
      filtered by status. This is a real blind spot.
    - *Not graded by Sigma* — no Sigma log source reads this origin (for example Windows event logs
      or Microsoft 365 audit logs).
    - *Sigma grading is switched off* — `DFIR_SIGMA_RULES=off`, so nothing is graded.
- **Sigma sources and rules** — for each Sigma log source that grades the origin, the rules loaded,
  switched off, refused, and filtered by status in the installed release.
- **Show in super-timeline** — opens the Super-Timeline filtered to that origin only.

Limits of the card:

- Sigma grades rows at import only. Rows imported before a source gained rules, or while Sigma was
  switched off, were not checked.
- *Web Access Log* rows are graded by the web server rules **or** the web proxy rules. The importer
  picks one per import from the log's shape.
- *Entra ID* also carries service-principal sign-ins. Sigma does not grade them.

The card is for the analyst only. The AI never reads it. It refreshes when a case opens, when an
import adds rows, and when you click **Refresh coverage**.
