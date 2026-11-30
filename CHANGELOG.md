# Changelog

All notable changes to DFIR Companion are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Maintainer note:** keep entries concise (one line each). Add changes under `[Unreleased]`
> as you go; on release, rename it to the version + date, bump `companion/package.json`,
> `extension/package.json`, `extension/manifest.json` (+ both `package-lock.json`) and the `image:`
> tag in `docker-compose.yml`, then tag `vX.Y.Z`. `tests/architecture/versionSync.test.ts` fails if
> any of the six disagree.

## [Unreleased]

### Added

- **Cloud AI platforms guide** — the settings manual says which route works for Azure OpenAI / Foundry, AWS Bedrock, Google Vertex AI and Claude through Claude Code, how to set it up and what is untested (closes #3113)
- **AWS Bedrock AI provider** — every AI role can call Bedrock directly over the Converse API (images, Watson tool lookups, Claude deep reasoning) with the AWS credential chain, a profile or a Bedrock API key; throttling, model access and credential errors say what to change (closes #3112)
- **Azure OpenAI and Claude in Microsoft Foundry** — new `azure` provider (API key, v1 or dated deployment endpoints, deployment name as the model); Foundry Claude via the `anthropic` provider; Azure's prompt filter counts as a safety stop (closes #3111)
- **Import finished notifications** — channels get one message when an upload, drop-folder batch, Velociraptor import, cloud collection or SIEM search ends: events added, High/Critical count, failed files; new per-channel imports toggle, on by default for new and existing channels (closes #2978)
- **Wildcard patterns and IP ranges in custom entities** — `prod-*`, `*-dev`, `svc_*` in any category and CIDR ranges such as `10.20.0.0/16` for IPs, each match its own token, with a known-match count and refusal of too-broad entries (closes #2946)
- **Edit, archive and delete threat-hunt clients** — the instance administrator renames a client and changes its default server set, archives or unarchives it (linked cases keep working, shown "(archived)"), and deletes one only when no case is linked; every action is audited (closes #2941)
- **AI Agent Forensics picker Refresh and Online only** — case writers re-read the Velociraptor client list from the picker; Online only shows endpoints seen in the last 15 minutes, each row says when it was last seen (part of #2898)
- **AI Agent Forensics working data, wider** — Codex plugin staging, caches and history databases, the Gemini browser profile, VS Code logs, OpenCode's database and .claude.json backups also grade Info; agent definitions and cached tool lists keep their grade (part of #2719)
- **AI Agent Forensics quieter on developer machines** — hits in the agents' own working data (session transcripts, installed skills, temp folders, edit history) are graded Info; instruction files and MCP configs keep their grade (part of #2719)
- **AI Agent Forensics titles and live status** — timeline titles end at the file name (notes move to details), and a Running run card re-checks itself every minute with a Check again button, and the YARA coverage line counts the files it scanned instead of always "0" (closes #2924)
- **AI Agent Forensics keeps matched files on older servers** — when the server's triage artifact lacks the AICodingAgents option, the run saves each file a rule matched, and the card says how to update the server (closes #2920)
- **AI Agent Forensics matched text readable** — YARA hits show the text that matched (hidden characters made visible, secrets redacted) instead of `%!s(uint8=…)`, also for runs already on the server (closes #2912)
- **AI Agent Forensics findings filters** — the findings table filters by grade, rule and endpoint (when more than one), with shortened paths and hashes (full values on hover) (closes #2911)
- **AI Agent Forensics finishes inside its time limit** — whole-disk Sigma file checks are opt-in, results import once every endpoint finishes instead of after 30 minutes, the card flags a run that hit the 2-hour limit and explains Velociraptor's Paused (closes #2907)
- **AI Agent Forensics run status** — each run card shows Running / Finished / Stopped with endpoint counts, says where results go, and names its downloads and warnings in plain English (closes #2898)
- **Telegram Apply / Reject buttons** — mirrored Watson proposals for a new finding, next step, report text or key question can be decided from the chat by an allowlisted user, recorded as "(via Telegram)" (closes #2712)
- **Hidden panels load on reveal** — heavy panels in a section the dashboard view or Settings hides skip case open and live refreshes, and load once when shown (closes #2854)
- **Cancel a running bundle hunt** — the hunt card's Cancel asks whether to also stop or delete the hunt in Velociraptor; the run form's pickers now read include labels / exclude labels
- **Held results as drop-folder files** — oversized Velociraptor results (zips, unzipped hunts, single dropped files, bundle hunts) wait in drop/_held/; Import anyway moves the file back into drop/, Skip moves it to drop/_skipped/ (closes #2755)
- **Bundle hunt size limits** — a collected bundle hunt holds an artifact over 50 MB from one PC or 200 MB across PCs for Import anyway / Skip, like dropped hunt zips (closes #2753)
- **Hunt artifact size limits** — a dropped hunt zip holds result files over 50 MB per PC or 200 MB per artifact across PCs for Import anyway / Skip in the dashboard; the rest imports (closes #2746)
- **New client from New Case** — the instance administrator can create a client straight from the New Case Client box (closes #2735)
- **AI Agent Forensics** — check chosen endpoints for tampered AI coding agents (poisoned instruction files, rogue MCP servers, hooks) with the ai-dfir-toolkit YARA/Sigma rules through Velociraptor; provisional grades, matched text kept away from the AI (closes #2690)
- **Sliding sign-in** — activity extends a team-mode session up to a hard limit (`DFIR_AUTH_SESSION_MAX_HOURS`, default 7 days); idle sessions still expire (closes #2717)
- **Shared Telegram rate limit** — alerts, command replies and the Watson mirror share one per-bot limit; alerts go first, the mirror waits, and Telegram's retry-after is honoured by all (closes #2711)
- **Watson Telegram mirror** — opt-in per chat with `/dfir mirror on`; Watson's case chat is mirrored to a bound Telegram chat and allowlisted users can ask Watson from Telegram (closes #2647)
- **Velociraptor hunt exports in the drop folder** — a hunt `.zip` or unzipped folder imports one copy of each artifact with the client's host; other copies and metadata move to `_skipped/` (closes #2714)
- **Threat-hunt mode** — a threat-hunt case type: hunt framing for the AI, host-prevalence "seen on N of M hosts" grading, admin-only client baselines with an approval confirm list, "new since last hunt" grading, a hunt summary report and Convert to incident (closes #2670)
- **AI Agent Forensics report section** — the case report lists each run launched in or filed into the case, with inventory, matched text, both hashes, Sigma coverage and the rules not run (closes #2721)

### Fixed
- **Prompt descriptions keep host names whole** — a shortened event description never cuts inside a host or domain name, so no half-name escapes masking (closes #3151)
- **Shared short host names stay unlinked** — a short name that two fleet clients' full names share is no longer merged into one of them (closes #3141)
- **Bad AI base URL no longer stops the server** — a malformed or cleartext provider base URL is refused when a call is made, not at startup (closes #3159)
- **Report defanging covers URL paths** — IPv4 and case-domain indicators inside a URL's path, query or fragment are defanged too (closes #3118)
- **Anonymizer** — fixed: a known internal domain right after an underscore stays in clear (closes #3127)
- **Model list uses the right key** — the model picker sends the same key and base URL the server would use, never another vendor's key (closes #3132)
- **Locked case asks for its password** — a password-locked case opens the unlock prompt instead of redirecting to a missing sign-in page (closes #3129)
- **Interrupted reanalyze --reset restores the case** — Ctrl+C or a kill during a reset puts the prior case state back (closes #3146)
- **AI requests refuse redirects** — a provider redirect is not followed, so keys and evidence never go to another host (closes #3158)
- **OCR read time limit** — a screenshot read that stalls stops after 5 minutes and the AI call fails closed (closes #3145)
- **OCR starts without its thread-capture helper** — a missing internal tesseract module logs one warning instead of breaking OCR (closes #3153)
- **Diagnostics counts AI work in flight** — queued Watson rounds and running Jev jobs count in the "case data stays local" verdict (closes #3142)
- **Watson links jump to the row** — citation numbers and "Wrote:" links open the forensic timeline at the event and highlight it (closes #3137)
- **First star after a restart wakes Watson** — a star added after a server start triggers Watson's reaction (closes #3138)
- **Hunt live check with parameters** — a query with a `$parameter` reports a missing value instead of a server error, and rechecks as you type (closes #3130)
- **Push menu refreshes after a server-set save** — the Push menu and Import from DFIR-IRIS update at once after Save or Make default (closes #3143)
- **Anonymizer** — fixed: a known short host name followed by its domain suffix is masked as one name, also on later runs and in the CLI (closes #3150)
- **Setup wizard offers AWS Bedrock** — the wizard lists Bedrock and saves it without an API key (closes #3166)
- **Reasoning models accept the token limit** — when an o-series model or Azure reasoning deployment refuses `max_tokens`, the call is resent once with `max_completion_tokens` (closes #3157)
- **Azure blank key named before sending** — a blank Azure key stops the run with a message naming `DFIR_AI_KEY_AZURE`; nothing is sent (closes #3167)
- **Cloud Collection refreshes after account changes** — saving, attaching, detaching or deleting a cloud account in Settings refreshes the panel (closes #3103)
- **Just-started cloud collection shows progress** — the panel keeps checking for up to 2 minutes after Start or Resume until the collection appears (closes #3104)
- **Provider lists in the manual** — Azure OpenAI, AWS Bedrock, Claude Code and Codex are named wherever providers are listed (closes #3164)
- **Faster host-evidence cap test** — a CI test that ran near its time limit now runs in under a second (closes #3171)
- **View menu stays on screen** — on a wrapped toolbar the dashboard-view menu opens to the right of its button instead of off the left edge (closes #3149)
- **Bad AI base URL fails at once** — a malformed or cleartext provider base URL fails on the first try instead of after retries with backoff (closes #3170)
- **Anonymizer** — fixed: a private IPv4 glued after an IPv6 address goes out in clear, also on a first call (closes #3089)
- **Anonymizer** — fixed: a seeded call masks less than a fresh call on a dotted IPv6 tail, and a mid-run glued IPv4 is read as part of a run (closes #3073)
- **Anonymizer** — fixed: a phone glued to a learned name or an address, and an address with 4+ glued digits, stay in clear (closes #3079)
- **Anonymizer** — fixed: the user name before the first @ of a double-@ address, and a leading + before @domain, stay in clear (closes #3076)
- **Anonymizer** — fixed: a bare 13–19 digit card run glued before an internal address stays in clear (closes #3072)
- **Anonymizer** — fixed: an account ID after an encoded blob, a phone running into a card, a custom value across a glued pair and profile-folder digits stay in clear (closes #3081)
- **Anonymizer** — fixed: a whole card hidden behind a number group, dotted numbers or a user name before it, and an address glued after a card with card masking off (closes #3092)
- **Anonymizer** — fixed: a known domain or host with glued digits, and double-@ lead names with e-mail masking off, stay in clear (closes #3093)
- **Anonymizer** — fixed: a phone glued after an address with a port, or after a dotted address left unmasked, stays in clear (closes #3094)
- **Anonymizer** — fixed: an encoded PowerShell command glued after a letter is not read (closes #3095)
- **Anonymizer** — fixed: an IPv6 head ending in a hex group leaks a glued private IPv4, and public masking on leaves dotted-run digits in clear (closes #3097)
- **Anonymizer** — fixed: dotted-run leftovers after IPv6 heads and word-glued addresses (closes #3099)
- **Anonymizer** — fixed: an address with a 3+ label domain and a glued number leaves its last label and the number in clear (closes #3100)
- **Anonymizer** — fixed: a phone-style address with a number glued after its domain leaves the domain in clear (closes #3101)
- **Anonymizer** — fixed: a saved dotted phone value cuts a SID, IPv6 or shared-address run on a seeded call (closes #3102)
- **Anonymizer** — fixed: analyst custom values in IP, card and phone categories lose to a glued pair, and a custom value can cut a host name (closes #3105)
- **Anonymizer** — fixed: a custom value that is exactly a public IPv6 address is not masked with public masking off (closes #3107)
- **Anonymizer** — fixed: a card glued to a word stays in clear; rows of six or more four-digit event IDs are no longer read as a card (closes #3108)
- **Anonymizer** — fixed: a second encoded command glued onto the first blob, and encoded commands with secret redaction on, go out in clear (closes #3110)
- **Anonymizer** — fixed: a known domain or host with a glued date, dotted address or underscore stays in clear (closes #3116)
- **Anonymizer** — fixed: masking could stall for seconds on long runs of masked values (closes #3152)
- **Notifications** — fixed: a failed import notification logs "undefined" instead of the cause (closes #3064)
- **Chain of Custody** — fixed: custody rows scroll the page sideways on a phone-width screen (closes #3080)
- **Importer** — fixed: an explicit-credential logon (4648) stores the target's address as the source; demo 4648s sit on the source host (closes #3096)
- **Demo case** — fixed: the PsExec event on DC01 showed PsExec.exe running on the target (closes #3098)
- **Anonymizer** — fixed: a card glued to a word before a user name, before an address, or after a password key shows card digits (closes #3117)
- **Anonymizer** — fixed: an address glued between a word and letters, and a custom IPv6 value at the head of a longer address, stay in clear (closes #3128)
- **Anonymizer** — fixed: with a domain saved, an address whose domain runs on after a glued number leaves its last part in clear (part of #3127)
- **LiteLLM counts as external** — a LiteLLM proxy on this machine no longer turns screenshot OCR redaction off; list on-box models in the new `DFIR_AI_LITELLM_LOCAL_MODELS` setting (closes #3124)
- **Notifications** — fixed: drop-folder import notification has no event counts (closes #2982)
- **Blank AI key or base URL fields count as unset** — a blank override now falls back to the provider's saved value, then the screenshot model's, so a blank field no longer sends a role to its provider's hosted default; a screenshot-model key is only reused by roles on the same provider, and its base URL by roles on another provider only when it is a local or private-network address (closes #3123)
- **Anonymizer** — fixed: remaining cases where a dotted IPv4 tail after an IPv6 address goes in clear (closes #2995)
- **Anonymizer** — fixed: a lower-case token-shaped literal shares a token with its upper-case spelling (closes #2996)
- **Anonymizer** — fixed: text glued to an IPv6 address is read differently while the placeholder is in place (closes #3000)
- **Anonymizer** — fixed: a token-shaped literal restores as ANON-LITERAL when its number is already in use (closes #3001)
- **Anonymizer** — fixed: a profile path swallows the secret placeholder into the username (closes #3002)
- **Anonymizer** — fixed: a secret glued to a profile-path username becomes a reversible user token (closes #3003)
- **Drop folder** — fixed: a sweep that only submitted a file to an HTTP tool still sends Import finished (closes #3004)
- **Anonymizer** — fixed: a vendor secret glued to other text goes to the AI in clear (closes #3005)
- **Anonymizer** — fixed: a secret glued inside an account or email name becomes a reversible token (closes #3006)
- **Anonymizer** — fixed: a profile path followed by a very long line overflows the stack (closes #3007)
- **Notifications** — fixed: sO-CRATES verdict imports from the drop folder send no Import finished message (closes #3008)
- **Anonymizer** — fixed: a very long custom value, host or domain overflows the stack (closes #3009)
- **Anonymizer** — fixed: overlapping learned usernames leave part of the longer one in clear (closes #3010)
- **Anonymizer** — fixed: a saved IPv6+IPv4 discovery can cut a longer address on a later call (closes #3011)
- **Anonymizer** — fixed: a fifth dotted number after an IPv4-mapped or public IPv6 address goes in clear (closes #3012)
- **Anonymizer** — fixed: overlapping known hosts or domains may leave part of one in clear (closes #3013)
- **Anonymizer** — fixed: a short or digit-only profile name is saved and later cuts SIDs and addresses (closes #3014)
- **Anonymizer** — fixed: a JWT or Slack token takes the start of a glued IPv6 address (closes #3016)
- **Anonymizer** — fixed: the Winlogon DefaultPassword value goes to the AI in clear (closes #3017)
- **Anonymizer** — fixed: a plain five-number dotted run leaves its fifth number in clear (closes #3018)
- **Anonymizer** — fixed: a seeded call can mask less than a fresh call, and a label before :: leaves a fifth number in clear (closes #3019)
- **Anonymizer** — fixed: a saved or custom domain lets new usernames under it go to the AI in clear (closes #3020)
- **Anonymizer** — fixed: stored-credential registry values stay in clear in Sysmon, ValueData and reg query shapes (closes #3021)
- **Anonymizer** — fixed: two seeded-call shapes with a phone number still mask less than a fresh call (closes #3027)
- **Anonymizer** — fixed: text glued to a redacted key goes to the AI in clear (batch regression from #3005) (closes #3028)
- **Anonymizer** — fixed: a digit-prefixed secret key, and a key glued after an account name, go to the AI in clear (closes #3029)
- **Anonymizer** — fixed: a short or digit-only account name is saved and later cuts SIDs and addresses (closes #3030)
- **Anonymizer** — fixed: defaultPassword set by reg add, Set-ItemProperty or reversed JSON goes to the AI in clear (closes #3031)
- **Dashboard** — fixed: similar-items and Ask AI for similar always fail for a finding in the false-positive dialog (closes #3032)
- **Anonymizer** — fixed: a phone number after an IPv4-mapped address goes to the AI in clear (closes #3033)
- **Anonymizer** — fixed: an AWS key glued after a digit goes in clear, and a JWT glued after an email stays reversible (closes #3034)
- **Notifications** — fixed: a SO-CRATES job whose recovery throws leaves its submission without a message (closes #3035)
- **Notifications** — fixed: a dashboard run of a local tool sends no Import finished message (closes #3036)
- **Anonymizer** — fixed: an IPv4 address glued after a SID keeps three numbers in clear (closes #3037)
- **Notifications** — fixed: a SO-CRATES submission can report twice across restarts, and the tool-run count test is too loose (closes #3038)
- **Anonymizer** — fixed: a user inside a redacted secret value is never learned, so bare mentions go in clear (closes #3039)
- **Anonymizer** — fixed: more stored-credential registry shapes still send DefaultPassword in clear (closes #3040)
- **Anonymizer** — fixed: remaining glued AWS-key and JWT shapes still go in clear or stay reversible (closes #3041)
- **Notifications** — fixed: the SO-CRATES poller can report twice across restarts, and +0 super-timeline rows means no store (closes #3042)
- **Anonymizer** — fixed: a phone number after some IPv6 shapes and seeded calls still goes in clear (closes #3043)
- **Anonymizer** — fixed: a UPN domain has no one-way check, and the glued sk- check over-redacts names like disk-0123 (closes #3044)
- **Dashboard** — fixed: the last-import record shows 0 super-timeline rows when the case has no store (closes #3045)
- **Dashboard** — fixed: the Velociraptor forensic-only import path records a made-up 0 super-timeline count (closes #3046)
- **Anonymizer** — fixed: remaining registry credential shapes, and values that stay hidden only inside a profile-path user token (closes #3047)
- **Anonymizer** — fixed: an IPv4 glued after a SID goes in clear with REG off or a long RID, and a dotted phone after a digit group (closes #3048)
- **Anonymizer** — fixed: the account pattern cuts long or non-ASCII user names, leaving parts in clear (closes #3049)
- **Anonymizer** — fixed: an email with a digit glued to its end goes to the AI in clear (closes #3050)
- **Anonymizer** — fixed: a ''-quoted FromBase64String blob after a registry value goes in clear; more PowerShell and .reg shapes unchecked (closes #3051)
- **Anonymizer** — fixed: check an IPv6 glued after a SID with REG off, and the SID-glued shapes with secrets on (closes #3052)
- **Anonymizer** — fixed: fromBase64String blobs in doubled or JSON quotes, and JSON-escaped newlines, mishandled (closes #3053)
- **Anonymizer** — fixed: three more PowerShell shapes send DefaultPassword in clear (closes #3054)
- **Anonymizer** — fixed: a long email domain of sk- runs or dotted labels makes masking take minutes (closes #3055)
- **Anonymizer** — fixed: a DefaultPassword JSON record inside a longer mixed line is not paired (closes #3056)
- **Anonymizer** — fixed: defaultPassword after a JSON newline, in reg add with doubled quotes or a variable, concatenated, or in a long here-string (closes #3057)
- **Anonymizer** — fixed: a saved short qualifier cuts a known domain, restore casing, glued IPv4/card/-enc shapes, and stale ASCII account readers (closes #3058)
- **Anonymizer** — fixed: users inside more redacted value shapes are not learned, and an escaped-quote JSON registry record stays clear (closes #3059)
- **Anonymizer** — fixed: encoded commands after a JSON newline, keyed values swallowing the next command, and glued email domains still leak (closes #3060)
- **Anonymizer** — fixed: doubly escaped registry records stay clear, and user learning can store a password fragment (closes #3061)
- **Anonymizer** — fixed: values glued to each other, Amex/19-digit cards with a glued digit, and glued public IPv4 heads leave parts in clear (closes #3062)
- **Anonymizer** — fixed: reg add with an escaped quoted value in JSON, and JSON tab/newline escapes, still leak or misread (closes #3063)
- **Anonymizer** — fixed: a seeded SID + IPv4 + dotted phone leaves the address's middle numbers in clear (closes #3065)
- **Anonymizer** — fixed: two batch regressions around a SID, an address and a dotted phone, plus a seeded fifth-number case (closes #3066)
- **Anonymizer** — fixed: a user after a redacted value regressed, plus JSON-doubled accounts, an unclosed escaped value, and IPv4 after a blob (closes #3067)
- **Anonymizer** — fixed: a saved glued public IPv4 + digit run reading shows the run on a later call (batch regression) (closes #3068)
- **Anonymizer** — fixed: a DOMAIN\user account saves the domain half and breaks restore of the fully qualified domain (closes #3069)
- **Anonymizer** — fixed: a known user name glued to a digit-led address stays in clear (closes #3070)
- **Anonymizer** — fixed: an internal IPv4 address glued after a word stays in clear (closes #3071)
- **Anonymizer** — fixed: a seeded call shows the middle of a double-@ address and the + of a phone glued to a domain (closes #3074)
- **Anonymizer** — fixed: a phone number glued after an e-mail address or account stays in clear (closes #3075)
- **Anonymizer** — fixed: a phone after an address glued to a masked value leaves its end in clear (batch regression) (closes #3077)
- **Anonymizer** — fixed: glued-address leftovers: missing delimiter before a suppressed address, a dotted tail, and a phone in the last octet (closes #3078)
- **Attack Path Hosts view, multi-host steps** — a step that names two or more hosts appears under each of them, and its time link in each row opens that host's own event (closes #3082)
- **Lateral movement paths follow who connected to whom** — paths come from a network logon or remote-service install on the target that names its source host, so fan-out stays fan-out; hosts that only share a binary or account are listed separately, without arrows (closes #3085)
- **Demo case Chain of Custody populated** — seeding the demo stores its five screenshots and four imports and records them on the chain of custody, so the panel and report appendix list them and Verify now passes (closes #3022)
- **IPv6 with a dotted IPv4 tail masked whole** — an address such as `fd00::192.168.1.5` is one token instead of masking only up to the first octet and sending the rest of the IPv4 in clear (closes #2990)
- **Demo case shows a lateral movement path** — a freshly seeded or reset demo shows the workstation's PsExec movement to DC01, FS01 and WEB01 in Evidence Chain; Lateral Movement collection targets no longer list an account name as a host (closes #3024)
- **Demo ransomware events name their host** — a freshly seeded demo gives every encrypt.exe event its server, so the binary's hash links DC01, FS01 and WEB01 (closes #3086)
- **Demo Attack Path step 9 described** — the move to FS01 and WEB01 now says what happened instead of a lone "."; a description that is only punctuation is hidden (closes #3023)
- **A custom value before an @domain restores** — a custom value (or a masked account) right before `@` and a domain no longer leaves a token inside the email token, so the answer restores to the original text (closes #2991)
- **More Evtx:: shapes keep their separator** — an internal address alone after `word::`, one with a non-internal tail, and one after a redacted secret that ran up to the `::` are each one masked token with the `::` kept (closes #2979)
- **Masked token before a digit** — a token placed right before a digit (glued IPv6 text, a padded encoded command) gets a `·` delimiter, so restore gives back the right value instead of reading another token (closes #2992)
- **IPv6 after Evtx:: stays one token** — an internal address in the old IPv4-compatible spelling after a `word::` separator is now one masked token and the separator keeps its spelling (closes #2976)
- **Watson launch on a re-enrolled endpoint** — when Velociraptor no longer knows the saved client id, Watson refreshes the client list and retries once on the new id; otherwise it says nothing ran and to check the host's client id and org, instead of "could not confirm the launch" (closes #2986)
- **IPv6 after a glued label or a `::` separator kept whole** — with public masking on `node12:2001:db8::1Method` is masked, and `Evtx::2001:db8::1Method` is one address instead of two tokens (closes #2974)
- **Internal IPv6 after a label masked in two more spellings** — `node12:::1xyz` and, with a custom range, `dc:fd00::1` no longer reach the AI in clear (closes #2965)
- **Link-local means a four-digit fe80–febf group** — `fe8:` byte runs keep their spelling; real link-local addresses stay masked (closes #2966)
- **IPv6 before a closing colon masked** — `peer fd00::1: reset` and `dc:fd00::1:` are masked on the IP and custom-range paths (closes #2968)
- **IPv6 ending in :: before a closing colon masked** — `route fe80::: down` no longer sends the address in clear (closes #2969)
- **Public IPv6 after a short label masked** — with public masking on, `dc:2001:db8::1Method` is masked (closes #2971)
- **URL password redaction stays fast on long lines** — the userinfo pattern is anchored, output unchanged (closes #2967)
- **Runtime-store test teardowns stop racing the job ledger** — no more random ENOTEMPTY in CI (closes #2964)

- **Bundle run form labels refresh on open** — the include/exclude label pickers re-read the case's client list when the run form opens, keep what is ticked, and say how fresh the list is or why the refresh failed (closes #2970)
- **Three more IPv6 spellings masked** — an internal address after a label and followed by a word (`node12:fd00::1xyz`), or a label followed by a full eight-group address, is tokenized with the IP category on; fingerprints, MACs and timestamps stay untouched (closes #2956)
- **Fingerprints and words kept out of IP tokens** — a byte run starting `fd:`/`fc:` and `Server2016::Foo` keep their spelling; real internal addresses are still hidden (closes #2959)
- **Secret region never cuts an IPv4 address or host name** — with secret redaction on, a custom value that starts or ends inside an address or name and runs into a secret hides that whole address or name, not just the part after it (closes #2957)
- **Preview flags an IPv6 address joined to a word** — with IP masking off, the AI preview marks `fd00::1` in `node12:fd00::1` as a possible leak, using the same address scan as the anonymizer (closes #2958)
- **IPv6 addresses ending in :: or joined to a word masked** — with IP masking on, `fd00:abcd::` and the address in `node12:fd00::1` are tokenized instead of reaching the AI in clear; custom IPv6 ranges catch the joined form too (closes #2953)
- **Custom entity that contains a secret hidden whole** — with secret redaction on, a custom value that contains or touches a secret goes out as one one-way `[REDACTED_SECRET]`, never partly in clear (closes #2952)
- **Custom entity that contains an IPv6 address hidden whole** — with IP masking on, a custom value enclosing or overlapping an IPv6 address is one token instead of leaving the text around the address in clear (closes #2950)
- **Client delete check and archived clients in the hunt report** — the delete check looks again whenever a case folder moved while it looked, the threat hunt report says "Client A (archived)" for an archived client, and one shared instance-administrator check (closes #2945)
- **Old action answers stay out after A, then B, then A** — every panel, the missed evidence review, second look and containment check retire their in-flight actions when another case opens, even when B never loads the panel; reopening the same case keeps them; the false-positive dialog closes and drops its "marking…" line at the switch (closes #2940)
- **Old Watson answers stay out after A, then B, then A** — a Watson reply, proposal decision, launch, mode change, stop message or Telegram mirror list from the first visit no longer paints after a switch away and back or a cancel and reopen; the send and stop buttons are free at once; reloading the same case keeps them (closes #2943)
- **Held Watson promotions survive a restart** — raises a later re-grade finds for a Watson paste's rows (start-up, next import, streamed and drop-folder imports) are offered as held-rows cards in the chat instead of dropped; the case-state response no longer carries the internal grade mark (closes #2918)
- **Held Watson rows keep their paste** — rows an earlier paste left set aside are offered as held-rows cards under that paste, not in a later paste's turn; Velociraptor hunt and external imports grade them too; the grade-mark check covers every route with a path parameter (closes #2930)
- **Old action answers stay out after a cancel and reopen** — custody Verify, duplicate-host merge / dismiss / undo, tagger row tags, Presidio decisions, pins, finding status, playbook hunt suggestions, report details and source-trust saves no longer paint an answer from before a cancelled load, and Verify cannot be pressed twice; a malformed time-window answer counts as a failed read (closes #2929)
- **More old action answers stay out after a cancel or a case switch** — hypotheses, AI status buttons, customer exposure, notes, comments, tags, playbook and correlation-profile status lines, Velociraptor monitors and external import, narrative, second opinion, starred report / view summary and held-file / upload status lines no longer paint an answer from before a cancelled load or an A→B→A switch; customer exposure never saves another case's targets and Attack Phases keeps only its newest load (closes #2933)
- **Last status lines and banners stay out after a cancel or a case switch** — the SO-CRATES poll stops, the raw-tool banner goes, Velociraptor client refresh / reconnect / time-scope preview / run messages, super-timeline save messages, whitelist / NSRL Apply, the false-positive dialog and Synthesize no longer write over the case on screen; the second-opinion jump and the follow-up reads after Synthesize and import undo follow the case open (closes #2937)
- **Scope and light panels after a cancel or a failed read** — a live scope change wins over an older scope read, a cancelled case load clears the comments, tags, report details, custody and other light panels, and a failed scope read says "could not load the time window" with Retry instead of "none (all events)" (closes #2915)
- **Result tables scroll from the keyboard** — scrolling result tables (Timeline Gaps, Timeline Anomalies, Beacon Candidates, Cloud Coverage, hunt and query results) take keyboard focus and are announced by name, so keyboard and screen-reader users can scroll them (closes #2923)
- **Cross-case capture warning on a phone** — the "screenshots are arriving for another case" banner wraps instead of pushing the dashboard sideways at narrow widths (closes #2919)
- **Held rows graded at the next import** — rows an importer merged but never stamped are held from the demote too, rows a tagger failure held are graded at the next import (not only at restart) with the caps a full settle applies, Watson paste rows only ever get the held tagger and keep their proposals after a failed settle, and exports never show the internal grading mark (closes #2909)
- **THOR via Velociraptor without scanner noise** — THOR's Info status lines and its Debug folder listing are no longer imported; licence banners and THOR errors are graded Info (closes #2884)
- **Rows wait for the tagger before demote** — rows an import stamped but did not tag (a crash, or a tagger error) stay in the forensic timeline and are graded at the next start, not demoted untagged (closes #2891)
- **Large SIEM / EVTX XML imports read in parts** — a SIEM JSON Lines or Windows Event XML export of 32 MB or more is read from disk piece by piece, so memory follows the rows, not the file; a large file of those kinds that is still read whole is charged by its size in the memory guard (closes #2823)
- **Case switch leaves no previous-case panels** — the login graph, asset graph, duplicate hosts, activity log, playbook, pins and finding workflow never show the previous case's data, and a cancelled load's panels say nothing is loading (closes #2900)
- **Case switch never filters the next case by the last one** — the previous case's time window and findings filters never hide the next case's timeline or findings, and its false positives, 2nd opinion, report details, Presidio values, hunts, banners, chips and settings never show on it, even when a read fails (closes #2904)
- **Failed settles still grade their rows** — a dedicated import, NG-SIEM search, Watson paste, drop-folder batch, cloud collection page or import replay whose end-of-import settle fails still reports the failure, but its rows are graded before the next demote (part of #2891)
- **No previous-case content after a case switch** — a heavy panel visible when you open another case shows "Loading this case's data…" until the new case's data arrives, and Attack Phases no longer redraws the previous case's phases (closes #2894)
- **Stronger Telegram button tokens** — Apply / Reject buttons carry 128-bit tokens checked in constant time; buttons sent before the upgrade answer "expired", decide those in the dashboard (closes #2897)
- **Velociraptor row host names stay whole** — long Velociraptor rows (YARA, Sigma, detections, USN, MFT, processes, network connections, downloads, generic) keep the whole "@ HOST", not a cut-off fragment (closes #2885)
- **Failed hunt settle re-graded** — rows from a hunt collect whose end-of-import settle fails, and rows from uploaded reports such as THOR, are graded before the next demote (closes #2852)
- **Hunt settle failures after stamping** — a settle that fails mid-stamp, or a failed pre-import read, no longer leaves hunt rows ungraded; recovery also survives a restart (closes #2888)
- **Import settle failures recovered** — streamed, drop-folder, Import-button and Velociraptor external imports log a failed settle and grade their own rows instead of dropping them silently (closes #2890)
- **Hunt card settle warning** — an imported hunt whose grading, import record or Undo step failed now says so on the card (closes #2889)
- **Hunt link stays in its case** — a pending "test via hunt" link never attaches a hunt to another case's hypothesis (closes #2847)
- **Hypotheses panel on cancel** — a cancelled case load empties the panel; old-case messages no longer appear after a switch (closes #2848)
- **AI Agent launch stops its hunt** — a launch with no usable endpoint really stops the paused hunt and says whether the stop worked (closes #2861)
- **Toolbar labels** — the toolbar shows full labels again when they fit; it no longer collapses to icons at every width (closes #2883)
- **Host suffix kept whole** — a long Velociraptor row description keeps "@ HOST" whole instead of cutting it to a fragment (closes #2881)
- **Cancel a hunt on a closed case** — a closed or archived case can stop tracking or stop a running hunt, but not delete its results (closes #2867)
- **AI Agent Run past 100,000 clients** — a picked endpoint missing from a cut client list is looked up by id, and the refusal says the list was cut (closes #2880)
- **Cut client list notice** — the Velociraptor triage panel and AI Agent picker say when the server cut the client list; the picker filters the whole fleet, not the first 2,000 (closes #2887)
- **Upstream rule check** — the weekly check watches only AICodingAgents.tkape, so unrelated KapeFiles target edits no longer open an issue (closes #2866)
- **Dev heap sized from the machine** — `npm run dev` sets the heap to half the machine's (or container's) memory, 2–8 GB, instead of a fixed 8 GB (closes #2855)
- **esc() drift guard** — a test now keeps all eight dashboard escape copies identical, and two copies print empty text for null like the rest (closes #2882)
- **Host suffix in four more importers** — binary-rename, PersistenceSniper, SAM account and AI Agent rows keep "@ HOST" whole (part of #2885)
- **Case ids are never reused** — every case id is recorded when the case is created, so a number stays used even after its folder is removed by hand; New Case refuses a used id and names the next free one (closes #2858)
- **Held Second look reports promoted rows** — a run held for a duplicate-host or Presidio decision says how many raw events it already promoted and refreshes (closes #2833)
- **Held Second look job entry** — the Jobs panel entry for that held run also states the rows it already promoted (closes #2839)
- **Hypothesis promote and add show the refusal** — the server's own sentence replaces "HTTP 423 — restart the companion server" (closes #2832)
- **Hypothesis edit, delete, exclude and restore say why** — a refused change shows the server's sentence inside the card instead of snapping back silently (closes #2837)
- **Hypotheses list load failure** — a list that cannot be loaded says so instead of reading as "No hypotheses yet" (closes #2840)
- **Hypotheses on a case switch** — the previous case's cards and review box are cleared at once, so a click can no longer change a hypothesis in another case (closes #2843)
- **File that grows during the read** — the drop folder, the macOS login item import and external-tool uploads say the file changed, not "too large" (closes #2834)
- **Hunt card: read, not imported** — held, skipped and stopped-collect artifacts are listed under READ, NOT IMPORTED instead of "failed to collect" (closes #2835)
- **Hunt card lists a not-imported artifact once** — no longer also under INCOMPLETE with "kept N rows" (closes #2841)
- **Hunt card after a later early failure** — an earlier collect's lists are labelled FROM AN EARLIER COLLECT (closes #2842)
- **Collection inventory for held and part-collected hunts** — a held artifact is "read but NOT imported", not "fetch failed", and a part-collected hunt is listed (closes #2838)
- **Hunt partial-collection count** — an artifact in two of a hunt's lists counts as one partial collection (closes #2844)
- **Raw rows pushed out by drop, push, MCP and hunt imports** — the import card shows them, and a multi-artifact hunt collect counts them once (closes #2831)
- **Hunt collect interrupted while importing** — the card says some rows may already be in the case, with no import record and no Undo entry (closes #2849)
- **Hunt collect keeps its result after a late failure** — a failure after the collect recorded its result no longer turns an imported hunt into an error (closes #2850)
- **Hunt import cut off by a restart is graded** — at start-up the companion stamps, tags and copies to the super-timeline the rows it left behind, so they are no longer demoted ungraded (closes #2851)
- **Rolled-back bulk import keeps older raw rows** — a failed or refused batched Velociraptor import no longer evicts super-timeline rows the case already had (closes #2816)
- **Rolled-back bulk import on a case with no saved state** — the same protection, and the rollback of the run's own rows, now work on a case fed only by super-only imports (closes #2829)
- **Hunt collect that fails partway** — the artifacts that imported are settled, recorded and undoable, and the hunt card names what was and was not imported (closes #2817)
- **Import-from-path size refusal** — with a raised `DFIR_MAX_IMPORT_FILE_MB`, a file over the safe whole-read limit is refused before it is read (closes #2815)
- **Import-from-path growing file** — a file that grows during the read gets the "file changed while it was being imported" refusal, not an empty one (closes #2830)
- **Large sign-in and logon imports** — an import with more than about 125,000 sign-ins or logons no longer fails with "Maximum call stack size exceeded" (closes #2827)
- **Bundle hunt size check on very large fleets** — a collect across more than about 125,000 PCs no longer overflows the call stack (closes #2822)
- **AI-off message on Re-synthesize and Second opinion** — the buttons show "AI is off for this case", not "body stream already read" (closes #2826)
- **Duplicate-host hold on the AI buttons** — Re-synthesize, Second opinion, Deep pass, Second look and hypothesis generation say the hold and point to the Duplicate Hosts panel, not a raw code (closes #2828)
- **Hunt inventory merge hardening** — an inventory item missing its last-seen date or overflow count no longer loses the date or yields NaN (closes #2820)
- **Hunt export plan hardening** — a resumed per-client CSV import also skips the hunt-wide JSON copy (closes #2821)
- **Nightly browser tests** — the six tests that call an AI route turn AI on for their case first (closes #2807)
- **`bench:velo-bulk`** — the benchmark imports files over 50 MB again and stops at once with the reason when a file is not imported (closes #2824)
- **Import memory guard re-measured** — the heap estimate drops from 48 to 36 KB per event, so a 4 GB heap holds about 115,000 events; RAM stays at 128 KB per event; the manual gives sizing guidance (closes #2814)
- **Big Velociraptor imports no longer crash the server** — the import memory guard re-checks a batched Velociraptor import against the rows it really keeps, and refuses it with the standard message and the case unchanged before the case outgrows the server's memory (closes #2812)
- **Drop files over 512 MB under a raised cap** — a text file is never read whole past ~448 MB, so a Velociraptor JSON Lines result, cloud export or Plaso file that size streams; other kinds get a clear refusal instead of a string-length error (closes #2813)
- **Faster hunt export imports** — a dropped Velociraptor hunt imports one hunt-wide `All <Artifact>` copy per artifact instead of one file per client, so a large hunt takes a few dozen case merges instead of hundreds (closes #2810)
- **Hunt size limits per file** — a result file is held over 50 MB (one PC) or 200 MB (several PCs in one file), never by summing an artifact across PCs; files held by the old sum are released, and the banner shows both limits with Import all / Skip all at the top (closes #2805)
- **UserAssist folder IDs in threat hunts** — UserAssist paths that start with a Windows known-folder ID group with the matching Prefetch/Amcache entries as one hunt item (closes #2750)
- **Partial artifacts and hunt rarity** — a partial artifact now blocks rarity grading only for the kinds of item it can report; other kinds keep their grading, and the coverage line names the partial ones (closes #2732)
- **AI Agent Forensics on a locked case** — launch and add-to-case answer the standard "locked" response and the panel says to unlock the case (closes #2798)
- **AI Agent Forensics Sigma section** — a run with no endpoint results says there is no Sigma coverage instead of printing a broken table (closes #2799)
- **Flaky Watson mirror test** — the test waits for the mirrored answer before replying (closes #2797)
- **Archive copy is on disk before a delete** — the saved archive and its folder entry are flushed to disk before the case is removed (closes #2800)
- **Every archive attempt is verified** — if the case folder still changed on the last attempt, archive answers a retryable error and nothing is deleted (closes #2801)
- **GET requests with a body** — a case read that carries a request body is answered instead of hanging (closes #2792)
- **Plain ZIP of a reopened case** — a case reopened while its ZIP is built is refused like the archive-and-remove variant (closes #2793)
- **Damaged case database on archive/report** — archive and report answer a named error instead of a raw 500 (closes #2794)
- **Case folder still changing** — archive answers a retryable 503 with a clear message (closes #2795)
- **Archive no longer fails on a background write** — archive, ZIP and encrypted delete re-pack when a background record changes the case folder instead of answering a raw error (closes #2784)
- **Large drop-folder file cannot crash-loop the server** — a large file's start is counted before it is read, so a file that crashes the server twice moves to `_failed` (closes #2785)
- **Reopen during archive** — a case reopened while its archive is built stays open (closes #2786)
- **Saved archive copies are never overwritten** — a later delete or archive of a case with the same id and name takes a numbered file name (closes #2787)
- **Linked files in the drop folder** — symlinks and hardlinks are still never imported and are now reported once in the log and drop log (closes #2788)
- **Large Hayabusa import keeps the server responsive** — parsing yields so health checks and other requests are answered during the import (closes #2789)
- **Import velocity counts** — Import, Import-from-path and drop-folder imports record their real row count in Case Statistics (closes #2790)
- **Damaged case state files** — a corrupt investigation.json or case database names the case and file instead of a raw error (closes #2783)
- **Flaky Windows tests** — two timing races in the Jev and Microsoft collection tests are now deterministic (closes #2782)
- **Security hardening** — more small fixes from the 2026-11-21 QA round
- **AI off blocks every AI button** — with a case's AI switched off, Synthesize, Explain, Deep pass, Second opinion and every other model-calling action refuse with "AI is off" instead of calling the model (closes #2757)
- **Open cases cannot be archived** — archiving asks the analyst to close the case first (closes #2758)
- **Delete with encrypted archive keeps a server copy** — the `.dfircase` file is saved in the cases folder before the case is removed, so a dropped download cannot lose it (closes #2759)
- **Damaged AI switch file** — a corrupt per-case AI setting holds AI off and names the case and file; a damaged import record no longer takes down the cockpit (closes #2760)
- **Hunt stats** — sum and average count only numbers; a text field shows no sum instead of 0 (closes #2761)
- **Localized Velociraptor detections stay separate** — non-Latin messages no longer merge into one event (closes #2762)
- **Remediation report code spans** — a backtick in an artifact value no longer breaks the Markdown (closes #2763)
- **Held-file save after a crash** — a leftover temp file no longer blocks saving a held hunt result (closes #2764)
- **Bad request bodies** — a non-JSON body on compliance and confidence controls answers 400, not 500 (closes #2765)
- **Deep pass errors** — a provider error is no longer mistaken for the batch-budget refusal (closes #2766)
- **Double Import anyway / Skip** — two clicks on one held file leave no empty placeholder file (closes #2767)
- **Damaged case file** — a corrupt case.json is named in the log and the error, not shown as a locked case (closes #2768)
- **Long case names** — archive and export file names are shortened so a long name no longer fails (closes #2769)
- **Archive temp leftovers** — stale archive temp files in the cases folder are removed at startup (closes #2770)
- **Two restores at once** — the second restore of one case answers "not archived" instead of a raw error (closes #2771)
- **New case with a failed setup step** — the case is created and the dialog names the template, incident type, server set or drop folder that was not applied (closes #2772)
- **Folder picker** — an invalid folder path answers 400, not 500 (closes #2773)
- **Watson reactions survive a restart** — a reaction pending at shutdown runs after a fresh quiet time (closes #2774)
- **One push at a time** — a second push of the same case to MISP, IRIS, Jira, ServiceNow, Notion, ClickUp or Timesketch while one runs is refused instead of duplicating (closes #2775)
- **MISP push stops on a failed lookup** — a failed event search or attribute listing no longer creates duplicates (closes #2776)
- **`.env.example` duplicates** — each setting appears once (closes #2777)
- **Changelog wording** — Watson's super-timeline search limit is 2 per question (closes #2778)
- **Stopped AI calls** — stopping Watson logs a cancellation, not a timeout (closes #2779)
- **Undo then re-import** — super-timeline rows that return to the forensic timeline show Promoted again (closes #2619)
- **Security hardening** — several small fixes from the 2026-11-20 QA run
- **Hunt zip progress in Jobs** — a dropped hunt zip counts its result files (done of total), names the one importing and shows an ETA, instead of "1 file" at 0/1 (closes #2742)
- **AI Agent Forensics endpoint picker** — case writers see their case's endpoints; runs with no case open are admin-only (closes #2725)
- **AI Agent Forensics evidence detail** — file hash and preserved-copy hash per matched file (shows whether the file changed before preservation), per-rule Sigma coverage per endpoint, activity-log entries (closes #2722)
- **AI-agent YARA compile check** — CI compiles the vendored AI-agent YARA rules on every PR (closes #2720)
- **KapeFiles app targets watched** — the weekly upstream check now watches the nine AI coding agent KapeFiles targets (closes #2723)
- **Telegram mirror masking tokens** — tokens the mirror creates are saved to the case's masking map, so a value gets the same token everywhere (closes #2708)
- **Replies to 'Mirroring started'** — a group reply to that message now asks Watson (closes #2709)
- **Telegram mirror outage gap** — a chat is told once when older turns could not be mirrored (closes #2710)
- **Drop log and status per file** — each dropped file's log line and status entry are written as it finishes, so a stop mid-sweep loses nothing (closes #2715)
- **Dashboard stays responsive during a large import** — the full-state merge, its index pass and the import auto-tagger now work in slices that yield to the event loop (closes #2716)
- **Large Velociraptor imports no longer exhaust memory in the settle step** — rows are settled in pages, and a drop file that crashed the server twice moves to `_failed/` (closes #2713)
- **Client Baseline panel layout** — standard buttons and inputs, a clear Download policy block with category tick boxes (closes #2736)
- **AI Agent Forensics clients sharing a host name** — Add to case keys timeline events by Velociraptor client id, so two machines with one host name no longer merge into one event (closes #2734)
- **Host label across Add-to-case batches** — the client id is added to a shared host name even when the two clients land in different batches (closes #2745)
- **Filed AI Agent Forensics runs survive sweep retention** — Add to case keeps a report-safe copy of the run in the case, so the case report still lists it after the sweep is deleted (closes #2740)
- **Re-read updates the filed copy** — refreshing a filed sweep updates its copy in each case it was filed into (closes #2744)
- **Bulk import no longer slows down batch after batch** — per-batch cost depends on the batch size, not on rows already stored, and the mapping step yields to the event loop (closes #2727)
- **Client approvals by Amcache hash and verified signer** — approvals match the Amcache SHA1 for files of 30 MiB or less and verified Autoruns signers; Autoruns rows keep their entry, path, signer and hashes, and only unsigned enabled entries grade Low (closes #2731)
- **Installed programs say why they cannot be approved** — items with no file path show the reason, and approvals with no path are refused in the panel, the API and CSV import (closes #2747)
- **Prefetch and Amcache paths give one hunt item** — device and volume path prefixes are ignored when hunt items are keyed and matched (closes #2749)
- **Startup items and scheduled tasks in threat hunts** — startup items form hunt items, and tasks are counted by the program they run (the script or DLL for built-in tools); task items show as "new" once after upgrading (closes #2748)
- **Threat-hunt architecture notes and eval case** — ARCHITECTURE.md describes hunt grading at the seam, Re-grade with current baseline and the approved-by-client block; the eval corpus has a hunt-mode case (closes #2733)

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

[Unreleased]: https://github.com/hasamba/DFIR-Companion/compare/v0.47.0...HEAD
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
