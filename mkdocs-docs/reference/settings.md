# Settings Reference

Open Settings with the **⚙ Settings** button in the toolbar.

---

## Essential vs All

Settings opens on **Essential**, which shows only the controls a feature is dead without — the AI
models, enrichment and exposure API keys, and integration URLs and credentials — across six tabs.
**All** shows everything: 16 tabs and every tuning knob. The choice is remembered per browser.

The rule, for anyone adding a field:

> A control is **Essential** if the feature behind it does nothing until you type something in.
> Anything with a working default lives under **All**.

So credentials and endpoint URLs are Essential; timeouts, retry counts, throttle delays, output
caps, CA-bundle paths (`_CA`) and prompt-file overrides are not. Tabs that manage content rather
than configuration — IOC Whitelist, NSRL, Importers, KEV, Report Templates, Dashboard Views — sit
under All too: they are empty and working out of the box.

**Skip TLS verify** (`DFIR_<NAME>_INSECURE`) is the one deliberate exception, on every integration
that has it — MISP, YETI, OpenCTI, DFIR-IRIS, Timesketch, Notion, ClickUp and the notification
webhooks — together with the global **Allow insecure TLS to external hosts**
(`DFIR_TLS_ALLOW_INSECURE_EXTERNAL`) a non-loopback host additionally needs. A self-hosted instance
behind a self-signed certificate is dead without one of them, and the error it fails with names no
setting at all, so burying the flag under All left the connect flow failing with no visible knob to
reach for. Prefer a `_CA` bundle where you have one: it keeps verification on.

A **Skip TLS verify** switch shows **true** for every value the server reads as on — `1`, `true`,
`yes` or `on`, in any case — and **false** for any other value. So a hand-written
`DFIR_MISP_INSECURE=1` shows as true, not as the default. Saving without a change leaves the line
in `.env` exactly as it was.

### Clearing a setting

Emptying a text field and saving **removes** that setting from `.env`, so its default applies again.
It is never saved as an empty value. Secrets (API keys, tokens, passwords, the cloud proxy URL) load
blank and show *(already set)*, so emptying them changes nothing: press **Clear** beside a set secret
to remove it on save (press it again, or type a new value, to cancel). On/off settings are
drop-downs with a blank *default* option; choosing it removes the setting. Read-only switches are
still shown as text, because the dashboard must not change them.

An empty setting left in `.env` by an older version or a hand edit (a bare `KEY=` line) is removed
the next time you save Settings, so its default applies again. Read-only settings are left as they are.

### File permissions

On Linux and macOS, `.env` holds your API keys, so the Companion keeps it readable by its owner only
(mode 0600). Every Settings save writes it that way, and each start tightens an older, looser file.
The notification channel and audit export configs (`notifications/config.json`,
`audit-export/config.json`) get the same treatment. If the Companion cannot change a file's mode (a
read-only mount, or a file owned by another user), it logs a warning and starts anyway.

Jira and ServiceNow have the same flag and stay out of Essential — their whole block is read-only in
the dashboard by design, a security boundary edited in `.env` and applied by a restart.

**Tools** is All-only in full. Every external binary it wires up (Hayabusa, the Velociraptor CLI,
Suricata, Snort, YARA) is blank-means-off, so nothing is broken by leaving them unconfigured —
setting one up is a deliberate trip to All rather than something a new install must face.

In the markup an Essential control carries a `data-essential` attribute, so a newly added field
stays out of Essential until someone opts it in.
`companion/tests/settings/settingsEssentialAll.test.ts` pins the full Essential set; adding to it
means editing that list.

Hiding a field never changes what is saved. Save posts only the keys whose values you actually
changed, so a field you cannot see cannot blank a `.env` key, and switching modes mid-edit keeps
whatever you have typed.

A value is saved exactly as you typed it, including `#`, quotes and leading or trailing spaces.
Save puts quotes around the value in `.env` only when the value needs them. **Test / reconnect**
then reads the value the same way the server reads it after a restart. Save refuses a value it
cannot store without changing it: a value that contains both a single quote and a double quote,
together with a `#`, a leading or trailing space, or a quote as its first character. The error names
the field; change the value and save again.
In versions before this fix, a value containing `#` was cut at the `#` after a restart. **Test**
still passed. Enter any such secret again and save it.

---

## Search

The box beside the Settings title filters every field as you type. Tokens are ANDed and matched as
substrings, against a field's label, its hint, and its env key: `max events`, `DFIR_MAX_EVENTS` and
`dfir-max-events` all find the same control, so a key copied out of `.env` or the docs works as-is.
Select options are searchable too — `ollama` finds the AI provider dropdown.

**Search always spans All, whichever mode you are in.** You search precisely because you cannot find
something, so a search confined to Essential would report "no results" for a field that exists. Tabs
Essential hides — Velociraptor, Tools, Dashboard Views and the rest — appear in the tab bar while a
search is active, each badged with the number of fields it will show. Typing a tab's own name (`kev`,
`whitelist`, `nsrl`) matches the tab and shows its pane unfiltered, which is how the tabs that manage
content rather than configuration stay reachable.

The Essential / All toggle steps aside while a search is active, because search has suspended the
Essential filter and the toggle would have no visible effect. Clear the box — empty it, use the ⨯, or
press Escape in it — and the toggle returns with your choice unchanged. Searching never rewrites the
remembered Essential/All preference, and closing Settings clears the box.

---

## General

- Case root location
- Server port
- Log level (debug / info / warn / error) — live toggle, no restart. `DFIR_LOG_LEVEL` (default `info`) sets the level at startup.
- **Open setup wizard** link
- Push ingest token management
- Update check (opt-in dashboard banner for new GitHub releases)
- Theme (dark / light)
- **Import severity** — manage or clear the remembered minimum-severity import floor (see [Importing Evidence](importing.md#optional-severity-floor))
- **Timeline row display** — choose which sub-elements show on each forensic-timeline row (see [Dashboard → Forensic Timeline](dashboard.md#forensic-timeline))
- **Screenshot OCR search** — enable/disable local Tesseract OCR indexing of captures
- **Evidence drop folder** — enable/disable the per-case auto-import watcher, poll interval, and per-file size cap (see [Importing Evidence](importing.md#evidence-drop-folder-auto-import-inbox))
- **Vim-style timeline navigation** — toggle `j`/`k`/`f`/`i`/`p`/`n`/`?` keyboard shortcuts on the Forensic Timeline, default on (see [Dashboard → Forensic Timeline](dashboard.md#vim-style-keyboard-navigation))
- **`DFIR_ATTACKER_RAISE_CONFIRM`** (Settings → *Ask before an attacker label changes*) — how many events an *attacker* label on an IP address may raise or return before the dashboard asks first, default 200; `0` = always ask. Restart the server after a change (see [Dashboard](dashboard.md))
- **`DFIR_IMPORT_BULK_MIN_MB`** / **`DFIR_IMPORT_BATCH_ROWS`** (env vars) — the batched Velociraptor import. An export at or above `DFIR_IMPORT_BULK_MIN_MB` MB (default 8; `0` = always) is imported one batch of `DFIR_IMPORT_BATCH_ROWS` rows (default 5000) at a time — tagged, gated and written per batch, with one log line per batch — instead of expanded whole in memory. Under the threshold the import runs as before. See [Importing → Large Velociraptor exports](importing.md#large-velociraptor-exports-are-imported-in-batches).
- **`DFIR_MAX_IMPORT_FILE_MB`** (env var) — the whole-file ceiling for Import-from-path, default 256. A non-Plaso file over it is refused with a 413 that names this knob, before the file is read; Plaso super-timelines stream and are exempt. Setting it above about 448 MB does not let a larger file be read whole — the server cannot hold one string that size — so a bigger file streams if its format can, and is refused otherwise, with a message that does not suggest this setting (#2815). The drop folder has its own cap, `DFIR_DROP_MAX_BYTES` (default 200 MB), and since #921 that cap also bounds the SO-CRATES upload, which buffers the whole file. Cloud audit exports and Plaso super-timelines over the drop cap stream from disk instead of being refused (#2336). Setting `DFIR_DROP_MAX_BYTES` above about 448 MB does not let a larger text file be read whole — the server cannot hold one string that size — so a bigger file streams if its format can, and is refused otherwise (#2813).
- **`DFIR_DROP_REVIEW_MB`** (Settings → drop folder) — when the files that wait in a case's drop folder are larger than this in total, the dashboard lists them by log type first and you choose what to import (default 2048; 0 = off). See [Review of a large drop](importing.md#review-of-a-large-drop).
- **`DFIR_HUNT_ARTIFACT_HOST_MAX_MB`** / **`DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB`** (Settings → drop folder) — size limits for Velociraptor results (dropped hunt zips and folders, single result files dropped by hand, collected bundle hunts and their uploaded report files, and hunts, flows and Uploaded Files links imported by id or link), default 50 MB for a result file with one PC's results and 200 MB for a file with several PCs' results in it, each file on its own and never summed across PCs (#2805). A result over a limit waits as a file in `drop/_held/` for **Import anyway** or **Skip** while the rest imports; 0 turns a limit off (#2746, #2753, #2755). See [Velociraptor hunt exports](importing.md#velociraptor-hunt-exports).
- **`DFIR_MAX_UPLOAD_MB`** (Settings → *Max dashboard upload (MB)*) — the largest file the Import button uploads, default 2048. A file over 200 MB, or any `.gz` file, is sent as it is and written to disk inside the case folder, then imported like Import-from-path. An upload over this cap is refused with a 413 that names the setting, and the partial file is removed. It limits disk use, not memory: a file that must be held whole still meets `DFIR_MAX_IMPORT_FILE_MB`. Restart the companion after changing it.
- **`DFIR_MAX_EVENTS`** (env var) — the per-import event ingestion cap, default 2000. Raise it for cases that need a full MFT/USN import; guarded against 0/negative/NaN silently reinstating the default.
- **`DFIR_SUPERTIMELINE_MAX`** (Settings → *Super-timeline event cap*) — how many rows a case's super-timeline keeps, default 100000. Past it the oldest-imported rows are removed; rows you starred or tagged stay. `0` = keep all rows. A large case then uses more disk space, and its searches and imports get slower. An empty field is the default. With `0`, the rows of a file above `DFIR_MAX_EVENTS` also go to the super-timeline; the AI does not read them. With any other value, for most files that are read whole, those rows are in neither timeline. A large cloud export still writes up to 50,000 Info rows. A large Velociraptor export is different: there `DFIR_MAX_EVENTS` limits only the forensic timeline. The AI second look still reads at most 100,000 rows and says so when there are more. A Hunt Workbench query can read every kept row, but it stops at its time limit (`DFIR_HUNT_QUERY_TIMEOUT_MS`); on a large case, raise that limit or narrow the query by time or host. Rows removed earlier do not come back; import the files again. Restart the companion after changing it.
- **`DFIR_IMPORT_MEMORY_GUARD`** — on by default. An import's memory grows with the size of the whole case, so on a very large case one import can exhaust the machine and the server is killed. The guard refuses such an import first, with a message naming the case size and the memory it needs. The file stays saved in the case and nothing is changed; free memory or give the server more, then import it again. A Velociraptor hunt collect and an external hunt or flow import are guarded the same way: the rows are saved as case evidence first, and a refused hunt shows the message on its card — press **Collect now** to retry; when the refusal comes after some of the hunt's artifacts were imported, those are kept, recorded as one import that **Undo** takes back, and the card names the artifacts that were and were not imported (#2817). Set it to `off` only when you know the machine has the memory.
- **Extra lab-setup folders (`DFIR_LAB_SETUP_PATHS`)** — comma-separated folder fragments, added to the built-in VMware (`\VMwareDnD\`) and VirtualBox (`\VirtualBox Dropped Files\`) drag-and-drop folders. The built-in folders match only in the shape the hypervisor writes (`\Temp\vmware-<user>\VMwareDnD\` and `\Temp\VirtualBox Dropped Files\`), so a bare folder of that name elsewhere is not capped. The match is case-insensitive and can be anywhere in a row's file path. A file copied into one of these folders is lab setup: the row is capped at Medium. Running the file is not capped. The change applies on the next import. Remove a folder and the next full re-scan gives its rows their grade back. See [Advanced → Finding Severity Caps](advanced.md#finding-severity-caps).
- **`DFIR_ALLOWED_ORIGINS`** (env var) — comma-separated CORS allowlist of extra trusted browser origins beyond loopback, the extension, and any origin the companion itself served; every other origin gets a `403`. Only needed when the dashboard is reached through a hostname (reverse proxy, hosted deployment) — localhost/LAN/Docker setups need no configuration.
- **`DFIR_ALLOWED_HOSTS`** / **`DFIR_ALLOWED_HOST_SUFFIXES`** (env vars) — comma-separated hostnames (or domain suffixes such as `.lab.example.com`) that this companion answers to. Loopback and bare IP addresses are always accepted, so localhost, Docker, and LAN access via `http://192.168.1.50:4773` need no configuration. An unrecognised **name** gets a `403` before any route runs: that is the DNS-rebinding defence, which stops a website you merely visit from pointing its own domain at your machine and reading your case data. Suffixes match on a label boundary, so `.acme.com` never matches `evilacme.com`.

---

## Authentication

Authentication settings are deployment security controls, so they are intentionally not editable
from the dashboard. Set them in `.env` or the deployment's secret store and restart.

- `DFIR_AUTH_MODE` — `single-user` (default) or `team`; stop the server, change this value, and
  restart to switch modes. Team identities and roles remain stored while single-user mode is active.
- `DFIR_AUTH_COOKIE_SECURE` — secure cookies; defaults on in team mode
- `DFIR_AUTH_SESSION_HOURS` — how long an idle browser session stays valid, default 12 hours; activity in the dashboard extends it
- `DFIR_AUTH_SESSION_MAX_HOURS` — hard limit since sign-in that activity can never extend past, default 168 hours (7 days), at most 720; never shorter than the idle lifetime. Lowering it does not shorten sessions already signed in, and a session signed in before an upgrade keeps its original cookie deadline until the next sign-in
- `DFIR_AUTH_BOOTSTRAP_TOKEN` — protects first-administrator setup; required in team mode while no identity exists, on any bind address. At least 32 characters, or the server refuses to start. Wrong guesses are rate-limited and audited.
- `DFIR_AUTH_DATA_DIR` — optional identity/session database location
- `DFIR_HTTPS` — built-in HTTPS: `auto` (default; on in team mode), `on` or `off`. See
  [Running over HTTPS](team-authentication.md#running-over-https). The **Built-in HTTPS** group
  shows the certificate fingerprints and expiry and links the local CA download.
- `DFIR_HTTPS_CERT` / `DFIR_HTTPS_KEY` — your own PEM certificate (chain allowed) and unencrypted
  key; unset uses the generated local CA
- `DFIR_HTTPS_HOSTNAMES` — extra names/IPs the generated certificate covers (comma-separated)
- `DFIR_HTTPS_PLAIN_HTTP` — optional second plain-HTTP port: `off` (default), `redirect` or `serve`;
  `DFIR_HTTPS_PLAIN_HTTP_PORT` (default 4774) and `DFIR_HTTPS_PLAIN_HTTP_HOST` (where `serve`
  binds; default 127.0.0.1)
- `DFIR_ALLOW_UNAUTHENTICATED_REMOTE` — lets single-user mode bind a non-loopback address;
  `container-loopback-proxy` (Docker port published to host loopback only) or `public-demo` (really
  exposed on purpose) only. See
  [Public Demo and Network Exposure](advanced.md#public-demo-and-network-exposure).
- `DFIR_AUTH_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URI`, `_SCOPES` — optional
  organization sign-in

See [Team Accounts and Case Roles](team-authentication.md) for setup, roles, service
identities, emergency access, and the one-writer deployment model.

---

## AI

- Provider, model, API key, base URL (extraction)
- **Text model — synthesis and imports** (optional separate model for synthesis, Deep Pass and CSV/log imports; blank uses the screenshot model) — also configurable directly in the first-run **setup wizard**'s AI step, not just here. The **Screenshot model (vision)** above it is used for screenshots only. The two are labelled so one is not read as the other.
- VQL-generation model (optional dedicated model — many general models struggle with VQL syntax)
- Light-task model (optional cheaper model for language hunts and query translation; blank uses the synthesis model)
- Second-opinion model (optional rival model for the **2nd opinion** button) and the **referee** that judges each A-vs-B disagreement (blank = model A)
- Timeout, max tokens, context window size
- Chain-of-Thought (synthesis thinking tokens)
- **Anonymisation** on/off and per-category toggles — IPs (internal *and* public), hostnames, usernames, domains, emails, paths, encoded commands, SIDs, credit cards, phone numbers, national ID numbers; see [AI Analysis → What the AI Sees](ai-analysis.md#what-the-ai-sees-anonymization) for exactly what each one catches, the redacted-export exception for public IPs, and known limitations (the narrow IPv4/IPv6 masking gaps, screenshot IP loss, national-ID false positives)
- **Presidio** (optional external PII detector) — analyzer URL, confidence floor, and a **Test connection** button; see [Presidio & PII Masking](presidio.md)
- Preflight diagnostics disable
- **Re-run the setup wizard**
- **Live AI test** — confirms the current key works right now

**Provider keys and base URLs** — `DFIR_AI_KEY_<PROVIDER>` and `DFIR_AI_BASE_URL_<PROVIDER>` (for `OPENAI`, `OPENROUTER`, `GEMINI`, `ANTHROPIC`, `OLLAMA`, `LITELLM`, `AZURE`) save one key and one base URL per provider. Every model uses the settings of the provider it is set to, so you can switch a model to another provider without typing them again. Order for each model: its own `_KEY` / `_BASE_URL` field, then the provider setting, then `DFIR_VISION_KEY` / `DFIR_VISION_BASE_URL`. Leave a model's own fields blank to use the provider settings. The per-model key and base-URL fields are optional overrides and show only in the full (All) view. When saved per-model values can move into the provider fields without changing what any model uses, Settings → AI shows a notice with a **Move them** button. Values that differ between models on the same provider stay as overrides. A base URL must start with `https://`, or with `http://` to this machine or a private-network host. A base URL that breaks this rule (for example one without `https://`) does not stop the server starting: the server starts, and each call to that provider fails at once with an error that names the problem. The call is not retried, because the error stays the same until you fix the base URL. Nothing is sent to that address. Diagnostics → AI test shows the same error. Correct the base URL in Settings → AI and restart. AI provider redirects are not followed: if a base URL answers with a redirect (HTTP 3xx), the call fails with an error that says so, and nothing goes to the redirect target. This keeps the key and the case evidence away from a host you did not configure. Set the base URL to the final address.

The model list beside each model field (and in the setup wizard's AI step) follows the same order, using what you have typed but not saved yet. A model on a different provider than the screenshot model never uses the screenshot model's key. It uses the screenshot model's base URL only when that address is on this machine or your own network (loopback or a private address), and never for `azure` or `bedrock`. When you clear a model's saved base URL, the list comes from the address that model will use after you save.

**LiteLLM models on this machine** — `DFIR_AI_LITELLM_LOCAL_MODELS` lists the LiteLLM model names that run on this machine (comma-separated, exact names as in the model fields, no wildcard). A LiteLLM proxy on a loopback address can still forward to a hosted model, so every LiteLLM model counts as external until it is listed: screenshots sent to it get OCR redaction (when anonymization is on), and Diagnostics names its role as one that can send case data off the machine. A listed model counts as on-box only when the proxy address is a loopback address and the model has no Ollama `cloud` tag. The same check applies to a role on another provider that sends to the LiteLLM proxy address. List a model only when every route the proxy can pick for it, fallbacks included, runs on this machine. The field is in **Settings → AI**, under the LiteLLM base URL.

**Azure OpenAI** — the `azure` provider talks to an Azure OpenAI or Azure AI Foundry resource with an API key (Microsoft Entra ID sign-in is not supported yet). Set `DFIR_AI_KEY_AZURE` to the resource key and `DFIR_AI_BASE_URL_AZURE` to the resource's v1 address, for example `https://<resource>.openai.azure.com/openai/v1`. If the key is blank, the run stops with a message that names `DFIR_AI_KEY_AZURE`, and nothing is sent to Azure. There is no default address, so both fields show in the Essential view. Each model field that uses `azure` holds the Azure **deployment name**, not the model name; the model picker cannot list deployments, so type it. Older Azure setups without the v1 endpoint: set `DFIR_AI_AZURE_API_VERSION` to a dated API version (for example `2024-10-21`) and use the resource address as the base URL; the provider then calls that deployment with that API version. You can also paste a deployment's full Target URI from the Azure portal as the base URL; its API version is used. A base URL that ends in `/openai/v1` always uses the v1 endpoint. When Azure's content filter blocks a prompt, the run treats it like any other safety stop, so a configured synthesis fallback model takes over. Azure always counts as external: screenshots get OCR redaction when the case's anonymization is on. Reasoning deployments (the o-series) work too: when a deployment refuses the usual output-token setting, the call is resent once with the one it accepts, and later calls use that one straight away.

**Claude in Microsoft Foundry** — needs no new setting. Choose the `anthropic` provider, set `DFIR_AI_BASE_URL_ANTHROPIC` to `https://<resource>.services.ai.azure.com/anthropic/v1` (the form ending in `/anthropic` also works) and put the Foundry key in `DFIR_AI_KEY_ANTHROPIC`. Type the deployment name in the model field; keep the default deployment name (the model ID), because the tool picks the thinking settings from that name.

These Azure and Foundry request shapes were built and tested against Microsoft's and Anthropic's published documentation with simulated responses, not against a live Azure resource.

**AWS Bedrock** — choose **aws bedrock** (`bedrock` in `.env`) as a model's provider to call Bedrock directly over the Bedrock Runtime Converse API, with no LiteLLM proxy. It works for every AI role: screenshots, synthesis, the fallback, Watson (with tool lookups), the second opinion, the referee, the light-task model and VQL hunts. The model field takes a Bedrock model ID, an inference-profile ID such as `us.anthropic.claude-sonnet-4-6`, or an ARN. Some models can only be called through an inference profile. The model list offers common IDs, but your account's model access and region decide what works, so you can type any ID. Four settings, all in **Settings → AI** under the provider keys:

- `DFIR_AI_BEDROCK_REGION` — the AWS region, for example `us-east-1`. Blank means the AWS SDK's own region: `AWS_REGION`, or the region in the AWS profile.
- `DFIR_AI_BEDROCK_PROFILE` — optional. A named profile from the AWS config files, SSO profiles included (run `aws sso login` first). Blank means the standard AWS credential chain: environment keys, `AWS_PROFILE`, an instance role or a task role.
- `DFIR_AI_KEY_BEDROCK` — optional. A Bedrock API key, for teams that use those instead of IAM. When it is set it is used instead of AWS credentials.
- `DFIR_AI_BASE_URL_BEDROCK` — optional endpoint override, for example a VPC interface endpoint. When it is blank, Bedrock uses the regional AWS endpoint. It never takes the base URL of another provider.

Bedrock always counts as external: screenshots get OCR redaction when the case's anonymization is on, and Diagnostics names the role. Deep reasoning works on Claude models (a thinking budget on Claude 3.7 and 4.0–4.5, adaptive thinking on 4.6 and later); on other models the toggle has no effect. Bedrock does not report a dollar cost, so a Watson cost limit does not count Bedrock calls. Use the Watson token limit instead. Throttling, missing model access, refused credentials and an unknown model ID are each reported with what to change. Restart after changing these settings.

**Google Vertex AI** — choose **google vertex ai** (`vertex` in `.env`) as a model's provider to call Gemini models on Vertex AI directly, with no LiteLLM proxy. It uses Vertex AI's OpenAI-compatible endpoint and works for every AI role: screenshots, synthesis, the fallback, Watson (with tool lookups), the second opinion, the referee, the light-task model and VQL hunts. The model field takes a Gemini model ID such as `gemini-3.5-flash` (or `google/gemini-3.5-flash`). The model list offers current Gemini models, and you can type any Gemini ID your region offers. It runs Gemini models only: for Claude on Vertex AI, use the Claude Code provider (see [Claude on Bedrock, Vertex AI or Foundry](#cloud-claude-code)). Two settings, both required, in **Settings → AI** under the provider keys:

- `DFIR_AI_VERTEX_PROJECT` — the Google Cloud project ID that runs the requests.
- `DFIR_AI_VERTEX_REGION` — the endpoint location: a region such as `europe-west4`, the `eu` or `us` multi-region, or `global`. Not every model is offered in every location; newer Gemini models are often offered only in `global`, `eu` and `us`. The location is where requests are sent, not a promise of where they are processed: Google's processing commitment depends on the model and the location (it can cover a wider area, and `global` has none). Check Google's Vertex AI data-residency page for your model before sending case data under a location restriction.

There is no key and no base URL. The server signs in with its Google Application Default Credentials, set up on the machine itself, not in Settings: `GOOGLE_APPLICATION_CREDENTIALS` in the server's environment pointing at a service-account key file, `gcloud auth application-default login`, or the service account attached to a GCP virtual machine. The account needs the Vertex AI User role (`roles/aiplatform.user`) and the project needs the Vertex AI API enabled. Access tokens are short-lived; the tool asks for a fresh one when it expires.

Vertex AI always counts as external: screenshots get OCR redaction when the case's anonymization is on, and Diagnostics names the role. Vertex AI does not report a dollar cost, so a Watson cost limit does not count Vertex calls. Use the Watson token limit instead. The deep-reasoning toggle has no effect on this provider. A quota or rate limit, a permission problem (API not enabled, missing role), a model the region does not offer and refused credentials are each reported with what to change. Restart after changing these settings.

**Screenshot/vision provider** — `DFIR_VISION_PROVIDER`/`_MODEL`/`_KEY`/`_BASE_URL`/`_IMAGE_DETAIL` configure the screenshot-OCR-only model, renamed from `DFIR_AI_*` (legacy names still work as a fallback). Text-only AI features run off the synthesis provider and never need a vision provider configured.

**Light-task model** — `DFIR_AI_LIGHT_MODEL`/`_PROVIDER`/`_KEY`/`_BASE_URL` choose a cheaper model for small, well-scoped calls: hunts in CrowdStrike CQL, KQL, ES|QL, SPL and the other copy-ready languages, and **query translation**. VQL hunts use the Velociraptor hunt model first, then the light-task model, then the synthesis model. Synthesis, deep passes, reports and imports always use the synthesis model. Leave `_MODEL` blank and these calls use the synthesis model, as before. The other three fall back to the vision provider settings when blank. A small model can write weaker queries in some languages, so review each query before you run it. The **Diagnostics** view names the model each of these tasks uses. Restart after you change these values.

**Second opinion** — `DFIR_AI_SECOND_OPINION_MODEL`/`_PROVIDER`/`_KEY`/`_BASE_URL` configure model B, the rival model behind the **2nd opinion** button. Setting `_MODEL` turns the feature on; the other three fall back to the vision provider settings when blank.

**Referee for 2nd-opinion verdicts** — `DFIR_AI_RECONCILE_MODEL`/`_PROVIDER`/`_KEY`/`_BASE_URL` choose the model that writes the *referee suggests* line on each disagreement. Leave `_MODEL` blank and model A (the synthesis model) referees. Set it to `same-as-b` and model B referees its own findings. Set it to any other model ID for a neutral third referee. The other three fall back to the vision provider settings when blank. See [AI Analysis → Second opinion](ai-analysis.md#6-second-opinion-a-rival-model).

**Watson** — `DFIR_AI_WATSON_MODEL` sets the model for Watson, the per-case investigation chat. Blank means the synthesis model, when Watson uses the synthesis provider (see below): Watson then uses the synthesis provider, key and base URL. A set value keeps those and changes only the model. Watson can also use a different provider from synthesis. `DFIR_AI_WATSON_PROVIDER`, `DFIR_AI_WATSON_KEY` and `DFIR_AI_WATSON_BASE_URL` set its own provider, key and base URL. Blank provider means the synthesis provider, key and base URL, as before. A blank key or base URL means the value saved for that provider. When you choose a provider that is different from the synthesis provider, also set `DFIR_AI_WATSON_MODEL`. Watson does not guess a model: with no model, it shows that no model is configured. Example: synthesis runs on Claude Code, and Watson runs on the Anthropic API. Set the Watson provider to `anthropic`, the Watson model to an Anthropic model id, and the Anthropic key. Only an API provider gives Watson more than one lookup for each question. `DFIR_AI_WATSON_MAX_TOOL_CALLS` sets the most lookups Watson makes before it answers one question (default 4, highest 10, 0 = one lookup). Claude Code, Codex and LiteLLM always make one lookup. Watson's own reactions also make one lookup only. Settings shows a warning when lookups are on and no Watson cost or token limit is set. It shows another warning when the Watson provider has no model or key. The provider, key and base URL fields are in **Settings → AI**, next to the Watson model. Watson reads these settings on each message, so a saved change applies to the next message without a restart. `DFIR_AI_WATSON_COST_LIMIT_USD` and `DFIR_AI_WATSON_TOKEN_LIMIT` cap what Watson may spend on one case. The cost limit is in US dollars. The token limit counts input and output tokens. Blank, zero or a negative number means no limit. When a case reaches a limit, Watson refuses new messages on that case until you raise the limit. The cost limit works only with providers that report a dollar cost (OpenRouter, Codex and Claude Code). The token limit works with every provider. Both limits are read on each message, so a change applies at once. `DFIR_AI_WATSON_GRAPH_MAX_EDGES` caps how many causal edges of the evidence-chain graph Watson reads (default 120, highest severity first). The old name `DFIR_ASK_GRAPH_MAX_EDGES`, from the retired Ask the LLM panel, is deprecated; it is still read when the new one is blank. Watson always follows the case's AI switch: with AI off, it does not answer. `DFIR_AI_WATSON_REACT_DELAY_SEC` sets how many seconds of quiet Watson waits before it reacts once to new imports, notebook edits and stars on a case where it was already used (default 60). A notebook edit wakes Watson only when the case lets the AI read the notebook; otherwise Watson only hears about it in its next round. Each reaction is a full Watson round with the case context, so it costs like a message and counts toward the Watson cost and token limits. Set 0 to turn the automatic reactions off. A reaction to an import proposes no findings, next steps or report text, and a reaction never starts a synthesis.

**Fallback synthesis model** — `DFIR_AI_SYNTH_FALLBACK_PROVIDER`/`_MODEL`/`_KEY`/`_BASE_URL` choose a second synthesis model. It is used only when the synthesis model's safety filter stops an answer partway, in synthesis, in a deep-pass batch, in the default second-opinion referee, in **Explain event**, or in a view summary (**View summary**, the starred-events report and the session summary). When the fallback writes the referee's verdicts, the second opinion names the fallback as the referee. A referee you pick with `DFIR_AI_RECONCILE_MODEL` never falls back. Imports and saved case reports never use the fallback. Setting `_MODEL` turns it on; blank means no fallback. A blank provider uses the synthesis provider, and a blank key or base URL uses that provider's settings. Pick a model from a different vendor, so the same filter does not stop it too. `DFIR_AI_SYNTH_SAFETY_RETRIES` (0–3, default 1) sets how many times the stopped model is asked again before the fallback runs; `0` switches to the fallback at once. The provider and model pickers sit in **Settings → AI** beside the synthesis model and show in Essential mode. Restart after you change these values. See [AI Analysis → Synthesis](ai-analysis.md#3-synthesis-the-normal-run).

The safety retries and the fallback run for the Claude Code provider, the direct Anthropic API (a refusal), OpenAI-compatible providers (a content filter or a refusal), Gemini (a safety block) and Codex (a refusal, or a prompt OpenAI rejects under its usage policy).

**Save safety-stopped prompts** — `DFIR_AI_CAPTURE_SAFETY_STOPS` (off by default). When it is on and a model's safety filter stops an answer, the exact prompt that model was sent is saved as a JSON file in the case folder, under `state/safety-stops/`. The file also names the AI step, the provider, the model and the time, so the prompt can be replayed later to find what tripped the filter. Screenshots are not copied; the file lists only how many were sent. The file holds case evidence. When anonymisation is on for the case, it holds the masked text the model saw. Nothing is written while the setting is off. The setting sits in **Settings → AI** below the safety-stop retries. Restart after you change it.

**Missed evidence review** — `DFIR_JEV_ENABLED`/`_PROVIDER`/`_MODEL`/`_KEY`/`_MAX_ROWS`/`_BATCH_SIZE`/`_TIMEOUT_MS`/`_GRADING` configure the fast decision model that re-grades Info rows. On the OpenRouter provider the Model field is a dropdown of OpenRouter's decision models with their prices, plus *Enter model ID manually…* and a Refresh button. The review is off until `DFIR_JEV_ENABLED` is set. See [Advanced → Missed Evidence Review](advanced.md#missed-evidence-review).

**Deep pass** — `DFIR_DEEP_PASS_MAX_BATCHES` (default 30) caps how many batches a [deep pass](dashboard.md#deep-pass) run may take, refusing oversized runs up front; `DFIR_AI_OBSERVE_PROMPT_FILE` is an ejectable override of its batch-observation prompt.

### Cloud AI platforms

Use this section when your organization has approved one cloud AI platform — Azure OpenAI or Microsoft Foundry, AWS Bedrock, or Google Vertex AI — and you need to know which route works, how to set it up and what does not work. The settings for each built-in provider are described above in this AI section; this section tells you which one to pick.

**Every route here counts as external.** Case data leaves the machine. When the case's anonymization is on, the text is masked and screenshots get OCR redaction first, and **Diagnostics** names each role as one that can send case data off the machine. See [AI Analysis → What the AI Sees](ai-analysis.md#what-the-ai-sees-anonymization).

**Test status.** The project has not tested any of these routes against a live cloud account. The built-in providers were built from the vendors' published documentation and are covered by the project's tests with simulated responses. The routes through Claude Code and LiteLLM depend on those tools, not on this project, and the project has not tested them either. Before you rely on a route, run one synthetic case through the role you set up and check Diagnostics for where that role sends data. **Live AI test** checks only the screenshot (vision) model, with a short text prompt, so it does not prove that another role works.

| Platform | Route | Watson lookups per question (see note) | Status |
|---|---|---|---|
| Azure OpenAI | Built-in `azure` provider | Several | Built from vendor documentation, not tested against a live account |
| Claude in Microsoft Foundry | `anthropic` provider with the Foundry address | Several | Built from vendor documentation, not tested against a live account |
| AWS Bedrock | Built-in `bedrock` provider (**aws bedrock** in the dropdown) | Several | Built from vendor documentation, not tested against a live account |
| Google Vertex AI (Gemini models) | Built-in `vertex` provider (**google vertex ai** in the dropdown) | Several | Built from vendor documentation, not tested against a live account |
| AWS Bedrock, Google Vertex AI | LiteLLM proxy | One | Not tested by the project |
| Google Gemini (Gemini API, not Vertex) | `gemini` provider with a Gemini API key | Several | An existing provider; it calls the Gemini API, not Vertex AI |
| Claude on Bedrock, Vertex or Foundry | `claude-code` provider with Claude Code's platform switch | One | Not tested by the project |

"Several" means up to the Watson lookup limit (`DFIR_AI_WATSON_MAX_TOOL_CALLS`), and only on a model that accepts tool calls; on a model that does not, Watson makes one lookup. The screenshot role needs a model that accepts images.

#### Azure OpenAI and Microsoft Foundry {#cloud-azure}

**What works today.** The built-in `azure` provider, for every AI role, with a resource API key. Set it up as described in **Azure OpenAI** above: the resource key, the resource's v1 address as the base URL, and the **deployment name** (not the model name) in each model field. Older resources without the v1 endpoint work with a dated API version or a pasted Target URI. For Claude models deployed in Foundry, use the `anthropic` provider with the Foundry address, as described in **Claude in Microsoft Foundry** above.

**Alternative.** The plain `openai` provider pointed at the resource's v1 address also sends requests in the right shape. Use the `azure` provider instead: it sends the key the way Microsoft documents for key sign-in, and whether the v1 endpoint accepts the `openai` provider's form of the key is not confirmed on a live resource.

**What does not work.**

- Microsoft Entra ID sign-in. Only API keys work.
- Listing deployments in the model picker. Type the deployment name.
- Two details are not confirmed on a live resource: that the v1 endpoint accepts the plain `openai` provider's key, and that Foundry accepts the API version header the `anthropic` provider sends.

#### AWS Bedrock {#cloud-bedrock}

**What works today.** The built-in Bedrock provider — `bedrock` in `.env`, **aws bedrock** in the Settings dropdown — for every AI role, over the Bedrock Converse API, on models that Converse supports. Set it up as described in **AWS Bedrock** above: a region, then either the standard AWS credential chain (environment keys, an instance or task role), a named AWS profile (SSO profiles too, after `aws sso login`), or a Bedrock API key. The model field takes a Bedrock model ID, an inference-profile ID or an ARN. A LiteLLM proxy in front of Bedrock also works, if your organization already runs one; Watson then makes one lookup per question.

**What does not work.**

- A dollar cost. Bedrock does not report one, so a Watson cost limit does not count Bedrock calls. Set the Watson token limit instead.
- Prompt-cache points and streamed answers. The tool marks no part of the prompt for caching and waits for each whole answer. Some models may still cache on their own; check Bedrock's prompt-caching page for your model and its billing.
- Very large thinking budgets. Deep reasoning on Claude models above about 21,000 output tokens is not verified.

#### Google Vertex AI {#cloud-vertex}

Google now also calls Vertex AI "Google Cloud's Agent Platform".

**What works today.** The built-in Vertex AI provider — `vertex` in `.env`, **google vertex ai** in the Settings dropdown — for every AI role, with Gemini models. Set it up as described in **Google Vertex AI** above: the project, the region, and Google Application Default Credentials on the server (a service-account key file through `GOOGLE_APPLICATION_CREDENTIALS`, a gcloud login, or the GCP metadata server). Other routes:

- **LiteLLM proxy.** Run a LiteLLM proxy whose model entries point at Vertex AI and choose the `litellm` provider with the proxy's model names. Watson makes one lookup per question. Not tested by the project.
- **A Gemini API key with the `gemini` provider.** This calls the Gemini API, a separate Google service from Vertex AI, with different terms for how your data is handled. Use it only if your organization approved the Gemini API itself, not only Vertex AI.
- **Claude models on Vertex AI through Claude Code.** See the next section. Not tested by the project.

**What does not work.**

- Claude and other partner models in the `vertex` provider. It runs Gemini models only; use Claude Code for Claude.
- Vertex AI express-mode API keys and a custom endpoint (Private Service Connect). Only Application Default Credentials and the regional Google endpoint work.
- A dollar cost. Vertex AI does not report one; set the Watson token limit instead.
- Images, tool calls and JSON answers on the OpenAI-compatible endpoint follow Google's documentation and are covered by tests with simulated responses; they are not confirmed on a live project.

#### Claude on Bedrock, Vertex AI or Foundry through Claude Code {#cloud-claude-code}

The `claude-code` provider runs the Claude Code program on this machine. Claude Code gets the server's whole environment, unchanged, so Claude Code's own platform switches apply to it. Set the variables in the environment the server starts in, or as extra lines in the server's settings file: the path the server prints as `[DFIR] env file` when it starts (`companion/.env` in a source checkout; Docker and the Windows installer use another path, and `DFIR_ENV_FILE` can choose one). Saving Settings keeps lines it does not know. Restart the server after you change them. If the variable does not reach Claude Code, Claude Code uses its ordinary Claude sign-in instead of your cloud platform.

| Platform | Variables (names from Claude Code's own documentation) |
|---|---|
| AWS Bedrock | `CLAUDE_CODE_USE_BEDROCK=1`; `AWS_REGION` if your AWS profile sets no region; credentials from the standard AWS chain, `AWS_PROFILE`, or a Bedrock API key in `AWS_BEARER_TOKEN_BEDROCK` |
| Google Vertex AI | `CLAUDE_CODE_USE_VERTEX=1`, `CLOUD_ML_REGION` (for example `global`), `ANTHROPIC_VERTEX_PROJECT_ID`; Google credentials from `gcloud auth application-default login` or `GOOGLE_APPLICATION_CREDENTIALS` |
| Microsoft Foundry | `CLAUDE_CODE_USE_FOUNDRY=1`, `ANTHROPIC_FOUNDRY_RESOURCE` (the resource name alone) or `ANTHROPIC_FOUNDRY_BASE_URL`; `ANTHROPIC_FOUNDRY_API_KEY`, or Microsoft Entra ID through `az login` |

In each model field, type a model ID or deployment name that your account can use — for example a Bedrock inference-profile ID — or keep an alias such as `sonnet` and pin it with Claude Code's `ANTHROPIC_DEFAULT_SONNET_MODEL` (and the matching `_OPUS_` / `_HAIKU_` variables). See Claude Code's pages *Claude Code on Amazon Bedrock*, *Claude Code on Google Cloud's Agent Platform* and *Claude Code on Microsoft Foundry* for the full list.

**What does not work, or is not known.**

- Claude Code's sign-in wizards (`/setup-bedrock`, `/setup-vertex`, the login menu) save their result to Claude Code's own settings file. This tool starts Claude Code with its settings files switched off, so those saved values do not apply here. Use the environment variables.
- The connection card in **Settings → AI** asks Claude Code whether it is signed in to a Claude account. With a platform switch it may say "not signed in" even when runs work. It is not tested.
- Watson makes one lookup per question, as with every Claude Code setup.
- Claude Code reports its own dollar estimate, which the Watson cost limit uses. Your cloud bill is the real figure.
- None of these routes is tested by the project.

#### Local models instead {#cloud-local}

If case data must not leave the machine, use a local model instead of a cloud platform. See [AI Analysis → AI Providers](ai-analysis.md#ai-providers):

- **Ollama** with a localhost base URL (`http://localhost:11434/v1`) and a model pulled to this machine. Without a base URL the `ollama` provider goes to the hosted Ollama Cloud, and a model with a `cloud` tag runs on Ollama's servers even through a localhost address; both count as external.
- **LM Studio, vLLM or a llama.cpp server** through the `openai` provider with a loopback base URL. A role set up this way counts as on-box, unless its model has an Ollama `cloud` tag or its address is a LiteLLM proxy you also set up.
- **LiteLLM** counts as external until you list the model in **LiteLLM models on this machine** (`DFIR_AI_LITELLM_LOCAL_MODELS`), described above. List a model only when every route the proxy can pick for it, fallbacks included, runs on this machine: a listed model's screenshots are sent without OCR redaction, so a cloud fallback would receive them unredacted.

Then open **Diagnostics** and check that no active role is named as one that can send case data off the machine.

---

## Enrichment

Lists every enrichment provider. Each shows:

- Current status (configured / key missing)
- Which environment variable to set
- Enable/disable for this case

!!! info
    Nothing is sent externally until you enable a provider for the specific case you're working on.

- **Athar rules folder (`DFIR_ATHAR_RULES_DIR`)** — a folder of your own Athar rules for the Shodan
  service fingerprints. It replaces the bundled rules when it holds at least one valid rule; leave it
  blank to use the bundled rules. Read-only here — edit `.env` and restart. See
  [IOC Enrichment → Service fingerprints from Shodan data](ioc-enrichment.md#service-fingerprints-from-shodan-data-athar-rules).

---

### CrowdStrike Next-Gen SIEM search

Turns on **Run in Falcon** for CrowdStrike CQL hunts ([how it works](threat-hunting.md#run-crowdstrike-cql-hunts-on-next-gen-siem)). It uses its **own** Falcon API client, separate from the CrowdStrike threat-intelligence client. Each feature switches on and off by itself, and each client has only the scopes it needs.

The API client needs two scopes:

- **NGSIEM: Write** — needed to **start** a search. The Companion only starts, polls and cancels search jobs. It never changes data in Falcon, but CrowdStrike puts "start a search" under the Write scope.
- **NGSIEM: Read** — needed to read a search's results.

| Setting | Default | Meaning |
|---|---|---|
| `DFIR_CROWDSTRIKE_SIEM_CLIENT_ID` | not set | The feature is off unless both the ID and the secret are set |
| `DFIR_CROWDSTRIKE_SIEM_CLIENT_SECRET` | not set | Stored masked; never shown again or written to a log |
| `DFIR_CROWDSTRIKE_SIEM_CLOUD` | `DFIR_CROWDSTRIKE_CLOUD`, then `us-1` | `us-1`, `us-2`, `eu-1`, `gov-us-1` or `gov-us-2` |
| `DFIR_CROWDSTRIKE_SIEM_BASE_URL` | not set | An explicit API base; wins over the cloud. It must be `https://` plus the API host (for example `https://api.us-2.crowdstrike.com`). The Falcon console address (`falcon.…`) is refused |
| `DFIR_CROWDSTRIKE_SIEM_CA` | not set | A PEM file with the root CA of a proxy that inspects TLS on your network. It is trusted **in addition to** the normal roots, and certificate checks stay on. There is no option to turn verification off |
| `DFIR_CROWDSTRIKE_SIEM_REPOSITORY` | `search-all` | The NG-SIEM repository or view to search |
| `DFIR_CROWDSTRIKE_SIEM_MAX_WINDOW_DAYS` | `7` | The longest time range one search may cover. A wider search is refused, not cut |
| `DFIR_CROWDSTRIKE_SIEM_MAX_ROWS` | `10000` | The most rows one search imports |
| `DFIR_CROWDSTRIKE_SIEM_TIMEOUT_MS` | `300000` | After this, the search is cancelled and the rows already read are imported, marked truncated |

A save applies at once; no restart is needed. A 403 from Falcon means the API client is missing one of the two scopes, and the job says so.

#### Test the connection

The **Test** button under the NG-SIEM settings saves your edits and checks the API client one step at a time:

1. **Reached** — the API host answered (DNS, network and TLS are fine).
2. **Signed in** — Falcon accepted the client ID, secret and cloud.
3. **NGSIEM: Write (job started)** — a tiny `count()` search over the last 5 minutes started in your repository.
4. **NGSIEM: Read (job polled)** — the Companion read that search once.

The test then cancels its search. It imports nothing and does not touch any case. It stops at the first step that fails and says why. If Falcon does not confirm the cancel, a warning says so; the search expires in Falcon by itself after about 90 seconds.

#### If a search cannot connect

A search or a test that gets no answer from Falcon now says why:

| Message says | Check |
|---|---|
| Could not resolve the host | The cloud or base URL setting, and this server's DNS |
| The connection failed (refused, reset or timed out) | The firewall or proxy between this server and CrowdStrike |
| The TLS certificate was rejected, issued by … | Your network inspects TLS. Put the proxy's root CA (the issuer named in the message) in a PEM file and set `DFIR_CROWDSTRIKE_SIEM_CA` |
| The certificate is outside its validity dates | This server's clock |
| The certificate is for a different host | The base URL, or TLS interception on the network |
| The base URL is not valid | `DFIR_CROWDSTRIKE_SIEM_BASE_URL`: `https://` plus the API host, or leave it blank |
| Sign-in failed (401/403 at sign-in) | The client ID, the secret and the cloud region |
| Missing NGSIEM: Write or NGSIEM: Read | The scopes of the API client in Falcon |

The full error goes to the server log. The secret is never written to a message or to the log.

---

## Exposure

Customer exposure check configuration:

- Add customer domains and email addresses
- Select which providers to use (LeakCheck, HIBP, DeHashed, Shodan)
- Run the exposure check and view results

---

## Integrations

- [Server sets](#server-sets) — the DFIR-IRIS, Timesketch and Velociraptor connections
- [Cloud accounts](#cloud-accounts) — the AWS accounts, Microsoft tenants and GCP projects for cloud collection
- Notion (API token)
- ClickUp (API token)

### Server sets

A server set is one named group of connections: a DFIR-IRIS server, a Timesketch server and a
Velociraptor server. Each case uses one set. When you open a case, the Companion uses that case's
servers. You do not enter keys again when you move between cases.

- **The list.** Settings → Integrations → **Server sets** shows every set. Each row shows the
  tools the set uses and **Used by *n* cases**. Use **+ Add server set**, **Edit**, **Make
  default** and **Delete** to manage the sets. A change applies at once, with no restart. When
  you save a set or make one the default, the **Push** menu and the **Import case → From
  DFIR-IRIS** choice update at once. You do not have to reconnect the case or reload the page.
- **The default set.** One set has the **default** badge. New cases use it, and so do actions that
  run with no case open, such as the client list on the Velociraptor tab. Those actions show
  **Using server set: *name*** next to them. When a case is open, the client list, **↻ Refresh
  client list**, **Reconnect** and the time-scope preview use the case's set. The client list then
  names that set, and the Velociraptor label reads **Using server set: *name* (this case)**. After the upgrade, your old IRIS, Timesketch and
  Velociraptor settings become a set named **Default**, and it is the default. (Version 0.45.0
  named this set **Testing**. An existing set keeps its name; rename it here if you like.)
- **The editor.** Leave a tool empty when the cases on the set do not use it. The Companion then
  hides that tool's buttons for those cases. A stored key or password shows as `••••••`. It stays
  the same unless you type a new value. **Save** keeps the editor open and shows **Saved.**.
  Click **Close** to close it.
- **Testing a connection.** **Test IRIS**, **Test Timesketch** and **Test Velociraptor** sit under
  each tool's fields. Each one tests the values in the editor now, for a new set or an edited one.
  You do not have to save first, and a test saves nothing. The result shows under the button:
  **Connected.** or **Failed:** and the reason. A button stays off until you type that tool's URL
  (Velociraptor: the API config path). A key or password that still shows `••••••` tests with
  the stored value. An empty one tests with no secret. **Test connection** at the bottom tests
  every tool you filled in.
- **Velociraptor GUI URL.** Give the address you open the Velociraptor GUI at. If the GUI has a
  path, include it, for example `https://host/velociraptor`. You can paste the address from the
  browser bar: the Companion removes `/app/index.html` and everything after it. Hunt links then
  open under that path.
- **Skip TLS verify.** Tick it on a set's IRIS or Timesketch fields to accept that server's
  certificate without a check. In a set, the tick alone is enough, also for a server on another
  machine: you do not need `DFIR_TLS_ALLOW_INSECURE_EXTERNAL`. Use it in a lab only. Anyone on the
  network path can then read that server's key. Give the server's CA bundle instead to keep the
  check on. When a certificate is refused, the error tells you to set the CA bundle in the set.
- **New Case form.** The **Velociraptor / IRIS / Timesketch servers (optional)** list preselects the default set. Pick another set, or pick
  **+ Create a new server set…** to make one. Test each tool before you save. **Save** closes the
  editor and selects the new set.
- **The case list.** Open the case list in the header. Under each case name, the list shows the
  case ID and the name of its set, for example **CASE-A · Client A**. A case with no set shows
  **no server set**.
- **Change a case's set.** Open the case, then open **Settings → Integrations → Server sets**. The
  top line names the open case's set: **The open case uses server set: *set name***. If the case
  has no usable set, the line is red and says why. Click **Change…** next to it to attach a
  different set. If the case has work on its old servers, the Companion warns first. The warning lists the live monitors
  that will stop, the IRIS case link that will be forgotten and the Velociraptor hunts that will
  be forgotten. Click **Change server set** to go on, or **Cancel** to change nothing.
- **What is kept.** Nothing on the old servers is deleted. The Companion only stops talking to
  them. Events, IOCs and findings in the case stay. The next IRIS push makes a new IRIS case on
  the new server. The case's activity log records the change.
- **Who can change what.** In team mode, only an administrator edits, adds or deletes sets. Other
  users see the list without the buttons. Only an administrator of the case sees **Change…**.
- **Keys stay on this machine.** The Companion stores the keys and passwords of every set
  encrypted on this machine. They never go into case exports, archives, reports, support bundles
  or logs.
- **Where the sets are stored.** The sets are in the `server-sets` folder next to the cases
  folder. In Docker, that folder is `/data/server-sets`. The supplied `docker-compose.yml` mounts
  `./server-sets:/data/server-sets`, next to `./cases:/data/cases`. If you start the container
  yourself, mount both folders. If you mount only the cases folder, a restart loses every set, and
  each case then shows **no server set**. Back up both folders together: the key that decrypts
  the sets is in the cases folder.

The `DFIR_IRIS_*`, `DFIR_TIMESKETCH_*`, `DFIR_VELOCIRAPTOR_API_CONFIG`, `DFIR_VELOCIRAPTOR_ORG`
and `DFIR_VELOCIRAPTOR_GUI_URL` values in `.env` are read once, on the first start after the
upgrade, to make the **Default** set. After that, edit the sets here. The setup wizard's
DFIR-IRIS, Timesketch and Velociraptor steps also save into the default set, not into `.env`.

### Hunt platforms

**Hunt platforms** (`DFIR_HUNT_PLATFORMS`, in the Velociraptor group) chooses which query languages
the Companion writes: the 🔍 hunt cards, the Query Translator, Watson's queries and the hunts in the
case's main evidence source language. Leave it blank for all of them, or list the keys you use:
`velociraptor`, `defender`, `elastic`, `splunk`, `sigma`, `yara`, `suricata`, `crowdstrike`,
`carbonblack`, `wazuh`, `sentinelone`, `cortex`, `qradar`. When a case's main source is turned off
here, its hunts are written in Velociraptor VQL, with a note.

### Cloud accounts

A cloud account holds the credential that cloud collection uses for one AWS account, one Microsoft
tenant or one GCP project. Find the list at Settings → **Cloud Accounts**. The
list shows in **All** settings mode.

For a click-by-click guide to creating the identity in each cloud, see
[Setting Up Cloud Accounts](cloud-account-setup.md).

Cloud accounts belong to cases. The list shows the accounts of the **open case**, and a new
account is added to the open case.

- **Who can see and use them.** In team mode, anyone with **write** access to a case (an
  investigator or a case administrator) can see, add and use that case's accounts. A reader or a
  reviewer cannot see them. A user never sees the accounts of a case they cannot write.
- **Share with case…** attaches the account to another case. You need write access to both cases.
- **Detach** removes the account from the open case only. Other cases that use it keep it, so one
  case's investigator can never stop another case's collection.
- **Edit and delete a shared account.** The credential is the same for every case it is attached
  to, so editing or deleting it needs write access to **every** attached case. Otherwise the
  Companion refuses and tells you how many attached cases you cannot write. Detach it instead, or
  ask an instance administrator.
- **Cloud credentials held.** Below the open case's accounts is the list of every credential the
  Companion holds that you can see. Each row shows the provider, the name, the account, tenant or
  project ID, the cases it is attached to with each case's status (**open**, or **closed —
  credentials kept**), who added it and when, and when it was last used. "Not recorded" means the
  account was added, or last used, before the Companion recorded it.
  - An analyst sees the accounts of the cases they can write. An account shared with a case they
    cannot write shows how many such cases there are, never their names.
  - An instance administrator sees every account, including accounts **not attached to a case**:
    added before cases owned accounts, or left after a case was deleted by an earlier version. They
    are not deleted on upgrade; the administrator attaches them to the open case or deletes them.
    In single-user mode you are the administrator.
  - **Delete** on a row, or tick several rows and click **Delete selected**. Deleting needs write
    access to every case the account is attached to; only an administrator can delete an
    unattached account. **Reset vault** is for the administrator too.
- **Credentials end with the case.**
  - **Closing a case** that has cloud accounts asks first: **Delete credentials** (the default) or
    **Keep credentials**. Kept credentials stay usable, and the list shows the case as **closed —
    credentials kept**. A reopened case has only the credentials that were kept.
  - **Archiving** a case (removing it from the active list) and **deleting** a case always delete
    its credentials.
  - An account that another case uses is only **detached** from the case. It is deleted when its
    last case is closed with Delete, archived or deleted.
  - A **running cloud collection** blocks closing, archiving and deleting the case. Stop it, or let
    it finish, first.
  - **Revoke the key in the cloud too.** Deleting the Companion's copy does not stop the credential
    working. Revoke the access key, app secret or certificate, or the service-account key, in AWS,
    Azure or GCP as well. The close dialog and every delete confirmation remind you.
- **Audit and chain of custody.** In team mode, the authentication audit records every add, edit,
  delete, attach, detach and collect with the case, the user, and the account name and provider.
  When a credential is deleted, each case it was attached to gets a **credential-deleted** custody
  entry: the provider, the account, tenant or project ID, who added it and when, which collections
  used it, who deleted it, when and why. Neither ever records a credential.
- **Public demo.** With `DFIR_DEMO_MODE=1` there are no cloud features: the panel is hidden and
  every cloud request is refused.

- **Add an account.** Click **+ Add cloud account**, give a name and pick the provider. Prefer a
  short-lived credential:
    - **AWS:** **Assume role** with the role ARN and, if the role needs one, the external ID. Also
      give the base credential that calls AssumeRole: a stored access key, or **Ambient** when the
      machine has its own AWS profile or instance role. A session lasts at most 1 hour. **Access
      key only** is also allowed.
    - **GCP:** **Impersonate a service account** with the account to impersonate, and the base
      credential (a stored service-account key, or **Ambient**). A **Service-account key** JSON on
      its own is also allowed.
    - **Microsoft:** an app registration that signs in with a certificate, app-only. Paste the
      certificate and its private key as PEM, or pick a PFX file and give its password. The
      Companion checks the PFX password when you save. It never writes the private key to disk
      unencrypted.
- **Edit and rotate.** **Edit** shows which secrets are stored, never their values. Leave a secret
  empty to keep it. Type a new value to replace it.
- **Delete.** **Delete** removes the account and overwrites its stored credential.
- **Secrets stay on the server.** Credentials never go into a response, a log line, a job, an error
  message, a case file, an export or a support bundle.

#### The vault key file

The Companion encrypts every cloud credential with a key file that is **not** in the data folder.
A stolen backup of the data folder holds the encrypted accounts, but not the key that opens them.

| Install | Key file |
|---|---|
| Windows EXE | `%APPDATA%\DFIR-Companion\cloud-vault.key` |
| AppImage and Linux | `$XDG_CONFIG_HOME/dfir-companion/cloud-vault.key` (`~/.config/…` when the variable is not set) |
| Docker | `/run/dfir-vault/cloud-vault.key`, on its own mount `./cloud-vault-key` |

Set `DFIR_CLOUD_VAULT_KEY_FILE` in `.env` (or the container environment) to use another path. It
has no field in Settings. The key file holds 32 random bytes. The Companion makes it the first
time you add a cloud account, readable by its owner only (mode 0600 on Linux, an owner-only ACL on
Windows). It then tells you where the key is and to keep it out of data backups. The top of the
Cloud accounts list shows the key path to an instance administrator.

**Docker provisioning.** The supplied `docker-compose.yml` mounts the accounts at
`./cloud-accounts:/data/cloud-accounts` and the key at `./cloud-vault-key:/run/dfir-vault`.

1. Start the container: `docker compose up -d`. The entrypoint hands the empty `./cloud-vault-key`
   folder to the server's user.
2. Add your first cloud account in Settings. The Companion makes `./cloud-vault-key/cloud-vault.key`.
3. Make the key mount read-only: change the line to `./cloud-vault-key:/run/dfir-vault:ro`, then
   run `docker compose up -d` again. The server can then read the key but never change it.

If you run the image yourself, mount both folders the same way. Without the key mount, the key is
made inside the container and is lost when the container is recreated.

**Backup and recovery.**

- Back up the key file **separately** from the data folder (`./data`, `./cloud-accounts` and
  `./cases`). Keep the two backups in different places. Whoever holds both can read every cloud
  credential.
- **Key file missing.** Each account shows **Locked — key file not found at *path***. Nothing is
  deleted. Put the key file back at that path and the accounts open again, with no restart.
- **Key file lost for good.** Click **Reset vault** and confirm. This deletes every cloud account and
  keeps the key file and all case evidence. Then add the accounts again. The next account you add
  makes a new key file if none is there.
- **Evidence is not affected.** The key protects only the cloud credentials. Cases, evidence,
  timelines and reports never depend on it.

#### TLS and proxy for cloud collection

Cloud collection follows the same TLS rules as the other outbound features. The three fields sit
above the Cloud accounts list. They apply to every request to AWS, Microsoft and Google, including
the sign-in (token) requests to `sts.amazonaws.com`, `login.microsoftonline.com` and
`oauth2.googleapis.com`. Each host is checked on its own. Restart after you change them.

- **Cloud CA bundle** (`DFIR_CLOUD_CA`). The path to a PEM CA bundle, for example the CA of a
  TLS-inspecting proxy. The Companion adds it to the built-in trust, so a host that the proxy does
  not inspect still verifies. Verification stays on.
- **Cloud: skip TLS verify** (`DFIR_CLOUD_INSECURE=1`). Accepts any certificate. Cloud hosts are
  never on this machine, so the Companion refuses this setting unless **Allow insecure TLS to
  external hosts** (`DFIR_TLS_ALLOW_INSECURE_EXTERNAL`) is also on. Use it in a lab only. Anyone on
  the network path can then read the cloud credentials. Use the CA bundle instead.
- **Cloud proxy URL** (`DFIR_CLOUD_PROXY_URL`). An `http://` or `https://` proxy, for example
  `http://proxy.corp:3128`, with `user:password@` when the proxy needs a login. Every cloud request
  goes through it. The Companion does not read `HTTPS_PROXY` or `NO_PROXY` for cloud collection.
  The field is shown masked, because the URL can hold a password.
- **Microsoft query budget (per tenant, 24 h)** (`DFIR_CLOUD_M365_QUERY_BUDGET`, default 50,
  1–200). Microsoft guarantees each tenant at least 200 audit-log query submissions per rolling
  24 hours, shared with every other tool that uses the tenant. The Companion counts its own
  submissions per tenant id — across collections, cases, restarts, and accounts that name the same
  tenant — in `cloud-quota/` beside the cases root. A collection stops as **partial — budget used**
  before it passes this number; press Resume after the 24 hours have rolled on. The panel shows the
  count as *used by this companion (estimate)*: other tools spend from the same quota and are not
  counted. Restart to apply.

---

## Velociraptor

The shared bundle library — global, like every other Settings tab.

- Reconnect button and **↻ Refresh client list**
- Browse server artifacts
- Triage bundle management (built-ins, custom, edit in place, Reset to default)
- Per-bundle defaults (wait, timeout, expiry, CPU limit, per-artifact parameters and exclude filters).
  **CPU limit** is Velociraptor's *CPU Limit Percent* on Create Hunt, picked from 10% to 100% in steps of 10; leave it at *none* for
  no limit. The run form on Fleet Collection starts at this value and you can change it for one run; over the API, any value below 1 means no limit. Velociraptor's *Urgent* option can't be set from the companion, because the server's
  hunt command has no way to accept it.

Running a bundle, importing a hunt from the Velociraptor GUI and live monitoring act on the
connected case, so they live on the dashboard's
[Fleet Collection panel](dashboard.md#fleet-collection). The API config path, the GUI org and
the GUI URL belong to each [server set](#server-sets). **Reconnect**, the client list and
**↻ Refresh client list** use the open case's set, or the default set when no case is open. The
label beside them names that set.

### Temporary artifacts

Every hunt and single-host collection registers a temporary `Custom.Hunt.Companion.*` or
`Custom.Collect.Companion.*` artifact on the Velociraptor server. **Clean up temporary artifacts**
on a server set (Settings → Server sets) removes the ones this install launched once no hunt or
collection can still use them; see [Velociraptor → Temporary artifacts](integrations.md#temporary-artifacts).

| Setting | Default | What it does |
|---|---|---|
| `DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP` | 0 (off) | `1` also removes them from every server set once a day, starting 15 minutes after the server starts. Restart to apply. |
| `DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS` | 7 | Each one is kept at least this many days after its last launch and after its hunt expires (1–365). Used by the button and the daily cleanup. |

### Hunt Workbench

Read once at startup, so restart the companion after changing it.

| Setting | Default | What it does |
|---|---|---|
| `DFIR_HUNT_QUERY_TIMEOUT_MS` | 5000 | How long one [Hunt Workbench](hunt-workbench.md#errors-and-resource-limits) query may run before it stops with a hint to narrow it. Whole milliseconds, 1000–60000; larger values are capped at 60000, anything else uses the default. |

### Threat hunting

These apply to [threat-hunt cases](threat-hunting.md#threat-hunt-mode-proactive-hunts) and are read
on every import, so no restart is needed.

| Setting | Default | What it does |
|---|---|---|
| `DFIR_HUNT_RARE_MIN_HOSTS` | 20 | Nothing is graded rare until at least this many hosts answered the hunt cleanly. |
| `DFIR_HUNT_RARE_MAX_PCT` | 5 | Rare means on at most this percent of the answering hosts… |
| `DFIR_HUNT_RARE_MAX_HOSTS` | 10 | …and on no more than this many hosts. |
| `DFIR_HUNT_POLICY_SEVERITY` | Medium | Severity of a policy finding (Not allowed, or a blocked download): Low, Medium, High or Critical. |

---

## Tools

Run your **own locally-installed** external tools against raw evidence the Companion can't parse
(EVTX/PCAP/files), then ingest the tool's *output* through the existing importers. The Companion never
downloads or bundles a binary — install and update it yourself (repo links are shown per tool).
The one exception is the Velociraptor binary path's **Download latest release** button, which runs
only when you click it: it accepts only https downloads from GitHub's own release hosts, and it
checks the file against GitHub's published SHA-256 when the release has one. If either check fails,
it refuses and saves nothing.

- **Hayabusa / Velociraptor CLI** — EVTX → csv/json-timeline / artifact JSON
- **Suricata / Snort** — PCAP → alerts (Snort uses your own rules file); see
  [Packet captures](importing.md#packet-captures-pcap-pcapng) for what a Suricata run imports
- **YARA** — scan files/dirs → rule matches (file/hash IOCs)

**Custom tools** — beyond the five built-ins, add your own: a name, the binary path, a run command
(`<target>` = input file, `<output>` = output file, omit for stdout), an optional update command, and
the file extensions it handles. The output is auto-detected and routed to the right importer. Add as
many as you like; each appears in the Import/drop banners for its extensions. In a command, quotes
group a value with spaces into one argument. An escaped quote inside a quoted value (`"a \"b\""`) is
not supported and the save is refused with a message — wrap the value in the other quote kind
instead (`'a "b"'`). A Windows folder path that ends in a backslash (`"C:\out dir\"`) works as is.

Per tool: binary path (blank = off), run-args template (`<target>`/`<output>`/`<rules>` placeholders),
rules path (Snort/YARA), a separate **Update rules** command + button, an **auto-run on drop** toggle,
and timeout/output caps. **Update rules** works with no case connected; with team sign-in on, only a
global administrator can run it. Click **Reconnect / apply** to apply saved paths without a restart. A raw
`.evtx`/`.evt`/`.pcap`/`.pcapng` copied into a case's `drop/` folder runs automatically when a matching
tool has auto-run on; the Import dialog shows a banner for these formats. Config is stored in `.env`
(`DFIR_TOOL_*`, not a secret). Commands run with **no shell** (args tokenized) and the target path is
contained to the case directory. Master kill-switch: `DFIR_TOOL_AUTO_RUN=off`.

**Re-scan the case after a rules update.** When **Update rules** finishes cleanly for YARA, Hayabusa,
Chainsaw or the Velociraptor CLI and a case is connected, the message line offers **Re-scan N file(s)
in this case with the updated rules**. Nothing runs until you click it. The re-scan runs in the
background on the files that tool scanned before in this case, compares the new output with
everything the tool reported for the same file earlier, and imports only the matches that are new.
They go through the normal import path (the content tagger and the forensic gate apply), and new
forensic-timeline events carry a `rule-update:<date>` chip. The message line ends with the counts:
new matches, new forensic events, new IOCs, and any files it could not re-scan (the file is no longer
in the case, or its earlier output cannot be read). The activity log names those files.

Limits: only files scanned with that tool after this feature shipped are known; a file found
nothing on (a clean YARA scan) counts. Suricata, Snort, SO-CRATES and custom tools are not covered,
because their output changes between runs or has no known format. A re-scan adds no Undo step, like a
drop-folder import. New matches that the forensic gate grades Info go to the super-timeline only and
do not get the chip. Turn the offer off with `DFIR_TOOL_RULE_UPDATE_RESCAN=off` (Settings → Tools); it
is always off in the public demo.

Before a tool runs, the Companion checks the target file itself. It refuses a link, a named pipe or
device, and a file with a second name elsewhere, and the run fails with the reason. In team mode the
tool reads a private copy of the checked file, not the file in the case folder, so a file swapped
after the check cannot reach the tool. The copy's SHA-256 and size go into the chain-of-custody record
of the tool's output, and the copy is deleted when the run ends. A folder-input tool (Velociraptor
`--ROOT`) always gets such a copy. In single-user mode a file-input tool reads the case file in place,
with no copy, because many-GB evidence would otherwise be copied on every run. The tool's working
folder sits outside the case folder, beside the cases in `.export-staging/`.

### MCP servers

MCP servers are configured in Claude Code, then allowed under
**Settings → All → Tools → MCP servers**. Companion stores policy and evidence-delivery settings,
not the MCP endpoint or token. Leaving **Restrict to tools** blank allows all tools offered by an
enabled server; use the field only when you want a narrower allowlist. **Investigation timeout**
sets `DFIR_MCP_AGENT_TIMEOUT_MS`; it defaults to 3,600,000 ms (one hour) because memory and disk
analysis routinely outlast ordinary AI requests.

See [MCP Analysis](mcp-analysis.md) for recommended REMnux and SIFT servers, Claude Code
registration, shared-path and SCP configuration, validation, security notes, and plain-English
prompt examples.

---

## IOC Whitelist

Global known-good pattern list:

- Add CIDR, exact, or regex rules
- Optional type scoping (e.g. "only match IPs")
- Import/export as CSV or JSON
- **Apply to current case** — retroactively marks matching IOCs false-positive

The rules live in `whitelist/ioc-whitelist.json` beside the cases folder. If that file is damaged (a
bad hand edit or a sync conflict), the panel says so and names the file. Adding or removing rules is
refused until you fix or remove the file, or restore it from an export, so the rules in it are never
overwritten. Until then, imports and IOC risk scoring run without the whitelist, the server log
records `[whitelist] … damaged`, and marking an IOC false positive still works, but it is not added
to the whitelist.

---

## NSRL

Known-good file hash database:

- Paste hashes, import a flat hash file, or load an NSRL RDS hash list by file path
- Connect to a large NSRL RDS SQLite database (Node 22.5+)
- Apply to current case

---

## Importers

Custom declarative importers:

- List all custom importers (filename, format, match criteria)
- Add a new importer (paste JSON spec)
- Reload importers from disk
- **Get AI prompt** — copy the prompt to use with your AI assistant to generate a spec for a new file format
- Precedence setting: built-in-first (default) or external-first

---

## Sigma Rules

Settings → **Sigma rules** controls the SigmaHQ rules that grade AWS CloudTrail, Entra ID sign-in /
audit and GCP Cloud Audit Log imports, and Apache / nginx / Squid / IIS access logs ([details](importing.md#sigma-rules-grade-cloudtrail-microsoft-365-entra-azure-activity-gcp-and-google-workspace-imports)). Every setting is
read on every import, so a change applies to the next import without a restart. Cases already imported
keep the grading they got, and their report names the release and settings that produced it.

| Setting | Values | Default |
|---|---|---|
| `DFIR_SIGMA_RULES` | `on` / `off` | `on` |
| `DFIR_SIGMA_RULE_STATUSES` | any of `stable`, `test`, `experimental` (deprecated and unsupported are never used) | `stable,test` |
| `DFIR_SIGMA_MIN_LEVEL` | `critical`, `high`, `medium`, `low` — lower levels only tag the event | `high` |
| `DFIR_SIGMA_UPDATE_CHECK` | `on` / `off` — one check at startup; shows a notice, never installs | `off` |
| `DFIR_SIGMA_SUZAKU_RULES` | `on` / `off` — also use the Suzaku rules (CloudTrail, Microsoft 365, Azure Activity, Google Workspace) bundled beside SigmaHQ; `off` = SigmaHQ rules only | `on` |
| `DFIR_SIGMA_SUZAKU_STATUSES` | any of `stable`, `test`, `experimental` — the Suzaku rules' own filter (most Suzaku rules are experimental) | `stable,test,experimental` |
| `DFIR_SIGMA_SUZAKU_MIN_LEVEL` | `critical`, `high`, `medium`, `low` — the lowest Suzaku level that raises severity; below it Suzaku rules only label | `critical` |

**Suzaku rules.** [Suzaku](https://github.com/Yamato-Security/suzaku-rules) (Yamato Security) publishes
its own Sigma rules beside the SigmaHQ ones: about 740 for AWS CloudTrail, mostly one rule per API
call, with a success rule and an "attempt" rule for each, plus 21 for the Microsoft 365 unified audit log
(inbox rules, mail forwarding, role changes, AzureHound and PowerShell sign-ins), 4 for the Azure
Activity Log and 20 for Google Workspace (admin roles, 2-step verification, recovery details, mail
forwarding, suspicious sign-ins, Drive sharing; two of them are correlation rules the Companion does not
run, so none of them covers Calendar). The Companion ships them and grades with them by
default, with their own settings: most are labels only, and only a **critical** Suzaku rule raises an
event's severity unless you lower `DFIR_SIGMA_SUZAKU_MIN_LEVEL`. At `high`, every routine
`GetSecretValue` or `CreateUser` would become a High event. Each match names the Suzaku rule, its author
and a link to it. Turning Suzaku off returns grading to SigmaHQ alone.

**Updating the Suzaku rules.** Suzaku publishes no releases, so **Check for Suzaku updates** (in this
tab, or **Review update…** on the Suzaku line of the Content tagger's Detection rules box) asks GitHub for
the newest change to Suzaku's CloudTrail, Microsoft 365, Azure Activity or Google Workspace rule folders. When there is one, it downloads that exact version,
checks every file against GitHub's own fingerprint for it, and shows what changes: rules added, changed
and removed, how many would load with your settings, and how many can raise severity at the Suzaku
minimum level. Nothing is installed until you click **Install**; **Roll back Suzaku** returns to the
previous version. Installing a newer SigmaHQ release does not change the Suzaku rules, and Suzaku's daily
copy of the SigmaHQ rules is never used — SigmaHQ updates come from SigmaHQ's own releases.

The tab also shows:

- **Installed release** — the SigmaHQ release in use, where it came from (bundled, downloaded, or
  installed from a file), and how many rules load, are filtered by status, disabled, or refused per
  log source. Any problem reading the installed release is shown here and in the server log.
- **Check for updates** — asks GitHub for the latest SigmaHQ release. When it is newer, the release is
  downloaded and checked against the SHA-256 GitHub publishes, then shown as rules added, changed and
  removed for the log sources the Companion grades. **Nothing is installed until you click Install.**
- **SigmaHQ releases vs its main branch** — SigmaHQ publishes a release every one to three months, while
  new rules and fixes land on its main branch almost daily. The check names the newest release and its
  date, and says how many newer main-branch changes touch the rules the Companion grades. **Install
  SigmaHQ main-branch rules…** downloads the newest main-branch version as an opt-in: every rule file
  must match GitHub's own fingerprint for it at that version, the usual preview shows what changes
  (including rules that would be refused because their fields do not match the importers), and nothing
  is installed until you click Install. The install is named `main-<date>-<commit>-unreleased` in the
  status, on every match and in reports; **Roll back** returns to the release.
- **Install from file** — the same review for a release zip you downloaded yourself (air-gapped labs).
  A file install is marked "not checked against GitHub" and records the file's SHA-256. The zip
  must be 32 MB or smaller; a SigmaHQ release is a few MB.
- **Measure against this case** — shown beside Install when a case is open. It runs the
  Re-grade this case preview with the reviewed release instead of the installed one, and counts the
  rows it would raise, lower, move into the forensic timeline or take out of it. It uses your current
  statuses, disabled rules, exclusions and minimum level. A lowered row never drops below the
  importer's own grade. Imports whose stored file is missing, changed, too large to re-read or
  unreadable are not scanned, and the result says how many. It changes nothing; it runs only when you click it.
  Like the re-grade preview, the import memory guard can refuse it on a server short of memory.
- **Roll back** — switches back to the previous release (the bundled rules after a first install).
- **Rules** — every rule for a graded log source, with its state and reason. **Disable** switches a
  noisy rule off with a reason; **Enable** switches it back on, including the six rules the Companion
  ships switched off because they need tenant-specific values.
- **Exclude…** — keeps a loaded rule on but skips one known-benign value in your environment. Name a
  field the rule's log source has (for example `userIdentity.arn`), a value (for example
  `arn:aws:iam::111122223333:role/BackupService`) and a reason. The value matches the way a Sigma
  value does: letter case is ignored, and `*` and `?` are wildcards. A record that matches the rule
  AND the exclusion is not graded by that rule; every other record still is. If the field was cut
  short at import, the exclusion does not apply and the rule still matches. The Companion refuses a
  field the log source cannot read. Each exclusion shows under its rule with its reason and a
  **Remove** button. Exclusions are server-wide, like the disabled list, and are kept in
  `sigma/exclusions.yml` in the data folder.

Disable, Enable and exclusions apply from the next import only. Events already imported keep their
grading until you re-grade the case. The detection-rules line in each report carries a short hash of the exclusions that graded the case,
so two imports graded under different exclusions never look the same.

- **Re-grade this case** — grades the open case's CloudTrail, Entra, GCP audit and web access-log rows again with
  the rules and settings shown above. Click **Preview re-grade of the open case** first: it changes
  nothing and shows how many rows would be raised, lowered or left unchanged, how many would join or
  leave the forensic timeline, and each import's state ("already graded with the current rules",
  "graded with another release or setting", or "never graded by Sigma"). Then click **Apply re-grade**.
    - Only Sigma's part of a row changes: its severity, the `Sigma:` text, the `Sigma rule:` lines, the
      rule's ATT&CK techniques and the release stamp. The new severity is the highest of the importer's
      own grade, the new Sigma grade and the content tagger's grade, so it can go down. The row's
      "changed after first recorded" history records the move. Only a row in the forensic timeline has
      this history: a row that leaves that timeline does not keep it.
      Notes that the import wrote on a row stay on it: the result of an Azure command or role grant,
      a look-alike name, a named location.
    - Both timelines change. A row raised above the forensic gate joins the forensic timeline as a
      normal graded row (it is not marked promoted, so a later re-grade can take it out again). A row
      lowered below the gate leaves the forensic timeline and stays in the super-timeline. A row you
      promoted stays in the forensic timeline at its new grade.
    - Only rows the import kept are re-graded. A record that a rule now matches but that the import
      did not keep as its own row (below the severity floor, over the event cap, or folded into a
      grouped row) is counted in the preview: re-import the file to add it. The records that Azure
      writes for one command or one role grant share one row, so they count as kept. A grouped row is
      re-graded on the record that sets its identity. A row whose stored file is missing or changed,
      or whose record reads differently now, is left as it is and counted.
    - A compressed (`.gz`) import is re-read decompressed. A stored file whose text is larger than
      256 MB, or a damaged `.gz`, is not re-read: its rows are left as they are and counted.
    - No AI run starts. The case's conclusions are marked out of date; press **Re-synthesize** when
      you want them updated. The content tagger does not run again.
    - With the same rules and settings, a re-grade changes nothing.
    - One re-grade per case at a time: a second Apply for the same case while one runs is refused
      until the first finishes. On a server short of memory the import memory guard can refuse the
      preview or the apply, before it reads anything: nothing changes, and you preview or run the
      re-grade again once memory is free.

Updates, rule changes and Apply re-grade are not available in the demo.

To see which of one case's sources these rules grade, open the **Sigma coverage** card in the
[Hunt Workbench](hunt-workbench.md#sigma-coverage).

---

## Content Tagger

Controls the [content-based event tagger](advanced.md) (`companion/data/tags.yaml`), env-configured (no dashboard fields):

- `TAGGER_AUTO` — run the tagger automatically after every import (default `true`; `false` = manual-only, via Super-Timeline → Content tagger → Run tagger)
- `TAGGER_SCOPE` — `forensic` | `super` | `both` (default `both`); `super` only tags the super-timeline (never mutates severity/MITRE)
- `TAGGER_RULES_FILE` — an operator rules file used instead of the built-in rules. The server never writes it; new built-in rules can be reviewed and downloaded merged (see [New built-in rules for edited rules](advanced.md#new-built-in-rules-for-edited-rules))
- `DFIR_RULE_PACK_UPDATE_CHECK` — `on` / `off` (default `off`; a field in Settings next to the tagger fields). Checks once at startup for a newer [detection rule pack](advanced.md#detection-rule-pack) and shows a notice in Super-Timeline → Content tagger → Rule pack. It never installs; installing is always a click. Ignored in the public demo.

Rule precedence: `TAGGER_RULES_FILE` > your edited rules > an installed rule pack > the rules bundled with the app.

---

## KEV

CISA Known Exploited Vulnerabilities integration:

- Enable/disable KEV cross-reference
- CVEs in findings/events are checked against CISA KEV
- KEV-listed CVEs are highlighted and mentioned in synthesis context and in report §4.5.1 *CISA KEV
  correlation* — the same section in report.md, report.html and the Word (.docx) export (the
  interactive report has no chapter 4 and leaves it out)

**Loading the catalog.** "Load from CISA feed" makes the *server* fetch the feed, so the URL must
be `https` to a public address. A URL that points at a loopback, private or link-local address is
refused — that is how a feed field turns into a way to read the host's own internal services — and
every redirect is checked the same way. The connection is then pinned to the address that check
approved, so a hostname cannot change what it points at between the check and the connection. A
host that will not resolve is refused rather than tried, so on a DNS outage this reports "could not
be resolved". "Load from server file" reads a saved copy and needs no outbound access at all; use it
when the Companion is air-gapped.

- `DFIR_KEV_ALLOW_INTERNAL_URL=true` — allow `http` and internal addresses, for an organisation that
  mirrors the KEV feed inside its own network. Off by default.

**A damaged catalog file.** If the saved `kev/catalog.json` is damaged (for example cut short by a
full disk), the KEV tab says so and names the file. Synthesis, reports and IOC risk keep working,
but without KEV badges, until you load the catalog again. The server log records the same message.

---

## Report Templates

Manage report templates:

- Edit the default template or create new ones
- Set: cover title, subtitle, accent colour, running header/footer, logo visibility
- Enable/disable and reorder report sections
- Mark sections as mandatory at release
- Require independent peer review and/or evidence links for every non-dismissed finding
- Assign a template per case

Critical and High findings always require valid evidence-event links, regardless of template. A
template's evidence requirement extends that gate to every non-dismissed finding. Independent review
requires team authentication; solo self-review cannot satisfy that rule.

Built-in templates: **Standard** (full technical report), **Executive** (condensed), and any you create.

---

## Dashboard Views

Preset panel layouts:

| View | Best for |
|------|----------|
| **Now** *(default)* | Decision cockpit only — active leads, contradictions, gaps, live work, changes and report blockers. Near-duplicate host merges appear here when one is pending |
| **Analyst** | Every core workspace, in the app's intended reading order. No severity filter |
| **Lead** | Executive summary, findings, playbook, next steps, D3FEND, evidence and cloud coverage gaps, open questions and uncertainties, compliance, host scope and ranking, phases, attack path, timeline, remediation, campaign scope, data leaving the network, handoff and case details. High and Critical only |
| **Executive** | Executive summary, narrative, attack path, findings, playbook, D3FEND, compliance, assets, exposure, data leaving the network and case details. Top 5 High/Critical findings only |
| **Triage** | Findings, host ranking, timeline, Hunt Workbench, kill chain, phases, next steps, handoff, collection plan, fleet collection and IOCs. Sorted by severity |
| **Report** | Executive summary, narrative, attack path, findings, MITRE, IOCs, host scope, assets, exposure, open questions, cloud coverage, compliance, chain of custody, remediation, data leaving the network and case details. Raw timeline hidden |
| **Deep-Dive** | Timeline, Hunt Workbench and evidence chain up front, then assets, graphs, findings, beacons, anomalies, gaps, threads, MITRE, hypotheses, data leaving the network, the super-timeline, Second Look, the notebook and the query translator |
| **Hunt Prep** | Hunt Workbench, hunting profile, fleet collection, Velociraptor hunts, playbook, next steps, collection plan, coverage gaps, findings, hypotheses, MITRE, adversary hints, playbook match, D3FEND, IOCs and timeline |

A new case (or any case with no saved per-case dashboard-view choice) opens with **Now** instead
of the raw "Custom" section order. Explicitly picking **Custom** from the dashboard-view menu still
sticks across reloads. A permanent note below all panels points back here for further customization.

Picking a view from the menu also sets the forensic timeline's starting sort. **Analyst** and
**Deep-Dive** sort it oldest first; the other views sort it most severe first. The sort arrows in
the timeline header still change it afterwards, and a reload keeps the order you last chose: only an
explicit pick from the menu applies the view's sort.

Each preset is fully customisable — reorder panels, set a severity floor, cap the timeline row count, link a report template. Saved per case.

---

## Notifications

Alert channels for new findings, playbook updates, investigation milestones, and finished imports:

- **Slack** webhook
- **Microsoft Teams** webhook
- **Mattermost** webhook
- **Discord** webhook
- **Telegram** bot
- **SMTP email**

Each channel has:

- A minimum severity threshold (only notify for High+, for example)
- Per-event-type toggles (findings / playbook / milestones / mentions / imports)
- A **Test** button that sends a test message

**Imports** sends one message when an evidence import ends: a dashboard upload, a drop-folder batch,
a Velociraptor collection or external import, a cloud collection, a CrowdStrike NG-SIEM search, a
SO-CRATES analysis, or a local tool (Hayabusa, Chainsaw or a custom tool) that you run from the
dashboard. A local tool run sends one message per run, named after the tool and the file. A tool
that the drop folder runs is reported in the drop-folder batch message instead, so that file never
gets two messages.
The message names what was imported, how many events it added to the forensic timeline, how many of
those are graded High or Critical, how many rows it added to the super-timeline (left out when the
case has no super-timeline store), and any files or artifacts that failed. A failed import sends
"Import failed" with the reason. Screenshots (dropped images or extension captures) and live monitors
send nothing. A file sent to SO-CRATES (from the drop folder or the dashboard) is
not counted in the drop-folder batch message, because its import is not finished. Instead, it sends
its own message when its verdicts are imported: one message for the file, or one message for all
the entries of an archive, with the entries that failed listed. An entry that a server restart
interrupts counts as failed. A SO-CRATES submission is reported once, also across server restarts.
Like milestones, import messages
ignore the minimum severity. The toggle is on for new channels and for channels saved before it
existed.

!!! info
    Notification configs are stored in a global config file (not `.env`) and webhook URLs are redacted in all API responses.

!!! warning "Blocked destinations: cloud metadata and link-local addresses"
    A webhook URL or SMTP host that points at a cloud instance-metadata service or a link-local address is refused.
    This covers `169.254.0.0/16`, `fe80::/10`, their IPv4-mapped IPv6 spellings, `fd00:ec2::254` (AWS),
    `100.100.100.200` (Alibaba), and names such as `metadata.google.internal`. You see the error when you save the
    channel. A host name that *resolves* to one of these addresses is refused when a message is sent, and **Test** shows
    why. The connection then goes to the address that was checked.

    Webhooks and mail servers on your own network or on this machine (`10.x`, `192.168.x`, `127.0.0.1`, an internal
    host name) still work, over `http://` too.

    Webhook redirects are not followed. A webhook that answers with a redirect (HTTP 3xx) is reported as a failed send.
    Use the final URL in the channel instead.

!!! tip "Telegram: leave the bot token blank to reuse the war-room bot's"
    A Telegram channel with no token of its own falls back to `DFIR_TELEGRAM_BOT_TOKEN` from `.env`, and the token field
    shows *(already set)*. Fill in only the chat ID. The token is never copied into the notification config, so rotating
    it in `.env` rotates the channel too. Type a token here only to send through a *different* bot.

---

## Audit Export

Forward each case's [activity log](dashboard.md) — who did what, when, to which case, and whether
the action succeeded — to a SIEM. This is the surface auditors ask for: SOC 2 and ISO 27001 both
expect privileged actions to land in central log aggregation rather than only in the tool that
recorded them.

Three destination types:

- **Splunk HEC** — collector URL and an HEC token. Optional index and sourcetype.
- **Elasticsearch** — cluster URL and an index. Username + password, an API key, or no credential
  at all for a cluster without authentication.
- **Syslog** — host, port, and UDP or TCP. RFC 5424, facility `log audit`.

Each destination has an **on** switch, a **Test** button that sends one clearly-marked test record,
and a **Send history** button.

### What each record carries

| Field | What it says |
|---|---|
| `id` | The activity entry's own id. A SIEM that honours it collapses a duplicate from a re-send. |
| `timestamp` | When the analyst acted — not when the batch was sent. |
| `caseId` | Which case. |
| `category`, `action`, `detail` | What was done. |
| `actor` | The name recorded against the action. |
| `actorId`, `actorKind` | Present only when an authenticated session made the change. |
| `actorVerified` | Whether the server verified that name, or the client supplied it. |
| `outcome` | `success` or `error`. A failed privileged action is the interesting one. |
| `targetType`, `targetId` | What the action was aimed at, when the entry names one. |

!!! warning "This sends case content off the box"
    Case identifiers, analyst names, and what each analyst did go to a third-party system. Off by
    default — each destination is opt-in, and the list starts empty.

!!! warning "Blocked destinations: cloud metadata and link-local addresses"
    A Splunk or Elasticsearch URL, or a syslog host, that points at a cloud instance-metadata service or a link-local
    address is refused. This covers `169.254.0.0/16`, `fe80::/10`, their IPv4-mapped IPv6 spellings, `fd00:ec2::254`
    (AWS), `100.100.100.200` (Alibaba), and names such as `metadata.google.internal`. You see the error when you save
    the destination. A host name that *resolves* to one of these addresses is refused when records are sent, and
    **Test** shows why. The connection then goes to the address that was checked. A destination saved before this rule
    can still be switched off, but it does not send.

    Collectors on your own network or on this machine (`10.x`, `192.168.x`, a syslog forwarder on `127.0.0.1:514`, an
    internal host name) still work, over `http://` too.

    Redirects are not followed. A Splunk or Elasticsearch endpoint that answers with a redirect (HTTP 3xx) is reported
    as a failed send, and the records stay queued for the next attempt. Use the final URL in the destination instead.

### Changing the collector asks for the credential again

Editing a destination and leaving its token, password, or API key blank keeps the saved one — but
only while it still points at the same collector. Change the URL and the credential is not carried
across: a Splunk destination repointed at a new host asks for a new HEC token, and an Elasticsearch
one drops the saved password rather than presenting it to a different cluster. The index, sourcetype,
and username travel with the rest of the config, because they say what to write rather than who may
write it.

### Switching a destination on forwards only what happens next

A destination begins at the current end of every case's log — the position is set the moment it is
switched on, not the first time it sends. Turning one on does not ship the history that is already
recorded; that is what **Send history** is for, and it asks before it runs. The reason is the obvious
failure: a destination enabled mid-investigation would otherwise push a year of activity into a
production SIEM the moment someone ticked a box.

Switching one off and on again works the same way. The gap while it was off is not filled in on the
way back up, because "only what happens next" has to mean the same thing every time it is switched
on.

### After an outage

The export remembers how far it got in each case, per destination, and writes that position only
after a send is accepted — for Splunk, only when the collector answers with HEC success (code 0); for
Elasticsearch, only when the cluster's reply accounts for every record sent, one result each. A proxy
that answers "OK" with an error page does not count. A collector that is down holds the position where it was, so the next action
re-sends from there rather than skipping, and the companion also drains everything still pending once
at startup. That second part matters for a case that has gone quiet or been closed: it will never see
another action to trigger a send of its own. Splunk and Elasticsearch
receive the entry id, so a re-send is collapsed rather than duplicated; a plain syslog receiver has
no such mechanism and will show the line twice.

!!! info
    Destinations and their credentials are stored in a global config file next to `cases/` (not
    `.env`), and every token, password and API key is redacted in all API responses. Only the TLS
    trust for a self-hosted collector is an `.env` setting: `DFIR_AUDIT_CA` and
    `DFIR_AUDIT_INSECURE`.

---

## War-Room Bot

Inbound slash commands from Slack / Teams / Telegram — see [War-Room Slash-Command Bot](war-room-bot.md) for setup. Configured entirely in `.env`; each platform switches on when its secret is set.

| Variable | Meaning |
|---|---|
| `DFIR_SLACK_SOCKET_MODE` | `=on` to receive Slack commands over an outbound WebSocket. **No tunnel, no Request URL.** Needs `DFIR_SLACK_APP_TOKEN` |
| `DFIR_SLACK_APP_TOKEN` | App-level token, `xapp-…`, scope `connections:write`. Not a bot token |
| `DFIR_TELEGRAM_POLL` | `=on` to receive Telegram commands by long polling. **No tunnel, no inbound URL.** Needs only `DFIR_TELEGRAM_BOT_TOKEN` |
| `DFIR_TELEGRAM_BOT_TOKEN` | @BotFather token. Required for polling; in webhook mode it delivers `ask`/`hunt`/`synthesize` results |
| `DFIR_ALLOWED_HOSTS` | Hostnames the Companion answers to. **Required in webhook mode** — the tunnel/proxy hostname must be listed, or requests are refused with 403. Not used by Socket Mode or polling |
| `DFIR_SLACK_SIGNING_SECRET` | Slack app signing secret; enables `/integrations/slack/command`. Webhook mode only |
| `DFIR_TEAMS_TOKEN` | Shared bearer token; enables `/integrations/teams/command`. At least 32 characters, or the server refuses to start. Wrong guesses are rate-limited |
| `DFIR_TELEGRAM_SECRET_TOKEN` | `setWebhook` secret; enables `/integrations/telegram/command`. Webhook mode only. At least 32 characters, or the server refuses to start. Wrong guesses are rate-limited |
| `DFIR_SLACK_ACTION_USERS`<br>`DFIR_TEAMS_ACTION_USERS`<br>`DFIR_TELEGRAM_ACTION_USERS` | Comma-separated user ids allowed to run `ask`/`hunt`/`synthesize`/`bind`. Unset = open to the whole channel; once set, everyone else is confined to the channel's bound case |
| `DFIR_SLACK_RESPONSE_HOSTS`<br>`DFIR_TEAMS_RESPONSE_HOSTS` | Extra hosts an async result may be delivered to, for a self-hosted Slack-compatible server. Defaults cover the platforms' own hosts |
| `DFIR_TELEGRAM_API_BASE` | Bot API base URL override (default `https://api.telegram.org`) |

Channel-to-case bindings are stored alongside the notification config, not in `.env`.

---

## Updates

Opt-in GitHub release check. Shows a dashboard banner when a newer version is available. Never auto-installs.

---

## Diagnostics

Operator health view:

- Disk usage and warning level on the cases folder
- Case count (open / closed)
- Processing queue (screenshots pending analysis, synthesis in flight)
- Redacted AI config (provider, model, timeout — **never the API key**)
- **Case data** — says "stays on this machine" only when every AI role in use sends to an on-box
  address: screenshots, synthesis, Watson, VQL hunts, and the synthesis fallback, second opinion,
  referee, light-task model and Jev when you set them up. **MCP investigations** count whenever an MCP
  server is allowed (they run through the Claude Code CLI, which uses its cloud service), and
  **Presidio** counts when its analyzer address is not a loopback address (`localhost`, `127.x`, `::1`) —
  the Compose name `presidio-analyzer` counts too. Otherwise it names the roles
  that can send case data off the machine. VQL hunts use OpenRouter unless you set `DFIR_AI_VELO_PROVIDER`, so an
  all-local setup also needs that. A LiteLLM model counts as on-box only when it is listed in
  `DFIR_AI_LITELLM_LOCAL_MODELS`, because a proxy on this machine can still forward to a hosted model.
  A Watson question that is waiting or running, and a Jev review or containment check that is
  running, keep the model they started with. If you change Watson or Jev in Settings while one is
  in progress, Diagnostics still names that role until the work finishes or is stopped.
  The **(local)** badge beside the provider covers the screenshot model only.
- Recent AI error counts by type
- **AI cost — this case** — calls, dollar cost, and token counts broken down by Vision / Synthesis /
  Other and by model, read from the provider's real per-call cost and token counts (never a guessed
  price). Providers that don't report cost/tokens show "n/a", never a fabricated `$0.00`.
- Importer health (attempt counts over 24h/7d)
- **Local performance and capacity history** — bounded importer yield, indexed-query p50/p95,
  job stalls/retries, AI latency/rate limits/tokens/cost, export duration/size, live-connection health,
  memory, disk and projected case growth. Metric labels are fixed categories and never contain case
  titles, evidence, filenames, hostnames, users or IOCs. Set `DFIR_LOCAL_TELEMETRY=off` to disable it.
- **Previewed support bundle** — inspect the aggregate-only JSON before copying or downloading it.
  Secrets, absolute paths, case identifiers and evidence are excluded by default; nothing is sent
  externally.
- **Redacted support bundle (.zip)** — one file to send with a bug report when you cannot share
  evidence. It holds the Diagnostics report, the server log, the always-on debug log, optionally the
  open case's log, and the layout of each failed import: format, encoding, row count and column
  *types*. Column *names* appear only when they are generic forensic names from a fixed list; no
  cell value from any file is included. Case names and IDs, investigators, file names, hostnames,
  usernames, IP addresses (internal and public), emails, domains, paths, URLs and configured secrets
  are replaced by placeholders such as `ANON_HOST_3`. The same value gets the same placeholder in
  every file, so you can follow one host across logs. The map from placeholders back to real values
  is never written. A password-protected case that is locked contributes no log and no import
  layout. Open the zip and read it before you send it.
  A large log can take some time to mask. The dashboard and imports keep working while the bundle
  is built. Only one bundle is built at a time: if you start a second one, for example from another
  tab, you see "a support bundle is already being built". Try again when the first one is done.
  This is **not** a case export: a full case export carries real evidence and is never a support
  artifact.
  For each failed import the bundle also shows what the importer decided: which column it used for
  the time, host, user and other fields; how many rows it skipped, removed or kept as unusual, and
  why; which fallback it took; and where parsing stopped when the parser knows the row. Column names
  appear only from the same fixed list of generic names, and a custom importer shows as `custom`.
- **Always-on debug log** — every log line at every level, including debug, goes to `debug.log` and
  `debug.1.log` in the global logs folder, whatever the Log verbosity is. You do not need to switch
  to debug and repeat a problem before you build a support bundle. The two files together never pass
  `DFIR_DEBUG_LOG_MAX_MB` (default 50); the oldest lines go first. The debug log is never written
  inside a case folder, so it never travels with a case export. `0` turns it off; read at startup.
- **Compute case sizes** button
- **Live AI test** — connectivity test with latency
- **Pre-flight check** — re-run startup diagnostics on demand

For repeatable capacity testing, run `npm run bench:storage -- --sizes=1000000,10000000
--query-runs=20` from `companion/`. It creates throwaway data outside the cases folder and emits one
JSON result per size with import events/second, cold-open latency, filtered-query p50/p95, export
duration and peak memory. Use the same event sizes, query-run count, hardware and filesystem when
comparing releases.
- **Per-case backup list** — state backups with one-click restore
- **State backup configuration** (backup before each synthesis on/off with
  `DFIR_STATE_BACKUP_BEFORE_SYNTH`, retention counts, interval)
- **Background-job limits** — durable history retention, total concurrency, and a per-case running
  cap. The per-case cap keeps one large investigation from occupying every worker.
- **Evidence integrity** — the result of the last chain-of-custody verification: which triggers are
  active, how long ago a case was last checked, how many artifacts verified clean, and any case whose
  evidence or custody log failed. See [Chain of Custody](chain-of-custody.md)
- **Host Clock Skew** — each host's measured clock offset from cross-tool timestamp anchors (events
  multiple sources independently timestamped), flagged once it exceeds 60 seconds. A host needs
  several consistent anchors before its offset is trusted; **↻ Re-measure** re-runs detection against
  the current timeline, and the **Align timelines** toggle projects every host onto a common time
  axis — affecting the Forensic Timeline, correlation windows, the evidence graph, and reports while
  it's on. Alignment never rewrites recorded evidence: each row keeps its original timestamp for
  display, alongside the corrected one. An analyst can manually override any host's offset; an
  explicit `0` pins that host's clock as already correct. Machines with the same short name in
  different domains are measured and aligned separately. A short name shares a row with a full name
  only when the case has one machine by that name, and when you have not dismissed the two as
  different hosts in Duplicate Hosts. An offset saved under the short name applies to that one
  machine; once the case has two full names with that short name, it applies only to the rows that
  carry the short name. Offsets saved before this version are not converted. The panel shows such
  a short-name entry on its machine's row ("saved under …") instead of as a host of its own, and the
  row's offset and the "would shift" count are the ones alignment applies.

    A **large** offset — beyond about two days — is measured and flagged but never applied on its
    own. A VM restored from an old snapshot can be months out, and a fictional offset that size
    would move a whole host's timeline, so the panel shows it as *measured but not applied* and
    waits for you to confirm the host's clock and type the offset in yourself.

    The panel also warns about a host whose **own** timestamps split across a huge gap — say 17 of
    214 events dated nine months before the rest. That check needs no second clock, so it still
    fires on a case with a single evidence source, where no offset can be measured at all. It is a
    warning only: nothing is corrected, and it is usually the first sign of a wrong VM clock.

    Finally, a timeline row whose **year** was adjusted at import says so under its timestamp, with
    the time it was imported as. Some sources (BSD syslog, Cisco ASA, Snort, a bare time column in a
    CSV) carry no year at all, so the import has to supply one and the merge re-anchors an obvious
    stray onto the case's dominant year. Only a guessed year is ever moved — a year read out of the
    record is evidence and is left exactly as recorded.

### Evidence integrity environment variables

| Variable | Default | Effect |
|---|---|---|
| `DFIR_CUSTODY_VERIFY_ON_OPEN_MS` | `14400000` (4h) | How long a case's verification stays fresh. Opening a case re-verifies it in the background unless it was checked within this window. `0` turns on-open verification off |
| `DFIR_CUSTODY_VERIFY_INTERVAL_MS` | `0` (off) | Interval for a sweep of **every** case, archived included. Off by default so an idle install does no background hashing — set it if you want unattended assurance across the whole store |

### Background-job environment variables

| Variable | Default | Effect |
|---|---:|---|
| `DFIR_JOBS_MAX` | `100` | Durable job rows retained per case; pruning removes only the oldest terminal rows, never active jobs or their separate analysis-run manifests |
| `DFIR_JOBS_CONCURRENCY` | `4` | Maximum jobs running across all cases |
| `DFIR_JOBS_PER_CASE` | `1` | Maximum jobs running for one case, preventing a busy case from starving the others |

- **Case Statistics** — per-case totals, per-source event breakdown, and import velocity
- **Large-import reliability** — atomic state-save retry count for big imports is tunable via `DFIR_ATOMIC_WRITE_RETRIES` (default 20, ~8.4s of retries) for setups where antivirus/search indexing can outlast the default retry budget on a large USN/MFT import

!!! tip
    The Diagnostics page is your first stop when something breaks. It shows the AI error count by type — auth errors = wrong key, billing errors = quota exceeded, rate limit = slow down — without ever showing your API key.
