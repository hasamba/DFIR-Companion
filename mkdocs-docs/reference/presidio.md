# Presidio & PII Masking

## What it is

The built-in anonymizer (see [AI Analysis → What the AI Sees](ai-analysis.md#what-the-ai-sees-anonymization)) tokenizes IPs, hostnames, usernames, domains, emails, paths, credit cards, phone numbers and national ID numbers with regular expressions. Regular expressions cannot find a **person's name** — there is no pattern for "this word is a name" — and that is the largest of the three gaps this optional layer closes; the other two are national IDs outside the Israeli format the local detector validates, and IBANs (see [What the Anonymization panel shows](#what-the-anonymization-panel-shows)).

[Microsoft Presidio](https://microsoft.github.io/presidio/) is an open-source PII-detection engine. Point the Companion at a Presidio Analyzer container you run yourself, and it scans the text the Companion is about to send to an AI provider, flagging anything its NER model recognizes as PII. This is an **extra** detector layered on top of the built-in one, not a replacement for it — leave `DFIR_PRESIDIO_URL` unset and nothing changes.

## Ordering: Presidio only ever sees masked text

The built-in anonymizer always runs **first**. Presidio scans the *already-tokenized* text — the version with `ANON_HOST_1`, `ANON_USER_1` and so on already substituted in — so it reports only what the regex layer missed, principally names.

Presidio scans only text that anonymisation has already masked. With anonymisation off for a case, Presidio does not run and every value reaches the model in clear; the panel says so. The missed-evidence review and the containment check use the same Presidio gate as every other AI call.

This still means Presidio receives the shape and content of your case: the timeline text, minus the values the built-in anonymizer already knows how to catch. **The Presidio URL must therefore be local** — a container on this machine or your own LAN, never a public/hosted endpoint. The Settings panel warns when the configured URL doesn't look like `localhost` / `127.0.0.1` / `::1` / `0.0.0.0`.

## Running the analyzer

The Companion never starts, stops, or manages the analyzer — that's yours to run. There are three ways to run it. All three give the same `/analyze` endpoint, and the Companion cannot tell them apart.

| You run the Companion… | Run the analyzer with | Set `DFIR_PRESIDIO_URL` to |
|---|---|---|
| with Docker Compose | the Compose profile | `http://presidio-analyzer:3000` |
| on the host, and you have Docker | the Compose profile (analyzer only) or `docker run` | `http://localhost:5002` |
| on the host, without Docker | Python | `http://localhost:5002` |

Whichever way you choose, starting the analyzer does **not** turn scanning on. Set `DFIR_PRESIDIO_URL` too — in `.env` or in **Settings → AI → Presidio** — and restart the Companion. Then press **Test connection**.

Every recipe below publishes the analyzer on `127.0.0.1` only. Presidio reads your case text, so do not publish it on all interfaces.

### With Docker Compose

`docker-compose.yml` ships an optional `presidio-analyzer` service. It is off by default, so a plain `docker compose up -d` does not download its ~1 GB image. Turn it on with the `presidio` profile:

```bash
# Companion and analyzer, both in containers
docker compose --profile presidio up -d

# Analyzer only, for a Companion you run on the host with npm
docker compose --profile presidio up -d presidio-analyzer
```

Stop it with `docker compose --profile presidio down`. A later `docker compose up -d` without the flag does not stop an analyzer that is already running. Setting `COMPOSE_PROFILES=presidio` in your shell or a `.env` next to the compose file has the same effect as the flag.

The service publishes `127.0.0.1:5002` on the host. The containerised Companion reaches it by its service name, `http://presidio-analyzer:3000`. The **not local** warning in Settings accepts that one name, because inside the Compose network it is the sibling container. Outside a Compose network the same name could resolve to another machine, so use it only from the containerised Companion.

### With `docker run`

```bash
docker run -d --name presidio-analyzer -p 127.0.0.1:5002:3000 \
  -e GUNICORN_CMD_ARGS="--timeout 120" \
  mcr.microsoft.com/presidio-analyzer:2.2.362
```

This exposes the analyzer's `/analyze` endpoint on `http://localhost:5002`. `GUNICORN_CMD_ARGS` is explained under [Configuration](#configuration).

### Without Docker (Python)

Use this when Docker is not available — for example on a Windows workstation where Docker Desktop is blocked or not licensed. You need Python **3.10 to 3.13**; Presidio 2.2.362 does not install on 3.14. Plan for about 1–2 GB of RAM and about 1 GB of disk for the language model.

The pip package contains the detection engine but **not** the small web server that the Docker image runs. That server is two files, `app.py` and `logging.ini`, in the Presidio repository. Download them from the release tag that matches the package.

**Linux / macOS:**

```bash
mkdir presidio-analyzer && cd presidio-analyzer
python3 -m venv venv
./venv/bin/pip install "presidio-analyzer[server]==2.2.362"
./venv/bin/python -m spacy download en_core_web_lg
curl -fLO https://raw.githubusercontent.com/microsoft/presidio/2.2.362/presidio-analyzer/app.py
curl -fLO https://raw.githubusercontent.com/microsoft/presidio/2.2.362/presidio-analyzer/logging.ini
./venv/bin/gunicorn -w 1 --timeout 120 -b 127.0.0.1:5002 "app:create_app()"
```

**Windows (PowerShell):**

```powershell
mkdir presidio-analyzer; cd presidio-analyzer
py -3.13 -m venv venv
.\venv\Scripts\pip install "presidio-analyzer[server]==2.2.362"
.\venv\Scripts\python -m spacy download en_core_web_lg
curl.exe -fLO https://raw.githubusercontent.com/microsoft/presidio/2.2.362/presidio-analyzer/app.py
curl.exe -fLO https://raw.githubusercontent.com/microsoft/presidio/2.2.362/presidio-analyzer/logging.ini
.\venv\Scripts\waitress-serve --listen=127.0.0.1:5002 --call app:create_app
```

The first start loads the language model and takes from several seconds to about a minute. Leave the window open: the analyzer stops when you close it. On Windows the `[server]` extra installs waitress instead of gunicorn, because gunicorn does not run on Windows. Waitress has no worker timeout, so the `--timeout` note below does not apply to it.

To check the analyzer before you configure the Companion:

```bash
curl -s http://127.0.0.1:5002/health
curl -s -H "Content-Type: application/json" -d '{"text":"Contact John Smith today","language":"en"}' http://127.0.0.1:5002/analyze
```

The second command should return a `PERSON` finding with `"start": 8, "end": 18`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DFIR_PRESIDIO_URL` | _(unset)_ | Base URL of the Presidio Analyzer, e.g. `http://localhost:5002`. Empty/unset = the layer is off and every code path around it is skipped. |
| `DFIR_PRESIDIO_MIN_SCORE` | `0.6` | Confidence floor, 0–1. A blank or non-numeric value falls back to the default; anything outside `[0, 1]` is clamped rather than rejected. |
| `DFIR_PRESIDIO_TIMEOUT_MS` | `60000` | Budget for **one** `/analyze` request, not for a whole scan — scans are split into 50,000-character chunks and each chunk gets the full budget. Blank, non-numeric, zero or negative falls back to the default. |

The budget has to cover **queueing**, not just analysis. The official image runs a single worker (`WORKERS=1`), so concurrent scans serialize: measured on the stock container, a 50,000-character chunk takes ~1.7s on its own and ~9.6s with five other scans in flight — the same request, 5.8x slower. That is why the default is 60s rather than something close to the idle figure.

It also matters that aborting a scan does not stop it. An HTTP client giving up does not cancel the analyzer's work, so a scan that times out keeps occupying the worker — which is how a budget set too close to the idle time turns one slow moment into a run of failures. For that reason a timed-out scan is **not retried**: the retry would queue behind the scan just abandoned and be slower than the attempt before it, so the failure is surfaced on the first timeout rather than after four budgets. Other scan failures, such as a refused connection, are still retried — nothing was left running on the other end.

A timeout says it timed out, and deliberately does **not** claim the analyzer is reachable. The same budget expires whether the analyzer is merely busy or the connection is hanging — a wrong port, a black-holing firewall — and the client has no evidence either way, so the message names both possibilities instead of sending you to the wrong one.

Raise `DFIR_PRESIDIO_TIMEOUT_MS` if you run the analyzer on a slow box, share one between analysts, or see timeouts in the log. Giving the container more workers addresses the same problem from the other end.

The analyzer has a timeout of its own. gunicorn — the web server in the Docker image and in the Linux Python recipe — stops a worker that spends more than **30 seconds** on one request, by default. That is shorter than the Companion's 60-second budget, so a slow scan can die on the analyzer side and reach the Companion as a broken connection. Every recipe on this page sets `--timeout 120` for that reason. Keep the analyzer's timeout above `DFIR_PRESIDIO_TIMEOUT_MS`: if you raise one, raise the other.

Both are also editable in **Settings → AI → Presidio**, alongside a **Test connection** button. It sends a fixed, synthetic sample string (never anything from your case) to the currently-typed URL and reports **Connected** or **Failed** with the reason — nothing more. It answers only "can the Companion reach this analyzer", which is the question you have when you're setting the URL.

## What the Anonymization panel shows

The panel's category list ends with a **Real names (people)** row, because that category is the one no local detector can provide: `PERSON` tokens are minted only from Presidio findings. With `DFIR_PRESIDIO_URL` unset the row is greyed as *needs Presidio* and cannot be ticked — there is nothing to switch on. With the layer configured the row becomes a live, per-case switch reading *via Presidio*. A note under the list explains which masking depends on the layer, in the terms below.

**Turning the layer off for a case.** Unticking that row stops Presidio scanning for that case only, takes effect immediately, and needs no restart — `DFIR_PRESIDIO_URL` stays configured, so ticking it again resumes scanning. This is the switch to reach for when the analyzer is down, too slow, or flagging noise mid-investigation; clearing the URL instead would mean editing `.env` and restarting the server, and would throw away the configuration you want back. The trade is real and the panel says so: with the switch off, names, non-Israeli national IDs and IBANs reach the model unmasked and no approval gate fires. Everything else is still masked by the built-in patterns. Flipping it either way is recorded in the case activity log, so the case record shows when coverage changed.

**Whether the analyzer is actually up.** Configured and reachable are two different facts, and the row used to show only the first — with `DFIR_PRESIDIO_URL` set it read *via Presidio* whether or not anything answered at that URL. Opening the panel now probes the configured analyzer, and a dead one turns the row red: *analyzer unreachable*, with a **retry** beside it and a note naming the URL, the error, and the two ways out. Nothing is saved by the probe — an outage is not a reason to change the case's configuration — so the switch stays wherever you left it, and a retry that finds the container back up clears the warning without reopening the panel. The probe uses the same synthetic sample as **Test connection**; nothing from the case is sent.

Three kinds of PII are **only** ever found by Presidio, and go undetected without it:

| Undetected without Presidio | Why the built-in layer misses it |
|---|---|
| Real names | There is no pattern for "this word is a name" — `PERSON` has no local detector at all. |
| National IDs other than Israeli (US SSN, UK NINO, ES NIF, IT fiscal code, AU TFN, SG NRIC/FIN) | `NATID` is local, but its detector validates the Israeli Teudat Zehut check digit, so it only fires on Israeli IDs. |
| IBANs | No local detector; Presidio's `IBAN_CODE` findings are masked as `ANON_OTHER_n`. |

The eleven checkboxes above the names row are all built-in detectors and stay available either way. For **Credit cards**, **Phone numbers** and **Emails**, Presidio only adds recall on formats the local patterns miss (Luhn + issuer prefix; E.164, Israeli and separated NANP; the email regex) — it does not provide them, so switching Presidio off does not stop those values being masked.

Until Presidio is configured, a value you already know can be masked by adding it under **Custom entities** — a name with category `PERSON`, an IBAN or anything else with `OTHER`. The list also takes wildcard patterns (`prod-*`) and IP ranges (`10.20.0.0/16`); see [Custom entities](ai-analysis.md#custom-entities-exact-values-patterns-and-ip-ranges).

## The approval flow

The first time an AI call reaches a value Presidio has flagged that this case has not seen before, the call does **not** go out. What happens next depends on how the call was triggered:

- **Interactive calls** — Watson, summaries, explain-event, remediation plans, and similar on-demand actions — fail with **HTTP 409**, and the dashboard immediately opens the anonymization panel's approval list so you can resolve it right there.
- **Imports** (CSV/log) are fire-and-forget: the request already answered `202` before the AI work runs in the background, so there is no synchronous 409 to catch. Instead, the whole import is scanned by Presidio **once, up front** (not once per internal batch, so a large file produces a single approval round trip rather than one per chunk), the pending findings are written to the case's state store, the background failure is broadcast as an AI-status error, and the dashboard reloads the approval panel from that store. If the import was too large to scan in full, the truncated character count is logged rather than the scan silently passing as complete.

    That up-front scan covers **both halves of what each batch actually sends**: the imported file *and* the case-state summary (existing findings, open threads, recent timeline events, known IOCs) that is prepended to every batch prompt. One thing it cannot cover: an import runs in batches, and each batch merges its results back into the case before the next one, so batch 3's prompt carries a summary that batches 1 and 2 revised — text that did not exist when the up-front scan ran. Those revisions are model output derived from payload text that *was* scanned, and the next non-import AI call (Watson, synthesis, explain-event, screenshot analysis) scans its own prompt including the then-current summary, so anything genuinely new surfaces there. Scanning it any earlier would mean one approval round trip per batch, which is the behaviour the up-front scan exists to avoid.

Either way, the panel lists each flagged value with two buttons:

- **Hide from AI** — the value is added to the **Custom entities** list in the same Anonymization panel. From then on it is tokenized like anything else the built-in anonymizer catches, restored in the answer you see, and never asked about again. Because it lands in the custom list rather than the read-only auto-detected one, you can edit or remove it later like any entity you added by hand.
- **Leave visible — not PII** — the value joins the suppression list instead. It is never tokenized and never asked about again — but note this only means an analyst judged it a false positive here, not that it's guaranteed harmless elsewhere.

    Both buttons name what happens to the *value*, deliberately. An earlier pair labelled **Approve** / **Not PII** was ambiguous in the one direction that matters: the gate is holding an AI call, so "Approve" reads naturally as "approve the send" — the exact opposite of what it does.

Once every flagged value is resolved, re-run the action (or re-import the file) and it proceeds.

## Tuning

- Getting flagged constantly on things that aren't PII? Raise `DFIR_PRESIDIO_MIN_SCORE`. The default of `0.6` already sits above the scores Presidio gives its weakest guesses. Only findings whose entity type is on the allow-list above ever reach you, so the floor is about *confidence*, not about which kinds of PII are considered.
- One specific false positive, otherwise happy with the threshold? Use **Leave visible — not PII** on that value rather than raising the global floor.

## Fail-closed behaviour

With `DFIR_PRESIDIO_URL` set but the container unreachable (not started, wrong port, network issue), **AI calls fail** — they do not silently proceed as if Presidio had found nothing. An analyst who turned this on is trusting that names are being caught; silently skipping the scan would violate that trust.

A synthesis, a deep pass, a second opinion and a second look with re-synthesis check the analyzer **before** they start. The check sends the synthetic sample, not case text. When the connection is refused or the answer is unusable, the check runs once more after 3 seconds. Then the run stops, before the backup and before a second look promotes any row. If possible duplicate hosts also hold the case, the same message gives their number. When a check gets no answer in 5 seconds, the run continues, because the analyzer can be busy with another scan. The scan of the finished prompt then decides.

When the analyzer does not answer during an AI call, the call stops after one attempt. That scan is not retried, and no unscanned text reaches the model. The AI status pill shows: *Presidio is not reachable at &lt;url&gt;. The AI call did not run.* Two buttons appear beside it:

- **Retry Presidio** checks the analyzer again and starts **AI Re-synthesize** if it answers.
- **Continue without Presidio for this case** unticks Presidio for this case only, then starts **AI Re-synthesize**. Real names are then not detected, but the built-in masking (IPs, hosts, users, secrets) stays on. No restart is needed. The case activity log records the choice. Tick Presidio again in the Anonymization panel when the analyzer is back.

The Anonymization panel warns before that happens: it probes the analyzer when you open it, so an outage shows on the **Real names (people)** row rather than waiting for the next AI call to fail.

Clearing `DFIR_PRESIDIO_URL` also disables the layer, but it needs a restart.

## What Presidio detects, and what's deliberately ignored

Findings are mapped through a **strict allow-list** — an entity type not in this table is dropped outright, never swept into a generic catch-all:

| Presidio entity | Becomes |
|---|---|
| `PERSON` | `ANON_PERSON_n` |
| `CREDIT_CARD` | `ANON_CARD_n` |
| `PHONE_NUMBER` | `ANON_PHONE_n` |
| `EMAIL_ADDRESS` | `ANON_EMAIL_n` |
| `US_SSN`, `IL_ID`, `UK_NINO`, `ES_NIF`, `IT_FISCAL_CODE`, `AU_TFN`, `SG_NRIC_FIN` | `ANON_NATID_n` (folded into the same national-ID category as the built-in Teudat Zehut detector) |
| `IBAN_CODE` | `ANON_OTHER_n` |

**Deliberately dropped, on purpose:** `DATE_TIME`, `LOCATION`, `URL`, `NRP`, and anything else Presidio's model tags that isn't in the table above. `DATE_TIME` is the reason this is an allow-list rather than a deny-list — a DFIR timeline is almost entirely timestamps, and mapping it would tokenize every event time in the case. `LOCATION` and `URL` are similarly destructive to forensic text, and `NRP` (nationality/religion/political-affiliation) isn't a category this tool masks.

A finding that fires on an anonymization token itself (Presidio's NER occasionally tags something like `ANON_USER_1` as a name) is also discarded rather than re-tokenized.
