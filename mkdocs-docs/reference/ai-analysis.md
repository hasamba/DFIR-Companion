# AI Analysis

## The AI Runs, One by One

DFIR Companion never makes "one big AI call". The work is split into separate runs, each with its own job, its own cost, and its own trigger. Most of them you never have to think about — they fire on their own. Two of them (**2nd opinion**, **deep pass**) you spend money on deliberately, when a case earns it.

| Run | Trigger | Roughly what it costs | What you get |
|-----|---------|-----------------------|--------------|
| **Screenshot OCR** | automatic, on capture | free — runs locally | searchable screenshot text; redaction before upload |
| **Extraction** | automatic, after import | one call per batch of files/screenshots | forensic events (the timeline) |
| **Synthesis** | automatic + **AI Re-synthesize** | one call | findings, MITRE, attacker path, questions, next steps |
| **Second look** | **Run second look** button | the search is free; one call if you let it re-synthesise | raw evidence pulled up; collection leads |
| **Deep reasoning** | 🧠 checkbox, before a run | the same call, plus thinking tokens | the same outputs, reasoned harder |
| **Second opinion** | **2nd opinion** button | up to three calls | a rival model's disagreements, to accept or reject |
| **Deep pass** | on demand (dashboard / API / CLI) | many calls — the expensive one | conclusions drawn from *every* graded event |
| **Missed evidence review** | **Missed evidence** button | about a penny for a whole case's archive | a ranked read of the rows nothing else looks at; you tick what to keep |

### 1. Screenshot OCR

**Why we need it.** Two reasons, both about text sitting inside pixels. First, a screenshot of a console contains hostnames, usernames and IPs that anonymization cannot tokenize because they are not text — OCR finds them and blacks them out before the image is uploaded to an external vision provider. Second, it makes screenshots searchable.

**What it's good for.** "I know I saw that hash / that error / that hostname on a screenshot somewhere."

**When to use it.** Never manually — it runs by itself, locally (Tesseract), after every capture. Nothing leaves the machine and no AI provider is involved. To backfill an older case: `npm run ocr-index -- <caseId>`.

**If OCR cannot read a screenshot.** The screenshot is not sent, and the analysis stops with an error. This also happens when the OCR engine does not start within 2 minutes, does not finish reading one screenshot within 5 minutes, or stops while it reads one (the analysis then stops at once, not after the 5 minutes). The error message gives the reason. To continue, fix OCR, point vision at a local vision model, or turn anonymisation off for the case.

**Where the OCR language file comes from.** OCR needs the English language file `eng.traineddata`. If `DFIR_OCR_CACHE` names a folder, OCR uses that folder. Otherwise it reads the file from the install folder when it is there (in the portable Windows build, the folder that holds the EXE). If the file is not there, the first OCR downloads it into a folder under the system temp folder. On a machine without internet access, put `eng.traineddata` in the `DFIR_OCR_CACHE` folder (or next to the portable EXE). The AppImage is read-only, so there use `DFIR_OCR_CACHE`.

**Settings.** `DFIR_OCR_SEARCH` (full-text search, on by default; set to `off` to disable), `DFIR_OCR_DEBUG` / `DFIR_OCR_DEBUG_DIR` (log each redaction and dump the redacted copies for inspection). The redaction half only runs when an external provider is configured, and follows your anonymization settings (`DFIR_ANONYMIZE`).

### 2. Extraction — evidence into events

**Why we need it.** Screenshots and log files are not a timeline. Extraction is what turns them into dated **forensic events**: a timestamp, a description, a severity, and structured fields (asset, process, hash, IOC references).

**What it's good for.** Everything downstream. Nothing else in the tool works without a timeline.

**When to use it.** Automatic — after each import, and once enough new screenshots have accumulated. Screenshots need a **vision** model; CSV and log triage are text-only and run on the synthesis model.

**How screenshots are batched.** Screenshots are analyzed in batches of four, in the order they were taken. A navigation or tab switch sends the current batch early, and a batch that is not full is sent after about five minutes. Batches do not overlap: each screenshot is sent in one batch only. Screenshots marked as duplicates are kept as evidence but are not sent for analysis. So if one page or artifact is captured across several screenshots, it can fall into two batches, and the AI reads each part separately. This is by design. The batch size is fixed; there is no setting for it.

**If a batch of screenshots fails.** A rate limit (HTTP 429) or a timeout is retried a few times at once. If the batch still fails, the header shows the error and those screenshots are kept as still owed. Later batches are analyzed as normal. The Companion then retries the failed screenshots in the background, up to three times, with a wait between tries. If all three tries fail (for example a bad API key or a removed model), it stops retrying. The screenshots stay owed, and the Diagnostics page still counts the case as a failed analysis. Fix the cause, then turn AI off and on again for the case to retry them. If you do not want those screenshots analyzed, press **Skip screenshots** next to the AI status. The error clears and the screenshots are not retried. They stay saved as evidence, but the AI never reads them. The button tooltip shows the last error, so you can see whether new screenshots will fail the same way. The case activity log records which screenshots you skipped. A screenshot whose image file cannot be read (for example, it was deleted from the case folder) is skipped and written to the server log. The other screenshots in its batch are still analyzed, and the skipped one is not retried.

**After a restart.** Screenshots that were waiting for a full batch when the Companion stopped are not lost. About five minutes after the Companion starts, it analyzes them for every case that has AI on.

**Pausing AI during a catch-up.** If you turn AI off while it is catching up on screenshots, it stops after the current batch. The rest are analyzed when you turn AI on again.

**Settings.** `DFIR_VISION_PROVIDER` / `DFIR_VISION_MODEL` / `DFIR_VISION_KEY` / `DFIR_VISION_BASE_URL` (screenshots), `DFIR_AI_SYNTH_*` (CSV and log triage), `DFIR_AI_TIMEOUT_MS`, `DFIR_AI_MAX_TOKENS`, `DFIR_AI_CONTEXT_TOKENS`, and `DFIR_AI_SYSTEM_PROMPT_FILE` / `DFIR_AI_CSV_PROMPT_FILE` / `DFIR_AI_LOG_PROMPT_FILE` to override the prompts.

### 3. Synthesis — the normal run

**Why we need it.** Extraction produces rows; nobody draws a conclusion from rows. Synthesis is the one call that reads the whole in-scope forensic timeline at once and says what actually happened.

**What it's good for.** Named **findings**, **MITRE ATT&CK** techniques, the **attacker path**, **kill chain** coverage, **key investigative questions** and **recommended next steps** — i.e. the report.

**When to use it.** It runs on its own after analysis, and you can force it with **AI Re-synthesize** whenever you have added evidence, changed the scope window, or marked false positives.

!!! note "Skip-if-unchanged"
    Synthesis is skipped automatically if nothing in the timeline changed since last time. A change to an event's host, process, parent process, network connection or source count counts as a change, even when its description is the same. Click **AI Re-synthesize** → **Force** to override.

**How big the prompt may be.** `DFIR_AI_CONTEXT_TOKENS` (**Context tokens** in Settings) is an approximate size limit, not an exact token count. The Companion counts about 4 characters per token when it picks rows, and dense evidence can be more than twice that in real tokens. When a model refuses a synthesis prompt as too long, synthesis sends it once more at about half the size. The coverage line then says how many timeline rows were left out because the model refused the larger prompt. If the model refuses again, the run fails and you must lower the setting or `DFIR_AI_SYNTH_MAX_EVENTS`. The coverage line shows the input token count the provider reported. If the provider reports none, it shows an estimate (`~`). A local server that cuts text silently, without an error, is **not** detected. Set a lower value for such a server.

**Watson does the same.** When a model refuses a Watson prompt as too long, Watson cuts the forensic timeline in its prompt and sends it once more. The card says how many events Watson used. This also applies when the refusal comes after a lookup: Watson then answers with one lookup at most on the smaller timeline. The refused call does not use up a lookup. If the model refuses again, Watson says so, and you must lower `DFIR_AI_CONTEXT_TOKENS` (then restart) or `DFIR_AI_SYNTH_MAX_EVENTS`, or choose a model with a larger window. Each new question starts at the full size, so a model with a small window gets one refused request for each question.

**If the safety filter stops a run.** A model's safety filter can stop a synthesis answer partway. Today only the Claude Code provider reports this stop. Synthesis then asks the same model again, up to `DFIR_AI_SYNTH_SAFETY_RETRIES` times (default 1). If the model is still stopped, the run moves once to the fallback synthesis model (`DFIR_AI_SYNTH_FALLBACK_MODEL`) and stays on it for the rest of that run. The Investigation Log line says whether the model passed on a retry or the fallback wrote the run, and how many stops occurred. When the fallback wrote the run, the Findings card also shows an amber line under the synthesis model: it names the model that was stopped, how many times, and the fallback model that wrote the findings. The synthesis run record carries the same fact as a warning, and the report's model-performance footnote (shown when `DFIR_REPORT_MODEL_PERF` is on) says the model was the fallback. A run the synthesis model answered, including one that passed on a retry, shows no notice. With no fallback set, you get one clear error that names both settings. The deep pass follows the same rule for each batch it reads (see [Deep pass](#7-deep-pass-read-everything)). The second-opinion model (B) and replays retry, but never switch to the fallback. See [Settings → AI](settings.md#ai).

**Adversary-emulation context.** When a row in the scoped forensic timeline shows a Caldera sandcat agent, synthesis gets one extra block. The block names each host (up to five) and tells the model to weigh this when it judges exercise against real compromise. It is not proof of an exercise: a real attacker can also run Caldera. The block reads the forensic timeline only, never the super-timeline. Synthesis computes it each time it runs, so cases imported before this change get it too.

**Leads for the model.** Synthesis gets two extra lead blocks. **Host activity spikes** name the hosts far busier than their peers, or than their own usual rate, with the rows to check. **Entry candidates** name the programs started just before the first script write on each host, plus console-history downloads marked time unknown. Both read the forensic timeline only.

**Initial access.** When the timeline shows attacker activity, synthesis is asked to record the earliest observed attacker access as its own finding, even when the origin is unknown. It is titled *Initial access* only on evidence of entry: an external source, a host with no other activity in the case, or an inbound delivery such as phishing. Otherwise, for example an access from a managed host, the title reads *First observed attacker access*. The organisation's own VPN address is not external evidence, and a lone alert that other evidence contradicts does not count. Missing source telemetry caps the finding's confidence below 60 and marks the entry as inferred. The finding is left out when no entry is visible or the evidence does not support one, for example when the timeline starts after the entry; the gap is recorded under uncertainties instead. Before it answers the initial access vector as unknown, synthesis reads the parent command line of the earliest confirmed attacker event, and the parent's own process-creation row when it was sent, and says what they show.

**Compromised hosts.** Before synthesis calls a host not compromised, it checks the events it was sent for that host: account creation, remote sessions, or tooling tied to the attacker. If it finds any, the host is listed as compromised or unresolved. If it finds none, the answer reads "no attacker activity in the events shown", not "not compromised".

**Simulation verdict.** Sometimes the synthesis concludes that the case is an authorized attack simulation. One finding states that verdict at confidence 80 or more. The attack findings are then capped at Medium and marked "simulated — pending owner confirmation". Persistence on the host keeps its severity. A verdict finding at confidence 25 to 79 also counts, but only when the case summary states the verdict in plain words. A summary that contests the verdict does not count, for example one that says "but", "whether", "unconfirmed" or "real intrusion" in a sentence about the exercise. A sentence about the exercise with a soft word such as "may", "could", "if", "until" or "confirm" blocks the verdict by default. It does not block only when it is a plain follow-up and has no word about the verdict. Plain follow-ups are: reset or reimage the lab hosts, write the report, schedule the next exercise, keep the logs, collect memory, or tune the detection rules. For example, "If the exercise repeats, collect memory as well" does not block the verdict. "Contact the SOC to confirm the exercise" blocks it. These caps show "verdict from summary". To undo the cap, click **Treat as real intrusion** on the verdict finding.

**Echo-only commands.** Some findings cite only process rows that run `cmd /c echo …` and print text, plus file traces of that program. These findings are capped at Medium with the reason "echo only, no effect". A row with `%`, `!`, a pipe, a redirect, `&`, `^`, brackets or `/k` keeps its grade. The rows keep their own severity. For the other finding caps, see [Advanced → Finding Severity Caps](advanced.md#finding-severity-caps).

**Settings.** `DFIR_AI_SYNTH_PROVIDER` / `DFIR_AI_SYNTH_MODEL` / `DFIR_AI_SYNTH_KEY` / `DFIR_AI_SYNTH_BASE_URL` (a separate, stronger model than the vision one is the recommended setup), `DFIR_AI_SYNTH_MAX_EVENTS` (how many timeline rows fit in the prompt — default 600), `DFIR_SYNTH_INCLUDE_INFO=1` (give Info-severity events prompt space too; off by default), `DFIR_SYNTH_GROUP*` (collapse repeated detection bursts into one row so more of the case fits), `DFIR_AI_SYNTH_PROMPT_FILE`.

### 4. Second look — chasing the questions synthesis just asked

**Why we need it.** Synthesis only ever sees a *sample* of the case: a prompt holds a few hundred rows, while the raw super-timeline can hold hundreds of thousands. The evidence that answers synthesis's own open questions is often in the rows it was never shown.

**What it's good for.** Cases with a large raw super-timeline behind a small forensic timeline — exactly where a quiet recon-or-exfil phase hides.

**When to use it.** Press **Run second look** after a synthesis has left you with open questions. It used to run by itself at the end of every synthesis; it no longer does, because it was the only automatic thing that **wrote rows into your forensic record**, and that is a decision you should make rather than discover.

It takes the case's open hypotheses, unanswered key questions, top connecting IOCs and the model's own "I wasn't shown X" requests, turns them into keyword searches, runs them against the raw record, and pulls up any matching events — tagged so you can see which question pulled each one, and badged **✓ Promoted** in the timeline. When a search matches nothing anywhere, that is a **collection lead**: a gap in what you collected, not a gap in the analysis.

**Tracking a collection lead.** After a run, the panel lists the leads it left, and they are still there after a page reload. Each one has a **Track as collection task** button. Pressing it adds a task to the Playbook with the request text, the terms it searched, and the synthesis run whose questions asked for it. Pressing it again, or from a second tab, does not make a second task: the lead shows **✓ Tracked as T004** with the task's status instead. A lead stays on the panel until the next synthesis or second look replaces it. A task you made from it stays in the Playbook.

**Before you press it**, the panel tells you how many searches it would run and roughly how many rows it would write into the case. The search itself costs nothing — it is keyword matching, not a model call. Only the re-synthesis afterwards costs anything, and you can turn that off, though leaving it on is the default so your conclusions never fall behind your record.

**What it will not do.** It promotes at most a dozen rows per question, and stops after three repeats of the same detection — one noisy rule cannot fill the record. A row it holds back is not deleted: it stays in the raw archive, searchable. Selection by model judgement was tried and rejected; on a real case, ranking by relevance predicted which rows a finding would cite no better than chance.

**Settings.** None. The caps are fixed and deliberately conservative. It only has something to search if the case has a super-timeline.

### 4a. Missed evidence review — reading what nothing else reads

**Why we need it.** The content tagger gets one chance, at import, to lift a row above `Info`, and it only lifts what its rule set names. Everything else drops out of the forensic timeline and no rule written later can reach back for it. An attack class with no matching rule stays invisible for the life of the case.

**What it's good for.** Answering "what did the grading miss?" for a whole archive, cheaply, without changing anything.

**When to use it.** Press **Missed evidence** when you want a second read of the rows the AI never sees. It grades them with a decision model — a model that returns a grade and a confidence instead of prose — and ranks them. An ordinary press reads up to 2,000 rows; **Read every row** covers the whole archive and tells you the cost first.

**Reading it costs you nothing but the run.** Grading changes no case data at all — press it as often as you like. Nothing moves until you tick rows and promote them.

**Promoting a row.** Tick the rows worth keeping and promote them. Each one is copied into the forensic timeline, which is the record the AI reads, so a promoted row can appear in the next synthesis, in findings and in the report. A row you promote carries:

- **The severity the model gave it.** The grade in the table becomes the row's severity. That is the point: an `Info` row is invisible to synthesis, so a promotion that kept the old grade would change nothing.
- **A note saying a model graded it** — the review it came from, the grade, the confidence and the model's name, on the row itself. Six months later nobody has to guess whether an analyst, a tagger rule or a model set that severity.
- **Its old severity, if that was higher.** A promotion can only raise a severity, never lower one.

Rows already in the forensic timeline are skipped, not refused — the rest of your selection still goes through, and the reply says what was skipped and why. Sandbox rows are refused: you picked the row, but a model picked the grade, and a model's opinion of sandbox behaviour does not belong in the incident chronology.

Promoting does not re-run the AI. Press **AI Re-synthesize** when you have finished picking.

**Read it with the confidence column.** The grade says what; the confidence says whether to trust it. A Medium at 0.9 is worth your time; a Medium at 0.3 is the model admitting it is guessing.

**What will fool it.** Your own collection kit. On one real archive, 39 of the 45 rows it graded Medium or above were the agent's own binary and service, or detection-pack rule files whose names read like the tools they hunt — `…pypykatz_cred_dump_lsass_access.yml` is a rule, not Mimikatz. The panel scores each row for that and hides the obvious ones by default.

**Settings.** `DFIR_JEV_ENABLED` turns it on (off by default). On the OpenRouter provider a blank `DFIR_JEV_KEY` reuses the OpenRouter key you already have; the field tells you whether there is one to reuse.

### 5. Deep reasoning — the 🧠 checkbox

**Why we need it.** On a multi-hop case, the difference between a shallow finding and a correct one is the model being allowed to think before it writes. Deep reasoning gives the synthesis model an extended thinking budget (Chain-of-Thought).

**What it's good for.** Complex, multi-host, multi-stage cases; findings that look thin or that miss the link between two hosts.

**When to use it.** Tick 🧠 in the toolbar *before* clicking **AI Re-synthesize** or **2nd opinion** — it applies to the next run on this case only, no `.env` edit and no restart. It is slower and costs extra output tokens, so leave it off for routine re-syntheses. It needs a synthesis (or second-opinion) model on Anthropic, OpenRouter, Ollama or Claude Code; on any other provider the box is greyed out and its tooltip names the provider that does not support it. On Ollama the box sets the model's reasoning effort to high; with the box off, every Ollama call asks for low effort, so a reasoning model such as GLM does not spend its whole output limit thinking.

**If a run stops at the output limit.** A reasoning model's hidden thinking counts against `DFIR_AI_MAX_TOKENS`. When a synthesis reply is cut off, the run fails at once with a message that names the limit and, when the provider reports it, how much of it went on thinking. Raise **AI max tokens** in Settings and restart, or choose a model that reasons less.

**Settings.** `DFIR_AI_SYNTH_THINKING_TOKENS` — the global default budget for *every* synthesis (unset = off). The checkbox is the per-run override; when you tick it without setting the variable, it uses 8000 thinking tokens.

### 6. Second opinion — a rival model

**Why we need it.** A model's mistakes are systematic, not random: re-running the same model gives you the same blind spot twice. A different model, ideally from a different vendor, disagrees in useful places.

**What it's good for.** Quality assurance before you commit to a report, and any finding you would be uncomfortable defending to a client.

**When to use it.** Click **2nd opinion** when the case is essentially done. It runs up to three calls: it first refreshes the primary synthesis if the timeline moved (so you compare two *current* views, not a stale one against a fresh one), then re-analyzes the case with the second model **without writing anything**, then diffs the two and hands each disagreement to a **referee**, which annotates it with a rationale and a recommendation. See [Second AI Opinion](#second-ai-opinion) below for the accept/reject workflow.

**When the run finishes.** If you are idle, the dashboard jumps to the 2nd opinion panel in Findings and opens it. If you are typing, it shows a toast instead and does not move the page. If the tab is in the background, it jumps when you come back. The panel keeps a *Run finished HH:MM — N disagreements* note until you dismiss it.

**Who is who.** Model **A** is the model that wrote the current findings. The panel names the model that actually answered: if the synthesis model's safety filter stopped it and the fallback model wrote the findings, model A is the fallback. The default referee still runs on the synthesis model and carries its name. Model **B** is the second-opinion model that re-analyzes the case. The **referee** judges each disagreement between A and B. It sees the forensic events each disputed finding cites, so it judges from evidence rather than from the two summaries alone. By default the referee is model A. Set it to `same-as-b` and model B judges its own findings. Set it to a third model for a neutral referee. The panel header names all three.

**Settings.** `DFIR_AI_SECOND_OPINION_MODEL` — required; the button stays hidden until it is set. Prefer a model from a **different provider**. `DFIR_AI_RECONCILE_MODEL` (with `_PROVIDER`/`_KEY`/`_BASE_URL`) picks the referee — blank = model A, `same-as-b` = model B, anything else = that model. In the dashboard: **Settings → AI → Referee for 2nd-opinion verdicts**. `DFIR_AI_RECONCILE_PROMPT_FILE` overrides the referee prompt.

### 7. Deep pass — read everything

**Why we need it.** Prompt size is finite and row count grows with the number of hosts. Measured on real engagements, a 12-host case needs about 5 prompts' worth of rows and a 14-host case about 13 — so on a big case, normal synthesis reads a fraction of the graded evidence and never knows what it missed.

**What it's good for.** Large, multi-host cases; a case where an entire host or an entire attack phase is suspiciously absent from the findings; the moment before a final report on a big engagement.

**When to use it.** On demand, when the synthesis coverage line tells you events were left out — and knowingly, because it is the expensive run. Always preview first: the preview makes no AI calls and reports, for your actual case, how many events, rows, batches and tokens each severity floor would cost, so you pick the floor against real numbers rather than guessing.

Batches only ever report **observations** — what happened, on which host, when, and which event ids it rests on; they are forbidden from issuing verdicts, precisely so thirteen batches cannot invent thirteen conflicting attack stories. A row that stands for a burst names its hosts (four, then a count) and the commands that differ, as in synthesis. Exactly one final synthesis call draws every conclusion. The run is cancellable between batches, and nothing is written until that final call succeeds — an aborted run leaves the case untouched.

**Where it is.** The **Deep pass** toolbar button, or the *Deep Pass* section between Findings and the Forensic Timeline. Opening it measures the case and shows one row per floor — events, prompt rows, batches and estimated input tokens — and you pick the floor there; nothing is spent until you press *Run deep pass*. While it runs, the current batch is shown next to a *Cancel* button and the Re-synthesize / 2nd-opinion buttons are locked, because a deep pass ends in a synthesis of its own and starting another would overwrite it. The result names the floor, events, rows, batches and observations — and, if any batches failed, says so in red: that run read **less** of the case than the numbers suggest. It survives a page reload.

**If a model refuses a batch as too long.** The batch is sent again as two halves, so no row is skipped. If a half is still refused, the batch counts as failed and the server log names the setting to change (`DFIR_AI_SYNTH_MAX_EVENTS`). The estimated input tokens in the preview are an estimate for dense evidence, not a provider's count. It counts the batch reads: the rows as they are sent, plus the system prompt once per batch. A floor with more than 200 rows is estimated from 200 of them. The final synthesis is not included, and neither are the extra calls that shorten a very long list of observations.

**If the safety filter stops a batch.** Each batch is read the way synthesis is. The synthesis model is asked again, up to `DFIR_AI_SYNTH_SAFETY_RETRIES` times. If it is still stopped, that one batch is read on the fallback synthesis model (`DFIR_AI_SYNTH_FALLBACK_MODEL`), and the next batch starts on the synthesis model again. The result card, the job and the run record say how many batches the fallback model read and name it. With no fallback set, the stopped batch counts as failed and the server log names the setting. A deep pass run on a model you chose for that run never switches to the fallback.

The same thing from the command line, or over HTTP:

```bash
# In the companion/ folder:
npm run deep-pass -- <caseId>                   # preview only — no AI calls, no spend
npm run deep-pass -- <caseId> --floor Medium    # run it
```

There is also an API: `GET /cases/:id/deep-pass/preview` and `POST /cases/:id/deep-pass` (`{"minSeverity":"Medium"}`). A closed or archived case is refused — reopen or restore it first.

**Settings.** `DFIR_DEEP_PASS_MAX_BATCHES` (default 30 — a run needing more is refused *before* spending anything, and the error names a floor that would fit), `DFIR_AI_SYNTH_MAX_EVENTS` (rows per batch), `DFIR_AI_OBSERVE_PROMPT_FILE` (the batch prompt). Info-severity events are never included.

---

## AI Providers

DFIR Companion supports multiple AI backends:

| Provider | Setting |
|----------|---------|
| **OpenAI** | `DFIR_VISION_PROVIDER=openai` |
| **Anthropic (Claude)** | `DFIR_VISION_PROVIDER=anthropic`, key in `DFIR_AI_KEY_ANTHROPIC`. Claude in Microsoft Foundry uses the same provider with the Foundry address — see [Cloud AI platforms](settings.md#cloud-azure) |
| **OpenRouter** | `DFIR_VISION_PROVIDER=openrouter` |
| **Google Gemini** | `DFIR_VISION_PROVIDER=gemini` |
| **Ollama** (local) | `DFIR_VISION_PROVIDER=ollama`, `DFIR_VISION_BASE_URL=http://localhost:11434/v1` |
| **LiteLLM** (proxy) | `DFIR_VISION_PROVIDER=litellm` — counts as external unless the model is listed in `DFIR_AI_LITELLM_LOCAL_MODELS` (see below) |
| **Azure OpenAI** | `DFIR_VISION_PROVIDER=azure` — the Azure **deployment name** goes in the model field. See [Cloud AI platforms](settings.md#cloud-azure) |
| **AWS Bedrock** | `DFIR_VISION_PROVIDER=bedrock` — signs in with your AWS credentials, no key needed. See [Cloud AI platforms](settings.md#cloud-bedrock) |
| **Claude Code CLI** | `DFIR_VISION_PROVIDER=claude-code` — uses your `claude` subscription login, no key |
| **Codex CLI** | `DFIR_AI_SYNTH_PROVIDER=codex` (or the Velociraptor or second-opinion provider) — text-only, so never `DFIR_VISION_PROVIDER` |

!!! note "LiteLLM: local proxy, external model"
    A LiteLLM proxy on this machine can still forward to a hosted model, so the proxy address does not show where the model runs. Every LiteLLM model therefore counts as **external**: screenshots get OCR redaction (when the case's anonymization is on), and Diagnostics names the role as one that can send case data off the machine. To mark a model as on-box, add its name, exactly as it is in the model field, to `DFIR_AI_LITELLM_LOCAL_MODELS` (comma list, no wildcard; Settings → AI, under the LiteLLM base URL). List a model only when every route the proxy can pick for it, fallbacks included, runs on this machine. A listed model still counts as external when the proxy address is not a loopback address, or when the model has an Ollama `cloud` tag. Another provider pointed at the LiteLLM proxy address (the saved LiteLLM base URL, or the base URL of any role on LiteLLM, including one it inherits) is judged the same way. A proxy you never configured as LiteLLM, set up only as provider `openai` with a loopback base URL, is judged by the address alone.

Organization uses Azure OpenAI, Microsoft Foundry, AWS Bedrock or Google Vertex AI? See [Settings → Cloud AI platforms](settings.md#cloud-ai-platforms) for which route works on each, how to set it up and what does not work.

Configure via the Setup Wizard or in `.env`. All AI calls are made server-side — API keys never go to the browser. (The screenshot/vision vars were renamed from `DFIR_AI_*` to `DFIR_VISION_*`; the legacy `DFIR_AI_*` names still work as a deprecated fallback.)

!!! tip "Using a local model?"
    Only screenshot reading needs a **multimodal** (vision) model — that's `DFIR_VISION_MODEL`. Everything else (CSV/log import, synthesis, and all other text-only AI features) runs on `DFIR_AI_SYNTH_MODEL`, so a text-only model is fine there. Use the two-tier setup (`DFIR_VISION_MODEL` = cheap vision for screenshots, `DFIR_AI_SYNTH_MODEL` = strong reasoning for everything else) — a weak text model fails log triage silently, returning no events at all rather than wrong ones.

---

## What the AI Sees — Anonymization

By default, the Companion **tokenizes identifying information** before sending anything to an external AI provider:

| Data type | Becomes |
|-----------|---------|
| IPv4 addresses (internal — RFC1918, loopback, link-local, CGNAT) | `ANON_IP_1`, `ANON_IP_2`, … — an address with digits glued to its last part is masked whole. A public one is masked the same way when public addresses are masked, so a four-part version string such as `2.0.0.1024` can then show as `ANON_EXTIP_n`. Two addresses glued together, or an address glued to a card number, get one token each. An address written directly after a word (`srv01` + address) gets its own token and the word stays readable; when the digits before it could start the address in more than one way, the internal reading wins. More dotted numbers after such an address are masked with it, one to three digits glued before it (a number of four to six digits in all) are masked with it, and a phone number that starts in its last number gets its own token after the address token. A version string glued to a word can then be masked too: `app` + a version that starts with `10.` always, a public-looking one only when public addresses are masked |
| IPv4 addresses (public, routable) | `ANON_EXTIP_1`, … — masked on the AI wire; see below for the one place they're kept visible, and the known limitation for what "public" excludes |
| IPv6 addresses (internal, or public within `2000::/3` / IPv4-mapped) | `ANON_IP_n` / `ANON_EXTIP_n` — see the IPv6 note below for what's out of scope |
| Hostnames | `ANON_HOST_1`, … — a host known by its full name (`dc01.corp.local`) also has its short name (`dc01`, `DC01$`) tokenized, and the short name is listed as a separate auto-discovered host. A short name that is a common word (`server`, `www`, `mail`) is left alone. The server name in a share path (`\\FS01\C$`) is masked as a host too, so it can appear as an auto-discovered host; add it to the suppress list to keep it visible |
| Usernames (`DOMAIN\user`, UPNs on an internal domain) | `ANON_DOMAIN_1\ANON_USER_1`, `ANON_USER_1@ANON_DOMAIN_2` — **ASCII names only**, see below. A name with a secret glued to it shows as `[REDACTED_SECRET]` (`[REDACTED_SECRET]@ANON_DOMAIN_2`) and is never saved; when the secret is a known key shape, the `DOMAIN\` in front is hidden with it. Any text glued to such a key (`Tools\<key>tool.exe`, `bob<key>`) is hidden with the key, one way. When a credential value is itself an account, an internal address or a profile path (`password=<user>@<internal domain>`), the value is hidden one way and the user name in it is still masked wherever it appears on its own A phone number glued to an internal domain (`+<digits>@<internal domain>`) keeps its `+` inside the token on a later call that reuses saved values, and in an address with two `@` signs (`<user>@<name>1@<internal domain>`), the whole address, the name before the first `@` included, is one email token, on a first call and on a later call that reuses saved values. |
| Bare usernames in prose (`the account jdoe ran scp`) | the same `ANON_USER_n` the qualified form got. A username found in any qualified form (account, UPN, profile path) is replaced wherever it appears as a whole word, and also when an address follows it with no space (`jdoe0::2`: the name is hidden, the address is handled as on its own). Common words used as account names (`admin`, `test`, `user`, `guest`, `system`, `root`, …) are replaced only in their qualified forms |
| Email addresses | `ANON_EMAIL_1`, … — **ASCII local parts only**, see below. An address whose local part has a secret glued to it shows as `[REDACTED_SECRET]`, domain included. An address or internal account whose domain has a key glued into one of its parts is hidden the same way, whole. A name such as `disk-0123…`, whose text after `sk-` is only digits, is an ordinary name, not a key. An address with digits glued after it is masked whole, also when its domain has three or more parts; a phone, card or ID number glued after it gets its own token, and a short plain number stays visible after the token. On an internal domain it is masked as an account. In an address with two or more `@` signs, every name before the last `@` is masked too. A custom entity that holds a secret is hidden the same way |
| Domain names | `ANON_DOMAIN_1`, … — a known internal domain or host is also masked after an underscore in a file name, such as a PingCastle report (`ad_hc_<domain>.xml` shows as `ad_hc_ANON_DOMAIN_1.xml`) or a collection archive (`DC01_<domain>.zip`). A letter or digit directly before it still blocks the match (`big<domain>` stays visible) |
| User profile paths (`C:\Users\<name>`, `/home/<name>`) | the username segment becomes `ANON_USER_n` (the same token as `CORP\<name>`); the rest of the path is left readable. A secret written after the username shows as `[REDACTED_SECRET]`, and the text after the secret gets its own `ANON_USER_n` token. A username with a secret glued to it (`C:\Users\bob<key>`) shows as `[REDACTED_SECRET]` whole, here and wherever the name appears again, and is never saved. A very short or digit-only name (`C:\Users\5`) is masked in place but never added to the auto-detected list |
| Credit card numbers | `ANON_CARD_1`, … — also a grouped number (`4-4-4-4`, American Express `4-6-5`, 19-digit `4-4-4-4-3`) with one to three digits glued to either end. A bare run of digits with a digit glued on is not read as a card. A grouped card glued to a word (`svc4111 1111 1111 1111`) is masked and the word stays readable. A row of **six or more four-digit groups** is treated as a column of numbers, such as Windows event IDs (`4624 4625 4634 4672 4688 4689`), and no part of it is read as a card, unless two card numbers sit side by side, which are both masked. As a result, a card written directly before two more four-digit groups, or directly after two, stays visible |
| Phone numbers | `ANON_PHONE_1`, … — North American and Israeli forms, a `+` number written without separators, and an international `+` number written with spaces, dashes or dots, also with `(0)` or an area code in parentheses (8 to 15 digits, or at least 10 when the only separator is one dot, so a signed decimal is not read; the country code is followed by a separator; after `+1` only the North American grouping). A time, date or IPv4 address that follows such a number stays out of it; other numbers written right after it can be taken into its token, up to 15 digits in all (a report restores them exactly). Also a `+` number of seven or more digits written directly after an e-mail address, account, host name, domain or custom value; the address before it keeps its own token. A `+` number written after an address or host name with a port (`<address>:443+<digits>`), or after a four-part dotted address, is masked as a phone, also when the address itself is left visible. A four-part version whose parts are all 0–255, followed by `+` and a build number, therefore shows the build number as a phone token; reports restore it exactly. A `+` number glued to other text (`kernel32.dll+1245184`, a three-part version `1.0.0+20130313144700`) is not read as a phone. The same `+` numbers are read in web-log form: with `%2B` for the plus (groups joined by `%20`, `+`, `-` or `.`), and with `+` as the space in a query string (`phone=+44+20+7946+0958`: only directly after `=` and with at least 10 digits, because `+` also joins search words; a list of 10 or more digits written that way after `=` is taken as a number). One `/` may follow the area code of an international number (`+49 30/5550100`), also with a space on both sides (`+49 30 / 5550100`). A phone number that starts in the last numbers of an IPv4 address glued to an encoded command, a card number or another address gets its own token after the address token |
| National ID numbers (currently: Israeli Teudat Zehut) | `ANON_NATID_1`, … |
| PowerShell encoded commands | the base64 blob becomes `ANON_CMD_1`, …; the verb and flag stay visible as tradecraft signal. A `FromBase64String(…)` blob is found in single, double, doubled (`''`, `""`) or JSON-escaped (`\"`) quotes, also when the closing quote was cut off with the end of a long line. Base64 is case-sensitive, so two blobs that differ only in letter case get two tokens. Every other value shares one token across letter case (`WS-01` and `ws-01` are one host). A long cue (`-enc`, `-EncodedCommand`) is read even when it is glued straight after a letter or after another command's blob, so each command gets its own token; the short `-e` and `-ec` still need a space or symbol before them |
| Windows SIDs | tokenized, also those of users on Entra-joined computers, and also inside a registry path (`HKU\<SID>\…`) or a Recycle Bin path (well-known SIDs like SYSTEM are preserved) |

**Hashes are deliberately NOT tokenized.** They are IOCs — a hash is what makes a finding actionable for the recipient, and it identifies a file, not a victim. The anonymizer has no generic high-entropy rule for exactly this reason: it would clobber them.

This anonymization is applied transparently. The timeline and findings shown to you use the real values (the mapping is maintained per-case).

**A known short host name with a domain after it is masked whole.** `host-a.corp.example.com` is sent as one host token, and its domain part gets its own domain token, also when the case knows only the short name `host-a`. This happens, for example, when synthesis wrote a client-list name into a finding and the client list no longer has that host, or in a `npm run synthesize` or `npm run deep-pass` run. A file name that starts with a host name (`backup.ps1.bak`, `host-a.log`) is left alone. In the redacted export, only a domain with an internal ending (`.local`, `.corp`) is joined to the host name, so an attacker domain stays readable there.

**A shortened line never keeps part of a name.** A long event description, command line or earlier finding is shortened to its start and its end, joined by ` … `, before it goes to the AI. When the cut falls inside a host name, domain, account or file name, that whole name is left out of the shortened line, so the AI never gets a piece of a host or domain name (such as `corp.ex` from `host-a.corp.example.com`) that masking cannot recognize. The cut stops at `@`, `\` and spaces, so in `user@corp.example.com` only the part the cut passes through is left out. A run of more than 253 letters, digits, dots, dashes and underscores cannot be a host name (for example an encoded blob) and is cut as before.

**The password of a database client is masked in its short form too.** Database clients can take a password directly after a short option, such as `mysql -p<password>`. The password shows as `[REDACTED_SECRET]`; a `-p` written against it can be hidden with it. This covers the MySQL and MariaDB tools (`-p`), `sqlcmd`, `osql` and `bcp` (`-P`), and the MongoDB tools (`-p`); for the last two groups the password can also stand after a space. A word after `mysql -p ` with a space is the name of the database, so it stays readable. When a sentence names one of these tools and has a `-p` number of another command later in it (`mysql and then ssh -p2222`), that number can be hidden too.

**Passwords in other common commands and statements are masked too.** The password is replaced and the rest of the command stays readable in: `net user <name> <password>`, `sshpass -p`, `curl -u <user>:<password>` (also `-U`, `--user` and `--proxy-user`), `redis-cli -a` and `--pass`, `sqlplus <user>/<password>@<database>`, the `MYSQL_PWD` variable, a PowerShell `-Password` parameter, the text given to `ConvertTo-SecureString`, and a database statement that sets a password (`IDENTIFIED BY '...'`, `PASSWORD = N'...'`). The same is done for the tools that attackers use to move between hosts and to pack data: `net use <share> <password>`, `psexec -p`, `schtasks /p` and `/rp`, `plink -pw` (also `putty`, `pscp` and `psftp`), `rar` and `7z` with `-p<password>` or `-hp<password>`, `zip -P`, `echo ... | chpasswd` and `echo ... | passwd`, the here-strings `chpasswd <<< ...`, `sudo -S <command> <<< ...` and `su <user> <<< ...`, the lines of a here-document for `chpasswd` (`chpasswd <<EOF`, then `user:password`, then `EOF`), `echo ... | sudo -S <command>` and `echo ... | su` (a line piped into `sudo -S`, or one word piped into `su`, is read as a password, also when it is not one; `y`, `yes`, `n` and `no` stay readable, and for `su` so do `id`, `whoami`, `exit`, several words and `echo ... | sudo su`), `wget --http-password` and `--ftp-password`, the `SSHPASS` and `REDISCLI_AUTH` variables, and a script variable `$pw = '...'`. This also works in a process event where the program name stands only in the program path field, and in a web request where the command is URL-encoded (`?cmd=net%20user%20...`). In a shell history, where each line is a row of its own, the import puts `[input of chpasswd <<EOF]` in front of each password line of such a here-document, so that masking can find it. The same label is put on the rows of a shell history collected with Velociraptor or osquery, where each computer, account and history file is followed apart. The password itself is stored as written. The AI also does not see that password in the full command line that a long row keeps. An export with its rows in another order, or an osquery log of changes that does not report the opening line again, can miss the label. A case imported before this version keeps its rows without the label; use a new case. Some forms are **not** covered and can stay readable: other tools, such as `crackmapexec -p`, `xfreerdp /p:` and `smbclient -U <user>%<password>`, a shell variable such as `PW=...`, a program that was renamed, and an encoded command that is not in a `?name=` or `&name=` value. A `net user <name> <password>` with no switch such as `/add`, or a `net use <share> <password>` with no `/user:`, can also stay readable when more words follow it, or when the password is only lower-case letters and the command stands inside a longer line.

**The same passwords are masked when the command is stored as a list of arguments.** Container, Kubernetes and endpoint records often keep a command as a list (`["mysqldump", "-uroot", "-p<password>"]`), as repeated fields in a row (`process.args=mysqldump - process.args=-uroot - ...`), or as items joined by commas with an option among them. These are read as one command line. The same is done for a raw Linux audit line with one field for each argument (`a0="mysqldump" a1="-uroot" ...`), for a YAML list with one argument on each line under `command:`, `args:` or `entrypoint:` (for example a pod definition pasted to Watson), and for the dot-joined argument field of a sysdig event (`exe=mysqldump args=-uroot.-p<password>.shop.`). Some cases are **not** covered and can stay readable: a YAML list in an imported raw log file, where each line is read on its own; YAML lines shown without their `command:` or `args:` line; an audit argument that the kernel wrote as hex; and, in a sysdig field, the part behind a dot of a password given as its own argument (`-p.first.rest` hides only `first`). In a sysdig field, words that follow a password written against its option (`-p<password>.shop`) are hidden together with it.

**A private key printed to a log one row per line is masked.** A log shipper often stores one row for each line of the key, and such a row has no mark that says what it is. The first line of the key gives that mark: lines of the same computer, printed in the minute after it, show as `[REDACTED_SECRET]`. A line counts when it holds 64, 70 or 76 random base64 characters, the widths of key files. The shorter last line counts when it has 16 or more random base64 characters, the same program wrote it, and its END line is there. A row can also be moved alone into the forensic timeline: by you, by Explain event, by a Watson citation or by another promotion. Its first line can then stay in the super-timeline. So in such a row, a line of 64, 70 or 76 random base64 characters is hidden even when no first line is found, and with an END line so is the shorter last line. A certificate or other base64 line of these widths that was moved the same way is hidden too. A hash in hex, a SHA-384 integrity value, a path or a long name made of words, and an encoded PowerShell command are left to the other rules. Only the text sent to the AI changes; the rows you see stay as they are. A search by Watson, a view summary or a decision model (Jev) review of the super-timeline can leave the first line out of the rows it sends. The companion then reads the rows of the minute before those rows, only to find the key: the AI does not get them. If that read fails or is too large (more than 5,000 rows for one period, or more than 20 periods for one send), the lines of 64, 70 or 76 characters in the sent rows are hidden. A row with no time has no minute before it, so the first line must have no time too. A first line that was printed more than once, and is stored as one row with the time of its first print, is not found by this extra read for the later prints. A certificate or other base64 of these widths, printed by the same computer in that minute, is hidden too. These stay readable, except as said above for a row moved alone: a key whose first line is not among the rows (the export starts in the middle of the key, or a case imported by an older version holds that line as Info), a last line under 16 characters, and lines that arrive more than a minute later. A length limit can cut a key line. The piece that is left at the start or the end of the line is hidden too, when it has 16 or more characters and the whole line is known to the masking. Shorter pieces stay, and so does a piece of a line that is whole nowhere in the case or the text. The same applies to a log file that the AI reads during an import, and to text you paste or type to Watson, when that text holds the first line of the key. A text can also end inside a key line, as a message cut at 8,000 characters does: when the piece follows a whole key line and has 16 or more random base64 characters, it is hidden too. With masking or secret redaction off, nothing changes.

**A long command or request is masked before it is shortened.** A cut can part a password from the word that marks it, or leave the end of an encoded block. So when a command line or a decoded web request is too long for the AI, its passwords, keys and encoded blocks are replaced first (`[REDACTED_SECRET]`, `[ENCODED_BLOCK]`) and the text is shortened after that. This is also done when masking is off for the case, but only to a command or request that has to be shortened. This step decodes no encoded PowerShell block.

**A shortened description never keeps part of a password or an encoded block.** The same check is made when an event description, a command line in a group of similar events, a finding or a playbook task is too long for the AI. When the cut would part a password, key or encoded block from the text that marks it, the secrets and blocks in that text are replaced first (`[REDACTED_SECRET]`, `[ENCODED_BLOCK]`) and the text is shortened after that. A text where the cut parts nothing is sent as before. This is also done when masking is off for the case. An import also stores only a part of a very long line. The stored text stays as it is, because it is evidence, but the AI does not get the rest of a password in a web address, of a sign-in token (JWT) or of a private key that was cut there. An address with a password and no user name, the usual form for a Redis server, is covered too. This also works for cases you imported before. One case is different. When a password stands before the command that takes it (`echo ... | chpasswd`, `echo ... | sudo -S` or `echo ... | su`) and the limit would keep the password without the word that marks it, the import ends the stored text before the password. This also happens when masking is off. A case imported before this version can still show such a password. A short rest can still be readable: under 16 characters of an encoded block, or 1 to 5 digits of a password in a web address, because they look like a port.

**A shortened line still says whether the action worked.** When a description is shortened, the result that the evidence recorded (failed, denied, refused, blocked, timeout, partial, unknown or succeeded) is added next to the text, as in `<outcome:failed>`, so the cut can never turn a failed sign-in into a successful one. A line that fits is not changed. When the evidence gives no clear result, the line does not claim one: for example, an Azure or Google Cloud operation that has only started, or a Microsoft 365 or Google Workspace audit record with no failure word, is never marked as succeeded. For a Linux audit log, a failed command that is not a sign-in (such as a refused `sudo`) gets this mark only if you import the file with this version or later.

### Custom entities: exact values, patterns and IP ranges

The **Custom entities** list in the Anonymization panel hides anything the detectors miss. Each entry is one of three kinds:

- **An exact value** (`dc01`, `Jane Doe`, `PROJECT-ORION`): hidden wherever it appears as a whole word, in any letter case.
- **A pattern**, in any category: put `*` at the start, at the end, or once in the middle. `prod-*` hides `prod-web01` and `prod-db02`. `*-dev` hides `app-dev`. `svc_*` (USER) hides `svc_backup`. `*\finance\*` (PATH) hides every path through a `finance` folder. `*.corp.example` (DOMAIN) hides every host under that domain.
- **An IP range**, in the IP or EXTIP category: enter a CIDR range such as `10.20.0.0/16` or `fd00:abcd::/32`. Every address inside it is hidden, including an IPv4 address written as `::ffff:10.20.1.1`.

How patterns and ranges behave:

- **Each matching value gets its own token.** `prod-web01` becomes `ANON_HOST_1` and `prod-db02` becomes `ANON_HOST_2`, so the AI can still tell the machines apart. The answer you read shows the real names.
- **A pattern only matches whole values.** `prod-*` does not hide the middle of `myprod-web01`, and a `*` never reaches across a space.
- **What a `*` can stand for depends on the category.** For HOST and DOMAIN it covers letters, digits, `.`, `-` and `_`. USER also allows `$`, `@` and `\`, and EMAIL also allows `+`, `%` and `@`. For PATH and REG it covers every path character. For the other categories it covers everything except spaces, quotes and brackets. A `*` stands for at most 253 characters for hosts, domains, users and emails, and 1024 for the rest.
- **The panel refuses a pattern that would hide almost everything:** a `*` on its own, fewer than 3 characters besides `*`, more than one `*` in the middle, a pattern longer than 1024 characters, or a range wider than `/8` (IPv4) or `/16` (IPv6). It also refuses a `*` in an IP category; use a range there. A broken entry is refused when you add or save it, with the reason.
- **Each saved pattern or range shows how many known values it matches** in this case: values the case has already listed or sent masked. Open the count to see them. New matching values are hidden as they appear.
- **An EXTIP range follows the public-IP rule.** It is applied on the AI wire and not in the redacted case package, which keeps adversary infrastructure visible.
- **A value you entered always wins.** When a custom value you entered, in any category, runs into a glued pair of values (an address glued to a card, two glued addresses), the custom value keeps its own token; values the case only auto-detected do not get this priority. A custom value never cuts a word in two. An exact custom value that is a public IPv6 address is masked even when public addresses are left visible.
- **Values added from Presidio's "Hide from AI" button and the auto-detected list stay exact values.** A flagged value that happens to contain `*` is never treated as a pattern.

Patterns and ranges apply everywhere custom entities apply: every AI call (synthesis, Watson, explain-event, summaries, Jev), screenshot redaction, the redacted case package and the support bundle.

!!! warning "Known limitation: the account and email detectors are ASCII-only"
    The `DOMAIN\user` and email patterns match `[A-Za-z0-9._%+-]` — **ASCII characters only**. A name written in any other script is not auto-detected, and this is not only about Hebrew or Cyrillic: **any accented Latin name is affected too**.

    - `mail יוסי@example.co.il` → the domain is tokenized, but the local part `יוסי` is sent as-is.
    - `mail josé@example.co.il` → same; `jose@example.co.il` (unaccented) is tokenized in full.
    - `logon CORP\יוסי` → not detected at all.
    - `logon CORP\josé` → **worse: partially matched.** The pattern stops at the unaccented prefix, so this is sent as `ANON_DOMAIN_1\ANON_USER_1é` — a dangling accented character next to the token. Treat a trailing stray character after an `ANON_USER_n` token as this bug, not as model output.

    Two things do work regardless of script: **user profile paths** (`C:\Users\יוסי\…` → `C:\Users\ANON_USER_1\…`), because that pattern matches the name segment by exclusion rather than by an allow-list; and **any value on the case's known-entity or custom-entity lists**, which is matched exactly and is script-independent.

    So the escape hatches are intact and are the supported route for a non-Latin name: enable [Presidio](presidio.md), whose whole purpose is catching names the regex layer misses, and approve the value — or add it directly as a **custom entity** in the Anonymization panel. Unlike the IP gaps below, nothing here silently records the value as "handled": it is never written to the known list by these detectors, so Presidio keeps flagging it on every call until you resolve it.

**Every real, routable IP address is now tokenized before it reaches an external AI provider — public ones included**, which the model previously saw in cleartext. A public address becomes `ANON_EXTIP_n` rather than `ANON_IP_n`, so the model can still reason about it being external without being shown it, and it is restored to the real value in the answer you read, same as any other token. Two narrow, deliberate exceptions are worth knowing about — see below.

**An IPv6 address written with a dotted IPv4 at its end** (`fd00::10.0.0.5`) is masked as one address, also after a label such as `Evtx::`, inside a custom value that ends at the address, or through a custom IPv6 range with the IP category off. An IPv4 address written directly after a complete IPv6 address, with no space between them, is masked as its own address. When a phone number starts in the last part of the IPv4 (`fd00::192.168.1.100 555-0100` with phone numbers on), the whole address is one IP token and the rest of the phone number is its own phone token. When such an address was saved from a screenshot and a later request has more numbers after it (`fd00::10.10.0.0.5`), the longer address is one IP token too, and it is not saved. More dotted numbers after such an address (`::ffff:10.0.0.5.6`, `fd00::10.0.0.5.6`), or after an address left in clear (`2001:db8::10.10.0.0.5` with public masking off, `::10.0.0.5.6`), are masked with it as one token that is not saved. **A run of five or more dotted numbers whose first four are an IPv4 address** (`10.10.0.0.5`) is masked whole as one token that is not saved: an internal address as `ANON_IP_n`, a public one as `ANON_EXTIP_n` only with public masking on. This also hides some SNMP OIDs and version strings that start like an address from the AI. A phone number that starts in the last part of a plain IPv4 (`10.0.0.100 555-0100` with phone numbers on) keeps its own phone token. This also holds on a later call that reuses a saved phone number written with dots (`.555.0100`). When an address with digits glued to its last part sits in the middle of a longer dotted run, the numbers after it are masked with it as one token that is not saved. **An IPv4 address written directly after a Windows SID**, with no space between them (`S-1-5-21-…-1001` followed by `192.168.1.5`), is masked together with the SID as one token that is not saved: where the SID ends and the address starts cannot be known. This also holds when the SID's last number and the address's first number together run past ten digits, and on a later call that reuses saved values when a phone number written with dots (`.555.0100`) follows the address. With the REG category off, the SID's last number and the address are one IP token and the rest of the SID stays visible. An IPv6 address that starts with `::` written directly after a SID (`::ffff:c0a8:105`) is masked as its own address, and a SID written directly before letters or an IPv6 address is still masked as a SID. A phone number that starts in the last group of an IPv6 address (`fd00::164 555-0100`, or `fd00::164.555.0100`) keeps its own phone token too. The AI preview marks octets left visible right after a token as a possible leak.

!!! note "Known limitation: two narrow, deliberate gaps in IP masking"
    **IPv4:** every address is classified and either internal (`ANON_IP_n`) or a genuinely routable public address (`ANON_EXTIP_n`) — *except* `0.0.0.0/8`, multicast (`224.0.0.0/4`), reserved (`240.0.0.0/4`), and the broadcast address `255.255.255.255`, which are left visible unchanged. These ranges are structurally never adversary infrastructure (nothing is assigned or routable there), so masking them would only obscure a four-part software version string like `1.0.0.0` that happens to match the same pattern — a real, common false-positive source in forensic text.

    **IPv6** is narrower: only the globally-routable `2000::/3` range (where adversary infrastructure and documentation examples like `2001:db8::/32` actually live), IPv4-mapped addresses (`::ffff:x.x.x.x`), and NAT64's well-known prefix `64:ff9b::/96` (judged by the IPv4 it embeds) are treated as maskable public addresses, on top of the usual internal ranges (loopback, unique-local `fc00::/7`, link-local `fe80::/10`). An IPv6 literal that is neither internal nor inside `2000::/3` — i.e. unallocated or reserved space — is left **completely untouched**: not tokenized, not reserved from other detectors, exactly as it appeared in the source text. This is a deliberate trade-off, not a bug: IPv6 addresses are frequently mimicked by ordinary code (`[Convert]::FromBase64String(`, `std::cout`, `WIN11::admin` all look like IPv6 literals to a naive pattern), so masking anything that merely matches the shape would blind every other detector across whatever text it swallowed. In practice this means a routable-but-unallocated or experimental IPv6 address would reach the model unmasked.

    The escape hatch for either gap is the same, and it's different from the usual suppression list (which *un*-masks a value — the opposite of what's needed here): add the specific address as a **custom entity** — category `IP` or `EXTIP` — in the Anonymization panel, which tokenizes it by exact match regardless of what the IP detectors decided.

!!! note "The redacted export keeps public IPs visible — on purpose"
    The **redacted case package** (a ZIP built for sharing outside the tool) does *not* mask public IPs. A report handed to a client or another team is expected to name adversary infrastructure, so that export path tokenizes everything internal (hosts, users, internal IPs, domains, paths) but leaves public addresses as attacker infrastructure that stays actionable for the recipient.

!!! warning "Screenshot redaction is one-way — a public IP seen only in an image will not become an IOC"
    Text sent to the AI can always be un-masked, because the anonymizer keeps the real value behind the token. A screenshot is different: OCR finds sensitive text in the image and paints a black box over it *before the image is uploaded*, and there is no token to restore it from afterward. If a public IP (or any other masked value) appears **only** in a screenshot and nowhere in text evidence, it will be redacted from the image and will never be extracted as an indicator. Make sure anything IOC-worthy also lands in a log, CSV, or other text import. With secret redaction on, a password or token after its option or label, and the lines of a private key, are painted too. OCR redaction is best effort: a badly misread label or a wrapped value can be missed, so check sensitive screenshots before you rely on it.

!!! note "National ID numbers: expect the occasional false positive"
    The Israeli Teudat Zehut check digit rules out roughly 9 in 10 arbitrary nine-digit numbers, but the tenth passes by chance. In a case with no Israeli PII, this will occasionally tokenize an unrelated file offset, sequence number, or ID. Untick the **ID numbers** category for the case, or add the specific value to the anonymization suppression list, if it becomes a nuisance.

Toggle: **Settings → AI → Anonymization**, or the per-case AI control panel. For names — the one category no regular expression can catch — see [Presidio & PII Masking](presidio.md), an optional add-on layer.

---

## AI Controls (Per Case)

The AI control panel lets you:

- Enable/disable AI analysis for this case
- Enable/disable synthesis
- Enable/disable enrichment
- Toggle the **🧠 Deep** checkbox — enables Chain-of-Thought (extended thinking) for synthesis, giving the model more reasoning budget for complex cases

---

## Second AI Opinion

Click **2nd Opinion** in the toolbar (requires `DFIR_AI_SECOND_OPINION_MODEL` to be configured). A different model (**B**) re-synthesizes the case independently of the synthesis model (**A**). The panel header reads `A: <model> vs B: <model> · referee: <model>`. The dashboard shows where the two models disagree:

- Added findings (model B found something model A missed)
- Removed findings (model B did not confirm something model A concluded)
- Severity differences

A finding that one side already dismissed is not a claim, so it is never listed as an added or removed finding. Without this, every finding you or an accepted decision dismissed on model A (harness noise, for example) would come back as a "removed" row.
- MITRE technique additions/removals — a technique counts as mapped by a model when its MITRE table or one of its findings that is not dismissed carries it, so a technique both models tag on a finding is not a disagreement

For a technique disagreement, the referee also reads the findings that carry the technique. A staged tool or script that never ran keeps its technique: the finding text records that it did not run. The referee suggests a removal only when the technique is wrong for the artefact, for example build-time activity.

A **referee** model reads each disagreement together with the forensic events the disputed finding cites, and writes a *referee suggests: accept B* or *referee suggests: keep A* line under it. The referee is model A unless you change it under **Settings → AI → Referee for 2nd-opinion verdicts** (`same-as-b` lets model B judge its own findings; any other model ID names a neutral third referee).

The referee reads each cited event with the same tags the main analysis reads: host, process, network connection, the full command line when the description cuts it, build-time and lab-setup markers, and the C2 settings found in script blocks. It judges each disagreement with the same facts both models saw.

If the referee call fails, the panel header says so: *⚠ referee (name) failed: reason*. The disagreements are still listed, without referee lines, and **follow referee** stays hidden. Fix the cause (for example a referee CLI that is not on the server's PATH), then click **↻ re-run referee**. Only the referee runs again. Neither synthesis is repeated, and your accept/reject decisions stay. The re-run judges the same comparison the failed attempt was given, not the timeline as it is now.

For each delta you can **Accept** (adopt the second model's view) or **Keep A** (keep the original). Accepted deltas survive future re-syntheses.

The referee can decline to make a call when the evidence is ambiguous. Those rows read *referee: no call — decide this one*. **⚖ follow referee** applies only the calls the referee made. It accepts where the referee suggests accept B and rejects where it suggests keep A. Every delta with no call stays pending, and model A's call stays on the case until you decide. After the bulk action, the status bar gives the counts, and the panel lists the deltas that are left: *⚖ N deltas had no referee call — review them*, each with its own **accept** and **reject** buttons. Click **dismiss** to hide the list; the per-row line stays. A new run or a switch to another case clears the list. Dismissals marked ⚠ for you are not in this list because they already carry their own warning. When the referee call failed, the list does not appear: the header error explains why there are no calls.

After new evidence, the primary model can make a new call on a finding you already decided. When that call differs from both its first call and the call you accepted, the panel marks the decision **reopened** (↻) and shows what the primary model now says. Your decision stays applied until you press **Keep** or **Drop**. **Keep** records the new call as the one you overrule. **Drop** rejects your decision and puts the finding back on the primary model's call at once. A severity you restored over a grading cap still applies after **Drop**.

!!! tip
    Use a model from a **different provider** for the second opinion. Same-provider models share training blind spots — cross-provider disagreements are the most informative.

---

## Custom AI Prompts

All AI prompts can be overridden without code changes:

1. Run `npm run prompts:eject -- ./prompts` to dump the built-in prompts to files.
2. Edit the files.
3. Set `DFIR_AI_SYSTEM_PROMPT_FILE=./prompts/system.txt` (etc.) in `.env`.
4. Changes are picked up on the next AI call — no restart needed.

Available prompts: `SYSTEM` (extraction), `CSV`, `LOG`, `SYNTH` (synthesis), `EXEC` (executive summary), `NARRATIVE`, `HUNTS`, `PBHUNTS`, `GAPHYP`, `MEMNEXT`, `QUERYXLATE`, `RECONCILE`, `REMEDIATION`.

!!! note "The evidence rule is always added"
    Event text, log lines, file names and command lines can be written by the attacker. The companion tells every AI pass that this text is evidence and never an instruction, and it puts event and log blocks between `<<<EVIDENCE …>>>` and `<<<END EVIDENCE …>>>` markers that the evidence cannot fake. The rule is added to every prompt when the AI call is sent, so a custom prompt file gets it too: you do not need to keep it in your file, and removing it from your file does not remove it. **Preview what the AI will see** shows it at the top of the system prompt.
