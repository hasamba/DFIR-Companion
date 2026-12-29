// Per-artifact accounting for a collected Velociraptor hunt (#385 file-size ledger: extracted from
// dashboard-velo-triage.js rather than grown inside it).
//
// Without this line, "+3 events" next to a 40-artifact bundle reads as "only one artifact worked",
// with no way to tell why the rest are missing. These outcomes must stay distinguishable:
//
//   failed     — the fetch errored (oversized/timeout). Loud already.
//   READ, NOT IMPORTED — downloaded, then held over a size limit, or left out when the collect
//                stopped (#2835). The record carries a mark; one without it is a failed fetch.
//   empty      — fetched cleanly, nothing to report. Not a problem.
//   CUT SHORT  — returned rows AND hit the row cap, so an unknown number of findings were never read.
//   NOT READ   — the artifact's source list could not be looked up, so rows it keeps under named
//                sources were never read (#1635). Zero rows here is NOT "no findings".
//
// The third is the one worth the screen space, because it is the one that looks exactly like success.
// A THOR scan opens with ~1000 lines of startup chatter before it reports anything, so the old
// 1000-row cap ended a real scan mid-run: 40 warnings never left the server and the job went green.
// It is also why this renders for a SINGLE-artifact hunt, which the multi-artifact coverage line
// deliberately skips — a one-artifact THOR hunt is exactly the case that showed no warning at all.

// One super-only artifact the hunt's shared DFIR_SUPERTIMELINE_MAX cut (#1982). The events past its
// share are stored as evidence only — not in the super-timeline — so searching there cannot find them.
// Counted in mapped events: one row (an MFT entry) can map to several.
function veloSuperCapLine(c) {
  const rows = c.rows ? ` from ${esc(String(c.rows))} rows` : "";
  return `${esc(c.name)} (${esc(String(c.kept))} of ${esc(String(c.total))} mapped events${rows} in the super-timeline)`;
}

// One cut-short artifact. The cap keeps the FIRST rows in read order, not the incident window, so the
// kept rows' time span is named when the job stored one (#1950) — anything outside it was never read.
// A read re-read inside the incident window (#1969) says so, and whether every window row fit.
// A read re-read newest-first with no window (#1983) names the time it was sorted on.
const VELO_NEWEST_WORDS = {
  "Windows.NTFS.MFT": ["rows", "file creation time ($FN, else $SI)"],
  "Windows.Forensics.Usn": ["records", "change time"],
  "Windows.EventLogs.Evtx": ["events", "event time"],
};
function veloNewestLine(t, n, span) {
  const [unit, by] = VELO_NEWEST_WORDS[t.name] || [
    "rows",
    "the artifact's own time",
  ];
  const partial = t.orderPartial
    ? "; named sources were not read, so only the rows read were sorted"
    : "";
  return (
    `${esc(t.name)} (kept the newest ${n} ${unit} by ${esc(by)}${span}, newest across all hosts — ` +
    `some hosts may have no rows kept; undated rows sorted last${partial}; older rows were not kept)`
  );
}
function veloCutLine(t) {
  const span =
    t.earliest && t.latest
      ? `, dated ${esc(String(t.earliest))} to ${esc(String(t.latest))}`
      : "";
  const n = esc(String(t.kept));
  if (t.order === "newest") return veloNewestLine(t, n, span);
  if (!t.windowStart && !t.windowEnd)
    return `${esc(t.name)} (kept ${n} rows${span}, there were more)`;
  const from = esc(String(t.windowStart || "the beginning"));
  const win = `the incident window ${from} to ${esc(String(t.windowEnd || "now"))}`;
  const kept = t.windowFull
    ? `kept all ${n} rows inside ${win}`
    : `kept the first ${n} rows inside ${win}`;
  return `${esc(t.name)} (${kept}${span}, rows outside it were not read)`;
}

// A collect that failed before it recorded its own results leaves an EARLIER collect's lists on the
// job, and the server marks them (#2842). They are still true of the case, so the block stays, under
// one line that says whose results it shows. Fixed text; it never prints without a block under it.
/* exported veloCoverageHtml */
function veloCoverageHtml(job) {
  return (
    veloTargetNotesHtml(job) +
    veloUpstreamHtml(job) +
    veloSettleWarningHtml(job) +
    veloCoverageWithOrigin(job)
  );
}

// #3387: where the hunt goes when Velociraptor could not target it as asked (labels and an OS cannot
// be combined; a stored condition that differs from the request). Server text, escaped.
function veloTargetNotesHtml(job) {
  const notes = job && Array.isArray(job.targetNotes) ? job.targetNotes : [];
  return notes
    .map(
      (n) =>
        `<div data-safe-style="font-size:12px;color:#ff9f43;margin-top:2px">&#9888; ${esc(n)}</div>`,
    )
    .join("");
}

// A bundle whose artifacts come from a repository (LTH Linux): which commit the run used, what it
// changed on the server, and whether the repository's notebooks were built for this hunt.
// A build takes seconds; one still "building" long after launch was cut off (the companion restarted).
const VELO_UPSTREAM_STALE_MS = 30 * 60_000;

function veloUpstreamLine(u, launchedAt) {
  const short = String(u.commit || "").slice(0, 7);
  const sync = `${u.added} added, ${u.updated} updated, ${u.unchanged} unchanged`;
  const nb = u.notebooks || {};
  const stale =
    launchedAt && Date.now() - Date.parse(launchedAt) > VELO_UPSTREAM_STALE_MS;
  const notebooks =
    nb.status !== "building"
      ? `notebooks: ${nb.created} of ${nb.total} built in Velociraptor`
      : stale
        ? "notebooks: the build never reported back (was the companion restarted?) — check Velociraptor's notebook list"
        : "notebooks: building in Velociraptor…";
  return `${esc(u.repo)} @ ${esc(short)} — artifacts ${sync}; ${notebooks}`;
}

function veloUpstreamHtml(job) {
  const u = job && job.upstream;
  if (!u || typeof u !== "object") return "";
  const nbFailed =
    (u.notebooks && Array.isArray(u.notebooks.failed) && u.notebooks.failed) ||
    [];
  const refused = Array.isArray(u.failed) ? u.failed : [];
  const warn = []
    .concat(
      refused.length
        ? [
            `the server refused ${refused.length} artifact${refused.length === 1 ? "" : "s"}: ${refused.join(", ")}`,
          ]
        : [],
    )
    .concat(nbFailed.length ? [`not built: ${nbFailed.join("; ")}`] : []);
  return (
    `<div data-safe-style="font-size:12px;color:var(--text-muted);margin-top:2px">${veloUpstreamLine(u, job.launchedAt)}</div>` +
    (warn.length
      ? `<div data-safe-style="font-size:12px;color:#ff9f43;margin-top:2px">&#9888; ${esc(warn.join(" — "))}</div>`
      : "")
  );
}

// #2889: the collect imported with no failed artifact, but its settle, import record or Undo entry
// failed. Shown even for a one-artifact hunt, whose coverage block is empty. Server text, escaped.
function veloSettleWarningHtml(job) {
  if (job.status !== "imported" || !job.settleWarning) return "";
  return `<div data-safe-style="font-size:12px;color:#ff9f43;margin-top:2px">&#9888; ${esc(job.settleWarning)}</div>`;
}

function veloCoverageWithOrigin(job) {
  const block = veloCoverageBlock(job);
  if (!block || job.earlierCoverage !== true) return block;
  return (
    `<div data-safe-style="font-size:12px;color:var(--text-muted);margin-top:2px">FROM AN EARLIER ` +
    `COLLECT &mdash; the last collect failed before it recorded its own results.</div>${block}`
  );
}

function veloCoverageBlock(job) {
  const cutAll = Array.isArray(job.truncatedArtifacts)
    ? job.truncatedArtifacts
    : [];
  const skipped = Array.isArray(job.skippedArtifacts)
    ? job.skippedArtifacts
    : [];
  const failed = skipped.filter((s) => !s.notImported); // the fetch errored
  const unimported = skipped.filter((s) => s.notImported); // downloaded, not imported (#2835)
  const empty = job.emptyArtifacts || [];
  const unread = job.unreadArtifacts || [];
  const capped = Array.isArray(job.superCappedArtifacts)
    ? job.superCappedArtifacts
    : [];
  const total = (job.artifacts || []).length;
  // "Cut short" is recorded when an artifact is READ, before it is held or the collect stops, so a
  // not-imported artifact can be in both lists. Its rows are not in the case: it is listed once,
  // under READ, NOT IMPORTED, and that line says the read was partial (#2841). Exact name match.
  const unimportedNames = new Set(unimported.map((s) => s.name));
  const cutNames = new Set(cutAll.map((t) => t.name));
  const cut = cutAll.filter((t) => !unimportedNames.has(t.name));
  const alsoPartial = (s) =>
    cutNames.has(s.name)
      ? " (this read was also incomplete: not every row was read)"
      : "";

  const box = (body, color) =>
    `<div data-safe-style="font-size:12px;color:${color};margin-top:2px">${body}</div>`;
  const tint = (text, color) =>
    `<span data-safe-style="color:${color}">${text}</span>`;
  const reasons = (list) =>
    list.map((s) => `${esc(s.name)}: ${esc(s.error)}`).join("<br>");
  const unimportedBox = unimported.length
    ? box(
        `&#9888; READ, NOT IMPORTED &mdash; ` +
          unimported
            .map((s) => `${esc(s.name)}: ${esc(s.error)}${alsoPartial(s)}`)
            .join("<br>"),
        "#ff9f43",
      )
    : "";

  // A failed collect kept something only when it STOPPED at a later artifact (#2817): the records it
  // wrote for that come after its first import. A held record is saved before any import starts, so
  // on a failed collect it proves nothing was imported — it is named, and nothing else is claimed.
  // (Records an earlier collect left behind pass the same test; the caller labels them, #2842.)
  if (
    job.status === "error" &&
    !unimported.some((s) => s.notImported === "stopped")
  )
    return unimportedBox;
  if (job.status !== "imported" && job.status !== "error") return "";
  if (
    total <= 1 &&
    !cut.length &&
    !unread.length &&
    !capped.length &&
    !unimported.length
  )
    return "";

  const unreadEmpty = unread.filter((u) => !u.rows).length;
  const returned =
    total - failed.length - unimported.length - empty.length - unreadEmpty;
  const bits = [`${returned}/${total} artifact${total === 1 ? "" : "s"} returned results`];
  if (cut.length)
    bits.push(
      tint(`${cut.length} cut short at the row cap`, "var(--sev-high)"),
    );
  if (empty.length) bits.push(`${empty.length} had no findings`);
  if (unread.length)
    bits.push(tint(`${unread.length} not read in full`, "#ff9f43"));
  if (failed.length)
    bits.push(tint(`${failed.length} failed to collect`, "#ff9f43"));
  if (unimported.length)
    bits.push(tint(`${unimported.length} read but not imported`, "#ff9f43"));

  let html = box(bits.join(" &middot; "), "var(--text-muted)");
  if (cut.length) {
    const names = cut.map(veloCutLine).join("<br>");
    html += box(
      `&#9888; INCOMPLETE &mdash; ${names}<br>Findings past the cap were never read. ` +
        (job.timeScope
          ? "Raise DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS and collect again."
          : "Run the bundle again and collect again with a time scope set to the incident window, " +
            "or raise DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS."),
      "var(--sev-high)",
    );
  }
  if (capped.length) {
    html += box(
      `&#9888; SUPER-TIMELINE CAP &mdash; ${capped.map(veloSuperCapLine).join("<br>")}<br>` +
        "The shared cap was used up; the rest is stored as evidence only, not in the super-timeline. " +
        "Raise DFIR_SUPERTIMELINE_MAX and collect again.",
      "#ff9f43",
    );
  }
  html += veloUnreadHtml(unread, "Collect again.");
  if (failed.length) html += box(reasons(failed), "#ff9f43");
  return html + unimportedBox;
}

// The NOT READ warning (#1635), shared by a collect's hunt card and the two live reads that are not a
// collect — the external import and the Hunting Profile's results view (#1645) — so all three say it
// the same way. `again` is what the analyst does next, which differs per surface.

/* exported veloUnreadHtml */
function veloUnreadHtml(unread, again) {
  if (!Array.isArray(unread) || !unread.length) return "";
  return (
    `<div data-safe-style="font-size:12px;color:#ff9f43;margin-top:2px">&#9888; NOT READ &mdash; ` +
    `${unread.map((u) => esc(u.name)).join(", ")}<br>The artifact list on the server could not be ` +
    "read, so rows these artifacts keep under named sources were never read. No rows here does not " +
    `mean nothing was found. ${esc(again)}</div>`
  );
}

// Every read that was not complete, for a read that is not a collect (#1645): not read in full, cut
// short at the row cap, or failed. Takes the lists in the collect's own shapes.

/* exported veloReadGapsHtml */
function veloReadGapsHtml(gaps, again) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const box = (body, color) =>
    `<div data-safe-style="font-size:12px;color:${color};margin-top:2px">${body}</div>`;
  const cut = list(gaps && gaps.truncated);
  const failed = list(gaps && gaps.failed);
  let html = veloUnreadHtml(list(gaps && gaps.unread), again);
  if (cut.length)
    html += box(
      `&#9888; INCOMPLETE &mdash; ${cut
        .map(veloCutLine)
        .join("<br>")}<br>Rows past the cap were never read.`,
      "var(--sev-high)",
    );
  if (failed.length)
    html += box(
      "&#9888; FAILED TO READ &mdash; " +
        failed.map((f) => `${esc(f.name)}: ${esc(f.error)}`).join("<br>"),
      "#ff9f43",
    );
  const held = list(gaps && gaps.held);
  if (held.length)
    html += box(
      "&#9888; HELD, NOT IMPORTED &mdash; " +
        held.map((f) => `${esc(f.name)}: ${esc(f.error)}`).join("<br>") +
        "<br>Import anyway or Skip each one in the held files list.",
      "#ffd93b",
    );
  return html;
}

// What the run-bundle route left behind, said at launch (#385 file-size ledger: extracted from
// dashboard-velo-triage.js rather than grown inside it).
//
// Two different things, and conflating them would be wrong. SKIPPED artifacts were dropped — this
// server does not have them, or cannot download their tool — and the hunt runs without them. UNHELD
// tools cost nothing yet: the server simply has no file for them, and fetches each while it compiles
// the hunt. Harmless with egress and fatal without it, because ONE it cannot reach loses the entire
// run — so the analyst is told which they are while the hunt is still young.

/* exported veloLaunchNotesHtml */
function veloLaunchNotesHtml(j) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const tint = (items, sev) =>
    `<span data-safe-style="color:var(--sev-${sev})">${esc(items.join(", "))}</span>`;
  const skipped = list(j.unknownArtifacts).concat(
    list(j.unavailableArtifacts).map((u) => `${u.artifact}: ${u.reason}`),
  );
  const unheld = list(j.unheldTools).map((u) => u.tool);
  const notes = [];
  if (skipped.length)
    notes.push(
      `skipped ${skipped.length} artifact${skipped.length === 1 ? "" : "s"}, not on this server or missing their tool: ` +
        tint(skipped, "high"),
    );
  if (unheld.length)
    notes.push(
      `${unheld.length} ${unheld.length === 1 ? "tool was" : "tools were"} not on this server yet — Velociraptor fetches them while it ` +
        "starts the hunt, and if it cannot reach one the run will not start: " +
        tint(unheld, "medium"),
    );
  if (Array.isArray(j.targetNotes))
    j.targetNotes.forEach((n) => notes.push(tint([n], "medium")));
  if (j.upstream && typeof j.upstream === "object")
    notes.push(
      `${veloUpstreamLine(j.upstream)} — the hunt card says when they are ready`,
    );
  return notes.length ? `launched ✓ — ${notes.join("; ")}` : "";
}

// What a hunt card says while its collect is in flight (#770).
//
// "collecting" is the one status renderVeloJobs had no text for, and it is also the one that lasts:
// the badge appeared, the countdown disappeared (it only renders while "running"), the Collect-now
// button was withheld, and the analyst got a yellow word and an empty line for the minutes a collect
// takes on a large case. A wait nobody can see progress in is indistinguishable from a hang, and one
// was reported as exactly that — a routine six-minute collect, 75 seconds of it queued behind another
// import, read as a frozen companion.
//
// The phase comes off the job, and the phase alone is NOT permission to describe live work. A stored
// "collecting" outlives the process that wrote it: kill the server mid-collect and the job says
// "collecting", phase and all, forever. So the server stamps `collectActive` from its in-flight map
// (the only authority — see composition/veloHunts.ts) and a stranded job is told apart from a busy one
// here. Getting this wrong would trade an empty line for a confident lie, which is worse.
//
// `collectActive` is checked as an explicit `false`: absent means the server did not say, which is
// what an older payload looks like, and "did not say" must not read as "stopped".

/* exported veloCollectingDetail */
function veloCollectingDetail(job) {
  if (!job || job.status !== "collecting") return "";
  const n = Number(job.collectRows);
  const rows = Number.isFinite(n) && n >= 0 ? `${n} row${n === 1 ? "" : "s"}` : "results";
  if (job.collectActive === false)
    return "this collect is no longer running — the companion restarted, or it stopped part-way. Press Collect now to run it again.";
  if (job.collectPhase === "queued")
    return `${rows} fetched — waiting for another import on this case to finish before they can be written`;
  if (job.collectPhase === "importing") return `importing ${rows}…`;
  return "fetching results from Velociraptor…";
}

// Is this hunt's Collect button offered, and does pressing it do anything?
//
// Withholding it during a collect is right; withholding it from a STRANDED collect is how a hunt
// becomes unrecoverable from the UI — the status never leaves "collecting" on its own, so the one
// action that would fix it was the one the card refused to show (#770).

/* exported veloCanCollect */
function veloCanCollect(job) {
  if (!job) return false;
  if (job.status === "collecting") return job.collectActive === false;
  return (
    job.status === "running" ||
    job.status === "imported" ||
    job.status === "error"
  );
}
