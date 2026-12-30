// Ordered hunts in the Hunt Workbench (#4387): the chain cards, their CSV, "Promote chain" and what a
// stopped run shows. Pure functions apart from the one promote request. Split from hunt-workbench.js.
import { escapeHtml } from "./hunt-history.js";
import { csvFromRows, exportScope } from "./hunt-results.js";

export function isSequenceQuery(query) {
  return /^\s*sequence\s+by\s/i.test(String(query ?? ""));
}

export function formatGap(ms) {
  let seconds = Math.round((Number(ms) || 0) / 1000);
  if (!seconds) return ms > 0 ? "<1s" : "0s";
  const parts = [];
  for (const [unit, size] of [["d", 86400], ["h", 3600], ["m", 60], ["s", 1]]) {
    const amount = Math.floor(seconds / size);
    if (amount) parts.push(`${amount}${unit}`);
    seconds -= amount * size;
  }
  return parts.slice(0, 2).join(" ");
}

// The one line a finished ordered hunt puts in the status box, over the server's notes.
export function chainStatus(result) {
  const shown = result.chains.length;
  const head = result.matched
    ? `${result.matched} chain${result.matched === 1 ? "" : "s"} found${result.truncated ? `, showing the first ${shown}` : ""}, ${result.scanned} rows read in ${result.durationMs} ms.`
    : "";
  return [head, ...(result.notes || []), result.explanation].filter(Boolean).join("\n");
}

/** What a stopped or failed ordered hunt says. A cancelled request has no reply, so it says so itself. */
export function stoppedMessage(error) {
  if (error?.name === "AbortError") {
    return 'Hunt incomplete: cancelled. This is not "no match". No chains are shown.';
  }
  return error?.message || "Hunt incomplete: the request failed. This is not \"no match\".";
}

export function stoppedHtml(message) {
  return `<div class="hq-error">${escapeHtml(message)}</div>`;
}

function stepRow(step, event, selected) {
  const checked = selected.has(step.eventId) ? " checked" : "";
  const gap = step.gapMs === undefined ? "start" : `+${formatGap(step.gapMs)}`;
  const recorded = step.recordedTime ? ` (recorded ${step.recordedTime})` : "";
  const grouped = step.endTime
    ? ` (${step.count ? `${step.count} occurrences, ` : ""}${step.startTime} to ${step.endTime})`
    : "";
  return `<div class="hq-timeline-row"><input type="checkbox" data-hq-select="${escapeHtml(step.eventId)}"${checked}><span>${escapeHtml(step.time + recorded + grouped)}</span><span class="sev-${escapeHtml(event.severity)}">${escapeHtml(event.severity)}</span><span><em>${escapeHtml(gap)}</em> <strong>${escapeHtml(event.asset || "")}</strong> ${escapeHtml(event.description)}</span></div>`;
}

function eventsById(result) {
  return new Map((result.events || []).map((event) => [event.id, event]));
}

export function renderChains(result, selected = new Set()) {
  if (!result.chains.length) {
    return `<div class="hq-help">${(result.notes || []).map(escapeHtml).join("<br>")}</div>`;
  }
  const events = eventsById(result);
  return result.chains
    .map((chain, index) => {
      const marks = chain.flags.length ? ` · ${chain.flags.join(" · ")}` : "";
      const promote =
        result.dataset === "super"
          ? `<button type="button" data-hq-promote-chain="${index}">Promote chain</button>`
          : "";
      const rows = chain.steps.map((step) => stepRow(step, events.get(step.eventId) || {}, selected)).join("");
      return `<div class="hq-chain"><div class="hq-row"><strong>${escapeHtml(chain.key)}</strong><span>${escapeHtml(`${formatGap(chain.spanMs)} from first to last${marks}`)}</span>${promote}</div>${rows}</div>`;
    })
    .join("");
}

const CSV_COLUMNS = [
  "chain",
  "step",
  "key",
  "time",
  "recorded_time",
  "gap",
  "count",
  "row_start",
  "row_end",
  "severity",
  "host.name",
  "id",
  "description",
  "marks",
];

export function chainRows(result) {
  const events = eventsById(result);
  return result.chains.flatMap((chain, index) =>
    chain.steps.map((step, position) => {
      const event = events.get(step.eventId) || {};
      return {
        chain: index + 1,
        step: position + 1,
        key: chain.key,
        time: step.time,
        recorded_time: step.recordedTime || "",
        gap: step.gapMs === undefined ? "" : formatGap(step.gapMs),
        count: step.count ?? "",
        row_start: step.startTime || "",
        row_end: step.endTime || "",
        severity: event.severity,
        "host.name": event.asset || "",
        id: step.eventId,
        description: event.description,
        marks: chain.flags.join("; "),
      };
    }),
  );
}

export function chainExport(run, result, caseId) {
  const rows = chainRows(result);
  const scope = exportScope(run, null, caseId, rows.length);
  const shown = result.chains.length;
  return {
    csv: csvFromRows(CSV_COLUMNS, rows),
    fileName: scope.fileName.replace(/-hunt-results\.csv$/, result.truncated ? `-hunt-chains-first${shown}.csv` : "-hunt-chains.csv"),
    label: result.truncated
      ? `Exported the first ${shown} chains only; more exist. Narrow the query to see the rest.`
      : `Exported all ${shown} chain${shown === 1 ? "" : "s"}.`,
  };
}

/** The analyst's "Promote chain" press: the same promote as a ticked super-timeline row. */
export async function promoteChain(caseId, chain, request = globalThis.fetch) {
  const eventIds = [...new Set(chain.steps.map((step) => step.eventId))];
  const response = await request(`/cases/${encodeURIComponent(caseId)}/super-timeline/promote`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ eventIds }),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Promote failed: ${body.error || response.status}`);
  return `Promoted ${body.promoted} of ${eventIds.length} rows to the forensic timeline.`;
}
