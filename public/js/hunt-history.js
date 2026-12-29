// The execution history of a saved hunt, and the HTML escaping the workbench uses. Split out of
// hunt-workbench.js to keep it under the file-size limit (#3264).

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/[\u202a-\u202e\u2066-\u2069]/g, function (c) { var i = c.charCodeAt(0); return "&lt;" + ["LRE", "RLE", "PDF", "LRO", "RLO", "LRI", "RLI", "FSI", "PDI"][i < 0x2066 ? i - 0x202a : i - 0x2061] + "&gt;"; }); // a bidi control (RLO…) would reverse the text after it: show it as a marker (#2027)
}

// The statuses savedHuntStore records. Anything else is shown as text but never becomes a class.
const RUN_STATUSES = new Set(["completed", "cancelled", "limited", "failed"]);
const HISTORY_COLUMNS = ["Time", "Analyst", "Status", "Matches", "Duration"];

function formatRunTime(iso) {
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/.exec(String(iso ?? ""));
  return match ? `${match[1]} ${match[2]} UTC` : String(iso ?? "");
}

function formatDuration(ms) {
  const value = Number(ms) || 0;
  return value < 1000 ? `${value} ms` : `${(value / 1000).toFixed(1)} s`;
}

function historyParams(entry) {
  const pairs = Object.entries(entry.parameters || {});
  const list = pairs.length
    ? `<ul>${pairs.map(([key, value]) => `<li><code>${escapeHtml(key)}</code> = <code>${escapeHtml(value === null ? "null" : value)}</code></li>`).join("")}</ul>`
    : "<div class='hq-help'>No parameters</div>";
  const error = entry.error ? `<div class="hq-error">${escapeHtml(entry.error)}</div>` : "";
  return `<tr class="hq-history-params"><td colspan="${HISTORY_COLUMNS.length}"><details><summary>Parameters</summary>${list}${error}</details></td></tr>`;
}

function historyRow(entry) {
  const status = RUN_STATUSES.has(entry.status) ? ` hq-run-${entry.status}` : "";
  return `<tr class="hq-history-run${status}"><td><time datetime="${escapeHtml(entry.executedAt)}">${escapeHtml(formatRunTime(entry.executedAt))}</time></td><td>${escapeHtml(entry.executedBy)}</td><td>${escapeHtml(entry.status)}</td><td title="${escapeHtml(entry.scanned)} row${entry.scanned === 1 ? "" : "s"} scanned">${escapeHtml(entry.matched)}</td><td>${escapeHtml(formatDuration(entry.durationMs))}</td></tr>${historyParams(entry)}`;
}

/**
 * The execution history of one saved hunt, newest first (#1833). "" when no hunt is selected.
 * Analyst names, parameters and error text are untrusted: every value goes through escapeHtml.
 */
export function renderHuntHistory(hunt) {
  if (!hunt) return "";
  const runs = [...(Array.isArray(hunt.history) ? hunt.history : [])].sort((a, b) =>
    String(b.executedAt).localeCompare(String(a.executedAt)),
  );
  const title = "<div class='hq-history-title'>Execution history</div>";
  if (!runs.length) return `${title}<div class='hq-help'>Not run yet</div>`;
  return `${title}<table><thead><tr>${HISTORY_COLUMNS.map((column) => `<th>${column}</th>`).join("")}</tr></thead><tbody>${runs.map(historyRow).join("")}</tbody></table>`;
}
