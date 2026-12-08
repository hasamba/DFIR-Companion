// Every "how long ago was that" formatter the dashboard had, in one file (#415).
//
// NOT AN ES MODULE, AND NOT DEFERRED. See js/dashboard-escape.js for the whole argument; the
// short form is that dashboard.html's inline script calls these by bare name at 427 sites, one of
// them while the page is still parsing, so the declarations have to be real globals that exist
// before <script nonce> at line 6538 runs.
//
// ONE RULE FOR EVERY "HOW LONG AGO" (#3393). lgAgo, veloClientsAge, veloMonAge, relTime,
// activityTimeAgo and cockpitAge were moved here verbatim in #415 and disagreed: on rounding, on
// units, on a 48-hour fallback, and on bad input — three rendered "just now" for a timestamp they
// could not read, which made missing data look like fresh evidence. All six now call ageAgo:
//   - round DOWN, so a time never looks more recent than it is ("1m ago" at 90 s);
//   - an unreadable timestamp, or one more than AGE_FUTURE_TOLERANCE_MS in the future, is "unknown";
//   - only a genuinely ABSENT value (null / undefined / "") keeps the panel's own wording.
// The six names stay because dashboard.html and the other helper modules call them by bare name.

// The case timeline is UTC, so the <input type="datetime-local"> pickers (scope, manual event)
// are treated as UTC wall-clock, NOT the browser's local zone: show the UTC components, and parse
// the picked value back as UTC.
function isoToUtcInput(iso) {
  if (!iso) return "";
  const d = new Date(iso); if (isNaN(d)) return "";
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth()+1)}-${p(d.getUTCDate())}T${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
}

function utcInputToIso(v) {
  if (!v) return null;
  const d = new Date((v.length === 16 ? v + ":00" : v) + "Z"); // the picked wall-clock IS UTC
  return isNaN(d) ? null : d.toISOString();
}

// The ONE relative-time rule (#3393). `value` is an ISO-8601 string from the server. A few seconds
// ahead is browser/server clock skew on a value generated a moment ago, not future data.
// Kept in step with relTime() in mobile.html by tests/dashboard/relTimeParity.test.ts (#3412).
const AGE_FUTURE_TOLERANCE_MS = 5_000;

function ageAgo(value, absent = "unknown", now = Date.now()) {
  if (value === null || value === undefined || value === "") return absent;
  if (typeof value !== "string") return "unknown";
  const t = Date.parse(value);
  if (!Number.isFinite(t)) return "unknown";
  const diff = now - t;
  if (diff < -AGE_FUTURE_TOLERANCE_MS) return "unknown";
  const s = Math.floor(Math.max(0, diff) / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// Age formatter for the "generated X ago" header.
function lgAgo(iso) {
  return ageAgo(iso);
}

// Client inventory (#70): the persisted host ↔ client_id map a single-endpoint collection resolves
// against. Refreshed at startup + lazily on a collect miss; this shows its size + a manual refresh.
function veloClientsAge(updatedAt) {
  return ageAgo(updatedAt, "never refreshed");
}

function veloMonAge(iso) {
  return ageAgo(iso, "never");
}

// --- Synthesis freshness + what-changed diff ----------------------------------
// Shows when synthesis last actually ran and how the findings changed since the prior run, so
// the analyst can see the effect of a re-synthesis instead of findings silently shuffling.
function relTime(iso) {
  return ageAgo(iso, "never");
}

function fmtTime(iso) {
  try { return new Date(iso).toLocaleTimeString(); } catch { return iso; }
}

// Same shape as fmtTime, but WITH the date — for a row where the instant could be days, weeks or
// months old (e.g. a network-identity binding sample, #1168) and a bare time-of-day would read as
// "today" and actively mislead. A distinct function rather than changing fmtTime itself: fmtTime
// already has other real callers (dashboard-ai-status.js) this issue never asked to change.
function fmtDateTime(iso) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function mcpJobDuration(ms) {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes}m ${seconds % 60}s` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

// A missing timestamp is "—" (#458): both callers render into a muted table column with the raw
// timestamp in a tooltip, where "never" would claim the logged activity did not happen.
function activityTimeAgo(iso) {
  return ageAgo(iso, "—");
}

// "" when absent: the cockpit callers hide the age when it is empty.
function cockpitAge(value) {
  return ageAgo(value, "");
}

// Host Clock Skew panel (#228) — per-host offsets, the alignment toggle and manual overrides.
// Offsets are stored in milliseconds; the UI talks in seconds because that is how an analyst
// thinks about NTP drift and timezone slips.
function skewOffsetLabel(ms) {
  const abs = Math.abs(ms);
  if (abs < 1000) return ms === 0 ? "0s" : ms + "ms";
  if (abs < 90_000) return (ms / 1000).toFixed(ms % 1000 === 0 ? 0 : 1) + "s";
  if (abs < 5_400_000) return (ms / 60_000).toFixed(1) + "m";
  return (ms / 3_600_000).toFixed(2) + "h";
}

// Published for the inline script and the other helper modules. EVERY function this file
// defines is listed: a helper that stays private here but is still called by name from
// dashboard.html is a ReferenceError, which is the mistake #414 shipped and then fixed.
window.DfirTime = {
  ageAgo,
  isoToUtcInput,
  utcInputToIso,
  lgAgo,
  veloClientsAge,
  veloMonAge,
  relTime,
  fmtTime,
  fmtDateTime,
  mcpJobDuration,
  activityTimeAgo,
  cockpitAge,
  skewOffsetLabel,
};
