// The hunt library in the Hunt Workbench (#4388): hunts shared by every case. Running one fills the
// workbench editor and presses Run; copying one makes an ordinary saved hunt in the open case.
import { escapeHtml } from "./hunt-history.js";
import { formatParameters } from "./hunt-parameters.js";
import { openReview } from "./hunt-library-review.js";

const MAX_IMPORT_BYTES = 5_000_000;

function entryHtml(entry) {
  const variables = entry.variables
    .map(
      ({ name, default: kept }) =>
        `<label>$${escapeHtml(name)} <input type="text" data-hq-var="${escapeHtml(name)}" placeholder="${escapeHtml(kept === null ? "value" : `default: ${kept}`)}" autocomplete="off"></label>`,
    )
    .join("");
  const description = entry.description ? `<div class="hq-help">${escapeHtml(entry.description)}</div>` : "";
  const dataset = entry.dataset === "super" ? "Super-timeline" : "Forensic timeline";
  return `<div class="hq-lib-entry" data-hq-entry="${escapeHtml(entry.id)}"><strong>${escapeHtml(entry.name)}</strong> <span class="hq-help">${dataset}</span>${description}<code class="hq-lib-query">${escapeHtml(entry.query)}</code><div class="hq-row">${variables}</div><div class="hq-row"><button type="button" data-hq-lib="run">Run</button><button type="button" data-hq-lib="copy">Copy into case</button><button type="button" data-hq-lib="delete">Delete</button></div></div>`;
}

export function renderLibrary(entries) {
  return entries.length
    ? entries.map(entryHtml).join("")
    : "<div class='hq-help'>No library hunts yet. Select a saved hunt and press Save to library.</div>";
}

export function importSummary({ added, renamed, skipped, rejected }) {
  return [
    `${added.length} added, ${renamed.length} renamed, ${skipped.length} already there, ${rejected.length} rejected.`,
    ...renamed.map((item) => `"${item.from}" added as "${item.to}".`),
    ...rejected.map((item) => `Rejected "${item.name}": ${item.reason}`),
  ].join("\n");
}

async function request(url, options) {
  const response = await fetch(url, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof body.error === "string" ? body.error : `Request failed (${response.status}).`);
  }
  return body;
}

const json = (body) => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

const byId = (id) => document.getElementById(id);
const openCase = () => (byId("caseId")?.value || "").trim();
const say = (text) => (byId("hqLibraryStatus").textContent = text);
const fail = (error) => say(error instanceof Error ? error.message : "The action failed.");
let entries = [];

async function load() {
  const list = byId("hqLibraryList");
  try {
    const reply = await request("/hunt-library");
    entries = Array.isArray(reply) ? reply : [];
    list.innerHTML = renderLibrary(entries);
  } catch (error) {
    entries = [];
    list.innerHTML = "";
    fail(error);
  }
}

const typedValues = (row) =>
  Object.fromEntries(
    [...row.querySelectorAll("[data-hq-var]")]
      .filter((input) => input.value !== "")
      .map((input) => [input.dataset.hqVar, input.value]),
  );

function run(entry, typed) {
  const values = {};
  for (const { name, default: kept } of entry.variables) {
    values[name] = typed[name] ?? kept;
    if (values[name] === null) return say(`Enter a value for $${name}.`);
  }
  // "Unsaved query" first: otherwise the run is recorded on whatever saved hunt is selected.
  byId("hqSaved").value = "";
  byId("hqSaved").dispatchEvent(new Event("change"));
  byId("hqDataset").value = entry.dataset;
  byId("hqQuery").value = entry.query;
  byId("hqParameters").value = formatParameters(values);
  say("");
  byId("hqRun").click();
}

async function copy(entry, typed) {
  if (!openCase()) return say("Open a case first.");
  const url = `/cases/${encodeURIComponent(openCase())}/hunt-library/${encodeURIComponent(entry.id)}/copy`;
  await request(url, json({ values: typed, author: byId("hqAuthor").value || "anonymous" }));
  byId("sec-hunt-workbench").dispatchEvent(new Event("hq:saved-changed"));
  say(`Copied “${entry.name}” into this case's saved hunts.`);
}

async function remove(entry) {
  if (!confirm(`Delete the library hunt “${entry.name}” for everyone?`)) return;
  const url = `/hunt-library/${encodeURIComponent(entry.id)}?revision=${encodeURIComponent(entry.revision)}`;
  const response = await fetch(url, { method: "DELETE" });
  if (response.status === 409) {
    await load();
    return say("Someone else changed that hunt. Look at it again, then press Delete.");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `Delete failed (${response.status}).`);
  }
  await load();
  say("Deleted the library hunt. Copies in cases are unchanged.");
}

async function importFile(input) {
  const file = input.files?.[0];
  if (!file) return;
  input.value = "";
  if (file.size > MAX_IMPORT_BYTES) return say("A library file is limited to 5 MB.");
  const text = await file.text();
  try {
    JSON.parse(text);
  } catch {
    return say("This file is not JSON.");
  }
  const result = await request("/hunt-library/import", { ...json({}), body: text });
  await load();
  say(importSummary(result));
}

function onListClick(event) {
  const action = event.target.closest?.("[data-hq-lib]")?.dataset.hqLib;
  const row = event.target.closest?.("[data-hq-entry]");
  const entry = entries.find((item) => item.id === row?.dataset.hqEntry);
  if (!action || !entry) return;
  const actions = { run: () => run(entry, typedValues(row)), copy: () => copy(entry, typedValues(row)), delete: () => remove(entry) };
  return Promise.resolve(actions[action]()).catch(fail);
}

function saveSelected() {
  const huntId = byId("hqSaved").value;
  if (!openCase() || !huntId) return say("Select a saved hunt first.");
  const onSaved = () => {
    byId("hqLibrary").open = true;
    say("Saved to the library.");
    void load();
  };
  void openReview({ caseId: openCase(), huntId, onSaved }).catch(fail);
}

function initialize() {
  const list = byId("hqLibraryList");
  if (!list) return;
  list.addEventListener("click", onListClick);
  byId("hqToLibrary").addEventListener("click", saveSelected);
  byId("hqLibraryExport").addEventListener("click", () => window.location.assign("/hunt-library/export"));
  byId("hqLibraryImport").addEventListener("click", () => byId("hqLibraryFile").click());
  byId("hqLibraryFile").addEventListener("change", () => void importFile(byId("hqLibraryFile")).catch(fail));
  byId("hqLibrary").addEventListener("toggle", () => {
    if (byId("hqLibrary").open) void load();
  });
  byId("caseId")?.addEventListener("change", () => {
    byId("hqReview")?.close?.();
    say("");
  });
  // #3620: a read the page sends by itself takes the background lane.
  if (typeof globalThis.dfirBackgroundRead === "function") globalThis.dfirBackgroundRead("huntLibrary", load);
  else void load();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initialize, { once: true });
  } else {
    initialize();
  }
}
