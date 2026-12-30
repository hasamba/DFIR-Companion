// The review before a saved hunt goes to the library (#4388): the hunt's text with the values that
// look specific to a client, and what each one becomes. Every stored value goes through escapeHtml;
// input values are set through .value.
import { escapeHtml } from "./hunt-history.js";

const byStart = (marks) => {
  const groups = new Map();
  for (const mark of marks) {
    if (mark.where !== "query" || !(mark.canBeVariable || mark.canReplaceWhole)) continue;
    groups.set(mark.start, [...(groups.get(mark.start) ?? []), mark]);
  }
  return groups;
};

/** The query with the marked literals highlighted. */
function highlighted(query, marks) {
  const spans = new Map(
    marks.filter((mark) => mark.where === "query").map((mark) => [mark.start, mark.end]),
  );
  let at = 0;
  let html = "";
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0])) {
    if (start < at) continue;
    html += `${escapeHtml(query.slice(at, start))}<mark>${escapeHtml(query.slice(start, end))}</mark>`;
    at = end;
  }
  return html + escapeHtml(query.slice(at));
}

export function rewrittenPreview(query, marks, picks) {
  const spans = byStart(marks);
  return [...picks]
    .sort((a, b) => b.start - a.start)
    .reduce((text, { start, varName }) => {
      const end = spans.get(start)?.[0].end;
      if (end === undefined) return text;
      const rest = text.slice(end);
      return `${text.slice(0, start)}$${varName}${/^\w/.test(rest) ? " " : ""}${rest}`;
    }, query);
}

/** True while a client value would still be readable in the library entry. */
export function needsCheck(marks, picks) {
  const replaced = new Set(picks.map((pick) => pick.start));
  return marks.some(
    (mark) => mark.client && mark.where !== "variable" && !(mark.where === "query" && replaced.has(mark.start)),
  );
}

const WHERE = { query: "in the query", variable: "saved value", name: "in the name", description: "in the description" };

function choice(mark, first) {
  if (mark.where === "variable") return mark.client ? "Removed: the value is not saved" : "Kept unless unticked below";
  if (mark.canBeVariable || mark.canReplaceWhole) {
    if (!first) return "Same text as above";
    const label = mark.canBeVariable ? "Replace with a variable" : "Replace the whole value with a variable";
    const hint = mark.canBeVariable ? "" : "<div class='hq-help'>The value cannot be a variable on its own.</div>";
    return `<label><input type="checkbox" data-hq-pick="${escapeHtml(mark.start)}"${mark.preticked ? " checked" : ""}> ${label}</label> $<input type="text" class="hq-var" data-hq-varname="${escapeHtml(mark.start)}" aria-label="Variable name">${hint}`;
  }
  return mark.where === "query" ? "Cannot be a variable: edit the hunt, or keep it" : "Edit the text above, or keep it";
}

function markRows(marks) {
  const seen = new Set();
  return marks
    .map((mark) => {
      const first = !seen.has(mark.start) || mark.where !== "query";
      if (mark.where === "query") seen.add(mark.start);
      const variable = mark.variable ? ` $${mark.variable}` : "";
      return `<tr><td><code>${escapeHtml(mark.text)}</code></td><td>${escapeHtml(WHERE[mark.where] ?? mark.where)}${escapeHtml(variable)}</td><td>${escapeHtml(mark.reason)}${mark.client ? "" : " (often the attacker's)"}</td><td>${choice(mark, first)}</td></tr>`;
    })
    .join("");
}

function savedVariables(variables) {
  if (!variables.length) return "";
  const rows = variables.map(({ name, value, client }) => {
    const keep =
      client || value === null
        ? "asked at run time"
        : `<label><input type="checkbox" data-hq-keep="${escapeHtml(name)}" checked> keep as default: <code>${escapeHtml(value)}</code></label>`;
    return `<li><code>$${escapeHtml(name)}</code> ${keep}</li>`;
  });
  return `<div class="hq-help">Variables already in the hunt</div><ul>${rows.join("")}</ul>`;
}

export function renderReview(review, text) {
  const table = review.marks.length
    ? `<table><thead><tr><th>Value</th><th>Where</th><th>Why it is marked</th><th>In the library</th></tr></thead><tbody>${markRows(review.marks)}</tbody></table>`
    : "<div class='hq-help'>Nothing is marked. Read the text before you save it.</div>";
  const tooMany = review.tooManyMarks
    ? "<div class='hq-error'>More than 200 values are marked. Shorten the hunt before you save it.</div>"
    : "";
  const cleaned = review.cleaned
    ? "<div class='hq-help'>Invisible characters were removed from the hunt. The library gets the text shown here.</div>"
    : "";
  return `<h3>Save to library</h3>${cleaned}
    <div class="hq-help">Everyone who uses this server can read the library. Only the name, description, query and variables are saved.</div>
    <pre class="hq-review-query">${highlighted(review.hunt.query, review.marks)}</pre>${tooMany}${table}${savedVariables(review.variables)}
    <label class="hq-review-field">Name <input type="text" data-hq-name maxlength="200"></label>
    <label class="hq-review-field">Description <textarea data-hq-description maxlength="2000"></textarea></label>
    <div class="hq-help">Query in the library</div><pre class="hq-review-query" data-hq-result>${escapeHtml(review.hunt.query)}</pre>
    <label data-hq-checkrow><input type="checkbox" data-hq-checked> I checked the marked values that stay in the text</label>
    <div class="hq-error hq-review-error" data-hq-error data-name="${escapeHtml(text.name)}"></div>
    <div class="hq-row"><button type="button" data-hq-confirm>Save to library</button><button type="button" data-hq-replace hidden>Replace the library hunt</button><button type="button" data-hq-cancel>Cancel</button></div>`;
}

async function send(url, method, body) {
  const response = await fetch(url, {
    method,
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const reply = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, reply };
}

const markKey = (mark) => `${mark.where}:${mark.start}:${mark.variable ?? ""}:${mark.text}`;

const picksIn = (dialog) =>
  [...dialog.querySelectorAll("[data-hq-pick]")]
    .filter((box) => box.checked)
    .map((box) => ({
      start: Number(box.dataset.hqPick),
      varName: dialog.querySelector(`[data-hq-varname="${box.dataset.hqPick}"]`).value.trim(),
    }));

function refresh(dialog, review) {
  const picks = picksIn(dialog);
  const check = needsCheck(review.marks, picks);
  dialog.querySelector("[data-hq-checkrow]").hidden = !check;
  dialog.querySelector("[data-hq-result]").textContent = rewrittenPreview(review.hunt.query, review.marks, picks);
  const blocked = review.tooManyMarks || (check && !dialog.querySelector("[data-hq-checked]").checked);
  for (const button of dialog.querySelectorAll("[data-hq-confirm],[data-hq-replace]")) button.disabled = blocked;
}

function show(dialog, review, text) {
  dialog.innerHTML = renderReview(review, text);
  dialog.querySelector("[data-hq-name]").value = text.name;
  dialog.querySelector("[data-hq-description]").value = text.description;
  for (const mark of review.marks) {
    const input = dialog.querySelector(`[data-hq-varname="${Number(mark.start)}"]`);
    if (input && !input.value) input.value = mark.suggestedName;
  }
  refresh(dialog, review);
}

function publishBody(dialog, review, huntId) {
  return {
    huntId,
    name: dialog.querySelector("[data-hq-name]").value,
    description: dialog.querySelector("[data-hq-description]").value,
    picks: picksIn(dialog),
    keepDefaults: [...dialog.querySelectorAll("[data-hq-keep]")]
      .filter((box) => box.checked)
      .map((box) => box.dataset.hqKeep),
    reviewedHash: review.reviewedHash,
    acknowledged: review.marks.map(markKey),
  };
}

const CHECKING =
  "<div class='hq-help'>Checking…</div><div class='hq-row'><button type='button' data-hq-cancel>Cancel</button></div>";

/** Put the analyst's own ticks and variable names back after the screen is drawn again. */
function restoreChoices(dialog, review, body) {
  const picked = new Map(body.picks.map((pick) => [String(pick.start), pick.varName]));
  for (const box of dialog.querySelectorAll("[data-hq-pick]")) {
    box.checked = picked.has(box.dataset.hqPick);
    const input = dialog.querySelector(`[data-hq-varname="${box.dataset.hqPick}"]`);
    if (picked.has(box.dataset.hqPick)) input.value = picked.get(box.dataset.hqPick);
  }
  for (const box of dialog.querySelectorAll("[data-hq-keep]")) box.checked = body.keepDefaults.includes(box.dataset.hqKeep);
  refresh(dialog, review);
}

function showRefusal(dialog, session, sent, body) {
  if (sent.reply.review) {
    session.review = { ...session.review, ...sent.reply.review };
    const { name = body.name, description = body.description } = sent.reply.review;
    show(dialog, session.review, { name, description });
    restoreChoices(dialog, session.review, body);
  }
  session.entryId = sent.reply.entryId || "";
  session.revision = sent.reply.revision;
  // The newer entry is shown, so a second press of Replace is made knowing what it overwrites.
  const there = sent.reply.entry ? `\nIt reads: ${sent.reply.entry.query}` : "";
  dialog.querySelector("[data-hq-error]").textContent = session.entryId
    ? `${sent.reply.error} Change the name, or replace that hunt (administrator only).${there}`
    : sent.reply.error || `Not saved (${sent.status}).`;
  dialog.querySelector("[data-hq-replace]").hidden = !session.entryId;
}

async function submit(dialog, session, replace) {
  // Another case was opened under the dialog: nothing from this one is sent there.
  if ((document.getElementById("caseId")?.value || "").trim() !== session.caseId) return dialog.close();
  const body = publishBody(dialog, session.review, session.huntId);
  const url = replace ? `${session.base}/${encodeURIComponent(session.entryId)}` : `${session.base}/publish`;
  const sent = await send(url, replace ? "PUT" : "POST", replace ? { ...body, revision: session.revision } : body);
  if (!sent.ok) return showRefusal(dialog, session, sent, body);
  dialog.close();
  return session.onSaved();
}

export async function openReview({ caseId, huntId, onSaved }) {
  const dialog = document.getElementById("hqReview");
  const base = `/cases/${encodeURIComponent(caseId)}/hunt-library`;
  const session = { caseId, huntId, onSaved, base, review: null, entryId: "" };
  dialog.innerHTML = CHECKING;
  dialog.onclick = (event) => {
    if (event.target.closest("[data-hq-cancel]")) return dialog.close();
    const replace = Boolean(event.target.closest("[data-hq-replace]"));
    if (!session.review || !(replace || event.target.closest("[data-hq-confirm]"))) return;
    return submit(dialog, session, replace);
  };
  dialog.oninput = () => session.review && refresh(dialog, session.review);
  dialog.onchange = dialog.oninput;
  dialog.showModal();
  const preview = await send(`${base}/preview`, "POST", { huntId });
  if (!preview.ok) {
    dialog.querySelector(".hq-help").textContent = preview.reply.error || `Preview failed (${preview.status}).`;
    return;
  }
  session.review = preview.reply;
  const { name = session.review.hunt.name, description = "" } = session.review;
  show(dialog, session.review, { name, description });
}
