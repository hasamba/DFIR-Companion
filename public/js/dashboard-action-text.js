// What was run or requested (#4153): the stored command line of a process row and the decoded request
// of a web attack row, in an event's [details] panel, and the list of a finding's own commands.
//
// A row merged from an endpoint product and a Windows process record keeps the product's generic text;
// the command sits in its own field. A web attack row prints about 60 characters around the match. The
// screen shows the real values, like the rest of the panel; the AI gets the same facts masked
// (companion/src/analysis/commandLineTag.ts, webRequestTag.ts).
//
// EVERY VALUE IS ATTACKER-CONTROLLED: each goes through esc/escAttr. URL encoding is the only thing
// decoded here, never base64 or an encoded PowerShell block.
//
// An IIFE, and NOT AN ES MODULE: dashboard.html and js/dashboard-render.js call the two published
// names by bare name.
(function () {
  const REQUEST_MAX = 600;
  const REQUEST_TAIL = 300;
  const COMMANDS_SHOWN = 12;
  const COMMAND_MAX = 300;
  const COMMAND_TAIL = 100;
  const DECODE_PASSES = 3;
  const REQUEST_SEVERITIES = ["Critical", "High", "Medium"];
  const ATTACK_TECHNIQUE = "T1190"; // what every web importer puts on an attack label
  const CODE = "font-family:var(--font-code);white-space:pre-wrap;overflow-wrap:anywhere";

  const oneLine = (s) => String(s == null ? "" : s).replace(/\s+/g, " ").trim();

  function startAndEnd(text, max, tail) {
    const mark = " … ";
    return text.length <= max ? text : text.slice(0, max - tail - mark.length) + mark + text.slice(-tail);
  }

  function commandOf(e) {
    const process = e.canonical && e.canonical.process;
    const command = e.commandLine || (process && process.commandLine);
    return typeof command === "string" ? command.trim() : "";
  }

  // One URL-decoding pass, byte-wise: the browser copy of decodeOnce in
  // companion/src/analysis/webRequestDecode.ts. tests/dashboard/dashboardActionText.test.ts holds the
  // two to the same answers.
  function decodeOnce(text, plusIsSpace) {
    const utf8 = new TextEncoder();
    const bytes = [];
    let changed = false;
    const add = (s) => { for (const b of utf8.encode(s)) bytes.push(b); };
    for (let i = 0; i < text.length; i++) {
      const wide = /^%[uU]([0-9a-fA-F]{4})/.exec(text.slice(i, i + 6));
      const byte = wide ? null : /^%([0-9a-fA-F]{2})/.exec(text.slice(i, i + 3));
      if (wide) add(String.fromCharCode(parseInt(wide[1], 16)));
      else if (byte) bytes.push(parseInt(byte[1], 16));
      else if (text[i] === "+" && plusIsSpace) bytes.push(0x20);
      else { add(text[i]); continue; }
      if (wide || byte) i += (wide || byte)[0].length - 1;
      changed = true;
    }
    return { out: new TextDecoder("utf-8", { ignoreBOM: true }).decode(new Uint8Array(bytes)), changed };
  }

  // Path and query apart, so "+" means a space only in the query, and only as the client sent it.
  function decodeTarget(target) {
    const q = target.indexOf("?");
    let path = q >= 0 ? target.slice(0, q) : target;
    let query = q >= 0 ? target.slice(q + 1) : null;
    for (let n = 0; n < DECODE_PASSES; n++) {
      const p = decodeOnce(path, false);
      const s = query === null ? null : decodeOnce(query, n === 0);
      if (!p.changed && !(s && s.changed)) break;
      path = p.out;
      if (s) query = s.out;
    }
    return query === null ? path : `${path}?${query}`;
  }

  const showControls = (text) =>
    text.replace(/[\x00-\x1f\x7f-\x9f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);

  function requestOf(e) {
    const target = e.canonical && e.canonical.web && e.canonical.web.target;
    if (typeof target !== "string" || !target) return "";
    if (REQUEST_SEVERITIES.indexOf(e.severity) === -1) return "";
    if ((e.mitreTechniques || []).indexOf(ATTACK_TECHNIQUE) === -1) return "";
    return showControls(decodeTarget(target));
  }

  const line = (label, text) => `<div data-safe-style="${CODE}">${label}: ${esc(text)}</div>`;

  // The lines for one event's [details] panel; "" when there is nothing the row does not already show.
  function eventActionTextHtml(e, desc) {
    const shown = [oneLine(desc), oneLine(e.message)];
    const plain = (s) => oneLine(String(s).replace(/\+/g, " ")); // "+" and a space are the same in a query
    const command = commandOf(e);
    const request = requestOf(e);
    return (
      (command && !shown.some((s) => s.includes(oneLine(command))) ? line("Command", command) : "") +
      (request && !shown.some((s) => plain(s).includes(plain(request)))
        ? line("Decoded request", startAndEnd(request, REQUEST_MAX, REQUEST_TAIL))
        : "")
    );
  }

  const timeOf = (e) => {
    const t = Date.parse(e.timestamp);
    return Number.isNaN(t) ? Infinity : t; // undated last
  };

  // A finding's own commands, from the rows it cites: `visible` maps id -> row for the rows on screen
  // (scope and false positives applied), `loadedIds` holds every row the page has. A cited row that is
  // not loaded (a large case, or a search) can hold a command too, so the line says so.
  function findingCommandsHtml(citeIds, visible, loadedIds) {
    const cited = [...new Set(citeIds || [])];
    const rows = cited.map((id) => visible.get(id)).filter((e) => e && commandOf(e));
    const ordered = rows
      .map((e) => ({ e, at: timeOf(e) }))
      .sort((a, b) => (a.at === b.at ? 0 : a.at - b.at))
      .map((x) => x.e);
    const byCommand = new Map();
    for (const e of ordered) {
      const command = oneLine(commandOf(e));
      if (!byCommand.has(command)) byCommand.set(command, e);
    }
    if (!byCommand.size) return "";
    const items = [...byCommand].slice(0, COMMANDS_SHOWN).map(([command, e]) => {
      const when = `First run ${e.timestamp || "(undated)"}${e.asset ? ` on ${e.asset}` : ""}`;
      return `<code title="${escAttr(when)}">${esc(startAndEnd(command, COMMAND_MAX, COMMAND_TAIL))}</code>`;
    });
    const more = byCommand.size - items.length;
    const missing = cited.filter((id) => !loadedIds.has(id)).length;
    if (more > 0) items.push(`${missing ? "at least " : ""}${more} more`);
    if (missing) {
      items.push(
        `${missing} cited event${missing === 1 ? " is" : "s are"} not in the loaded timeline, so their commands are not listed`,
      );
    }
    return (
      `<span class="finding-commands" data-safe-style="display:block;font-size:11px;color:var(--text-muted);overflow-wrap:anywhere">` +
      `Commands in this finding: ${items.join(" · ")}</span>`
    );
  }

  window.eventActionTextHtml = eventActionTextHtml;
  window.findingCommandsHtml = findingCommandsHtml;
})();
