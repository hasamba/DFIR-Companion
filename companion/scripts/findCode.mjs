// The pure half of `npm run find-code`: describing a source file, and searching.
//
// WHY THE INDEX IS NEVER WRITTEN TO DISK. The committed map this replaced (docs/codemap) was 2.3 MB,
// nothing in the repo regenerated it, and it was missing 496 source files when it was removed. A
// per-file index in git also makes concurrent PRs rewrite one shared file, which is why #1368 took
// the derived counts out of ARCHITECTURE.md. Reading the tree takes well under a second, so the
// index is built from the live code on every run and cannot be stale.
//
// It is a separate module from find-code.mjs because that one runs its search at import time.

const MAX_DESCRIPTION = 400;
const DIRECTIVE = /^(eslint|prettier|@ts-|global |vitest|v8 |c8 )/;

/** Lower-case words of a path or sentence; camelCase, dashes and dots all separate words. */
export function splitWords(text) {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function commentText(raw) {
  return raw
    .replace(/^\/\*+|\*+\/$/g, "")
    .split("\n")
    .map((line) => line.replace(/^\s*(\/\/+|\*)?\s?/, "").trim())
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();
}

function exportedNames(source) {
  const found = source.matchAll(
    /^export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|const|let|class|interface|type|enum)\s+(\w+)/gm,
  );
  return [...found].map((m) => m[1]);
}

/** What a file says it is for: its first real comment, or the names it exports. */
export function describeSource(rawSource) {
  const source = rawSource.replace(/\r\n/g, "\n");
  // Whole-line comments only, so a `//` inside a string or after code is never taken for the header.
  for (const match of source.matchAll(/^[ \t]*(?:\/\*[\s\S]*?\*\/|\/\/[^\n]*(?:\n[ \t]*\/\/[^\n]*)*)/gm)) {
    const text = commentText(match[0].trim());
    if (/[a-z]/i.test(text) && !DIRECTIVE.test(text)) return text.slice(0, MAX_DESCRIPTION);
  }
  const names = exportedNames(source);
  return names.length > 0 ? `exports ${names.join(", ")}`.slice(0, MAX_DESCRIPTION) : "";
}

const stem = (word) => (word.length > 3 ? word.replace(/s$/, "") : word);
const queryWords = (query) => splitWords(query).map(stem);
const hasWord = (words, wanted) => words.some((word) => word.startsWith(wanted));

/** Records `{name, text}` holding every query word, those with the words in the name first. */
export function searchRecords(records, query) {
  const wanted = queryWords(query);
  if (wanted.length === 0) return [];
  return records
    .map((record) => {
      const name = splitWords(record.name);
      const text = splitWords(record.text);
      const inName = wanted.filter((w) => hasWord(name, w)).length;
      const all = wanted.every((w) => hasWord(name, w) || hasWord(text, w));
      return { record, inName, size: name.length, all };
    })
    .filter((hit) => hit.all)
    .sort((a, b) => b.inName - a.inName || a.size - b.size || (a.record.name < b.record.name ? -1 : 1))
    .map((hit) => hit.record);
}

/** Glossary terms one of whose names is in the query, or holds the whole query. */
export function searchGlossary(terms, query) {
  const wanted = queryWords(query);
  if (wanted.length === 0) return [];
  return terms.filter((entry) =>
    [entry.term, ...entry.also].some((name) => {
      const words = splitWords(name).map(stem);
      return wanted.every((w) => words.includes(w)) || words.every((w) => wanted.includes(w));
    }),
  );
}

/** Minimal RFC 4180 reader: one object per row, keyed by the header. */
export function parseCsv(text) {
  const rows = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const row = rows[rows.length - 1];
    if (quoted && ch === '"' && text[i + 1] === '"') {
      row[row.length - 1] += '"';
      i += 1;
    } else if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === ",") row.push("");
    else if (!quoted && ch === "\n") rows.push([""]);
    else if (quoted || ch !== "\r") row[row.length - 1] += ch;
  }
  const [header, ...body] = rows;
  return body
    .filter((row) => row.length === header.length)
    .map((row) => Object.fromEntries(header.map((key, i) => [key, row[i]])));
}

/** Full repo paths named in free text, without their `:line` suffix. */
export function pathsIn(text) {
  return text.match(/\b(?:companion|public|extension)\/[\w./-]+\.\w+/g) ?? [];
}
