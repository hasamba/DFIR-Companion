// The Hunt Workbench's Parameters box: `key=value, other="a, b"` (#4388). A quoted value is always
// text, so a comma or a zero-padded id reaches the hunt as written.
const QUOTED = /^\s*"((?:\\[\\"]|\\(?![\\"])|[^"\\])*)"\s*(,|$)/;
const PLAIN = /^([^,]*)(,|$)/;

function unquotedValue(raw) {
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw === "null") return null;
  // A zero-padded id (`007`) stays text. Every other number is a number, as before.
  if (raw === "" || /^[+-]?0\d/.test(raw) || !Number.isFinite(Number(raw))) return raw;
  return Number(raw);
}

export function parseParameters(text) {
  const output = {};
  let rest = String(text ?? "");
  while (rest.trim()) {
    const head = /^([^=,]*)(=|,|$)/.exec(rest);
    const key = head[1].trim();
    rest = rest.slice(head[0].length);
    if (head[2] !== "=") {
      if (key) output[key] = "";
      continue;
    }
    const quoted = /^\s*"/.test(rest);
    const found = (quoted ? QUOTED : PLAIN).exec(rest);
    if (!found) throw new Error(`Parameter ${key}: the quoted value needs a closing quote and then a comma.`);
    if (key) output[key] = quoted ? found[1].replace(/\\([\\"])/g, "$1") : unquotedValue(found[1].trim());
    rest = rest.slice(found[0].length);
  }
  return output;
}

function formatValue(value) {
  const plain = String(value ?? "null");
  if (typeof value !== "string") return plain;
  const survives = !/[,]/.test(plain) && !/^\s*"/.test(plain) && plain === plain.trim();
  if (survives && unquotedValue(plain) === plain && plain !== "") return plain;
  return `"${plain.replace(/[\\"]/g, "\\$&")}"`;
}

export function formatParameters(values) {
  return Object.entries(values ?? {})
    .map(([key, value]) => `${key}=${formatValue(value)}`)
    .join(", ");
}
