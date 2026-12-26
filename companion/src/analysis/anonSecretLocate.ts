// Where each redacted secret stands in the clear text, found by lining the redactor's output up against
// its input. Apart from anonSecretCustom.ts, which says why that is sound, so that the secret pass itself
// can use it (anonSecretEncoded.ts, #4256) without an import cycle.
//
// PURE — no I/O.

export interface Interval {
  start: number;
  end: number;
}

/** One redacted secret in the clear text's coordinates. */
export interface SecretSpan {
  exact: Interval; // one valid placement — rebuilding with it reproduces the redactor's output
  loose: Interval; // covers every valid placement
  sure: Interval; // inside every valid placement (may be empty)
  form: string; // what the redactor wrote: the sentinel, or the sentinel in quotes
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Where each secret of `redacted` sits in `text`, or null when the two cannot be lined up. */
export function locateSecrets(text: string, redacted: string, sentinel: string): SecretSpan[] | null {
  const marker = new RegExp(`"${escapeRe(sentinel)}"|${escapeRe(sentinel)}`, "g");
  const forms = redacted.match(marker) ?? [];
  const segs = redacted.split(marker);
  const early = earliest(text, segs);
  const late = early && latest(text, segs, early);
  if (!early || !late) return null;
  return forms.map((form, k) => {
    const after = segs[k].length;
    const from = early[k] + after;
    return {
      exact: { start: from, end: early[k + 1] },
      loose: { start: from, end: late[k + 1] },
      sure: { start: late[k] + after, end: Math.max(late[k] + after, early[k + 1]) },
      form,
    };
  });
}

// Leftmost start of every segment; each secret between two segments is at least one character.
function earliest(text: string, segs: readonly string[]): number[] | null {
  const n = segs.length - 1;
  if (!text.startsWith(segs[0])) return null;
  const out = [0];
  let cur = segs[0].length;
  for (let i = 1; i < n; i++) {
    const at = text.indexOf(segs[i], cur + 1);
    if (at < 0) return null;
    out.push(at);
    cur = at + segs[i].length;
  }
  const last = text.length - segs[n].length;
  if (last < cur + 1 || !text.endsWith(segs[n])) return null;
  out.push(last);
  return out;
}

// Rightmost start of every segment, consistent with the leftmost ones.
function latest(text: string, segs: readonly string[], early: readonly number[]): number[] | null {
  const n = segs.length - 1;
  const out = new Array<number>(n + 1);
  out[0] = 0;
  out[n] = early[n];
  let cur = early[n];
  for (let i = n - 1; i >= 1; i--) {
    const from = cur - 1 - segs[i].length;
    const at = from < 0 ? -1 : text.lastIndexOf(segs[i], from);
    if (at < early[i]) return null;
    out[i] = at;
    cur = at;
  }
  return out;
}
