import { ENC_CMD_RE, FROM_B64_RE, ipv4StartsAt, isCardNumber } from "./anonPiiPatterns.js";

// The encoded-command pass of the anonymizer (moved out of anonymize.ts for #3067): the base64 blob
// after -e/-enc/-EncodedCommand and inside FromBase64String('…') gets a CMD token, the cue stays.

export interface EncodedCmdDeps {
  /** The CMD token for a blob. */
  cmd: (blob: string) => string;
  /** The IP category is on. */
  ip: boolean;
  /** tokenEnds().ended: a token a digit may follow gets its delimiter. */
  ended: (result: string, value: string, at: number, end: number, text: string) => string;
}

// The dotted rest of an IPv4 address whose first number the blob class read (#3067):
// `-enc <blob>10.0.0.5` read `10` into the blob and left `.0.0.5` in clear.
const DOTTED_TAIL = /(?:\.\d{1,3}){3,}(?!\d)/y;
const ENDS_IN_DIGIT = /\d$/;
// A value a later reader needs a boundary for: a SID or a word (a letter), a "+" phone number, or a number of
// three or more digits (a phone, a national ID, a card). A lone digit keeps the old token shape (#2992).
const VALUE_AFTER_PAD = /[A-Za-z+]|\d{3}/y;
// Not a run of seven or more digits glued before an IPv4 address (`==<digits>10.0.0.5`) that no number
// reader takes: after a kept `=` nothing read it, where the token's delimiter lets the address pass read
// the address (regression of #3081). A card, an Israeli phone or a nine-digit ID keeps the `=`, as does a
// shorter run, which is read with the address after it.
const RUN_BEFORE_QUAD = /(\d{7,})\.\d{1,3}\.\d{1,3}\.\d/y;
const NUMBER_READ = (run: string) =>
  (run.length >= 13 && run.length <= 19 && isCardNumber(run)) || /^0(?:5\d|[2-46-9])\d{7}$|^\d{9}$/.test(run);
// A blob run that swallowed a decoder cue (`<blob>FromBase64String(`) hid the cue in its token, so the
// FROM_B64 pass never saw the quoted payload after it (review). The payload is read right here.
const CUE_END = /FromBase64String$/i;
// #4182: an importer clips a long text, and the clip can take the quote that closes a FromBase64String
// block. The block is still one, so it is read to its end. A closed one is left alone here: the pass
// before this one read it, and an analyst may have chosen to keep it readable.
const UNCLOSED_B64_RE = /(FromBase64String\(\s*(?:''|""|\\"|["']))([A-Za-z0-9+/_-]{16,}={0,2})/gi;
const CLOSING_QUOTE = /\\?["']/y;
const QUOTED = new RegExp(FROM_B64_RE.source.replace("FromBase64String", ""), "iy");

function valueAfter(t: string, at: number): boolean {
  VALUE_AFTER_PAD.lastIndex = at;
  if (!VALUE_AFTER_PAD.test(t)) return false;
  RUN_BEFORE_QUAD.lastIndex = at;
  const run = RUN_BEFORE_QUAD.exec(t)?.[1];
  return run === undefined || NUMBER_READ(run);
}

/** The dotted tail after a blob that ends in a digit and has no padding, or "". */
function dottedTail(blob: string, pad: string, t: string, end: number): string {
  if (pad || !ENDS_IN_DIGIT.test(blob)) return "";
  DOTTED_TAIL.lastIndex = end;
  return DOTTED_TAIL.exec(t)?.[0] ?? "";
}

/**
 * Tokenize every encoded blob in `t`. A blob glued to an IPv4 address with no padding takes the
 * address's tail into its token: the blob class already holds the address's first number, so the
 * address can only be hidden whole with it. Splitting it off instead minted a blob value that a
 * seeded call could not find again, glued to the address's digits.
 */
export function replaceEncodedCommands(t: string, deps: EncodedCmdDeps): string {
  const re = new RegExp(ENC_CMD_RE.source, ENC_CMD_RE.flags);
  let out = "";
  let last = 0;
  for (let m = re.exec(t); m; m = re.exec(t)) {
    const [whole, flag, blob, pad] = m;
    const at = m.index;
    QUOTED.lastIndex = at + whole.length;
    const q = !pad && CUE_END.test(blob) ? QUOTED.exec(t) : null;
    if (q) {
      out += t.slice(last, at) + flag + deps.cmd(blob) + q[1] + deps.cmd(q[2]) + q[3];
      last = re.lastIndex = QUOTED.lastIndex;
      continue;
    }
    const tail = dottedTail(blob, pad, t, at + whole.length);
    const end = at + whole.length + tail.length;
    // The address keeps its `=` (#3060), and so does any value glued after the padding (#3081): inside
    // the token the `=` left no boundary for the SID and phone readers that run later.
    const keep = pad && ((deps.ip && ipv4StartsAt(t, end)) || valueAfter(t, end));
    const result = flag + (keep ? deps.cmd(blob) + pad : deps.cmd(blob + pad + tail));
    out += t.slice(last, at) + deps.ended(result, whole + tail, at, end, t);
    last = end;
    re.lastIndex = end;
  }
  out += t.slice(last);
  const closed = out.replace(FROM_B64_RE, (_m, a: string, blob: string, c: string) => a + deps.cmd(blob) + c);
  return closed.replace(UNCLOSED_B64_RE, (whole, a: string, blob: string, at: number) => {
    CLOSING_QUOTE.lastIndex = at + whole.length;
    return CLOSING_QUOTE.test(closed) ? whole : a + deps.cmd(blob);
  });
}
