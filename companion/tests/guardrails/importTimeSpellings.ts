// The ways a record writes a time. importTimeFormats.test.ts puts each one into every sample's time
// column, and fails when the code holds a time pattern that none of these matches.

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const two = (n: number): string => String(n).padStart(2, "0");

interface Parts {
  y: string;
  mo: string;
  d: string;
  h: string;
  mi: string;
  s: string;
  month: string;
  day: string;
  h12: string;
  ap: string;
  ms: number;
}

function parts(t: Date): Parts {
  const h = t.getUTCHours();
  return {
    y: String(t.getUTCFullYear()),
    mo: two(t.getUTCMonth() + 1),
    d: two(t.getUTCDate()),
    h: two(h),
    mi: two(t.getUTCMinutes()),
    s: two(t.getUTCSeconds()),
    month: MONTHS[t.getUTCMonth()],
    day: DAYS[t.getUTCDay()],
    h12: String(h % 12 || 12),
    ap: h < 12 ? "AM" : "PM",
    ms: t.getTime(),
  };
}

const date = (p: Parts): string => `${p.y}-${p.mo}-${p.d}`;
const clock = (p: Parts): string => `${p.h}:${p.mi}:${p.s}`;

/** The same instant, three hours ahead of UTC. */
const ahead = (p: Parts): Parts => parts(new Date(p.ms + 3 * 3_600_000));

export const TIME_SPELLINGS: Readonly<Record<string, (p: Parts) => string>> = {
  iso: (p) => `${date(p)}T${clock(p)}.000Z`,
  "iso, no fraction": (p) => `${date(p)}T${clock(p)}Z`,
  "iso, seven digits": (p) => `${date(p)}T${clock(p)}.0000000Z`,
  "iso, +00:00": (p) => `${date(p)}T${clock(p)}+00:00`,
  "iso, +0000": (p) => `${date(p)}T${clock(p)}+0000`,
  "iso, +03:00": (p) => `${date(ahead(p))}T${clock(ahead(p))}+03:00`,
  "iso, no zone": (p) => `${date(p)}T${clock(p)}`,
  spaced: (p) => `${date(p)} ${clock(p)}`,
  "spaced, UTC": (p) => `${date(p)} ${clock(p)} UTC`,
  "spaced, Z": (p) => `${date(p)} ${clock(p)}.000Z`,
  go: (p) => `${date(p)} ${clock(p)} +0000 UTC`,
  "compact, dashed": (p) => `${p.y}${p.mo}${p.d}-${clock(p).replaceAll(":", "")}`,
  compact: (p) => `${p.y}${p.mo}${p.d}${clock(p).replaceAll(":", "")}`,
  "compact, iso": (p) => `${p.y}${p.mo}${p.d}T${clock(p).replaceAll(":", "")}Z`,
  "epoch seconds": (p) => String(p.ms / 1000),
  "epoch milliseconds": (p) => String(p.ms),
  us: (p) => `${p.mo}/${p.d}/${p.y} ${clock(p)}`,
  "us, twelve hour": (p) => `${Number(p.mo)}/${Number(p.d)}/${p.y} ${p.h12}:${p.mi}:${p.s} ${p.ap}`,
  slashed: (p) => `${p.y}/${p.mo}/${p.d} ${clock(p)}`,
  kibana: (p) => `${p.month} ${Number(p.d)}, ${p.y} @ ${clock(p)}.000`,
  ctime: (p) => `${p.day} ${p.month} ${Number(p.d)} ${clock(p)} ${p.y}`,
  apache: (p) => `${p.d}/${p.month}/${p.y}:${clock(p)} +0000`,
  "apache, bracketed": (p) => `[${p.d}/${p.month}/${p.y}:${clock(p)} +0000]`,
  rfc1123: (p) => `${p.day}, ${p.d} ${p.month} ${p.y} ${clock(p)} GMT`,
  syslog: (p) => `${p.month} ${p.d} ${clock(p)}`,
  "date only": (p) => date(p),
};

export const spell = (name: string, t: Date): string => TIME_SPELLINGS[name](parts(t));
