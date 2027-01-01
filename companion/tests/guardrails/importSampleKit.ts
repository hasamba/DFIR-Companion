// The shape of an import sample and the few helpers the sample files share.

/** What the laws vary. Everything else in a record is the same on every row. */
export interface Row {
  /** The machine the record is about. */
  host: string;
  /** A remote address, or any other value the record tells apart from its neighbour. */
  addr: string;
  /** Minutes after 12:00 on the sample day. */
  minute: number;
  user?: string;
  hash?: string;
  path?: string;
  pid?: number;
}

/** A value that names something: two records that differ in one of these are two things. */
export type Field = "host" | "addr" | "user" | "hash" | "path" | "pid";

/** How a file is put together, so a law can reorder its keys or columns and break one record. */
export type Form = "json" | "ndjson" | "lines" | "csv" | "tsv" | "document";

export interface ImportSample {
  kind: string;
  file: string;
  /** False for a format whose record names no machine. */
  hasHost: boolean;
  /** False for a format whose record has no free value to vary. */
  hasAddr: boolean;
  /** The identity fields `render` reads from the row, besides host and addr. */
  carries: readonly Field[];
  form: Form;
  /** False for a format whose record has no time. */
  timed: boolean;
  /** The whole file holding these records, in this order. */
  render(rows: readonly Row[]): string;
}

export const DAY = Date.UTC(2026, 4, 14, 12);
export const at = (r: Row): Date => new Date(DAY + r.minute * 60_000);
export const iso = (r: Row): string => at(r).toISOString();
export const secs = (r: Row): number => at(r).getTime() / 1000;
export const clock = (r: Row): string => iso(r).slice(11, 19);

export const ndjson = (row: (r: Row) => object) => (rows: readonly Row[]) =>
  rows.map((r) => JSON.stringify(row(r))).join("\n") + "\n";
export const array = (row: (r: Row) => object) => (rows: readonly Row[]) => JSON.stringify(rows.map(row));
export const lines =
  (row: (r: Row) => string, head = "") =>
  (rows: readonly Row[]) =>
    head + rows.map(row).join("\n") + "\n";
export const csv = (head: string, row: (r: Row) => readonly string[]) =>
  lines(
    (r) =>
      row(r)
        .map((v) => `"${v.replaceAll('"', '""')}"`)
        .join(","),
    `${head}\n`,
  );

export const user = (r: Row, fallback = "alice"): string => r.user ?? fallback;
export const sha = (r: Row): string => r.hash ?? "ab".repeat(32);
export const winPath = (r: Row): string => r.path ?? "C:\\Windows\\Temp\\run.exe";
export const nixPath = (r: Row): string => r.path ?? "/tmp/.x/run";
export const pid = (r: Row): number => r.pid ?? 4242;

export type Options = {
  hasHost?: boolean;
  hasAddr?: boolean;
  carries?: readonly Field[];
  form?: Form;
  timed?: boolean;
};
export const sample = (
  kind: string,
  file: string,
  render: ImportSample["render"],
  { hasHost = true, hasAddr = true, carries = [], form = "ndjson", timed = true }: Options = {},
): ImportSample => ({ kind, file, render, hasHost, hasAddr, carries, form, timed });

/** "May 14", the day as a BSD syslog header writes it (a single-digit day is space padded). */
export const monthDay = (r: Row): string => {
  const [, day, month] = at(r).toUTCString().split(" ");
  return `${month} ${String(Number(day)).padStart(2, " ")}`;
};

/** A record's own id, as a vendor writes one: two records that differ anywhere get different ids. */
export const uid = (r: Row): number =>
  [...JSON.stringify(r)].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 16_777_619) >>> 0, 2_166_136_261) %
  1_000_000_000;
