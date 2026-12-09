import { describe, it, expect } from "vitest";
import {
  confirmCandidates,
  confirmListCsv,
  confirmListMarkdown,
  parseClientCsv,
} from "../../src/analysis/huntConfirmList.js";
import { recordObservations, EMPTY_INVENTORY } from "../../src/analysis/huntInventory.js";
import { huntFieldsOf } from "../../src/analysis/huntArtifactFields.js";
import { EMPTY_BASELINE, markInputSchema } from "../../src/analysis/clientProfile.js";
import { prefetchRow } from "../helpers/huntFakes.js";
import { confirmRows } from "../../src/analysis/huntConfirmRows.js";

const rowsOf = (list: Parameters<typeof confirmRows>[0]) => confirmRows(list);

function inventory() {
  const rows = [
    ...[0, 1, 2, 3].map((i) => prefetchRow(`c${i}`, i, "chrome.exe", "C:\\Program Files\\Google")),
    prefetchRow("r0", 0, "=cmd.exe", "C:\\Users\\x\\Downloads"),
  ];
  const obs = rows.map((e) => {
    const fields = huntFieldsOf(e)!;
    return {
      fields,
      host: { key: `s/C.${e.asset}`, basis: "client" as const, hostname: e.asset! },
      at: e.timestamp,
    };
  });
  return recordObservations(EMPTY_INVENTORY, obs, "now");
}

describe("the client's confirm list (#2670)", () => {
  it("lists every unsettled item, rarest first", () => {
    const list = confirmCandidates(inventory(), EMPTY_BASELINE, new Set(), "2026-01-01T00:00:00Z");
    expect(list.map((c) => c.program)).toEqual(["=cmd.exe", "chrome.exe"]);
    expect(list[1].hostCount).toBe(4);
  });

  it("a Not-allowed item is settled and leaves the list; an unconfirmed one stays", () => {
    const baseline = {
      ...EMPTY_BASELINE,
      marks: [
        {
          ...markInputSchema.parse({ verdict: "not-allowed", family: "program", program: "chrome.exe" }),
          id: "m",
          source: "s",
          recordedBy: "a",
          recordedAt: "t",
        },
      ],
    };
    expect(confirmCandidates(inventory(), baseline, new Set(), "t").map((c) => c.program)).toEqual([
      "=cmd.exe",
    ]);
  });

  it("guards every CSV cell against formula injection", () => {
    const csv = confirmListCsv(rowsOf(confirmCandidates(inventory(), EMPTY_BASELINE, new Set(), "t")));
    expect(csv).toContain(`"'=cmd.exe"`);
    expect(csv.split("\r\n")[0]).toBe(
      "family,program,extension,path_pattern,host_count,hosts,evidence,publisher_unverified,sha256,sha1,signer_verified,first_seen,verdict,note,item_identity",
    );
  });

  it("escapes the Markdown table", () => {
    const md = confirmListMarkdown(
      rowsOf(confirmCandidates(inventory(), EMPTY_BASELINE, new Set(), "t")),
      "Client|A",
    );
    expect(md).toContain("# Please confirm — Client\\|A");
  });

  it("reads the client's filled CSV back, skipping unanswered and bad rows", () => {
    const csv = [
      "family,program,path_pattern,host_count,hosts,evidence,publisher_unverified,sha256,first_seen,verdict,note",
      `"program","'=cmd.exe","\\users\\*\\downloads","1","WS-000","execution","","","t","Not allowed","torrent client"`,
      `"program","chrome.exe","\\program files\\google","4","","execution","","","t","maybe",""`,
      `"program","other.exe","","1","","execution","","","t","",""`,
    ].join("\r\n");
    const r = parseClientCsv(csv);
    expect(r.marks).toEqual([
      expect.objectContaining({
        verdict: "not-allowed",
        program: "=cmd.exe",
        pathPattern: "\\users\\*\\downloads",
        note: "torrent client",
      }),
    ]);
    expect(r.skipped).toEqual([{ line: 3, reason: 'unknown verdict "maybe"' }]);
  });

  it("round-trips the Amcache SHA1 and the verified signer into the client's approval (#2731)", () => {
    const sha1 = "a".repeat(40);
    const csv = [
      "family,program,path_pattern,sha256,sha1,signer_verified,verdict",
      `"program","rclone.exe","\\tools","","${sha1}","","Approved"`,
      `"autorun","updater.exe","\\program files\\vendor","","","Vendor Inc","yes"`,
      `"program","bad.exe","\\tools","","not-a-sha1","","Approved"`,
    ].join("\r\n");
    const r = parseClientCsv(csv);
    expect(r.marks).toEqual([
      expect.objectContaining({ verdict: "approved", program: "rclone.exe", sha1: [sha1] }),
      expect.objectContaining({ verdict: "approved", program: "updater.exe", signer: "Vendor Inc" }),
    ]);
    expect(r.skipped).toEqual([{ line: 4, reason: "invalid row" }]);
  });

  it("skips an Approved row with no path and says why; a Not-allowed row with no path still imports (#2747)", () => {
    const csv = [
      "family,program,path_pattern,sha256,verdict",
      `"installed","7-Zip 23.01 (x64)","","","Approved"`,
      `"installed","utorrent","","","Not allowed"`,
    ].join("\r\n");
    const r = parseClientCsv(csv);
    expect(r.marks).toEqual([
      expect.objectContaining({ verdict: "not-allowed", program: "utorrent", pathPattern: "" }),
    ]);
    expect(r.skipped).toEqual([
      {
        line: 2,
        reason: expect.stringMatching(
          /no file path or hash; approve the program's files instead, or mark it Not allowed/,
        ),
      },
    ]);
  });

  it("refuses a CSV without the key columns", () => {
    expect(parseClientCsv("a,b\n1,2").skipped[0].reason).toMatch(/header must name/);
  });

  it("round-trips a folded row: the client's one answer saves one mark per item, each with its own identity (#3427)", () => {
    const a = "a".repeat(64);
    const b = "b".repeat(64);
    const base = {
      program: "tool.exe",
      label: "tool.exe",
      hostCount: 1,
      countedHostKeys: ["s/C.WS-1"],
      hosts: ["WS-1"],
      publishers: [],
      sha1: [],
      signers: [],
      firstSeen: "t",
      reason: "r",
    };
    const rows = confirmRows([
      {
        ...base,
        key: "k1",
        family: "program",
        pathPattern: "\\users\\*\\appdata\\local\\temp\\2\\x",
        evidence: ["execution"],
        sha256: [a],
      },
      {
        ...base,
        key: "k2",
        family: "autorun",
        pathPattern: "\\users\\*\\appdata\\local\\temp\\x",
        evidence: ["autorun"],
        sha256: [b],
        approvableSigner: "Vendor | Inc",
      },
    ]);
    expect(rows).toHaveLength(1);
    const exported = confirmListCsv(rows).trim().split("\r\n");
    const head = exported[0].split(",");
    const cells = parseCsvLine(exported[1]);
    cells[head.indexOf("verdict")] = "Approved";
    const r = parseClientCsv(
      [exported[0], cells.map((c) => `"${c.replace(/"/g, '""')}"`).join(",")].join("\r\n"),
    );
    expect(r.skipped).toEqual([]);
    expect(r.marks).toEqual([
      expect.objectContaining({
        family: "program",
        pathPattern: "\\users\\*\\appdata\\local\\temp\\2\\x",
        sha256: [a],
      }),
      expect.objectContaining({
        family: "autorun",
        pathPattern: "\\users\\*\\appdata\\local\\temp\\x",
        sha256: [b],
        signer: "Vendor | Inc",
      }),
    ]);
    expect(r.marks[0]).not.toHaveProperty("signer");
  });

  it("a row whose item_identity was cleared or changed is refused with its line; a file without the column imports from its cells (#3427)", () => {
    const csv = [
      "family,program,path_pattern,verdict,item_identity",
      `"autorun program","tool.exe","\\tools","Not allowed",""`,
      `"program","x.exe","\\tools","Not allowed","garbage"`,
    ].join("\r\n");
    const r = parseClientCsv(csv);
    expect(r.marks).toEqual([]);
    expect(r.skipped.map((x) => x.line)).toEqual([2, 3]);
    expect(r.skipped[0].reason).toMatch(/item_identity cell is empty or changed/);
    const legacy = parseClientCsv(
      ["family,program,path_pattern,verdict", `"autorun program","tool.exe","\\\\tools","Not allowed"`].join(
        "\r\n",
      ),
    );
    expect(legacy.marks.map((m) => [m.family, m.program])).toEqual([["autorun", "tool.exe"]]);
  });
});

describe("one row per program name in the exports (#3435)", () => {
  const base = {
    label: "setup.exe",
    hostCount: 1,
    countedHostKeys: ["s/C.WS-1"],
    hosts: ["WS-1"],
    publishers: [],
    sha256: [],
    sha1: [],
    signers: [],
    evidence: ["execution"],
    firstSeen: "t",
    reason: "r",
    family: "program" as const,
  };
  const copy = (i: number, pathPattern = `\\vendor\\temp{${String(i).padStart(4, "0")}}`) => ({
    ...base,
    key: `k${i}`,
    program: "setup.exe",
    pathPattern,
  });
  const answer = (csv: string, verdict: string) => {
    const lines = csv.trim().split("\r\n");
    const head = lines[0].split(",");
    const body = lines.slice(1).map((l) => {
      const cells = parseCsvLine(l);
      cells[head.indexOf("verdict")] = verdict;
      return cells.map((c) => `"${c.replace(/"/g, '""')}"`).join(",");
    });
    return [lines[0], ...body].join("\r\n");
  };

  it("the CSV lists every folder of the row and the Markdown too; a row with none says so", () => {
    const rows = confirmRows([copy(1, "\\a"), copy(2, "\\b"), { ...copy(3, ""), program: "noted.exe" }]);
    const csv = confirmListCsv(rows).trim().split("\r\n");
    const head = csv[0].split(",");
    const setup = parseCsvLine(csv.find((l) => l.includes('"setup.exe"'))!);
    expect(setup[head.indexOf("path_pattern")]).toBe("\\a ; \\b");
    const md = confirmListMarkdown(rows, "Client A");
    expect(md).toContain("\\\\a; \\\\b");
    expect(md).toContain("(no known path)");
    expect(md).not.toContain("(any)");
  });

  it("an item_identity cut short after a whole part is refused, never imported in part", () => {
    const csv = confirmListCsv(confirmRows([copy(1), copy(2), copy(3)]));
    const filled = answer(csv, "Not allowed");
    const lines = filled.split("\r\n");
    const head = lines[0].split(",");
    const cells = parseCsvLine(lines[1]);
    const at = head.indexOf("item_identity");
    cells[at] = cells[at].split(" ; ").slice(0, -1).join(" ; ");
    const cut = [lines[0], cells.map((c) => `"${c.replace(/"/g, '""')}"`).join(",")].join("\r\n");
    const r = parseClientCsv(cut);
    expect(r.marks).toEqual([]);
    expect(r.skipped.map((x) => x.line)).toEqual([2]);
    expect(parseClientCsv(filled).marks).toHaveLength(3);
  });

  it("splits a program whose identity would not fit one spreadsheet cell over several rows, each importable", () => {
    const many = Array.from({ length: 600 }, (_, i) => copy(i, `\\vendor\\${"deep\\".repeat(6)}temp{${i}}`));
    const csv = confirmListCsv(confirmRows(many));
    const lines = csv.trim().split("\r\n");
    expect(lines.length).toBeGreaterThan(2);
    const head = lines[0].split(",");
    for (const l of lines.slice(1)) {
      const cells = parseCsvLine(l);
      expect(cells[head.indexOf("item_identity")].length).toBeLessThanOrEqual(30_000);
      expect(cells[head.indexOf("program")]).toBe("setup.exe");
    }
    const r = parseClientCsv(answer(csv, "Not allowed"));
    expect(r.skipped).toEqual([]);
    expect(r.marks).toHaveLength(600);
  });

  it("a row with no item_identity column whose path cell lists several folders is skipped with its reason", () => {
    const r = parseClientCsv(
      ["family,program,path_pattern,verdict", `"program","setup.exe","\\a ; \\b","Not allowed"`].join("\r\n"),
    );
    expect(r.marks).toEqual([]);
    expect(r.skipped[0]).toMatchObject({ line: 2 });
    expect(r.skipped[0].reason).toMatch(/several folders/);
  });

  it("a legacy file's single folder that contains a spaced semicolon still imports", () => {
    const r = parseClientCsv(
      [
        "family,program,path_pattern,verdict",
        `"program","setup.exe","\\tools\\build ; staging","Not allowed"`,
      ].join("\r\n"),
    );
    expect(r.skipped).toEqual([]);
    expect(r.marks.map((m) => m.pathPattern)).toEqual(["\\tools\\build ; staging"]);
  });

  it("a split program's rows carry only their own items' hashes", () => {
    const many = Array.from({ length: 600 }, (_, i) => ({
      ...copy(i, `\\vendor\\${"deep\\".repeat(6)}temp{${i}}`),
      sha256: [i.toString(16).padStart(64, "0")],
    }));
    const lines = confirmListCsv(confirmRows(many)).trim().split("\r\n");
    const head = lines[0].split(",");
    const counts = lines.slice(1).map((l) => parseCsvLine(l)[head.indexOf("sha256")].split(" ").length);
    expect(counts.reduce((a, b) => a + b, 0)).toBe(600);
  });

  it("an identity cell from an earlier export (no part count) still imports", () => {
    const rows = confirmRows([copy(1, "\\a")]);
    const lines = confirmListCsv(rows).trim().split("\r\n");
    const head = lines[0].split(",");
    const cells = parseCsvLine(lines[1]);
    const at = head.indexOf("item_identity");
    cells[at] = cells[at]
      .split(" ; ")
      .filter((p) => !p.startsWith("parts="))
      .join(" ; ");
    cells[head.indexOf("verdict")] = "Not allowed";
    const r = parseClientCsv(
      [lines[0], cells.map((c) => `"${c.replace(/"/g, '""')}"`).join(",")].join("\r\n"),
    );
    expect(r.skipped).toEqual([]);
    expect(r.marks).toHaveLength(1);
  });
});

function parseCsvLine(line: string): string[] {
  return line
    .slice(1, -1)
    .split('","')
    .map((c) => c.replace(/""/g, '"'));
}
