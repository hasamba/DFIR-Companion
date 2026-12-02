import { describe, it, expect } from "vitest";
import { looksLikeYara, parseYaraOutput } from "../../src/analysis/yaraImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

describe("looksLikeYara", () => {
  it("recognizes header-only match output", () => {
    expect(looksLikeYara("EvilRule C:\\evidence\\a.dll\nOtherRule /tmp/b.bin")).toBe(true);
  });
  it("recognizes -s string-line output", () => {
    const t = "EvilRule /tmp/a.bin\n0x1a2b:$s1: 4d 5a 90 00\n0x3c4d:$s2: bad";
    expect(looksLikeYara(t)).toBe(true);
  });
  it("rejects arbitrary prose", () => {
    expect(looksLikeYara("The quick brown fox\nJumped over the lazy dog")).toBe(false);
  });
  it("rejects empty", () => {
    expect(looksLikeYara("")).toBe(false);
  });
  // #3240 — a CSV header + one data row whose first column name is two words and whose header holds
  // a "/" or a dotted name read as a YARA match header (rule = first word, path = the rest).
  it("rejects a two-line CSV whose header holds a '/'", () => {
    const csv =
      "Receive Time,Serial,Type,Threat/Content Type,Source address,Destination address\n" +
      "2026/01/01 10:00:00,000000000001,THREAT,url,198.51.100.10,203.0.113.20";
    expect(looksLikeYara(csv)).toBe(false);
  });
  it("rejects a two-line CSV whose header holds a dotted name", () => {
    expect(looksLikeYara("Event Time,Host,src.ip\n2026-01-01,WS-A,198.51.100.10")).toBe(false);
  });
  it("rejects a CSV whose data row quotes a comma", () => {
    expect(looksLikeYara('Event Time,Host,Path/Name\n2026-01-01,WS-A,"C:\\a,b\\x.dll"')).toBe(false);
  });
  // The same family (#3223 sample): a BSD syslog line reads as rule "Jan" + a path-ish tail, because
  // the last IPv4 octet followed by a space looks like a dotted extension.
  it("rejects one or two BSD syslog lines that carry an IPv4 address", () => {
    const l1 =
      "Jan  1 10:00:00 host-a sshd[123]: Accepted password for alice from 198.51.100.10 port 22 ssh2";
    const l2 = "Jan  1 10:00:05 host-a sshd[124]: Failed password for alice from 198.51.100.11 port 22 ssh2";
    expect(looksLikeYara(l1)).toBe(false);
    expect(looksLikeYara(`${l1}\n${l2}`)).toBe(false);
  });
  it("still recognizes YARA output that the CSV guard must not catch", () => {
    expect(looksLikeYara('EvilRule [author="a,b",score=90,x=1] C:\\e\\a.dll\n0x1a:$s1: 4d 5a')).toBe(true);
    expect(looksLikeYara("R C:\\a,b\\x.dll")).toBe(true);
    expect(looksLikeYara("EvilRule C:\\e\\a.dll")).toBe(true);
  });
  it("still recognizes two match headers in a row whose [meta] / [tags] blocks hold commas", () => {
    const meta =
      'EvilRule [author="x",score=85,sha256="ab"] C:\\e\\a.dll\nEvilRule [author="x",score=85,sha256="ab"] C:\\e\\b.dll';
    const tags = "EvilRule [apt,trojan,ransom] C:\\e\\a.dll\nEvilRule [apt,trojan,ransom] C:\\e\\b.dll";
    expect(looksLikeYara(meta)).toBe(true);
    expect(looksLikeYara(tags)).toBe(true);
    expect(detectImportKind("scan.txt", meta)).toBe("yara");
    expect(detectImportKind("scan.txt", tags)).toBe("yara");
  });
});

describe("parseYaraOutput", () => {
  it("parses a header-only match into a Medium file-match event + file IOC", () => {
    const r = parseYaraOutput("EvilRule C:\\evidence\\a.dll");
    expect(r.total).toBe(1);
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].description).toMatch(/YARA: EvilRule matched C:\\evidence\\a\.dll/);
    expect(r.events[0].path).toBe("C:\\evidence\\a.dll");
    expect(r.iocs).toEqual([{ type: "file", value: "C:\\evidence\\a.dll" }]);
  });

  it("parses tags and attaches -s string lines to the header", () => {
    const t = ["EvilRule [apt,trojan] /tmp/a.bin", "0x1a2b:$mz: 4d 5a 90 00", "0x3c4d:$str: bad"].join("\n");
    const r = parseYaraOutput(t);
    expect(r.events).toHaveLength(1);
    expect(r.events[0].description).toMatch(/\[apt, trojan\]/);
    expect(r.events[0].description).toMatch(/\$mz, \$str/);
  });

  it("extracts MITRE from tags/meta and hash from meta", () => {
    const t =
      'BadDoc [T1059] [author="me",sha256="AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",description="drops T1204.002"] /x/doc.docm';
    const r = parseYaraOutput(t);
    expect(r.events[0].mitreTechniques.sort()).toEqual(["T1059", "T1204.002"]);
    expect(r.events[0].sha256).toBe("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
    expect(r.iocs.find((i) => i.type === "hash")?.value).toBe(
      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
    );
    expect(r.iocs.find((i) => i.type === "file")?.value).toBe("/x/doc.docm");
  });

  it("bumps severity to High on score>=70 and Critical on score>=90 or threat_level", () => {
    expect(parseYaraOutput("R1 [score=75] /a").events[0].severity).toBe("High");
    expect(parseYaraOutput("R2 [score=95] /a").events[0].severity).toBe("Critical");
    expect(parseYaraOutput('R3 [threat_level="high"] /a').events[0].severity).toBe("High");
    expect(parseYaraOutput('R4 [severity="critical"] /a').events[0].severity).toBe("Critical");
    expect(parseYaraOutput("R5 [score=10] /a").events[0].severity).toBe("Medium");
  });

  it("handles a meta value containing a comma inside quotes", () => {
    const r = parseYaraOutput('R [description="drops a, then b",score=80] /a.bin');
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].description).toMatch(/YARA: R matched \/a\.bin/);
  });

  it("aggregates duplicate (rule,file) matches", () => {
    const t = "Dup /a.bin\nDup /a.bin\nDup /a.bin";
    const r = parseYaraOutput(t, { aggregate: true });
    expect(r.total).toBe(3);
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(3);
  });

  it("routes YARA output through detectImportKind", () => {
    expect(detectImportKind("scan.txt", "EvilRule /tmp/a.bin\n0x10:$s: hit")).toBe("yara");
  });
});

// The aggregation key is length-capped, and a collision is not a miscount: aggregateEvents keeps ONE
// row and applyEventIdentity overwrites its path, hash and description with whichever row landed
// last, so two rows sharing a key DELETE one match's evidence.
//
// YARA CLI output carries no host field, so unlike the Velociraptor YARA path there is no host to
// lose here. The scanned path is the whole discriminator, it is the only field that can exhaust the
// cap, and a recursive scan of a deep tree reaches the cap on the directory alone.
describe("parseYaraOutput — the key cap must not cost a discriminator", () => {
  const DEEP = "C:\\Users\\investigator\\" + "subdirectory\\".repeat(30);

  it("keeps two files under one deep directory as two events", () => {
    const r = parseYaraOutput(`EvilRule ${DEEP}alpha.dll\nEvilRule ${DEEP}bravo.dll`, { aggregate: true });
    expect(r.events).toHaveLength(2);
  });

  it("keeps the same deep path under two rules as two events", () => {
    const long = "R".repeat(200);
    const r = parseYaraOutput(`${long}A ${DEEP}x.dll\n${long}B ${DEEP}x.dll`, { aggregate: true });
    expect(r.events).toHaveLength(2);
  });

  it("keeps a UNC target on two hosts as two events", () => {
    // The one host-bearing form the format can carry, and it diverges long before the cap.
    const t =
      "EvilRule \\\\HOST-A\\C$\\Windows\\Temp\\evil.dll\nEvilRule \\\\HOST-B\\C$\\Windows\\Temp\\evil.dll";
    expect(parseYaraOutput(t, { aggregate: true }).events).toHaveLength(2);
  });
});
