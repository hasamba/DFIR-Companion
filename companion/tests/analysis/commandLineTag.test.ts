import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";
import { renderCommandLineTag, CMD_TAG_MAX, maskThenClip } from "../../src/analysis/commandLineTag.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { BLOB, leak, masked as sentText, PASSWORD, words } from "./cutMaskingFixtures.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "e1",
    timestamp: p.timestamp ?? "2026-01-01T00:00:00Z",
    description: p.description ?? "x",
    severity: p.severity ?? "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const ARGS =
  "-NoProfile -ExecutionPolicy Bypass -Command Write-Output LAB-SAFE-CANARY irm-1614733393-12-represented";

// The shape of a Chainsaw Sysmon EID 1 row: rule name, Image=, CommandLine= (import already dropped
// the image prefix behind a "…" marker), ParentImage=, ParentCommandLine=, host. ~480 characters.
const CHAINSAW_EID1 =
  "Chainsaw: Sysmon EID 1 Process Creation - Suspicious PowerShell Execution Policy Bypass - " +
  `Image=${PS} - CommandLine=… ${ARGS} - ` +
  "ParentImage=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe - " +
  "ParentCommandLine=… -NoLogo -NonInteractive -File C:\\ProgramData\\lab\\run.ps1 - " +
  `User=LAB\\analyst - ${PS} @ ws01.example.com`;

const eid1 = (p: Partial<ForensicEvent> = {}): ForensicEvent =>
  ev({
    asset: "ws01.example.com",
    processName: "powershell.exe",
    parentName: "powershell.exe",
    path: PS.toLowerCase(),
    commandLine: `"${PS.replace("Windows", "WINDOWS")}" ${ARGS}`,
    description: CHAINSAW_EID1,
    ...p,
  });

describe("renderCommandLineTag (#1951)", () => {
  it("the fixture is long enough that the 240-char render hides the arguments", () => {
    expect(CHAINSAW_EID1.length).toBeGreaterThan(400);
    expect(promptDescription(CHAINSAW_EID1)).not.toContain("-ExecutionPolicy Bypass");
  });

  it("gives a long Chainsaw EID 1 row every argument of its command line", () => {
    const tag = renderCommandLineTag(eid1());
    expect(tag).toBe(`<cmd:${ARGS}>`);
    const line = promptDescription(CHAINSAW_EID1) + renderStructuredTags(eid1());
    for (const arg of ARGS.split(" ")) expect(line).toContain(arg);
  });

  it("returns nothing for a row with no commandLine, so the row renders as today", () => {
    expect(renderCommandLineTag(eid1({ commandLine: undefined }))).toBe("");
    const bare = ev({ asset: "WS07", processName: "powershell.exe", description: CHAINSAW_EID1 });
    expect(renderStructuredTags(bare)).toBe(" <host:WS07> <proc:powershell.exe>");
  });

  it("adds no tag when the description already shows the arguments", () => {
    const short = `Sysmon EID 1 powershell.exe ${ARGS}`;
    expect(short.length).toBeLessThanOrEqual(240);
    expect(renderCommandLineTag(eid1({ description: short }))).toBe("");
  });

  it("adds no tag when the command line is only the image", () => {
    expect(renderCommandLineTag(eid1({ commandLine: `"${PS}"` }))).toBe("");
  });

  it("keeps the head and the tail of a command line longer than the cap", () => {
    const long = `-list ${"item ".repeat(80)}-TailMarker`;
    const tag = renderCommandLineTag(eid1({ commandLine: `${PS} ${long}` }));
    const value = tag.slice("<cmd:".length, -1);
    expect(value.length).toBeLessThanOrEqual(CMD_TAG_MAX);
    expect(value.startsWith("-list item item")).toBe(true);
    expect(value).toContain(" … ");
    expect(value.endsWith("-TailMarker")).toBe(true);
  });

  it("one-lines adversary content and strips angle brackets and control characters", () => {
    const tag = renderCommandLineTag(eid1({ commandLine: `${PS} -c "a>b"\r\n<evil:1>\u0007 \t done` }));
    expect(tag).toBe('<cmd:-c "ab" evil:1 done>');
    expect(tag).not.toMatch(/[\r\n\t\u0000-\u001f]/u);
    expect(tag.split("<").length - 1).toBe(1);
    expect(tag.split(">").length - 1).toBe(1);
  });

  it("drops a bare, case-different leading image path that names the process", () => {
    const tag = renderCommandLineTag(eid1({ commandLine: `${PS.toUpperCase()} ${ARGS}` }));
    expect(tag).toBe(`<cmd:${ARGS}>`);
    expect(tag).not.toContain("…");
  });

  it("drops a leading image path that holds spaces when it repeats e.path", () => {
    const img = "C:\\Program Files\\Lab Tool\\tool.exe";
    const tag = renderCommandLineTag(
      eid1({ processName: "tool.exe", path: img.toLowerCase(), commandLine: `${img} --run now` }),
    );
    expect(tag).toBe("<cmd:--run now>");
  });

  it("keeps a command line whose first word is a different image verbatim", () => {
    const tag = renderCommandLineTag(eid1({ commandLine: "cmd.exe /c whoami /all" }));
    expect(tag).toBe("<cmd:cmd.exe /c whoami /all>");
  });
});

describe("a long command line is masked before it is cut (#4153)", () => {
  const POLICY: AnonPolicy = {
    enabled: true,
    redactSecrets: true,
    maskPublicIps: true,
    categories: {
      IP: true,
      HOST: true,
      USER: true,
      EMAIL: true,
      PATH: true,
      DOMAIN: true,
      CMD: true,
      REG: true,
      CARD: true,
      PHONE: true,
      NATID: true,
    },
  };
  const masked = (text: string): string =>
    createAnonymizer(POLICY, {
      hosts: [],
      accounts: [],
      usernames: [],
      internalDomains: [],
      custom: [],
      suppressed: [],
    }).apply(text);
  const MASKED_VALUE = "Synth3ticValueQx7Zk9";
  const pieces = (value: string, n = 6): string[] =>
    Array.from({ length: value.length - n + 1 }, (_, i) => value.slice(i, i + n));

  it("leaves no part of a password at any cut position", () => {
    for (let pad = 200; pad < 320; pad += 4) {
      const cmd = `tool.exe ${"a ".repeat(pad / 2)}--password=${MASKED_VALUE} ${"b ".repeat(120)}end`;
      const out = masked(renderCommandLineTag(eid1({ commandLine: cmd })));
      expect(out.startsWith("<cmd:tool.exe")).toBe(true);
      for (const piece of pieces(MASKED_VALUE)) expect(out, `pad ${pad}`).not.toContain(piece);
    }
  });

  it("leaves no part of a password that ends at the start of the tail", () => {
    for (let after = 0; after < 60; after += 2) {
      const cmd = `tool.exe ${"a ".repeat(200)}--password=${MASKED_VALUE} ${"b".repeat(after)}`;
      const out = masked(renderCommandLineTag(eid1({ commandLine: cmd })));
      for (const piece of pieces(MASKED_VALUE)) expect(out, `after ${after}`).not.toContain(piece);
    }
  });

  it("never shows a piece of a long encoded block, and never decodes it", () => {
    const blob = Buffer.from("Write-Output synthetic-canary ".repeat(20), "utf16le").toString("base64");
    const out = renderCommandLineTag(eid1({ commandLine: `${PS} -NoProfile -enc ${blob}` }));
    expect(out).toBe("<cmd:-NoProfile -enc [ENCODED_BLOCK]>");
  });

  it("keeps a text that fits as it is: the normal masking pass reads it whole", () => {
    expect(maskThenClip(`--password=${MASKED_VALUE}`, 300)).toBe(`--password=${MASKED_VALUE}`);
  });

  it("adds no tag when the caller already shows the command in its own, wider text", () => {
    const e = eid1();
    expect(renderCommandLineTag(e)).not.toBe("");
    expect(renderCommandLineTag(e, `Process start ${ARGS}`)).toBe("");
  });
});

// #4182: the test "does the row already show this?" reads the unmasked cut. It is never sent; masking it
// would cost time on every row and change the input hash of a case that did not change.
describe("the tags of a row whose description is masked at the cut (#4182)", () => {
  const args = `--password=${PASSWORD} --run now`;
  const row = eid1({
    commandLine: `tool.exe ${args}`,
    processName: "tool.exe",
    path: "C:\\lab\\tool.exe",
    // The whole command sits in the kept start; a second copy of the password is cut in the end.
    description: `Process start tool.exe ${args} ${"x ".repeat(150)}password=${PASSWORD} ${"y ".repeat(12)}`,
  });

  it("still adds no command tag when the unmasked cut shows the arguments", () => {
    expect(promptDescription(row.description)).toContain("[REDACTED_SECRET]");
    expect(renderCommandLineTag(row)).toBe("");
    expect(renderStructuredTags(row)).not.toContain("<cmd:");
  });
});

// Some passwords are known only by the program in front of them. The tag drops that program name, so the
// whole stored command is masked first, also when it is short.
describe("a password known only by its program is hidden in the command tag", () => {
  const COMMANDS: readonly (readonly [string, string, string])[] = [
    ["mysql.exe", `-uroot -p${PASSWORD} orders`, "-uroot -p[REDACTED_SECRET] orders"],
    [
      "curl.exe",
      `-u svc:${PASSWORD} https://files.example/x`,
      "-u svc:[REDACTED_SECRET] https://files.example/x",
    ],
    [
      "psexec.exe",
      `\\\\ws01 -u svc -p ${PASSWORD} ipconfig`,
      "\\\\ws01 -u svc -p [REDACTED_SECRET] ipconfig",
    ],
  ];
  const row = (image: string, commandLine: string): ForensicEvent =>
    ev({ processName: image, path: `C:\\lab tools\\${image}`, commandLine, description: "Process created" });

  for (const [image, args, shown] of COMMANDS) {
    it(`${image}, for each way the program is written`, () => {
      for (const lead of [image, `"C:\\lab tools\\${image}" `, `C:\\lab tools\\${image}`, `${image}\t`]) {
        expect(renderCommandLineTag(row(image, `${lead} ${args}`)), lead).toBe(`<cmd:${shown}>`);
      }
    });

    it(`${image}, in a command longer than the cap`, () => {
      const out = sentText(renderCommandLineTag(row(image, `${image} ${args} ${words(400)}`)));
      expect(out).toContain(" … ");
      expect(leak(out, PASSWORD)).toBe("");
    });
  }

  it("also when removing an angle bracket joins the program name to the word before it", () => {
    const out = sentText(renderCommandLineTag(row("cmd.exe", `cmd.exe /c (echo a)>b<mysql -p${PASSWORD}`)));
    expect(out).toContain("<cmd:/c (echo a)");
    expect(leak(out, PASSWORD)).toBe("");
  });

  it("also when a line break stands between the program and its options", () => {
    const out = sentText(renderCommandLineTag(row("curl.exe", `curl.exe\r\n -u svc:${PASSWORD}`)));
    expect(out).toContain("<cmd:-u svc:");
    expect(leak(out, PASSWORD)).toBe("");
  });

  it("leaves a command as it is when the normal masking pass still finds its values", () => {
    for (const args of [`--password=${PASSWORD} --run`, `-enc ${BLOB.slice(0, 200)}`, "-p 3306 --verbose"]) {
      expect(renderCommandLineTag(row("tool.exe", `tool.exe  ${args}`))).toBe(`<cmd:${args}>`);
    }
  });
});
