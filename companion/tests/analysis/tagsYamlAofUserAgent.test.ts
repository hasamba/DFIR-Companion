import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { parseCloudTrail } from "../../src/analysis/awsImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// The `aof-user-agent` label: the User-Agent names a known AI attack tool. The rows come from the real
// importers, so a changed row text cannot silently lose the label.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const LABEL = "aof-user-agent";

function proposal(description: string) {
  const event = {
    id: "e1",
    description,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  } as unknown as ForensicEvent;
  return runTagger([event], RULES).perEvent[0];
}
const webRow = (ua: string, uri = "/login"): string =>
  parseCombinedLog(`198.51.100.7 - - [01/Mar/2026:08:00:00 +0000] "GET ${uri} HTTP/1.1" 200 12 "-" "${ua}"\n`)
    .events[0].description;
const awsRow = (userAgent: string): string =>
  parseCloudTrail(
    JSON.stringify({
      Records: [
        {
          eventTime: "2026-03-01T08:00:00Z",
          eventSource: "sts.amazonaws.com",
          eventName: "GetCallerIdentity",
          awsRegion: "us-east-1",
          sourceIPAddress: "198.51.100.7",
          userAgent,
          readOnly: true,
          userIdentity: { type: "IAMUser", userName: "alice", arn: "arn:aws:iam::123456789012:user/alice" },
        },
      ],
    }),
  ).events[0].description;

const TOOL_AGENTS = [
  "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)",
  "HexStrike-BrowserAgent/1.0 (Security Testing)",
  "Mozilla/5.0 (Compatible Exploit)",
  "RedAmon-AISurfaceRecon/1.0",
  "Mozilla/5.0 (compatible; RedAmon/4.7)",
  "Mozilla/5.0 (X11; Linux x86_64) RedAmon/1.0",
  "artex-enrich/1.0",
  "ARTEX/1.0",
  "Mozilla/5.0 (compatible; ARTEX-Recon)",
  "Mozilla/5.0 ARTeX",
  "hysec-artex-enrich/1.0",
  "antifox-enrich/1.0",
  "git/strix",
  "CLPZ-PROF/1.0",
  "Claude-User (claude-code/99.0.0; +https://github.com/clpzbug/clpzcode)",
  "NeuroSploit/3.1",
  "Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)",
  "xalgorix-origin-calibration/1",
];
const ORDINARY_AGENTS = [
  "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
  "curl/8.4.0",
  "python-requests/2.31.0",
  "git/2.47.1",
  "Claude-User (claude-code/2.0.0; +https://support.anthropic.com/)",
  "agent-zero/1.2", // sent only to its own model provider
  "hermes-agent/1.0", // a general-purpose assistant
  "cleartext-client/1.0",
  "StartExportTask/1.0",
  "cairn/2.0",
  "strix/1.0",
];

describe("the aof-user-agent label", () => {
  it.each(TOOL_AGENTS)("is on a web request from %s", (ua) => {
    const p = proposal(webRow(ua));
    expect(p?.tags).toEqual(expect.arrayContaining([LABEL, "possible-aof"]));
  });

  it("is on an AWS call from such a tool", () => {
    expect(proposal(awsRow("artex-verify/1.0"))?.tags).toContain(LABEL);
  });

  it("changes neither the grade nor the techniques", () => {
    const rule = RULES.rules.find((r) => r.tags.includes(LABEL));
    expect(rule?.severity).toBeUndefined();
    expect(rule?.mitre).toEqual([]);
  });

  it.each(ORDINARY_AGENTS)("is not on a request from %s", (ua) => {
    expect(proposal(webRow(ua))?.tags ?? []).not.toContain(LABEL);
    expect(proposal(awsRow(ua))?.tags ?? []).not.toContain(LABEL);
  });

  it("is not given for a tool name in the address or outside the User-Agent", () => {
    expect(proposal(webRow("Mozilla/5.0", "/blog/hexstrike-http-framework/1.0"))?.tags ?? []).not.toContain(
      LABEL,
    );
    expect(proposal("Shell command: git clone hexstrike-ai")?.tags ?? []).not.toContain(LABEL);
  });
});
