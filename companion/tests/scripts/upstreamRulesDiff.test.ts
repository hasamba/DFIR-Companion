import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  UPSTREAM_GROUPS,
  compareGroup,
  diffList,
  groupChanged,
  isEventFile,
  issueTitle,
  parseCsv,
  markerFileOf,
  readRecordedCommit,
  renderReport,
  summariseEventFile,
  type FetchFile,
  type ListDir,
  type ListFiles,
} from "../../scripts/upstreamRulesDiff.mjs";

// The weekly upstream rule-list check (#2343). The diff logic is pure, so it is tested on fixture
// CSV pairs; the tags.yaml test proves the workflow can read the recorded port commit.

const FENCE = "`".repeat(3);

const BASE = [
  '"UserAgent","Category","Severity"',
  '"AADInternals","Offensive Tool","Red"',
  '"agentaxios","Password Spraying Attack,AiTM","Red"',
  '"python/","Offensive Tool","Yellow"',
  '"Python/","Offensive Tool","Yellow"',
].join("\n");

describe("parseCsv", () => {
  it("handles quotes, embedded commas, doubled quotes and newlines inside quotes", () => {
    const rows = parseCsv('a,b\n"x, y","say ""hi"""\n"multi\nline",z\n');
    expect(rows).toEqual([
      ["a", "b"],
      ["x, y", 'say "hi"'],
      ["multi\nline", "z"],
    ]);
  });

  it("strips a BOM, accepts CRLF and a missing final newline, skips blank lines", () => {
    const rows = parseCsv('\uFEFF"h1","h2"\r\n"a","1"\r\n\r\n"b","2"');
    expect(rows).toEqual([
      ["h1", "h2"],
      ["a", "1"],
      ["b", "2"],
    ]);
  });

  it("throws on an unclosed quote rather than guessing", () => {
    expect(() => parseCsv('"a,b\n')).toThrow(/unclosed/);
  });
});

describe("diffList", () => {
  it("reports nothing for identical lists, even when only line endings and the BOM differ", () => {
    const head = `\uFEFF${BASE.replace(/\n/g, "\r\n")}\r\n`;
    const diff = diffList(BASE, head);
    expect(diff.added).toEqual([]);
    expect(diff.removed).toEqual([]);
    expect(diff.changed).toEqual([]);
    expect(diff.headerChanged).toBe(false);
  });

  it("reports added and removed entries, keyed case-sensitively on the first column", () => {
    const head = BASE.replace('"Python/","Offensive Tool","Yellow"', '"undici","Node.js, AiTM","Red"');
    const diff = diffList(BASE, head);
    expect(diff.added).toEqual([{ key: "undici", cells: ["undici", "Node.js, AiTM", "Red"] }]);
    expect(diff.removed.map((e) => e.key)).toEqual(["Python/"]);
    expect(diff.changed).toEqual([]);
  });

  it("reports a severity edit as changed, not as remove + add", () => {
    const head = BASE.replace('"python/","Offensive Tool","Yellow"', '"python/","Offensive Tool","Red"');
    const diff = diffList(BASE, head);
    expect(diff.added).toEqual([]);
    expect(diff.removed).toEqual([]);
    expect(diff.changed).toEqual([
      {
        key: "python/",
        before: ["python/", "Offensive Tool", "Yellow"],
        after: ["python/", "Offensive Tool", "Red"],
      },
    ]);
  });

  it("flags a header change", () => {
    const head = BASE.replace('"Severity"', '"Level"');
    expect(diffList(BASE, head).headerChanged).toBe(true);
  });

  it("refuses an empty file instead of reporting every entry removed", () => {
    expect(() => diffList(BASE, "", "UserAgent-Blacklist.csv")).toThrow(/UserAgent-Blacklist\.csv/);
  });
});

describe("compareGroup", () => {
  const group = UPSTREAM_GROUPS[0];
  const sha = (c: string) => c.repeat(40);

  it("skips fetching when the recorded commit is already the newest", async () => {
    let calls = 0;
    const fetchFile: FetchFile = async () => {
      calls += 1;
      return BASE;
    };
    const result = await compareGroup(group, sha("a"), sha("a"), fetchFile);
    expect(calls).toBe(0);
    expect(groupChanged(result)).toBe(false);
  });

  it("fails loudly when an upstream file is missing or renamed", async () => {
    const fetchFile: FetchFile = async (_repo, path, ref) => {
      if (ref === sha("b") && path.endsWith("UserAgent-Blacklist.csv")) {
        throw new Error(`HTTP 404 for ${path}`);
      }
      return BASE;
    };
    await expect(compareGroup(group, sha("a"), sha("b"), fetchFile)).rejects.toThrow(/404/);
  });

  it("renders one report per change set with the range and no closing keyword", async () => {
    const fetchFile: FetchFile = async (_repo, path, ref) =>
      ref === sha("b") && path.endsWith("UserAgent-Blacklist.csv")
        ? `${BASE}\n"evil${FENCE}ua","x","Red"`
        : BASE;
    const result = await compareGroup(group, sha("a"), sha("b"), fetchFile);
    expect(groupChanged(result)).toBe(true);
    const body = renderReport([result]);
    expect(body).toContain(`compare/${sha("a")}...${sha("b")}`);
    expect(body).toContain("UserAgent-Blacklist.csv — 1 added, 0 removed, 0 changed");
    expect(body).not.toContain(`evil${FENCE}ua`);
    expect(body).not.toMatch(/\b(close[sd]?|fix(e[sd])?|resolve[sd]?)\b[^\n]{0,20}#\d+/i);
    expect(issueTitle([result])).toContain("[upstream-rules analyzer-suite@aaaaaaa]");
  });
});

describe("event-file groups — TrailDiscover (#2345)", () => {
  const group = UPSTREAM_GROUPS.find((g) => g.id === "traildiscover")!;
  const sha = (c: string) => c.repeat(40);
  const event = (o: Record<string, unknown>) =>
    JSON.stringify({
      eventName: "DeleteInvitations",
      eventSource: "guardduty.amazonaws.com",
      mitreAttackTechniques: ["T1562 - Impair Defenses"],
      mitreAttackSubTechniques: ["T1562.001 - Impair Defenses: Disable or Modify Tools"],
      usedInWild: true,
      incidents: [],
      ...o,
    });
  const GD = "events/GuardDuty/DeleteInvitations.json";
  const SES = "events/SES/PutAccountDetails.json";
  const OLD = "events/S3/GetBucketAcl.json";
  const NEW = "events/Bedrock/PutUseCaseForModelAccess.json";
  // Base and head trees (path → blob sha) and the file text at each blob.
  const trees: Record<string, Map<string, string>> = {
    [sha("a")]: new Map([
      [GD, "b1"],
      [SES, "s1"],
      [OLD, "o1"],
      [`${GD}.cloudtrail`, "c1"],
      ["events/README.md", "r1"],
    ]),
    [sha("b")]: new Map([
      [GD, "b2"],
      [SES, "s2"],
      [NEW, "n1"],
      [`${GD}.cloudtrail`, "c2"],
    ]),
  };
  const blobs: Record<string, string> = {
    b1: event({}),
    b2: event({ usedInWild: false }),
    s1: event({ eventName: "PutAccountDetails", eventSource: "ses.amazonaws.com", incidents: [] }),
    s2: event({
      eventName: "PutAccountDetails",
      eventSource: "ses.amazonaws.com",
      incidents: [{ description: "a new write-up", link: "https://example.com/x" }],
    }),
    o1: event({ eventName: "GetBucketAcl", eventSource: "s3.amazonaws.com" }),
    n1: event({ eventName: "PutUseCaseForModelAccess", eventSource: "bedrock.amazonaws.com" }),
  };
  const listFiles: ListFiles = async (_repo, _dir, ref) => trees[ref];
  const fetched: string[] = [];
  const fetchFile: FetchFile = async (_repo, path, ref) => {
    fetched.push(`${path}@${ref.slice(0, 1)}`);
    const blob = trees[ref].get(path);
    if (!blob) throw new Error(`HTTP 404 for ${path}`);
    return blobs[blob];
  };

  it("is watched on events/ with its own tags.yaml marker", () => {
    expect(group.kind).toBe("event-files");
    expect(group.watchPath).toBe("events");
    expect(group.marker).toBe("TrailDiscover upstream commit");
  });

  it("only counts <Service>/<Event>.json as an event file", () => {
    expect(isEventFile(GD, "events")).toBe(true);
    expect(isEventFile(`${GD}.cloudtrail`, "events")).toBe(false);
    expect(isEventFile("events/README.md", "events")).toBe(false);
    expect(isEventFile("events/a/b/c.json", "events")).toBe(false);
    expect(isEventFile("docs/events.json", "events")).toBe(false);
  });

  it("summarises the operation, usedInWild and the sorted ATT&CK ids — nothing else", () => {
    expect(summariseEventFile(event({}), GD)).toEqual([
      GD,
      "guardduty DeleteInvitations",
      "usedInWild=true",
      "mitre=T1562 T1562.001",
    ]);
    // A stray trailing colon upstream ("T1562.001:") still reads as the id.
    expect(summariseEventFile(event({ mitreAttackSubTechniques: ["T1562.001:"] }), GD)[3]).toBe(
      "mitre=T1562 T1562.001",
    );
    expect(() => summariseEventFile("{not json", GD)).toThrow(/not valid JSON/);
    expect(() => summariseEventFile("{}", GD)).toThrow(/no eventName/);
  });

  it("reports added, removed and flipped usedInWild files; ignores an incident-only edit", async () => {
    fetched.length = 0;
    const result = await compareGroup(group, sha("a"), sha("b"), fetchFile, listFiles);
    const diff = result.lists[0].diff;
    expect(diff.added.map((e) => e.key)).toEqual([NEW]);
    expect(diff.removed.map((e) => e.key)).toEqual([OLD]);
    expect(diff.changed.map((c) => [c.key, c.before[2], c.after[2]])).toEqual([
      [GD, "usedInWild=true", "usedInWild=false"],
    ]);
    expect(diff.headerChanged).toBe(false);
    expect(groupChanged(result)).toBe(true);
    // The .cloudtrail sample and README are never fetched.
    expect(fetched.some((f) => f.includes(".cloudtrail") || f.includes("README"))).toBe(false);
    const body = renderReport([result]);
    expect(body).toContain("#### events/ — 1 added, 1 removed, 1 changed");
    expect(body).toContain("bedrock PutUseCaseForModelAccess");
    expect(issueTitle([result])).toContain("[upstream-rules traildiscover@aaaaaaa]");
  });

  it("does not fetch an event file whose blob is unchanged", async () => {
    fetched.length = 0;
    const same: ListFiles = async () => new Map([[GD, "b1"]]);
    const result = await compareGroup(group, sha("a"), sha("b"), fetchFile, same);
    expect(fetched).toEqual([]);
    expect(groupChanged(result)).toBe(false);
  });

  it("fails loudly when the events folder is gone or listFiles is missing", async () => {
    const empty: ListFiles = async (_repo, _dir, ref) => (ref === sha("b") ? new Map() : trees[sha("a")]);
    await expect(compareGroup(group, sha("a"), sha("b"), fetchFile, empty)).rejects.toThrow(/no event files/);
    await expect(compareGroup(group, sha("a"), sha("b"), fetchFile)).rejects.toThrow(/needs listFiles/);
  });
});

describe("rule-file groups — Panther and Sentinel GCP (#2346)", () => {
  const sha = (c: string) => c.repeat(40);
  const panther = UPSTREAM_GROUPS.find((g) => g.id === "panther-gcp")!;
  const DIR = "rules/gcp_audit_rules";
  const listings: Record<string, Map<string, string>> = {
    [sha("a")]: new Map([
      [`${DIR}/gcp_gcs_public.py`, "h1"],
      [`${DIR}/gcp_gcs_public.yml`, "h2"],
      [`${DIR}/gcp_old_rule.py`, "h3"],
    ]),
    [sha("b")]: new Map([
      [`${DIR}/gcp_gcs_public.py`, "h1-edited"],
      [`${DIR}/gcp_gcs_public.yml`, "h2"],
      [`${DIR}/gcp_new_rule.py`, "h4"],
    ]),
  };
  const listDir: ListDir = async (_repo, dir, ref) => {
    expect(dir).toBe(DIR);
    return listings[ref];
  };
  const noFetch: FetchFile = async () => {
    throw new Error("a rule-files group never fetches file content");
  };

  it("watches the Panther folder and both Sentinel GCP folders, each with its own marker", () => {
    const byId = Object.fromEntries(UPSTREAM_GROUPS.map((g) => [g.id, g]));
    expect(byId["panther-gcp"]).toMatchObject({
      kind: "rule-files",
      repo: "panther-labs/panther-analysis",
      watchPath: DIR,
      marker: "Panther upstream commit",
    });
    expect(byId["sentinel-gcp-audit"]).toMatchObject({
      kind: "rule-files",
      repo: "Azure/Azure-Sentinel",
      watchPath: "Solutions/Google Cloud Platform Audit Logs/Analytic Rules",
      marker: "Sentinel GCP Audit Logs upstream commit",
    });
    expect(byId["sentinel-gcp-iam"]).toMatchObject({
      kind: "rule-files",
      watchPath: "Solutions/GoogleCloudPlatformIAM/Analytic Rules",
      marker: "Sentinel GCP IAM upstream commit",
    });
  });

  it("reports added, removed and content-changed files from the listings alone", async () => {
    const result = await compareGroup(panther, sha("a"), sha("b"), noFetch, undefined, listDir);
    const diff = result.lists[0].diff;
    expect(diff.added.map((e) => e.key)).toEqual([`${DIR}/gcp_new_rule.py`]);
    expect(diff.removed.map((e) => e.key)).toEqual([`${DIR}/gcp_old_rule.py`]);
    expect(diff.changed.map((c) => [c.key, c.before[1], c.after[1]])).toEqual([
      [`${DIR}/gcp_gcs_public.py`, "h1", "h1-edited"],
    ]);
    expect(groupChanged(result)).toBe(true);
    const body = renderReport([result]);
    expect(body).toContain(`#### ${DIR}/ — 1 added, 1 removed, 1 changed`);
    expect(issueTitle([result])).toContain("[upstream-rules panther-gcp@aaaaaaa]");
  });

  it("reports no change when every content hash is the same", async () => {
    const same: ListDir = async () => new Map([[`${DIR}/x.py`, "h"]]);
    const result = await compareGroup(panther, sha("a"), sha("b"), noFetch, undefined, same);
    expect(groupChanged(result)).toBe(false);
  });

  it("fails loudly when the folder is empty or gone, or listDir is missing", async () => {
    const empty: ListDir = async (_r, _d, ref) => (ref === sha("b") ? new Map() : listings[sha("a")]);
    await expect(compareGroup(panther, sha("a"), sha("b"), noFetch, undefined, empty)).rejects.toThrow(
      /no files in "rules\/gcp_audit_rules\/"/,
    );
    await expect(compareGroup(panther, sha("a"), sha("b"), noFetch)).rejects.toThrow(/needs listDir/);
  });
});

// #2723: the KapeFiles app targets the AICodingAgents globs were converted from (nine at first, 19
// since the #4336 re-sync) sit in Targets/Apps beside ~190 unrelated apps. `onlyFiles` keeps the diff
// to those, so an edit to an unrelated app target never opens the re-sync issue.
describe("rule-files groups with an onlyFiles filter (KapeFiles Targets/Apps, #2723)", () => {
  const sha = (c: string) => c.repeat(40);
  const APPS = "Targets/Apps";
  const WATCHED = [
    "ClaudeCode",
    "Cline",
    "Cursor",
    "GeminiCLI",
    "GitHubCopilot",
    "OpenAICodex",
    "OpenCode",
    "RooCode",
    "VisualStudioCode",
    // #3976: the eight the compound target added in v1.5.
    "Aider",
    "Windsurf",
    "Zed",
    "Amp",
    "Kiro",
    "Goose",
    "Continue",
    "OpenClaw",
    // #4336: the two it added in v1.6.
    "AmazonQ",
    "Trae",
  ].map((n) => `${APPS}/${n}.tkape`);
  const apps = UPSTREAM_GROUPS.find((g) => g.id === "kapefiles-aicodingagents-apps")!;
  const noFetch: FetchFile = async () => {
    throw new Error("a rule-files group never fetches file content");
  };
  const listing = (extra: [string, string][] = []) =>
    new Map<string, string>([...WATCHED.map((p): [string, string] => [p, `h-${p}`]), ...extra]);

  it("watches Targets/Apps against the recorded KapeFiles commit, filtered to the watched app targets", () => {
    expect(apps).toMatchObject({
      kind: "rule-files",
      repo: "EricZimmerman/KapeFiles",
      marker: "KapeFiles upstream commit",
      markerFile: "data/ai-agent-rules/aicodingagents-globs.yaml",
      watchPath: APPS,
    });
    expect([...(apps.onlyFiles ?? [])].sort()).toEqual([...WATCHED].sort());
  });

  it("reports no change when only an app target outside the filter changed", async () => {
    const listDir: ListDir = async (_r, dir, ref) => {
      expect(dir).toBe(APPS);
      return listing([
        [`${APPS}/Unrelated.tkape`, ref === sha("a") ? "u1" : "u2"],
        ...(ref === sha("b") ? ([[`${APPS}/BrandNew.tkape`, "n1"]] as [string, string][]) : []),
      ]);
    };
    const result = await compareGroup(apps, sha("a"), sha("b"), noFetch, undefined, listDir);
    expect(groupChanged(result)).toBe(false);
  });

  it("reports a change to, or the removal of, one of the watched targets", async () => {
    const claude = `${APPS}/ClaudeCode.tkape`;
    const cline = `${APPS}/Cline.tkape`;
    const listDir: ListDir = async (_r, _d, ref) => {
      if (ref === sha("a")) return listing();
      const head = listing([[claude, "h-edited"]]);
      head.delete(cline);
      return head;
    };
    const result = await compareGroup(apps, sha("a"), sha("b"), noFetch, undefined, listDir);
    const diff = result.lists[0].diff;
    expect(diff.changed.map((c) => c.key)).toEqual([claude]);
    expect(diff.removed.map((e) => e.key)).toEqual([cline]);
    expect(diff.added).toEqual([]);
    expect(groupChanged(result)).toBe(true);
  });

  it("reports a change to one of the targets the #3976 re-sync added", async () => {
    const goose = `${APPS}/Goose.tkape`;
    const listDir: ListDir = async (_r, _d, ref) =>
      ref === sha("a") ? listing() : listing([[goose, "h-edited"]]);
    const result = await compareGroup(apps, sha("a"), sha("b"), noFetch, undefined, listDir);
    expect(result.lists[0].diff.changed.map((c) => c.key)).toEqual([goose]);
    expect(groupChanged(result)).toBe(true);
  });

  it("fails loudly when none of the watched targets is in the listing, even if the folder is not empty", async () => {
    const listDir: ListDir = async (_r, _d, ref) =>
      ref === sha("a") ? listing() : new Map([[`${APPS}/Unrelated.tkape`, "u1"]]);
    await expect(compareGroup(apps, sha("a"), sha("b"), noFetch, undefined, listDir)).rejects.toThrow(
      /none of the 19 watched files in "Targets\/Apps\/" — were they moved\?/,
    );
  });
});

// #2866: the AICodingAgents compound target sits in Targets/Compound beside the other compound
// targets. Without a filter, a version bump on !SANS_Triage or RemoteAdmin opened a re-sync issue
// although AICodingAgents.tkape itself never changed.
describe("rule-files groups with an onlyFiles filter (KapeFiles Targets/Compound, #2866)", () => {
  const sha = (c: string) => c.repeat(40);
  const COMPOUND = "Targets/Compound";
  const TKAPE = `${COMPOUND}/AICodingAgents.tkape`;
  const compound = UPSTREAM_GROUPS.find((g) => g.id === "kapefiles-aicodingagents")!;
  const noFetch: FetchFile = async () => {
    throw new Error("a rule-files group never fetches file content");
  };

  it("watches Targets/Compound against the tkape's recorded commit, filtered to AICodingAgents.tkape", () => {
    expect(compound).toMatchObject({
      kind: "rule-files",
      repo: "EricZimmerman/KapeFiles",
      marker: "AICodingAgents.tkape last changed in",
      markerFile: "data/ai-agent-rules/aicodingagents-globs.yaml",
      watchPath: COMPOUND,
    });
    expect([...(compound.onlyFiles ?? [])]).toEqual([TKAPE]);
  });

  it("reports no change when only other compound targets changed or were added", async () => {
    const listDir: ListDir = async (_r, dir, ref) => {
      expect(dir).toBe(COMPOUND);
      const base = ref === sha("a");
      return new Map<string, string>([
        [TKAPE, "h-tkape"],
        [`${COMPOUND}/!SANS_Triage.tkape`, base ? "s1" : "s2"],
        [`${COMPOUND}/RemoteAdmin.tkape`, base ? "r1" : "r2"],
        ...(base ? [] : ([[`${COMPOUND}/BrandNew.tkape`, "n1"]] as [string, string][])),
      ]);
    };
    const result = await compareGroup(compound, sha("a"), sha("b"), noFetch, undefined, listDir);
    expect(groupChanged(result)).toBe(false);
  });

  it("reports a change when AICodingAgents.tkape itself changed", async () => {
    const listDir: ListDir = async (_r, _d, ref) =>
      new Map<string, string>([
        [TKAPE, ref === sha("a") ? "h-tkape" : "h-tkape-edited"],
        [`${COMPOUND}/RemoteAdmin.tkape`, "r1"],
      ]);
    const result = await compareGroup(compound, sha("a"), sha("b"), noFetch, undefined, listDir);
    const diff = result.lists[0].diff;
    expect(diff.changed.map((c) => c.key)).toEqual([TKAPE]);
    expect(diff.added).toEqual([]);
    expect(diff.removed).toEqual([]);
    expect(groupChanged(result)).toBe(true);
  });

  it("fails loudly when AICodingAgents.tkape is not in the listing, even if the folder is not empty", async () => {
    const listDir: ListDir = async (_r, _d, ref) =>
      ref === sha("a") ? new Map([[TKAPE, "h-tkape"]]) : new Map([[`${COMPOUND}/RemoteAdmin.tkape`, "r1"]]);
    await expect(compareGroup(compound, sha("a"), sha("b"), noFetch, undefined, listDir)).rejects.toThrow(
      /none of the 1 watched files in "Targets\/Compound\/" — were they moved\?/,
    );
  });
});

describe("each source's marker file records the upstream commit it came from", () => {
  const text = (file: string) => readFileSync(new URL(`../../${file}`, import.meta.url), "utf8");

  it.each(UPSTREAM_GROUPS.map((g) => [g.name, g] as const))(
    "%s: a 40-hex SHA and a valid date",
    (_name, group) => {
      const recorded = readRecordedCommit(text(markerFileOf(group)), group.marker, markerFileOf(group));
      expect(recorded.sha).toMatch(/^[0-9a-f]{40}$/);
      expect(Number.isNaN(Date.parse(recorded.date))).toBe(false);
    },
  );

  it("throws when the line is missing, naming the file", () => {
    expect(() => readRecordedCommit("# nothing here", "Upstream commit")).toThrow(
      /tags\.yaml has no "# Upstream commit/,
    );
    expect(() => readRecordedCommit("", "X", "data/sigma-suzaku/UPSTREAM")).toThrow(
      /^data\/sigma-suzaku\/UPSTREAM has no/,
    );
  });

  it("watches the bundled Suzaku folder with its marker beside the rules, not in tags.yaml (#2499)", () => {
    const g = UPSTREAM_GROUPS.find((x) => x.id === "suzaku-aws")!;
    expect(g).toMatchObject({
      kind: "rule-files",
      repo: "Yamato-Security/suzaku-rules",
      watchPath: "suzaku/aws/cloudtrail",
      marker: "Suzaku rules upstream commit",
    });
    expect(markerFileOf(g)).toBe("data/sigma-suzaku/UPSTREAM");
    expect(text("data/tags.yaml")).not.toMatch(/Suzaku rules upstream commit/);
    expect(markerFileOf(UPSTREAM_GROUPS[0])).toBe("data/tags.yaml");
  });
});
