import { describe, expect, it } from "vitest";
import { parseCloudTrail } from "../../src/analysis/awsImport.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader, type SigmaGradingSnapshot } from "../../src/analysis/sigmaImportGrade.js";
import {
  finalizeRegradedRow,
  planSigmaRegrade,
  regradeMergeRow,
  sigmaTokensOf,
  splitSigmaOverlay,
  type StoredRow,
} from "../../src/analysis/sigmaRegrade.js";
import {
  reparseForRegrade,
  sigmaRuleMitreIndex,
  storedFileChanged,
} from "../../src/analysis/sigmaRegradeSources.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { loadRegradePlan } from "../../src/routes/sigmaRegradePlan.js";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { sigmaCveHits } from "../../src/analysis/kevEventCves.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { buildSigmaRuleSet } from "../../src/analysis/sigmaRuleSet.js";

// Re-grade an imported case with the current Sigma rules (#2206): the pure diff. Records are
// synthetic CloudTrail, parsed by the real importer under the bundled SigmaHQ rules.

const FILE = "0001_cloudtrail.json";
const { set: setOn } = loadBundledSigmaRuleSet();
const snapOn = createSigmaImportGrader(setOn).snapshot()!;

const ct = (i: number, o: Record<string, unknown>) => ({
  eventVersion: "1.08",
  eventTime: `2026-03-01T10:00:0${i}Z`,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  userAgent: "aws-cli/2.15.0",
  userIdentity: {
    type: "IAMUser",
    userName: "alice",
    accountId: "111122223333",
    arn: "arn:aws:iam::111122223333:user/alice",
  },
  recipientAccountId: "111122223333",
  readOnly: false,
  eventID: `id-${i}`,
  ...o,
});

const TEXT = JSON.stringify({
  Records: [
    ct(1, { eventSource: "securityhub.amazonaws.com", eventName: "BatchUpdateFindings" }),
    ct(2, { eventSource: "s3.amazonaws.com", eventName: "ListBuckets", readOnly: true }),
  ],
});

/** The rule that grades BatchUpdateFindings, and a rule set with it switched off. */
const graded = parseCloudTrail(TEXT, { sigma: snapOn }).events.find((e) => /^Sigma: /.test(e.description))!;
const RULE_ID = splitSigmaOverlay(graded.description, graded.message).ruleIds[0];
const { set: setOff } = loadBundledSigmaRuleSet({ disabled: new Map([[RULE_ID, "noisy here"]]) });
const snapOff = createSigmaImportGrader(setOff).snapshot()!;
const ruleMitre = sigmaRuleMitreIndex(setOn);

/** The rows an import would have stored, as forensic copies (or super copies). */
function stored(
  snapshot: SigmaGradingSnapshot | undefined,
  extra: Partial<ForensicEvent> = {},
): ForensicEvent[] {
  return parseCloudTrail(TEXT, { sigma: snapshot }).events.map((e, i) => ({
    ...e,
    id: `a1e${i + 1}`,
    relatedFindingIds: [],
    sourceScreenshots: [FILE],
    ...extra,
  }));
}

function plan(
  rows: ForensicEvent[],
  snapshot: SigmaGradingSnapshot,
  copy: "forensic" | "super" = "forensic",
) {
  const map = new Map<string, StoredRow>(rows.map((e) => [e.id, { [copy]: e }]));
  return planSigmaRegrade({
    files: [
      {
        file: FILE,
        importer: "aws-cloudtrail",
        rows: map,
        reparsed: reparseForRegrade("aws-cloudtrail", TEXT, snapshot),
      },
    ],
    token: snapshot.token,
    gate: "Low",
    ruleMitre,
  });
}

const sigmaRow = (rows: ForensicEvent[]) => rows.find((e) => /BatchUpdateFindings/.test(e.description))!;

describe("planSigmaRegrade (#2206)", () => {
  it("moves nothing when the rules are unchanged", () => {
    const p = plan(stored(snapOn), snapOn);
    expect(p.rows.length).toBe(2);
    expect(p.rows.every((r) => r.kind === "unchanged")).toBe(true);
    expect(p.counts).toMatchObject({ raised: 0, lowered: 0, unchanged: 2, changed: 0, tokenOnly: 0 });
    expect(p.files).toEqual([{ file: FILE, importer: "aws-cloudtrail", rows: 2, status: "current" }]);
  });

  it("lowers a row whose rule is switched off, and strips the old Sigma head, lines, ATT&CK and token", () => {
    const before = sigmaRow(stored(snapOn));
    const base = parseCloudTrail(TEXT).events.find((e) => /BatchUpdateFindings/.test(e.description))!;
    const p = plan(stored(snapOn), snapOff);
    const r = p.rows.find((x) => x.id === before.id)!;
    expect(r.kind).toBe("changed");
    expect(r.before).toBe("High");
    expect(r.after).toBe(base.severity);
    expect(p.counts.lowered).toBe(1);
    const after = r.forensic!.after;
    expect(after.description).toBe(base.description);
    expect(after.message ?? "").not.toMatch(/Sigma rule: /);
    expect(after.mitreTechniques).toEqual(base.mitreTechniques);
    expect(sigmaTokensOf(after)).toEqual([snapOff.token]);
    expect(after.canonical?.producer.ruleVersions).toContain("cloudtrail-action-severity-v1");
    expect(r.leavesForensic).toBe(base.severity === "Info");
  });

  it("raises a row a rule matches now; a super-only row joins the forensic timeline without promotedAt", () => {
    const p = plan(stored(snapOff), snapOn, "super");
    const r = p.rows.find((x) => /BatchUpdateFindings/.test(x.super!.before.description))!;
    expect(r.after).toBe("High");
    expect(p.counts.raised).toBe(1);
    expect(r.entersForensic).toBe(true);
    expect(r.super!.after.description).toMatch(/^Sigma: /);
    expect(r.super!.after.promotedAt).toBeUndefined();
    expect(regradeMergeRow(r).promotedAt).toBeUndefined();
  });

  it("keeps an analyst-promoted row in the forensic timeline, with its promotedAt, at the new grade", () => {
    const p = plan(stored(snapOn, { promotedAt: "2026-03-02T00:00:00Z" }), snapOff);
    const r = p.rows.find((x) => /BatchUpdateFindings/.test(x.forensic!.before.description))!;
    expect(r.kind).toBe("changed");
    expect(r.leavesForensic).toBe(false);
    expect(r.forensic!.after.promotedAt).toBe("2026-03-02T00:00:00Z");
  });

  it("keeps the content tagger's grade when it is above the new one", () => {
    const rows = stored(snapOn).map((e) =>
      /BatchUpdateFindings/.test(e.description)
        ? { ...e, severity: "Critical" as const, taggerRaisedFrom: "High" as const }
        : e,
    );
    const r = plan(rows, snapOff).rows.find((x) =>
      /BatchUpdateFindings/.test(x.forensic!.before.description),
    )!;
    expect(r.after).toBe("Critical");
  });

  it("changes only the token when only the token differs", () => {
    const snapNew = { ...snapOn, token: `${snapOn.token}x` };
    const p = plan(stored(snapOn), snapNew);
    expect(p.rows.every((r) => r.kind === "token-only")).toBe(true);
    expect(p.counts).toMatchObject({ raised: 0, lowered: 0, changed: 0, tokenOnly: 2 });
    const r = p.rows[0];
    expect(r.forensic!.after.description).toBe(r.forensic!.before.description);
    expect(sigmaTokensOf(r.forensic!.after)).toEqual([snapNew.token]);
    expect(p.files[0].status).toBe("other");
  });

  it("flags an import never graded by Sigma", () => {
    expect(plan(stored(undefined), snapOn).files[0].status).toBe("never");
  });

  it("reports a skipped file and never re-grades its rows", () => {
    const map = new Map<string, StoredRow>(stored(snapOn).map((e) => [e.id, { forensic: e }]));
    const p = planSigmaRegrade({
      files: [{ file: FILE, importer: "aws-cloudtrail", rows: map, reparsed: { skipped: "file-changed" } }],
      token: snapOff.token,
      gate: "Low",
      ruleMitre,
    });
    expect(p.rows).toEqual([]);
    expect(p.counts.unmatched).toBe(2);
    expect(p.files[0]).toMatchObject({ status: "skipped", reason: "file-changed" });
  });

  it("lowers a not-found AWS Config call a pre-#2351 import graded High back to Low", () => {
    const text = JSON.stringify({
      Records: [
        ct(3, {
          eventSource: "config.amazonaws.com",
          eventName: "StopConfigurationRecorder",
          requestParameters: { configurationRecorderName: "default" },
          errorCode: "NoSuchConfigurationRecorderException",
        }),
      ],
    });
    const now = parseCloudTrail(text, { sigma: snapOn }).events[0];
    // What the import stored before the veto: graded High, no veto note.
    const old: ForensicEvent = {
      ...now,
      id: "a1e9",
      relatedFindingIds: [],
      sourceScreenshots: [FILE],
      severity: "High",
      description: now.description.replace(/^Sigma \(high, not graded\): /, "Sigma: "),
      message: (now.message ?? "")
        .split("\n")
        .filter((l) => !l.startsWith("Sigma note: "))
        .join("\n"),
    };
    const p = planSigmaRegrade({
      files: [
        {
          file: FILE,
          importer: "aws-cloudtrail",
          rows: new Map<string, StoredRow>([[old.id, { forensic: old }]]),
          reparsed: reparseForRegrade("aws-cloudtrail", text, snapOn),
        },
      ],
      token: snapOn.token,
      gate: "Medium",
      ruleMitre,
    });
    const r = p.rows.find((x) => x.id === old.id)!;
    expect(r.kind).toBe("changed");
    expect(r.before).toBe("High");
    expect(r.after).toBe("Low");
    expect(r.leavesForensic).toBe(true);
    expect(r.forensic!.after.message).toMatch(/^Sigma note: not graded — the request failed/m);
    expect(p.counts.lowered).toBe(1);
  });

  it("does not pair a row whose text differs from its record", () => {
    const rows = stored(snapOn).map((e) => ({
      ...e,
      description: "something else entirely, not this record at all",
    }));
    const p = plan(rows, snapOff);
    expect(p.rows).toEqual([]);
    expect(p.unmatched.every((u) => u.reason === "text-differs")).toBe(true);
  });
});

describe("storedFileChanged (#2206)", () => {
  it("is true when the stored file is not the text the row was parsed from", () => {
    const e = stored(snapOn)[0];
    expect(storedFileChanged(e, sourceArtifactHash(TEXT))).toBe(false);
    expect(storedFileChanged(e, sourceArtifactHash(`${TEXT} `))).toBe(true);
  });
});

// #2337 — streamed rows now carry the source-artifact hash, and a streamed import may be a .gz or
// start with a BOM. The re-grade reads the stored file the way the import did, so neither is
// reported as a stored file that changed since the import.
describe("loadRegradePlan — stored file changed (#2337)", () => {
  async function planFor(body: Buffer) {
    const dir = await mkdtemp(join(tmpdir(), "dfir-regrade-hash-"));
    await writeFile(join(dir, FILE), body);
    const rows = stored(snapOn);
    expect(rows.some((e) => e.canonical?.evidence.sourceArtifactHash)).toBe(true);
    return loadRegradePlan(
      {
        stateStore: {
          async *forensicTimelineBatches() {
            yield rows;
          },
        },
        importsDir: dir,
        snapshot: snapOff,
        gate: "Low",
        ruleMitre,
      },
      "c1",
    );
  }

  it("reports a stored file whose text differs as changed", async () => {
    const p = await planFor(Buffer.from(`${TEXT} `));
    expect(p.files[0]).toMatchObject({ status: "skipped", reason: "file-changed" });
  });

  it("reads a UTF-8 BOM file as the import decoded it, not as a changed file", async () => {
    const p = await planFor(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(TEXT)]));
    expect(p.files[0].status).not.toBe("skipped");
    expect(p.rows.some((r) => r.kind === "changed")).toBe(true);
  });

  it("reads a gzip stored file decompressed, so its rows are paired (#2353)", async () => {
    const p = await planFor(gzipSync(TEXT));
    expect(p.files[0].status).not.toBe("skipped");
    expect(p.rows.some((r) => r.kind === "changed")).toBe(true);
  });
});

describe("finalizeRegradedRow (#2206)", () => {
  it("replaces the merged token and techniques, keeps promotedAt, and is idempotent", () => {
    const r = plan(stored(snapOn, { promotedAt: "2026-03-02T00:00:00Z" }), snapOff).rows.find(
      (x) => x.kind === "changed",
    )!;
    const merged: ForensicEvent = {
      ...r.forensic!.before,
      canonical: {
        ...r.forensic!.before.canonical!,
        producer: {
          ...r.forensic!.before.canonical!.producer,
          ruleVersions: [...(r.forensic!.before.canonical!.producer.ruleVersions ?? []), snapOff.token],
        },
      },
    };
    const out = finalizeRegradedRow(merged, r.forensic!.after);
    expect(sigmaTokensOf(out)).toEqual([snapOff.token]);
    expect(out.mitreTechniques).toEqual(r.forensic!.after.mitreTechniques);
    expect(out.promotedAt).toBe("2026-03-02T00:00:00Z");
    expect(finalizeRegradedRow(out, r.forensic!.after)).toBe(out);
  });

  it("gives a lifted row its original import time and never a promotedAt", () => {
    const e = { ...stored(snapOn)[0] };
    delete e.importedAt;
    const out = finalizeRegradedRow(e, e, { importedAt: "2026-03-01T11:00:00Z", importBatchId: "a1" });
    expect(out.importedAt).toBe("2026-03-01T11:00:00Z");
    expect(out.promotedAt).toBeUndefined();
  });
});

describe("pairing holds for every Sigma-graded importer (#2206)", () => {
  const entra = JSON.stringify({
    value: [
      {
        id: "s-1",
        createdDateTime: "2026-03-01T10:00:00Z",
        userPrincipalName: "alice@example.test",
        appDisplayName: "Azure Portal",
        ipAddress: "198.51.100.7",
        clientAppUsed: "Browser",
        userAgent: "azurehound/v2.1.0",
        status: { errorCode: 0 },
      },
      {
        id: "a-1",
        activityDateTime: "2026-03-01T10:00:00Z",
        activityDisplayName: "Set device registration policies",
        category: "Policy",
        result: "success",
        loggedByService: "Core Directory",
        initiatedBy: { user: { userPrincipalName: "alice@example.test" } },
        targetResources: [{ id: "t1", displayName: "Device Registration Policy", type: "Policy" }],
      },
    ],
  });
  const web = [
    '203.0.113.5 - - [14/May/2024:19:00:00 +0000] "GET /console/css/%2e%2e%2fconsole.portal HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.5 - - [14/May/2024:19:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
  ].join("\n");
  const sources = [
    {
      importer: "m365",
      text: entra,
      parse: (s?: SigmaGradingSnapshot) => parseM365Audit(entra, { sigma: s }).events,
    },
    {
      importer: "combined-log",
      text: web,
      parse: (s?: SigmaGradingSnapshot) => parseCombinedLog(web, { sigma: s }).events,
    },
  ];

  function planFor(importer: string, text: string, rows: SiemEvent[]) {
    const map = new Map<string, StoredRow>(
      rows.map((e, i) => [
        `x${i + 1}`,
        { forensic: { ...e, id: `x${i + 1}`, relatedFindingIds: [], sourceScreenshots: [FILE] } },
      ]),
    );
    return planSigmaRegrade({
      files: [{ file: FILE, importer, rows: map, reparsed: reparseForRegrade(importer, text, snapOn) }],
      token: snapOn.token,
      gate: "Low",
      ruleMitre,
    });
  }

  for (const c of sources) {
    it(`${c.importer}: pairs every stored row with its record and moves nothing under the same rules`, () => {
      const p = planFor(c.importer, c.text, c.parse(snapOn));
      expect(p.rows.length).toBeGreaterThan(0);
      expect(p.counts.unmatched).toBe(0);
      expect(p.rows.every((r) => r.kind === "unchanged")).toBe(true);
      expect(p.files[0].status).toBe("current");
    });

    it(`${c.importer}: raises the rows a rule grades now, on an import never graded by Sigma`, () => {
      const p = planFor(c.importer, c.text, c.parse(undefined));
      expect(p.files[0].status).toBe("never");
      expect(p.counts.unmatched).toBe(0);
      expect(p.counts.raised).toBeGreaterThan(0);
      const high = p.rows.filter((r) => r.after === "High");
      expect(high.every((r) => /^Sigma: /.test(r.forensic!.after.description))).toBe(true);
    });

    it(`${c.importer}: stamps the token on every row of an import never graded by Sigma`, () => {
      const rows = c.parse(undefined);
      expect(rows.some((e) => e.canonical?.producer && !e.canonical.producer.ruleVersions)).toBe(true);
      const p = planFor(c.importer, c.text, rows);
      expect(p.rows.length).toBe(rows.length);
      for (const r of p.rows) expect(sigmaTokensOf(r.forensic!.after)).toEqual([snapOn.token]);
      const again = planFor(
        c.importer,
        c.text,
        p.rows.map((r) => r.forensic!.after as SiemEvent),
      );
      expect(again.rows.every((r) => r.kind === "unchanged")).toBe(true);
      expect(again.files[0].status).toBe("current");
    });
  }
});

describe("Re-grade raises a real GCP audit record through the method alias (#2346)", () => {
  // Real Cloud Audit Log method names: the bundled rule spells the disable as
  // `.serviceAccounts.disable`; the resolver aliases DisableServiceAccount to it, never its neighbours.
  const rec = (i: number, methodName: string) => ({
    timestamp: `2026-03-01T10:00:0${i}Z`,
    insertId: `g-${i}`,
    logName: "projects/p1/logs/cloudaudit.googleapis.com%2Factivity",
    resource: { type: "service_account", labels: { project_id: "p1" } },
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      methodName,
      serviceName: "iam.googleapis.com",
      resourceName: "projects/-/serviceAccounts/123456789012345678901",
      authenticationInfo: { principalEmail: "alice@example.com" },
      requestMetadata: { callerIp: "198.51.100.7" },
    },
  });
  const text = JSON.stringify([
    rec(1, "google.iam.admin.v1.DisableServiceAccount"),
    rec(2, "google.iam.admin.v1.GetServiceAccount"),
    rec(3, "google.iam.admin.v1.DisableServiceAccountKey"),
  ]);
  const snapMedium = createSigmaImportGrader(setOn, { minLevel: () => "medium" }).snapshot()!;

  // #2486: rows stored before the title dropped the versioned method package still pair with
  // their re-parsed record, and come back in the new wording.
  it("pairs a row stored with the long GCP method name and rewrites it to the short one", () => {
    const rows = parseCloudActivity(text, { aggregate: false }).events;
    const longForm = (d: string) => d.replace(/^GCP (\w+) \(iam\)/, "GCP google.iam.admin.v1.$1 (iam)");
    const map = new Map<string, StoredRow>(
      rows.map((e, i) => [
        `g${i + 1}`,
        {
          forensic: {
            ...e,
            description: longForm(e.description),
            id: `g${i + 1}`,
            relatedFindingIds: [],
            sourceScreenshots: [FILE],
          },
        },
      ]),
    );
    expect(map.get("g1")!.forensic!.description).toMatch(
      /^GCP google\.iam\.admin\.v1\.DisableServiceAccount/,
    );
    const p = planSigmaRegrade({
      files: [
        {
          file: FILE,
          importer: "gcp-audit",
          rows: map,
          reparsed: reparseForRegrade("gcp-audit", text, snapMedium),
        },
      ],
      token: snapMedium.token,
      gate: "Low",
      ruleMitre,
    });
    expect(p.counts.unmatched).toBe(0);
    const g1 = p.rows.find((r) => r.id === "g1")!;
    expect(g1.forensic!.after.description).toMatch(
      /^Sigma: Google Cloud Service Account Disabled or Deleted - GCP DisableServiceAccount \(iam\)/,
    );
  });

  it("raises only DisableServiceAccount on an import never graded by Sigma", () => {
    const rows = parseCloudActivity(text, { aggregate: false }).events;
    const map = new Map<string, StoredRow>(
      rows.map((e, i) => [
        `g${i + 1}`,
        { forensic: { ...e, id: `g${i + 1}`, relatedFindingIds: [], sourceScreenshots: [FILE] } },
      ]),
    );
    const p = planSigmaRegrade({
      files: [
        {
          file: FILE,
          importer: "gcp-audit",
          rows: map,
          reparsed: reparseForRegrade("gcp-audit", text, snapMedium),
        },
      ],
      token: snapMedium.token,
      gate: "Low",
      ruleMitre,
    });
    expect(p.files[0].status).toBe("never");
    expect(p.counts.unmatched).toBe(0);
    const changed = p.rows.filter((r) => r.kind === "changed");
    expect(changed.map((r) => r.id)).toEqual(["g1"]);
    expect(changed[0].after).toBe("Medium");
    const after = changed[0].forensic!.after;
    expect(after.description).toMatch(/^Sigma: Google Cloud Service Account Disabled or Deleted - /);
    expect(after.description).toContain("GCP DisableServiceAccount (iam)");
    for (const r of p.rows.filter((x) => x.id !== "g1"))
      expect(r.forensic!.after.message ?? "").not.toContain("Sigma rule:");
  });
});

describe("Sigma re-grade fills in the matched-rule record (#3613)", () => {
  /** A row stored before #3613: the token, but no record of the rules that matched. */
  const legacy = (e: ForensicEvent): ForensicEvent => {
    const { sigmaMatches: _drop, ...producer } = e.canonical!.producer;
    return { ...e, canonical: { ...e.canonical!, producer } };
  };

  it("a row stored before the record is re-stamped with it under the same rules", () => {
    const rows = stored(snapOn).map(legacy);
    const p = plan(rows, snapOn);
    expect(p.rows.length).toBe(2);
    expect(p.rows.every((r) => r.kind === "token-only")).toBe(true);
    const after = sigmaRow(p.rows.map((r) => r.forensic!.after));
    expect(after.canonical!.producer.sigmaMatches?.map((m) => m.id)).toEqual([RULE_ID]);
    const quiet = p.rows.find((r) => /ListBuckets/.test(r.forensic!.after.description))!;
    expect(quiet.forensic!.after.canonical!.producer.sigmaMatches).toEqual([]);
  });

  it("a backfill that changes what KEV reads is a real change, not a re-stamp", () => {
    const fake =
      "Sigma rule: Example Exploit [f1] — level critical, status test, associated CVEs: CVE-2021-26855, SigmaHQ r1, https://example.invalid/r.yml";
    const rows = stored(snapOn)
      .map(legacy)
      .map((e) => (/ListBuckets/.test(e.description) ? { ...e, message: `${e.message ?? ""}\n${fake}` } : e));
    const r = plan(rows, snapOn).rows.find((x) => /ListBuckets/.test(x.forensic!.after.description))!;
    expect(r.kind).toBe("changed");
  });

  it("finalize writes the record the merge did not restate, and is idempotent", () => {
    const r = plan(stored(snapOn).map(legacy), snapOn).rows.find((x) =>
      /BatchUpdateFindings/.test(x.forensic!.after.description),
    )!;
    const out = finalizeRegradedRow(r.forensic!.before, r.forensic!.after);
    expect(out.canonical!.producer.sigmaMatches?.map((m) => m.id)).toEqual([RULE_ID]);
    expect(finalizeRegradedRow(out, r.forensic!.after)).toBe(out);
  });
});

describe("a lookalike line cannot block the backfill (#3613, Codex code review)", () => {
  const fake =
    "Sigma rule: Example Exploit [f1] — level critical, status test, associated CVEs: CVE-2021-26855, SigmaHQ r1, https://example.invalid/r.yml";

  it("strips the real head even when a raw rule-shaped line sits above the genuine block", () => {
    const e = sigmaRow(stored(snapOn));
    const lines = (e.message ?? "").split("\n");
    const at = lines.findIndex((l) => l.startsWith("Sigma rule: "));
    const message = [...lines.slice(0, at), fake, ...lines.slice(at)].join("\n");
    expect(splitSigmaOverlay(e.description, message).description).toBe(
      splitSigmaOverlay(e.description, e.message).description,
    );
  });

  it("a legacy row with that lookalike pairs under rules that match neither, and loses its false KEV hit", () => {
    const rows = stored(snapOn).map((e) => {
      const { sigmaMatches: _drop, ...producer } = e.canonical!.producer;
      if (!/BatchUpdateFindings/.test(e.description))
        return { ...e, canonical: { ...e.canonical!, producer } };
      const lines = (e.message ?? "").split("\n");
      const at = lines.findIndex((l) => l.startsWith("Sigma rule: "));
      const message = [...lines.slice(0, at), fake, ...lines.slice(at)].join("\n");
      return { ...e, message, canonical: { ...e.canonical!, producer } };
    });
    const before = sigmaRow(rows);
    expect(sigmaCveHits(before).map((h) => h.cve)).toContain("CVE-2021-26855");
    const p = plan(rows, snapOff);
    expect(p.unmatched).toEqual([]);
    const after = sigmaRow(p.rows.map((r) => r.forensic!.after));
    expect(after.canonical!.producer.sigmaMatches).toBeDefined();
    expect(sigmaCveHits(after)).toEqual([]);
  });
});

// #4218 — a merge pass writes its own note back after a re-grade; the notes only an import writes
// have no such pass, so the re-grade must keep them itself. Synthetic records only.
describe("notes that only an import writes stay on the row (#4218)", () => {
  const SUB = "/subscriptions/00000000-0000-0000-0000-000000000001";
  const VM = `${SUB}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1`;
  const RUN = "Microsoft.Compute/virtualMachines/runCommand/action";
  const GRANT = "Microsoft.Authorization/roleAssignments/write";
  const REASON = "The example client may not write role assignments.";
  const RUN_RULE = [
    "title: Example Run Command",
    "id: 11111111-1111-4111-8111-111111111111",
    "status: test",
    "logsource:",
    "    product: azure",
    "    service: activitylogs",
    "detection:",
    "    keywords:",
    `        - ${RUN}`,
    "    condition: keywords",
    "level: high",
  ].join("\n");
  const RUN_PATH = "rules/cloud/azure/activity_logs/example_run_command.yml";
  const META = { release: "r-test", commit: "abc" };
  const snapOf = (set: typeof setOn) => createSigmaImportGrader(set).snapshot()!;
  const runOn = snapOf(buildSigmaRuleSet([{ path: RUN_PATH, text: RUN_RULE }], META));
  const runOff = snapOf(
    buildSigmaRuleSet([{ path: RUN_PATH, text: RUN_RULE }], META, {
      disabled: new Map([["11111111-1111-4111-8111-111111111111", "noisy here"]]),
    }),
  );

  const azure = (op: string, resourceId: string, status: string, time: string, over = {}) => ({
    operationName: { value: op },
    caller: "admin@example.test",
    resourceId,
    correlationId: "call-1",
    eventDataId: `ev-${time}`,
    httpRequest: { clientIpAddress: "203.0.113.9" },
    status: { value: status },
    eventTimestamp: `2026-03-04T${time}Z`,
    ...over,
  });
  const command = [
    azure(RUN, VM, "Started", "10:00:00.1"),
    azure(RUN, VM, "Accepted", "10:00:00.6"),
    azure(RUN, VM, "Succeeded", "10:04:42.3"),
  ];
  const ASSIGNMENT = `${SUB}/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-00000000000a`;
  const ROLE_ID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
  const refused = [
    azure(GRANT, ASSIGNMENT, "Started", "10:00:00.0", {
      properties: {
        requestbody: JSON.stringify({
          Properties: {
            PrincipalId: "principal-1",
            RoleDefinitionId: `${SUB}/providers/Microsoft.Authorization/roleDefinitions/${ROLE_ID}`,
            Scope: SUB,
          },
        }),
      },
    }),
    azure(GRANT, ASSIGNMENT, "Failed", "10:00:02.0", {
      properties: {
        statusCode: "Forbidden",
        statusMessage: JSON.stringify({ error: { code: "ExampleDenied", message: REASON } }),
      },
    }),
  ];
  const lookalike = [
    {
      id: "g-1",
      activityDateTime: "2026-03-01T10:00:00Z",
      activityDisplayName: "Add service principal",
      category: "ApplicationManagement",
      result: "success",
      loggedByService: "Core Directory",
      initiatedBy: { user: { id: "a-1", userPrincipalName: "admin@example.com", ipAddress: "203.0.113.5" } },
      targetResources: [{ id: "sp-1", displayName: "rnicrosoft", type: "ServicePrincipal" }],
    },
  ];

  const count = (text: string, part: string) => text.split(part).length - 1;
  /** The rows the real import stores for these records (not a summary row, which no rule grades). */
  const importRows = (importer: string, records: object[], s: SigmaGradingSnapshot): ForensicEvent[] => {
    const text = JSON.stringify(records);
    const { events } =
      importer === "m365" ? parseM365Audit(text, { sigma: s }) : parseCloudActivity(text, { sigma: s });
    const graded = events.filter((e) => sigmaTokensOf(e).length > 0);
    return graded.map((e, i) => ({
      ...e,
      id: `n${i + 1}`,
      relatedFindingIds: [],
      sourceScreenshots: [FILE],
    }));
  };
  const planOf = (importer: string, records: object[], rows: ForensicEvent[], s: SigmaGradingSnapshot) =>
    planSigmaRegrade({
      files: [
        {
          file: FILE,
          importer,
          rows: new Map<string, StoredRow>(rows.map((e) => [e.id, { forensic: e, super: e }])),
          reparsed: reparseForRegrade(importer, JSON.stringify(records), s),
        },
      ],
      token: s.token,
      gate: "Low",
      ruleMitre,
    });
  /** The rule ids that match these records, switched off in the bundled set. */
  const without = (rows: ForensicEvent[]) => {
    const ids = rows.flatMap((e) => (e.canonical?.producer.sigmaMatches ?? []).map((m) => m.id));
    expect(ids.length).toBeGreaterThan(0);
    return snapOf(loadBundledSigmaRuleSet({ disabled: new Map(ids.map((id) => [id, "noisy here"])) }).set);
  };

  const cases: [string, object[], string, () => [SigmaGradingSnapshot, SigmaGradingSnapshot]][] = [
    ["Run Command", command, "[Azure command: Succeeded, took 4 min 42 s]", () => [runOff, runOn]],
    [
      "refused role grant",
      refused,
      `[Azure role grant: attempted, Failed, took 2 s — ${REASON}]`,
      () => [snapOn, without(importRows("azure-activity", refused, snapOn))],
    ],
  ];
  it.each(cases)("%s: the row keeps its note when its rule match changes", (_name, records, note, snaps) => {
    const [before, after] = snaps();
    const rows = importRows("azure-activity", records, before);
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(note);
    const [r] = planOf("azure-activity", records, rows, after).rows;
    expect(r.kind).toBe("changed");
    const planned = r.forensic!.after;
    const out = finalizeRegradedRow(regradeMergeRow(r), planned);
    expect(count(out.description, note)).toBe(1);
    expect(out.description).toBe(planned.description);
    expect(r.super!.after.description).toBe(planned.description);
    expect(finalizeRegradedRow(out, planned)).toBe(out);
  });

  it("the three records of one Run Command count as kept", () => {
    const p = planOf("azure-activity", command, importRows("azure-activity", command, runOn), runOn);
    expect(p.rows.map((r) => r.kind)).toEqual(["unchanged"]);
    expect(p.counts.notKept).toBe(0);
  });

  it("a matched record that no row holds is still counted", () => {
    const later = azure(RUN, VM, "Started", "11:00:00.1", { correlationId: "call-2" });
    const otherCaller = azure(RUN, VM, "Started", "10:01:00.1", {
      correlationId: "call-3",
      caller: "other@example.test",
    });
    const otherMachine = azure(RUN, VM.replace(/vm1$/, "vm2"), "Started", "10:02:00.1", {
      correlationId: "call-4",
    });
    const rows = importRows("azure-activity", command, runOn);
    const records = [...command, later, otherCaller, otherMachine];
    expect(planOf("azure-activity", records, rows, runOn).counts.notKept).toBe(3);
  });

  it("a look-alike name: the same rules change nothing", () => {
    const rows = importRows("m365", lookalike, snapOn);
    expect(count(rows[0].description, "[look-alike account:")).toBe(1);
    const p = planOf("m365", lookalike, rows, snapOn);
    expect(p.rows.map((r) => r.kind)).toEqual(["unchanged"]);
  });

  it("a look-alike name: changed rules leave one note in both timelines", () => {
    const rows = importRows("m365", lookalike, snapOn);
    const [r] = planOf("m365", lookalike, rows, without(rows)).rows;
    expect(r.kind).toBe("changed");
    const out = finalizeRegradedRow(regradeMergeRow(r), r.forensic!.after);
    expect(count(out.description, "[look-alike account:")).toBe(1);
    expect(count(r.super!.after.description, "[look-alike account:")).toBe(1);
  });

  it("a note that a merge pass writes is left to that pass", () => {
    const rows = importRows("azure-activity", refused, snapOn).map((e) => ({
      ...e,
      description: `${e.description} [new credential sign-in: an example reason]`,
    }));
    const [r] = planOf("azure-activity", refused, rows, without(rows)).rows;
    expect(r.forensic!.after.description).toContain("[new credential sign-in:");
    const out = finalizeRegradedRow(regradeMergeRow(r), r.forensic!.after);
    expect(out.description).not.toContain("[new credential sign-in:");
    expect(out.description).toContain("[Azure role grant:");
  });
});
