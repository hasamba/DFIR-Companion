// #2546: a live collection's Cloud Coverage row states ONE summed disclosure for the whole
// collection, so the per-page disclosures are summed as numbers before they become sentences.
import { describe, it, expect } from "vitest";
import {
  cloudStreamDisclosureSchema,
  describeCloudStreamDisclosure,
  sumCloudStreamDisclosure,
} from "../../src/analysis/cloudStreamDisclosure.js";
import { streamDisclosure } from "../helpers/cloudStreamDisclosureFixture.js";

describe("sumCloudStreamDisclosure (#2546)", () => {
  it("adds counts, ORs booleans and keeps the latest page's budgets", () => {
    const a = streamDisclosure({
      records: 50,
      duplicates: 2,
      superEvicted: 0,
      gzip: false,
      summaryWindow: { max: 100, records: 50, truncated: false },
      budgets: { ...streamDisclosure().budgets, mediumMax: 400 },
    });
    const b = streamDisclosure({
      records: 51,
      duplicates: 0,
      superEvicted: 999,
      gzip: true,
      sprayHistoryTruncated: true,
      individual: { critical: 1, high: 2, medium: 3 },
      summaryWindow: { max: 200, records: 51, truncated: true },
      iocsMax: 7000,
    });
    const s = sumCloudStreamDisclosure(a, b);
    expect(s.records).toBe(101);
    expect(s.duplicates).toBe(2);
    expect(s.superEvicted).toBe(999);
    expect(s.superWritten).toBe(80);
    expect(s.gzip).toBe(true);
    expect(s.sprayHistoryTruncated).toBe(true);
    expect(s.individual).toEqual({ critical: 1, high: 3, medium: 7 });
    expect(s.aggregatedRows).toEqual({ medium: 0, low: 20, info: 60 });
    expect(s.groups).toEqual({ detailed: 6, coarse: 0, catchAll: 0 });
    expect(s.summaryWindow).toEqual({ max: 200, records: 101, truncated: true });
    expect(s.budgets.mediumMax).toBe(500);
    expect(s.iocsMax).toBe(7000);
    expect(cloudStreamDisclosureSchema.safeParse(s).success).toBe(true);
  });

  it("unions distinct formats and stays within the schema's length bound", () => {
    const s1 = sumCloudStreamDisclosure(streamDisclosure(), streamDisclosure({ format: "cloudtrail-json" }));
    expect(s1.format).toBe("cloudtrail-json");
    const s2 = sumCloudStreamDisclosure(s1, streamDisclosure({ format: "jsonl" }));
    expect(s2.format).toBe("cloudtrail-json+jsonl");
    const s3 = sumCloudStreamDisclosure(s2, streamDisclosure({ format: "a-very-long-format-name-here" }));
    expect(s3.format.length).toBeLessThanOrEqual(40);
    expect(cloudStreamDisclosureSchema.safeParse(s3).success).toBe(true);
  });

  it("treats optional fields missing from older stored shapes (pre-#2481/#2502) as 0", () => {
    const old = streamDisclosure({
      mediumMerged: undefined,
      failedReads: undefined,
      mediumOverflow: { ruleActorBudget: 1, importBudget: 2 },
    });
    const s = sumCloudStreamDisclosure(
      old,
      streamDisclosure({
        mediumMerged: 3,
        failedReads: { folded: 4, toSuper: 1 },
        mediumOverflow: { ruleActorBudget: 0, importBudget: 0, failedReadBudget: 6 },
      }),
    );
    expect(s.mediumMerged).toBe(3);
    expect(s.failedReads).toEqual({ folded: 4, toSuper: 1 });
    expect(s.mediumOverflow).toEqual({ ruleActorBudget: 1, importBudget: 2, failedReadBudget: 6 });
  });

  it("unions the cut sign-in passes and still parses a stored shape without them (#4018)", () => {
    const old = streamDisclosure();
    expect(old).not.toHaveProperty("signInCut");
    expect(cloudStreamDisclosureSchema.safeParse(old).success).toBe(true);
    expect(sumCloudStreamDisclosure(old, old)).not.toHaveProperty("signInCut");
    const s = sumCloudStreamDisclosure(
      sumCloudStreamDisclosure(old, streamDisclosure({ signInCut: ["MFA-fatigue"] })),
      streamDisclosure({ signInCut: ["MFA-fatigue", "MFA-skip"] }),
    );
    expect(s.signInCut).toEqual(["MFA-fatigue", "MFA-skip"]);
    expect(cloudStreamDisclosureSchema.safeParse(s).success).toBe(true);
    expect(describeCloudStreamDisclosure(s)).toContain(
      "MFA-fatigue and MFA-skip detection read a truncated sign-in history: the newest sign-ins were not checked",
    );
  });

  it("counts the joined alert records and still parses a stored shape without them (#4154)", () => {
    const old = streamDisclosure();
    expect(old).not.toHaveProperty("alertUpdatesJoined");
    expect(cloudStreamDisclosureSchema.safeParse(old).success).toBe(true);
    expect(sumCloudStreamDisclosure(old, old)).not.toHaveProperty("alertUpdatesJoined");
    const s = sumCloudStreamDisclosure(old, streamDisclosure({ alertUpdatesJoined: 3 }));
    expect(s.alertUpdatesJoined).toBe(3);
    expect(sumCloudStreamDisclosure(s, s).alertUpdatesJoined).toBe(6);
    expect(cloudStreamDisclosureSchema.parse(s).alertUpdatesJoined).toBe(3);
    expect(describeCloudStreamDisclosure(s)).toContain(
      "3 of those Critical/High row(s) are further records of a Defender for Cloud alert and share its row",
    );
    expect(describeCloudStreamDisclosure(old).join("\n")).not.toContain("Defender for Cloud");
  });

  it("says that the joined records can be those of a command or a role grant (#4167)", () => {
    expect(describeCloudStreamDisclosure(streamDisclosure({ callStagesJoined: 2 }))).toContain(
      "2 of those Critical/High row(s) are further stages of an Azure command or role grant and share its row",
    );
  });

  it("names what each budget counted by, with its own count (#4210)", () => {
    const old = streamDisclosure({
      mediumOverflow: { ruleActorBudget: 7, importBudget: 0, failedReadBudget: 0 },
    });
    const ruleAndActor = "7 Medium row(s) past the budget of 20 per rule and actor";
    expect(cloudStreamDisclosureSchema.safeParse(old).success).toBe(true);
    const oldClauses = describeCloudStreamDisclosure(old);
    expect(oldClauses).toContain(ruleAndActor);
    expect(oldClauses.filter((c) => c.includes("past the budget of"))).toHaveLength(1);
    const plain = sumCloudStreamDisclosure(old, streamDisclosure());
    for (const k of ["alertsPastBudget", "findingsPastBudget"]) expect(plain).not.toHaveProperty(k);

    // One Azure file holds alerts and other calls: two clauses. Read back as the panel stores it.
    const mixed = cloudStreamDisclosureSchema.parse(
      sumCloudStreamDisclosure(old, streamDisclosure({ alertsPastBudget: 15 })),
    );
    expect(describeCloudStreamDisclosure(mixed).filter((c) => c.includes("past the budget of"))).toEqual([
      ruleAndActor,
      "15 Medium row(s) past the budget of 20 per alert name and machine",
    ]);
    const findings = cloudStreamDisclosureSchema.parse(
      sumCloudStreamDisclosure(
        streamDisclosure({ findingsPastBudget: 4 }),
        streamDisclosure({ findingsPastBudget: 5 }),
      ),
    );
    expect(describeCloudStreamDisclosure(findings).filter((c) => c.includes("past the budget of"))).toEqual([
      "9 Medium row(s) past the budget of 20 per finding type and resource",
    ]);
  });

  it("never mutates its inputs", () => {
    const a = streamDisclosure({ records: 5 });
    const b = streamDisclosure({ records: 7, superEvicted: 3 });
    const sa = JSON.stringify(a);
    const sb = JSON.stringify(b);
    sumCloudStreamDisclosure(a, b);
    expect(JSON.stringify(a)).toBe(sa);
    expect(JSON.stringify(b)).toBe(sb);
  });
});
