import { describe, expect, it } from "vitest";
import { recordedAccountNames } from "../../src/analysis/recordedAccountNames.js";
import { falsePositiveCover } from "../../src/analysis/falsePositiveCover.js";
import type { FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";

// #4234: one record names an account by its SID and another by its name. They are one account when a row
// of the case records both together, and nothing on that host says otherwise.

const SID_A = "S-1-5-21-1000000001-1000000002-1000000003-1104";
const SID_B = "S-1-5-21-1000000001-1000000002-1000000003-1105";
const ENTRA = "S-1-12-1-1000000001-1000000002-1000000003-1000000004";

interface Who {
  id?: string;
  name?: string;
  domain?: string;
}
let next = 0;
const row = (canonical: object, asset?: string): ForensicEvent => ({
  id: `e${next++}`,
  timestamp: "2026-01-10T08:00:00.000Z",
  description: "Process started",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset,
  canonical: canonical as ForensicEvent["canonical"],
});
const both = (account: Who, asset = "SRV-DEMO.example.com") => row({ account }, asset);
const nameOnly = (name: string, asset = "SRV-DEMO.example.com") =>
  row({ actor: { kind: "account", name } }, asset);
const demoA = { id: SID_A, name: "CORP\\demo-a", domain: "CORP" };

describe("recordedAccountNames", () => {
  it("gives the name a row records beside the SID, on every host", () => {
    const names = recordedAccountNames([both(demoA)]);
    expect(names("srv-demo", SID_A)).toEqual({ name: "demo-a", domain: "CORP" });
    expect(names("srv-test", SID_A)).toEqual({ name: "demo-a", domain: "CORP" });
    expect(names("srv-demo", SID_B)).toBeUndefined();
    expect(recordedAccountNames([both({ id: SID_A, name: SID_A })])("srv-demo", SID_A)).toBeUndefined();
  });

  it("reads the account that started the act, and an Entra user's SID", () => {
    const names = recordedAccountNames([
      row({ subject: demoA }),
      both({ id: ENTRA, name: "AzureAD\\DemoUser" }),
    ]);
    expect(names("srv-demo", SID_A)?.name).toBe("demo-a");
    expect(names("srv-demo", ENTRA)).toEqual({ name: "DemoUser", domain: "AzureAD" });
  });

  it("gives no name for a SID with two names: the account was renamed", () => {
    const names = recordedAccountNames([both(demoA), both({ id: SID_A, name: "CORP\\demo-new" })]);
    expect(names("srv-demo", SID_A)).toBeUndefined();
  });

  it("gives no name that the host records with another SID", () => {
    const names = recordedAccountNames([both(demoA), both({ ...demoA, id: SID_B })]);
    expect(names("srv-demo", SID_A)).toBeUndefined();
    expect(names("srv-demo", SID_B)).toBeUndefined();
    expect(names("srv-test", SID_A)?.name).toBe("demo-a");
  });

  it("gives no name that the host records with another domain, also when that row has no SID", () => {
    const local = both({ id: SID_A, name: "SRV-DEMO\\administrator" });
    const names = recordedAccountNames([local, nameOnly("CORP\\administrator")]);
    expect(names("srv-demo", SID_A)).toBeUndefined();
    const noDomain = both({ id: SID_A, name: "administrator" });
    expect(
      recordedAccountNames([noDomain, nameOnly("CORP\\administrator")])("srv-demo", SID_A),
    ).toBeUndefined();
  });

  it("reads one domain in its short and its DNS form, in any case", () => {
    const names = recordedAccountNames([
      both(demoA),
      both({ id: SID_A, name: "DEMO-A", domain: "corp.example.com" }),
      nameOnly("demo-a"),
    ]);
    expect(names("srv-demo", SID_A)).toEqual({ name: "demo-a", domain: "CORP" });
  });

  it("gives no name for a service account's SID, which is the same on every computer", () => {
    const names = recordedAccountNames([
      both({ id: "S-1-5-18", name: "CORP\\SRV-DEMO$" }),
      both({ id: "S-1-5-20", name: "CORP\\SRV-DEMO$" }),
    ]);
    expect(names("srv-test", "S-1-5-18")).toBeUndefined();
    expect(names("srv-demo", "S-1-5-20")).toBeUndefined();
  });
});

describe("what a mark on a finding covers", () => {
  it("names the account of a row that holds only its SID", () => {
    const script = { ...row({ account: { id: SID_A } }, "SRV-DEMO"), relatedFindingIds: ["f-auto-x"] };
    const finding: Finding = {
      id: "f-auto-x",
      severity: "High",
      confidence: 100,
      title: "Script block logged",
      description: "",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
    };
    const state: InvestigationState = {
      ...emptyState("c1"),
      forensicTimeline: [script, both(demoA)],
      findings: [finding],
    };
    const mark: FalsePositiveMarker = {
      id: "m1",
      kind: "finding",
      ref: finding.title,
      reason: "authorized-test",
      note: "",
      markedAt: "",
      markedBy: "anonymous",
    };
    expect(falsePositiveCover(state, [mark]).get("m1")).toContain("account CORP\\demo-a");
  });
});
