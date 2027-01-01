import { describe, it, expect } from "vitest";
import { deltaSchema, stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";

describe("deltaSchema", () => {
  it("parses a valid delta", () => {
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f1",
          severity: "High",
          title: "Suspicious PowerShell",
          description: "Encoded command observed",
          relatedIocs: [],
          mitreTechniques: ["T1059.001"],
          status: "open",
        },
      ],
      iocs: [{ id: "i1", type: "process", value: "powershell.exe" }],
      mitreTechniques: [{ id: "T1059.001", name: "PowerShell" }],
      threadsOpened: [{ id: "t1", description: "trace parent process" }],
      threadsClosed: [],
      timelineNote: "Reviewed process list on WIN-01",
      summary: "Found encoded PowerShell on WIN-01",
    });
    expect(delta.findings[0].id).toBe("f1");
  });

  it("accepts an open thread written as plain text instead of rejecting the whole response (#1579)", () => {
    // claude-sonnet-5 on the CSV prompt returned threadsOpened as bare strings in 5 of 6 protected
    // eval calls; the strict object shape failed every retry and the import got no AI extraction.
    const delta = deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      threadsOpened: ["  check logons from 10.0.0.5  ", { id: "t2", description: "trace parent" }, "   "],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    expect(delta.threadsOpened).toEqual([
      { id: "check logons from 10.0.0.5", description: "check logons from 10.0.0.5" },
      { id: "t2", description: "trace parent" },
    ]);
  });

  describe("a long confidence reason is shortened, never deleted (#1579)", () => {
    const finding = (extra: Record<string, unknown>) => ({
      id: "f1",
      severity: "High",
      title: "t",
      description: "d",
      relatedIocs: [],
      mitreTechniques: [],
      status: "open",
      ...extra,
    });
    const parse = (extra: Record<string, unknown>) =>
      deltaSchema.parse({
        findings: [finding(extra)],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
      }).findings[0];

    it("shortens a reason over 500 characters instead of deleting it", () => {
      const long = "Two corroborating events. ".repeat(40);
      const parsed = parse({ confidence: 80, confidenceReason: long });
      expect(parsed.confidence).toBe(80);
      expect(parsed.confidenceReason?.length).toBe(500);
      expect(parsed.confidenceReason?.endsWith("…")).toBe(true);
      expect(long.startsWith(parsed.confidenceReason!.slice(0, -1))).toBe(true);
    });

    it("keeps a confidence with a normal reason unchanged", () => {
      const parsed = parse({ confidence: 60, confidenceReason: "Single source." });
      expect(parsed).toMatchObject({ confidence: 60, confidenceReason: "Single source." });
    });
  });

  it("degrades unexpected enum values instead of rejecting the whole response", () => {
    // A model returning a novel severity / IOC type must NOT nuke the entire synthesis.
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f1",
          severity: "Catastrophic",
          title: "x",
          description: "y",
          relatedIocs: [],
          mitreTechniques: [],
          status: "weird",
        },
      ],
      iocs: [
        { id: "i1", type: "malware", value: "evil.exe" }, // unlisted type
        { id: "i2", type: "tool", value: "nxc" },
      ],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "n",
      summary: "s",
    });
    expect(delta.findings[0].severity).toBe("Medium"); // fallback
    expect(delta.findings[0].status).toBe("open"); // fallback
    expect(delta.iocs.map((i) => i.type)).toEqual(["other", "other"]);
    expect(delta.iocs.map((i) => i.value)).toEqual(["evil.exe", "nxc"]); // kept, not dropped
  });

  it("parses confidence + confidenceReason on a finding", () => {
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f1",
          severity: "High",
          confidence: 85,
          confidenceReason: "Two tools corroborate the hash",
          title: "x",
          description: "y",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
        },
      ],
      iocs: [],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "n",
      summary: "s",
    });
    expect(delta.findings[0].confidence).toBe(85);
    expect(delta.findings[0].confidenceReason).toBe("Two tools corroborate the hash");
  });

  it("falls back confidence/confidenceReason to undefined instead of rejecting on a bad type", () => {
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f1",
          severity: "High",
          confidence: "very sure",
          confidenceReason: 12345,
          title: "x",
          description: "y",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
        },
      ],
      iocs: [],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "n",
      summary: "s",
    });
    expect(delta.findings[0].confidence).toBeUndefined();
    expect(delta.findings[0].confidenceReason).toBeUndefined();
  });
});

describe("deltaSchema — iocs.extractedFrom", () => {
  const base = {
    findings: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
    forensicEvents: [],
  };

  it("accepts an ioc with extractedFrom", () => {
    const parsed = deltaSchema.parse({
      ...base,
      iocs: [{ id: "i1", type: "domain", value: "evil.example.com", extractedFrom: ["e001", "e002"] }],
    });
    expect(parsed.iocs[0].extractedFrom).toEqual(["e001", "e002"]);
  });

  it("accepts an ioc without extractedFrom (existing AI-synthesis shape)", () => {
    const parsed = deltaSchema.parse({ ...base, iocs: [{ id: "i1", type: "ip", value: "1.2.3.4" }] });
    expect(parsed.iocs[0].extractedFrom).toBeUndefined();
  });
});

describe("stripAiExtractedFrom", () => {
  const base = {
    findings: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
    forensicEvents: [],
  };

  it("drops a model's claim that a year was stated (#4440)", () => {
    const parsed = deltaSchema.parse({
      ...base,
      iocs: [],
      forensicEvents: [false, true].map((yearInferred, i) => ({
        id: `e${i}`,
        timestamp: "2026-05-14T12:05:00Z",
        description: "x",
        severity: "Low",
        mitreTechniques: [],
        relatedFindingIds: [],
        yearInferred,
      })),
    });
    const [stated, assumed] = stripAiExtractedFrom(parsed).forensicEvents!;
    expect("yearInferred" in stated).toBe(false);
    expect(assumed.yearInferred).toBe(true);
  });

  it("removes a forged extractedFrom from every ioc", () => {
    // Simulates a model (possibly influenced by prompt-injected evidence content) fabricating
    // extractedFrom pointing at a real event id it read from the prompt context, to be rendered
    // as an authoritative "linked" provenance claim it never actually earned.
    const parsed = deltaSchema.parse({
      ...base,
      iocs: [
        { id: "i1", type: "domain", value: "evil.example.com", extractedFrom: ["e042"] },
        { id: "i2", type: "ip", value: "1.2.3.4" },
      ],
    });
    const result = stripAiExtractedFrom(parsed);
    expect(result.iocs[0].extractedFrom).toBeUndefined();
    expect("extractedFrom" in result.iocs[0]).toBe(false); // key actually removed, not just set to undefined
    expect(result.iocs[1].extractedFrom).toBeUndefined();
    // Everything else on the ioc is preserved untouched.
    expect(result.iocs[0]).toEqual({ id: "i1", type: "domain", value: "evil.example.com" });
  });

  it("is a no-op when no ioc carries extractedFrom", () => {
    const parsed = deltaSchema.parse({ ...base, iocs: [{ id: "i1", type: "ip", value: "1.2.3.4" }] });
    const result = stripAiExtractedFrom(parsed);
    expect(result.iocs).toEqual(parsed.iocs);
  });

  it("does not mutate the input delta (immutable)", () => {
    const parsed = deltaSchema.parse({
      ...base,
      iocs: [{ id: "i1", type: "domain", value: "evil.example.com", extractedFrom: ["e042"] }],
    });
    stripAiExtractedFrom(parsed);
    expect(parsed.iocs[0].extractedFrom).toEqual(["e042"]); // original untouched
  });
});

describe("#1266 -- a model can neither mark nor un-mark IOC provenance", () => {
  it("stripAiExtractedFrom removes provenance from every IOC in a model delta", () => {
    const parsed = deltaSchema.parse({
      findings: [],
      iocs: [{ id: "i1", type: "ip", value: "1.2.3.4", provenance: "client-reported" }],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    expect(parsed.iocs[0].provenance).toBe("client-reported"); // the schema accepts it (importers use it)
    const stripped = stripAiExtractedFrom(parsed);
    expect("provenance" in stripped.iocs[0]).toBe(false);
    expect("extractedFrom" in stripped.iocs[0]).toBe(false);
  });

  it("the schema rejects any provenance value other than the one literal", () => {
    expect(() =>
      deltaSchema.parse({
        findings: [],
        iocs: [{ id: "i1", type: "ip", value: "1.2.3.4", provenance: "verified" }],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
      }),
    ).toThrow();
  });
});
