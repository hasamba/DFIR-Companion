import { describe, expect, it } from "vitest";
import { collectionLeadDuplicate, collectionLeadTaskInput } from "../../src/analysis/collectionLead.js";
import {
  collectionLeadDetails,
  MAX_LEAD_DETAILS,
  secondLookRequestKey,
  type SecondLookRequest,
} from "../../src/analysis/secondLook.js";

// #3212: a second-look request that matched nothing is a collection lead. The analyst can track it as
// a playbook task; these pin the identity of a lead (more than its wording), the dedup rule, and the
// words the task carries.

const req = (over: Partial<SecondLookRequest> = {}): SecondLookRequest => ({
  source: "model",
  tag: "[second-look: m1]",
  label: "model request: prefetch",
  keywords: ["prefetch", "wkstn-07"],
  reason: "Prefetch for WKSTN-07",
  ...over,
});

describe("a lead's identity", () => {
  it("is the same for the same search, whatever the keyword order", () => {
    expect(secondLookRequestKey(req())).toBe(
      secondLookRequestKey(req({ keywords: ["wkstn-07", "prefetch"] })),
    );
  });

  it("differs for two leads with the same wording on different hosts", () => {
    const a = secondLookRequestKey(req({ host: "host-a.example.test" }));
    const b = secondLookRequestKey(req({ host: "host-b.example.test" }));
    expect(a).not.toBe(b);
  });

  it("differs for the one term 'a,b' and the two terms 'a' and 'b'", () => {
    expect(secondLookRequestKey(req({ keywords: ["audit,inventory"] }))).not.toBe(
      secondLookRequestKey(req({ keywords: ["audit", "inventory"] })),
    );
  });

  it("is a short hex id safe to put in a URL or attribute", () => {
    expect(secondLookRequestKey(req())).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe("collectionLeadDetails", () => {
  it("records the id, reason and search terms of each lead", () => {
    const [d] = collectionLeadDetails([req({ host: "wkstn-07", from: "2026-01-01T00:00:00Z" })]);
    expect(d).toEqual({
      id: secondLookRequestKey(req({ host: "wkstn-07", from: "2026-01-01T00:00:00Z" })),
      reason: "Prefetch for WKSTN-07",
      source: "model",
      keywords: ["prefetch", "wkstn-07"],
      host: "wkstn-07",
      from: "2026-01-01T00:00:00Z",
    });
  });

  it("keeps more leads than the ten the summary shows, but not without bound", () => {
    const many = Array.from({ length: MAX_LEAD_DETAILS + 5 }, (_, i) => req({ keywords: [`kw${i}`] }));
    const out = collectionLeadDetails(many);
    expect(out.length).toBe(MAX_LEAD_DETAILS);
    expect(MAX_LEAD_DETAILS).toBeGreaterThan(10);
  });
});

describe("collectionLeadDuplicate", () => {
  const lead = { collectionLead: { leadId: "abc" } };
  it("matches a task tracking the same lead id", () => {
    expect(collectionLeadDuplicate({ collectionLead: { leadId: "abc" } }, lead)).toBe(true);
  });
  it("does not match another lead, or a task with no lead", () => {
    expect(collectionLeadDuplicate({ collectionLead: { leadId: "xyz" } }, lead)).toBe(false);
    expect(collectionLeadDuplicate({}, lead)).toBe(false);
  });
});

describe("collectionLeadTaskInput", () => {
  const detail = collectionLeadDetails([req({ host: "wkstn-07" })])[0];

  it("names the request, the sweep and the synthesis run it came from", () => {
    const t = collectionLeadTaskInput(detail, {
      sweptAt: "2026-03-02T10:00:00.000Z",
      origin: { synthesizedAt: "2026-03-02T09:00:00.000Z", synthModel: "mock/m" },
    });
    expect(t.title).toBe("Collect: Prefetch for WKSTN-07");
    expect(t.description).toContain("Prefetch for WKSTN-07");
    expect(t.description).toContain("2026-03-02T09:00:00.000Z");
    expect(t.description).toContain("mock/m");
    expect(t.description).toContain("wkstn-07");
    expect(t.description).toContain("found no matching rows");
    expect(t.description).not.toMatch(/archive held nothing/i);
    expect(t.collectionLead).toEqual({
      kind: "second-look-lead",
      leadId: detail.id,
      request: "Prefetch for WKSTN-07",
      sweptAt: "2026-03-02T10:00:00.000Z",
      synthesizedAt: "2026-03-02T09:00:00.000Z",
      synthModel: "mock/m",
      source: "model",
    });
  });

  it("credits the synthesis run only for a model request, and names the source otherwise", () => {
    const sweep = { sweptAt: "t", origin: { synthesizedAt: "2026-03-02T09:00:00.000Z" } };
    const model = collectionLeadTaskInput(detail, sweep);
    expect(model.description).toContain(
      "The model asked for it in the synthesis run of 2026-03-02T09:00:00.000Z",
    );
    expect(model.collectionLead.source).toBe("model");
    const hyp = collectionLeadTaskInput(collectionLeadDetails([req({ source: "hypothesis" })])[0], sweep);
    expect(hyp.description).toContain("It came from an open hypothesis of the case");
    expect(hyp.description).not.toContain("The model asked");
    expect(hyp.collectionLead.source).toBe("hypothesis");
  });

  it("says the run is unknown when the sweep recorded none", () => {
    const t = collectionLeadTaskInput(detail, { sweptAt: "2026-03-02T10:00:00.000Z" });
    expect(t.description).toMatch(/synthesis run is not recorded/);
    expect(t.collectionLead?.synthesizedAt).toBe("");
  });

  it("clips a long request in the title but keeps it whole in the description", () => {
    const long = "x".repeat(400);
    const d = collectionLeadDetails([req({ reason: long })])[0];
    const t = collectionLeadTaskInput(d, { sweptAt: "t" });
    expect(t.title.length).toBeLessThanOrEqual(170);
    expect(t.title.endsWith("…")).toBe(true);
    expect(t.description).toContain(long);
  });
});
