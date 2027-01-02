// The hash the shared import path puts on a row names the uploaded file, also when the rows were taken
// out of a larger upload.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { inImportRecordPlaces } from "../../src/analysis/importRecordPlaces.js";
import { startImportHarness, type ImportHarness } from "../guardrails/importHarness.js";
import { IMPORT_SAMPLES } from "../guardrails/importSamples.js";

let harness: ImportHarness;
beforeAll(async () => {
  harness = await startImportHarness();
});
afterAll(async () => {
  await harness?.stop();
});

describe("shared file hash", () => {
  it("is the upload's for a group of records taken out of it", async () => {
    const sample = IMPORT_SAMPLES.find((s) => s.kind === "k8s")!;
    const text = sample.render([{ host: "ACME-WS01", addr: "203.0.113.7", minute: 1 }]);
    const uploadHash = `sha256:${"a".repeat(64)}`;
    const { events } = await inImportRecordPlaces({ places: [], uploadHash, firstRecord: 0 }, () =>
      harness.parse(sample, text),
    );
    const hashes = events.flatMap((e) => (e.canonical ? [e.canonical.evidence.sourceArtifactHash] : []));
    expect(hashes.length).toBeGreaterThan(0);
    expect(new Set(hashes)).toEqual(new Set([uploadHash]));
  });
});
