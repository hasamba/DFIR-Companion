import { describe, it, expect, afterEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { GeoIpProvider } from "../../src/enrichment/geoip.js";
import { getServerLogger, setServerLogger } from "../../src/logging/serverLogger.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #4030: Node's fetch refuses an address that holds a sign-in and repeats all of it in the error.
// The provider here is the real one with the real fetch: the request is refused and nothing is sent.
const SECRET = ["fake", "pass", "example"].join("-");
const address = (signIn: string): string => `https://${signIn}@geo.example.test/{ip}`;

const original = getServerLogger();
afterEach(() => setServerLogger(original));

async function enrichOnce(signIn: string): Promise<{ detail: string; log: string; everything: string }> {
  const lines: string[] = [];
  const record = (m: string): void => void lines.push(m);
  setServerLogger({ ...original, info: record, warn: record });
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-enrich-signin-")));
  const stateStore = new StateStore(store);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const seeded = emptyState("c1");
  seeded.iocs.push({ id: "i1", type: "ip", value: "203.0.113.7", firstSeen: "t0" });
  await stateStore.save(seeded);
  const provider = new GeoIpProvider({ baseUrl: address(signIn) });
  const app = createApp(store, { stateStore, enrichmentProviders: [provider], enrichDelayMs: 0 });
  await request(app)
    .post("/cases/c1/enrich-control")
    .send({ providers: ["GeoIP"] });
  await request(app).post("/cases/c1/enrich").send({});
  const check = await pollFor(
    () => `the provider check; log: ${lines.join(" | ")}`,
    async () => (await stateStore.load("c1")).iocs[0].intelChecks?.GeoIP,
    {
      timeoutMs: POLL_TIMEOUT_MS,
    },
  );
  expect(check.outcome).toBe("error");
  const log = lines.filter((l) => l.includes("GeoIP ip 203.0.113.7 -> error")).join("\n");
  const everything = `${lines.join("\n")}\n${JSON.stringify(await stateStore.load("c1"))}`;
  return { detail: check.detail ?? "", log, everything };
}

describe("a sign-in in a provider address (#4030)", () => {
  it(
    "keeps the password out of the stored detail and the log line",
    async () => {
      const { detail, log, everything } = await enrichOnce(`svc:${SECRET}`);
      for (const text of [detail, log]) {
        expect(text).toContain("https://svc:[redacted]@geo.example.test/203.0.113.7");
        expect(text).not.toContain(SECRET);
      }
      expect(everything).not.toContain(SECRET);
    },
    POLL_TIMEOUT_MS * 2,
  );

  it(
    "keeps a name-only key out of the stored detail and the log line",
    async () => {
      const { detail, log, everything } = await enrichOnce(SECRET);
      for (const text of [detail, log]) {
        expect(text).toContain("https://[redacted]@geo.example.test/203.0.113.7");
        expect(text).not.toContain(SECRET);
      }
      expect(everything).not.toContain(SECRET);
    },
    POLL_TIMEOUT_MS * 2,
  );
});
