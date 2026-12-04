import { describe, it, expect } from "vitest";
import {
  collectionHost,
  metadataScheme,
  planOfflineCollection,
  requestedArtifacts,
} from "../../src/analysis/ingest/offlineCollectionLayout.js";
import {
  buildsNamedBy,
  linkCollectorBuild,
  passwordCandidates,
  UNCONFIRMED_COLLECTOR,
  type CollectorBuildSecret,
} from "../../src/analysis/ingest/collectorBuildMatch.js";

describe("planOfflineCollection", () => {
  it("plans a plain collection: JSON results, CSV twins skipped, uploads listed, names decoded", () => {
    const plan = planOfflineCollection([
      "collection_context.json",
      "client_info.json",
      "log.json",
      "results/Windows.System.Pslist.json",
      "results/Windows.System.Pslist.csv",
      "results/Windows.EventLogs.Evtx%2FSecurity.json",
      "results/Windows.EventLogs.Evtx%2FSecurity.json.index",
      "uploads/auto/C%3A/Windows/Temp/x.ps1",
    ]);
    expect(plan?.kind).toBe("plain");
    if (plan?.kind !== "plain") return;
    expect(plan.results.map((r) => r.artifact)).toEqual([
      "Windows.EventLogs.Evtx/Security",
      "Windows.System.Pslist",
    ]);
    expect(plan.results[0].stem).toBe("Windows.EventLogs.Evtx%2FSecurity");
    expect(plan.uploads).toEqual(["uploads/auto/C%3A/Windows/Temp/x.ps1"]);
    expect(plan.skipped.map((s) => s.reason)).toContain("CSV twin of an imported JSON");
  });

  it("detects the encrypted container with or without metadata.json", () => {
    expect(planOfflineCollection(["data.zip", "metadata.json"], new Set(["data.zip"]))).toEqual({
      kind: "encrypted",
      dataZip: "data.zip",
      metadata: "metadata.json",
    });
    expect(planOfflineCollection(["data.zip"], new Set(["data.zip"]))?.kind).toBe("encrypted");
  });

  it("is not a collection: a hunt export, an unencrypted data.zip, a random zip", () => {
    expect(
      planOfflineCollection(["hunt_info.json", "collection_context.json", "results/All X.json"]),
    ).toBeNull();
    expect(planOfflineCollection(["data.zip"])).toBeNull();
    expect(planOfflineCollection(["sample.exe", "readme.txt"])).toBeNull();
    expect(planOfflineCollection(["collection_context.json"])).toBeNull();
  });
});

describe("collection metadata", () => {
  it("host from client_info first, then collection_context; never empty strings", () => {
    expect(collectionHost({ Fqdn: "HOST-A.example.com", Hostname: "HOST-A" }, {})).toBe("HOST-A.example.com");
    expect(collectionHost({ os_info: { hostname: "HOST-B" } }, undefined)).toBe("HOST-B");
    expect(collectionHost(undefined, { client_info: { hostname: "HOST-C" } })).toBe("HOST-C");
    expect(collectionHost({ Fqdn: " " }, {})).toBe("");
  });

  it("requested artifacts and the metadata scheme", () => {
    expect(requestedArtifacts({ request: { artifacts: ["A", "B"] } })).toEqual(["A", "B"]);
    expect(requestedArtifacts({})).toBeNull();
    expect(metadataScheme({ Scheme: "X509" })).toBe("x509");
    expect(metadataScheme([{ EncryptionScheme: "Password" }])).toBe("password");
    expect(metadataScheme({})).toBe("");
  });
});

const build = (id: string, over: Partial<CollectorBuildSecret> = {}): CollectorBuildSecret => ({
  buildId: id,
  password: `pw-${id}`,
  artifacts: ["Windows.System.Pslist"],
  superTimelineOnly: true,
  bundleId: "super-timeline-triage",
  ...over,
});

describe("collector build matching", () => {
  const a = build("abcdef0123456789");
  const b = build("99887766aabbccdd");

  it("the -c<id> suffix names a build, also after a _N copy suffix", () => {
    expect(buildsNamedBy("Collection-HOST-A-2026-cabcdef01.zip", [a, b])).toEqual([a]);
    expect(buildsNamedBy("drop/x/Collection-HOST-A-cabcdef01_1.zip", [a, b])).toEqual([a]);
    expect(buildsNamedBy("Collection-HOST-A.zip", [a, b])).toEqual([]);
  });

  it("orders passwords: named build, other builds, then the typed one; no duplicates", () => {
    const got = passwordCandidates("Collection-c99887766.zip", [a, b], "typed");
    expect(got.map((c) => c.password)).toEqual(["pw-99887766aabbccdd", "pw-abcdef0123456789", "typed"]);
    expect(got[2].source).toBe("analyst");
    expect(passwordCandidates("x.zip", [build("1234567890", { password: undefined })])).toEqual([]);
  });

  it("superTimelineOnly only when a build's password opened the zip and no other build is named", () => {
    const name = "Collection-HOST-A-cabcdef01.zip";
    const byA = { source: "build" as const, buildId: a.buildId };
    expect(linkCollectorBuild(name, [a, b], ["Windows.System.Pslist"], byA)).toEqual({
      build: a,
      superTimelineOnly: true,
    });
    expect(linkCollectorBuild("renamed.zip", [a, b], null, byA)).toEqual({
      build: a,
      superTimelineOnly: true,
    });
    expect(linkCollectorBuild("Collection-c99887766.zip", [a, b], null, byA)).toEqual({
      superTimelineOnly: false,
      note: UNCONFIRMED_COLLECTOR,
    });
  });

  it("without a build password, a matching suffix + artifact list is only named, never applied", () => {
    const name = "Collection-HOST-A-cabcdef01.zip";
    for (const opener of [undefined, { source: "analyst" as const }]) {
      const link = linkCollectorBuild(name, [a], ["Windows.System.Pslist"], opener);
      expect(link.build).toBeUndefined();
      expect(link.superTimelineOnly).toBe(false);
      expect(link.note).toContain("abcdef01");
    }
    expect(linkCollectorBuild(name, [a], ["Windows.System.Pslist", "Extra"])).toEqual({
      superTimelineOnly: false,
      note: UNCONFIRMED_COLLECTOR,
    });
    expect(linkCollectorBuild(name, [a], null).superTimelineOnly).toBe(false);
    expect(linkCollectorBuild("Collection-HOST-A.zip", [a], ["Windows.System.Pslist"]).note).toBe(
      UNCONFIRMED_COLLECTOR,
    );
  });
});
