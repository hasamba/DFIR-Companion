import { describe, it, expect } from "vitest";
import {
  canonicalHostName,
  buildHostAliasIndex,
  hostMergesFromAssetIds,
  resolveHost,
  findNearDuplicates,
  NEAR_DUPLICATE_BLOCKING,
} from "../../src/analysis/hostAlias.js";

// AssetOverridesStore.mergeAsset persists asset ids ("host:ws-042.corp.local"), not host names.
// Fed straight to buildHostAliasIndex those keys match nothing, so every analyst merge was a
// silent no-op and merged machines stayed split across two rows in the ledger and the report.
// #1259: hostDuplicates.ts's own resolve-kick reads this instead of negating one reason string —
// pinned here so a third `NearDuplicate.reason` (a TS compile error on this object literal until
// given a deliberate entry) can never silently default to blocking.
describe("NEAR_DUPLICATE_BLOCKING", () => {
  it("names shortname-fqdn as blocking and network-identity as not, exhaustively over the reason union", () => {
    expect(NEAR_DUPLICATE_BLOCKING).toEqual({ "shortname-fqdn": true, "network-identity": false });
  });
});

describe("hostMergesFromAssetIds", () => {
  it("unwraps host asset ids into host names", () => {
    expect(hostMergesFromAssetIds({ "host:ws-042.corp.local": "host:ws-042.example.invalid" })).toEqual({
      "ws-042.corp.local": "ws-042.example.invalid",
    });
  });

  it("ignores merges that are not host-to-host", () => {
    expect(
      hostMergesFromAssetIds({
        "account:svc-backup": "account:svc-backup@corp",
        "host:ws-042": "account:ws-042",
        "service:sshd": "service:ssh",
      }),
    ).toEqual({});
  });

  it("applies a persisted merge end to end", () => {
    const index = buildHostAliasIndex(
      [{ clientId: "C.1", hostname: "ws-042", fqdn: "ws-042.corp.local" }],
      hostMergesFromAssetIds({ "host:ws-042.corp.local": "host:ws-042.example.invalid" }),
    );
    expect(resolveHost(index, "ws-042.corp.local")).toBe("ws-042.example.invalid");
    expect(resolveHost(index, "ws-042")).toBe("ws-042.example.invalid");
    expect(resolveHost(index, "C.1")).toBe("ws-042.example.invalid");
  });
});

describe("canonicalHostName", () => {
  it("lowercases and trims", () => {
    expect(canonicalHostName("  WS-042  ")).toBe("ws-042");
  });

  it("strips a trailing dot from an FQDN but keeps the domain", () => {
    expect(canonicalHostName("WS-042.CORP.LOCAL.")).toBe("ws-042.corp.local");
  });

  it("returns an empty string for junk input", () => {
    expect(canonicalHostName("   ")).toBe("");
  });
});

describe("buildHostAliasIndex + resolveHost", () => {
  const index = buildHostAliasIndex(
    [{ clientId: "C.1234", hostname: "WS-042", fqdn: "ws-042.corp.local" }],
    {},
  );

  it("resolves the short name to the FQDN", () => {
    expect(resolveHost(index, "WS-042")).toBe("ws-042.corp.local");
  });

  it("resolves the client id to the FQDN", () => {
    expect(resolveHost(index, "C.1234")).toBe("ws-042.corp.local");
  });

  it("passes an unknown host through, canonicalized", () => {
    expect(resolveHost(index, "SRV-DC1")).toBe("srv-dc1");
  });

  it("honours an analyst merge over the fleet mapping", () => {
    const merged = buildHostAliasIndex(
      [{ clientId: "C.1234", hostname: "WS-042", fqdn: "ws-042.corp.local" }],
      { "ws-042.corp.local": "ws-042.example.invalid" },
    );
    expect(resolveHost(merged, "WS-042")).toBe("ws-042.example.invalid");
  });

  // Merges chain, and the overrides record carries them in whatever order the analyst made them.
  // assetOverrides.resolveCanonical walks the chain to its end, so the ledger must too or the same
  // merge data resolves one way in the asset graph and another here.
  it("follows a merge chain recorded out of order", () => {
    const merged = buildHostAliasIndex([{ clientId: "C.1", hostname: "a", fqdn: "a.example.invalid" }], {
      "b.example.invalid": "c.example.invalid",
      "a.example.invalid": "b.example.invalid",
    });
    expect(resolveHost(merged, "a.example.invalid")).toBe("c.example.invalid");
    expect(resolveHost(merged, "C.1")).toBe("c.example.invalid");
  });

  it("ignores a merge cycle rather than looping", () => {
    const merged = buildHostAliasIndex([], {
      "a.example.invalid": "b.example.invalid",
      "b.example.invalid": "a.example.invalid",
    });
    expect(resolveHost(merged, "a.example.invalid")).toBeTruthy();
  });

  it("leaves a host merged onto itself alone", () => {
    const merged = buildHostAliasIndex(
      [{ clientId: "C.1", hostname: "ws-9", fqdn: "ws-9.example.invalid" }],
      { "ws-9.example.invalid": "ws-9.example.invalid" },
    );
    expect(resolveHost(merged, "C.1")).toBe("ws-9.example.invalid");
    expect(resolveHost(merged, "ws-9")).toBe("ws-9.example.invalid");
  });
});

describe("findNearDuplicates", () => {
  it("reports a short name and an FQDN that were never linked by the fleet", () => {
    const index = buildHostAliasIndex([], {});
    const dupes = findNearDuplicates(index, ["ws-099", "ws-099.corp.local"]);
    expect(dupes).toEqual([{ canonical: "ws-099.corp.local", other: "ws-099", reason: "shortname-fqdn" }]);
  });

  it("reports nothing once the fleet has linked them", () => {
    const index = buildHostAliasIndex(
      [{ clientId: "C.9", hostname: "ws-099", fqdn: "ws-099.corp.local" }],
      {},
    );
    expect(findNearDuplicates(index, ["ws-099", "ws-099.corp.local"])).toEqual([]);
  });
});

// #3141: a short name two fleet rows give to two different machines is not evidence for either.
// The builder used to link it to whichever row came last, so short-name evidence silently landed
// on one machine and the near-duplicate gate never fired. Same rule as huntHostKey.ts.
describe("buildHostAliasIndex — a short name two clients share", () => {
  const A = { clientId: "C.a", hostname: "web", fqdn: "web.a.example.com" };
  const B = { clientId: "C.b", hostname: "web", fqdn: "web.b.example.com" };

  it("leaves the short name unresolved, whatever the row order", () => {
    for (const rows of [
      [A, B],
      [B, A],
    ]) {
      const index = buildHostAliasIndex(rows, {});
      expect(resolveHost(index, "WEB")).toBe("web");
      expect(index.aliasesOf.get("web.a.example.com")?.has("web")).toBe(false);
      expect(index.aliasesOf.get("web.b.example.com")?.has("web")).toBe(false);
    }
  });

  it("still resolves each client id and FQDN to its own machine", () => {
    const index = buildHostAliasIndex([A, B], {});
    expect(resolveHost(index, "C.a")).toBe("web.a.example.com");
    expect(resolveHost(index, "C.b")).toBe("web.b.example.com");
    expect(resolveHost(index, "web.a.example.com")).toBe("web.a.example.com");
  });

  it("treats a hostname-only row next to an FQDN row with the same short name as ambiguous", () => {
    for (const rows of [
      [{ clientId: "C.x", hostname: "web" }, A],
      [A, { clientId: "C.x", hostname: "web" }],
    ]) {
      const index = buildHostAliasIndex(rows, {});
      expect(resolveHost(index, "web")).toBe("web");
      expect(resolveHost(index, "C.x")).toBe("web");
    }
  });

  it("keeps the link when one machine is enrolled under two client ids with the same FQDN", () => {
    const index = buildHostAliasIndex([A, { ...A, clientId: "C.a2" }], {});
    expect(resolveHost(index, "web")).toBe("web.a.example.com");
    expect(resolveHost(index, "C.a2")).toBe("web.a.example.com");
  });

  it("lets an analyst merge resolve the ambiguous short name", () => {
    const index = buildHostAliasIndex([A, B], { web: "web.a.example.com" });
    expect(resolveHost(index, "web")).toBe("web.a.example.com");
    expect(resolveHost(index, "C.b")).toBe("web.b.example.com");
  });

  it("reports both pairs as near-duplicates", () => {
    const index = buildHostAliasIndex([A, B], {});
    const pairs = findNearDuplicates(index, ["web", "web.a.example.com", "web.b.example.com"]);
    expect(pairs.map((p) => p.canonical).sort()).toEqual(["web.a.example.com", "web.b.example.com"]);
  });
});
