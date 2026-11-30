import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3150: a known short host name followed by a domain suffix (a restored client-list name echoed back
// to the model) is masked whole, so the internal domain never goes out in clear.

const DOMAIN = ["corp", "example", "com"].join("."); // built at runtime: synthetic names only
const FQDN = `host-a.${DOMAIN}`;
const LOCAL_FQDN = ["host-a", "corp", "local"].join("."); // built at runtime, as DOMAIN
const LOCAL_SHORT = ["host-a", "local"].join(".");
const KNOWN: KnownEntities = { hosts: ["host-a", "backup"], accounts: [], internalDomains: [] };

function policy(over: Partial<AnonPolicy["categories"]> = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: true,
    maskPublicIps: true,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: false, PHONE: false, NATID: false },
      ...over,
    },
  };
}

describe("a known short host name with a domain suffix is masked whole (#3150)", () => {
  it.each([
    [`Lateral movement to ${FQDN}; done`],
    [`Lateral movement to ${FQDN}.`],
    [`seen on ${LOCAL_FQDN.toUpperCase().replace("HOST-A", "host-a")} today`],
    [`seen on ${LOCAL_SHORT} today`],
    [`url https://${FQDN}/admin`],
  ])("masks %s and restores it", (text) => {
    const a = createAnonymizer(policy(), KNOWN);
    const out = a.apply(text);
    expect(out.toLowerCase()).not.toMatch(/host-a|corp|example|local\b/);
    expect(out).toMatch(/ANON_HOST_\d+/);
    expect(a.restore(out)).toBe(text);
  });

  it("gives the whole name one HOST token and the suffix its DOMAIN token", () => {
    const a = createAnonymizer(policy(), KNOWN);
    const out = a.apply(`to ${FQDN}, domain ${DOMAIN}`);
    expect(out).toMatch(/^to ANON_HOST_\d+, domain ANON_DOMAIN_\d+$/);
  });

  it("keeps the saved token of the whole name", () => {
    const first = createAnonymizer(policy(), KNOWN);
    const tok = first.apply(`on ${FQDN}`).slice(3);
    const saved = first.pairs().map((p) => ({ ...p }));
    const later = createAnonymizer(policy(), KNOWN, undefined, saved);
    expect(later.apply(`again ${FQDN}`)).toBe(`again ${tok}`);
  });

  it("masks the suffix when host names are off and domains are on", () => {
    const out = createAnonymizer(policy({ HOST: false }), KNOWN).apply(`to ${FQDN}`);
    expect(out.toLowerCase()).not.toContain(DOMAIN);
    expect(out).toMatch(/ANON_DOMAIN_\d+/);
  });

  it("does nothing when host names and domains are both off", () => {
    const text = `to ${FQDN}`;
    expect(createAnonymizer(policy({ HOST: false, DOMAIN: false }), KNOWN).apply(text)).toBe(text);
  });

  it.each([["backup.ps1.bak"], ["host-a.log"], ["host-a.evtx"], ["host-a.tar.gz"], ["backup.zip"]])(
    "leaves the file name %s as it was",
    (name) => {
      const out = createAnonymizer(policy(), KNOWN).apply(`copied ${name} out`);
      expect(out).toContain(name.slice(name.indexOf(".")));
    },
  );

  it("leaves a dotted name whose first label is not a known host", () => {
    const text = `beacon to cdn.${["evil", "example", "net"].join(".")} seen`;
    expect(createAnonymizer(policy(), KNOWN).apply(text)).toBe(text);
  });
});

describe("the redacted export keeps an attacker domain readable (#3150)", () => {
  const exportPolicy = (): AnonPolicy => ({ ...policy(), maskPublicIps: false });

  it("joins no public-TLD suffix when public values stay in clear", () => {
    const attacker = ["evil", "example", "net"].join(".");
    const out = createAnonymizer(exportPolicy(), KNOWN).apply(`host-a beaconed to host-a.${attacker}`);
    const re = new RegExp(`^ANON_HOST_(\\d+) beaconed to ANON_HOST_\\1\\.${attacker.replace(/\./g, "\\.")}$`);
    expect(out).toMatch(re);
  });

  it("still joins an internal-TLD suffix", () => {
    const out = createAnonymizer(exportPolicy(), KNOWN).apply(`seen on ${LOCAL_FQDN} today`);
    expect(out.toLowerCase()).not.toMatch(/host-a|corp|local\b/);
  });
});

describe("a joined name is saved as a discovery only on an internal domain (#3150)", () => {
  it("never saves a known host on a public domain, which may be an attacker's", () => {
    const a = createAnonymizer(policy(), KNOWN);
    a.apply(`to ${FQDN}`);
    const saved = a.discoveries().map((d) => d.value.toLowerCase());
    expect(saved).not.toContain(FQDN);
    expect(saved).not.toContain(DOMAIN);
  });

  it("saves a known host on an internal-TLD domain", () => {
    const a = createAnonymizer(policy(), KNOWN);
    a.apply(`to ${LOCAL_FQDN}`);
    expect(a.discoveries().map((d) => d.value.toLowerCase())).toContain(LOCAL_FQDN);
  });
});

describe("speed with a large host list (#3150)", () => {
  it("masks 200 texts against 2,000 known hosts quickly", () => {
    const hosts = Array.from({ length: 2000 }, (_, i) => `ws-${String(i).padStart(4, "0")}`);
    const a = createAnonymizer(policy(), { hosts, accounts: [], internalDomains: [] });
    const started = Date.now();
    for (let i = 0; i < 200; i++) expect(a.apply(`hop ${i}: ws-0007.${DOMAIN} ok`)).not.toContain(DOMAIN);
    expect(Date.now() - started).toBeLessThan(20_000);
  });
});
