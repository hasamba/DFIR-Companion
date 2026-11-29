import { describe, it, expect } from "vitest";
import { aliasPromptEntities } from "../../src/analysis/ai/aliasPromptEntities.js";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";

const index = buildHostAliasIndex(
  [
    { clientId: "C.1111", hostname: "host-a", fqdn: "host-a.corp.example.com" },
    { clientId: "C.2222", hostname: "files", fqdn: "files.other.example.org" },
  ],
  { "ws-9": "ws-9.lab.example.net" },
);

describe("aliasPromptEntities (#3140)", () => {
  it("returns the alias-index FQDNs the prompt shows, lower-cased and once", () => {
    const prompt =
      "<host:host-a.corp.example.com> ... HOST-A.CORP.EXAMPLE.COM. again, and ws-9.lab.example.net";
    expect([...aliasPromptEntities(prompt, index).hosts].sort()).toEqual([
      "host-a.corp.example.com",
      "ws-9.lab.example.net",
    ]);
  });

  it("adds each found FQDN's parent domain, so the internal-domain setting covers it", () => {
    expect(aliasPromptEntities("<host:host-a.corp.example.com>", index).internalDomains).toEqual([
      "corp.example.com",
    ]);
  });

  it("finds a host label with an underscore", () => {
    const u = buildHostAliasIndex(
      [{ clientId: "C.3", hostname: "HOSTNAME_1", fqdn: "HOSTNAME_1.lab.example.net" }],
      {},
    );
    expect(aliasPromptEntities("<host:hostname_1.lab.example.net>", u).hosts).toEqual([
      "hostname_1.lab.example.net",
    ]);
  });

  it("ignores fleet names the prompt does not show, public domains, IPs and client ids", () => {
    const prompt = "two files recovered from evil.example.biz via 10.1.2.3, client C.1111";
    expect(aliasPromptEntities(prompt, index).hosts).toEqual([]);
  });

  it("returns nothing for an empty index", () => {
    const empty = buildHostAliasIndex([], {});
    expect(aliasPromptEntities("host-a.corp.example.com", empty)).toEqual({ hosts: [], usernames: [] });
  });
});
