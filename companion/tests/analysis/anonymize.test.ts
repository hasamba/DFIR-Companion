import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import {
  createAnonymizer,
  isInternalIp,
  isInternalIpv6,
  SECRET_PLACEHOLDER,
  deriveKnownEntities,
  isNoiseDomain,
  isNoiseAccount,
  isLocalAiProvider,
  litellmLocalModels,
  visionAiIsLocal,
  isMaskableIpv4,
  isMaskableIpv6,
  isAnonToken,
  ALL_TOKEN_CATEGORIES,
  type AnonPolicy,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { redactedExportPolicy } from "../../src/analysis/redactedExport.js";

const NONE: KnownEntities = { hosts: [], accounts: [], internalDomains: [] };
function policy(over: Partial<AnonPolicy["categories"]> = {}, redactSecrets = false): AnonPolicy {
  return {
    enabled: true,
    redactSecrets,
    maskPublicIps: true,
    categories: {
      IP: false,
      EMAIL: false,
      USER: false,
      HOST: false,
      DOMAIN: false,
      PATH: false,
      CMD: false,
      REG: false,
      CARD: false,
      PHONE: false,
      NATID: false,
      ...over,
    },
  };
}

describe("isInternalIp", () => {
  it("classifies RFC1918 / loopback / link-local as internal", () => {
    expect(isInternalIp("10.0.0.5")).toBe(true);
    expect(isInternalIp("192.168.1.20")).toBe(true);
    expect(isInternalIp("172.16.4.9")).toBe(true);
    expect(isInternalIp("172.31.0.1")).toBe(true); // last /12 octet
    expect(isInternalIp("127.0.0.1")).toBe(true);
    expect(isInternalIp("169.254.10.1")).toBe(true);
    expect(isInternalIp("100.64.0.1")).toBe(true); // CGNAT 100.64/10
    expect(isInternalIp("100.127.255.255")).toBe(true); // CGNAT upper bound
  });
  it("classifies public IPs as NOT internal (adversary C2 must survive)", () => {
    expect(isInternalIp("8.8.8.8")).toBe(false);
    expect(isInternalIp("45.61.136.10")).toBe(false);
    expect(isInternalIp("172.32.0.1")).toBe(false); // just outside 172.16/12
    expect(isInternalIp("100.128.0.1")).toBe(false); // just outside CGNAT 100.64/10
  });
});

describe("anonymizer — internal IPs", () => {
  it("gives the same token to repeated values (within-call correlation)", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("10.0.0.5 -> 10.0.0.9 ; 10.0.0.5 again");
    const first = out.match(/ANON_IP_\d+/g)!;
    expect(first[0]).toBe(first[2]); // both 10.0.0.5
    expect(first[0]).not.toBe(first[1]); // 10.0.0.9 differs
  });
  it("restore leaves unknown/hallucinated tokens untouched and is case-insensitive", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    a.apply("10.0.0.5");
    expect(a.restore("see ANON_IP_99")).toBe("see ANON_IP_99");
    expect(a.restore("see anon_ip_1")).toBe("see 10.0.0.5");
  });
  it("restoreDeep walks arrays and object string fields", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    a.apply("10.0.0.5");
    const restored = a.restoreDeep({ items: [{ description: "src ANON_IP_1" }], n: 3 });
    expect(restored).toEqual({ items: [{ description: "src 10.0.0.5" }], n: 3 });
  });
  it("apply is a no-op when the category is disabled", () => {
    const a = createAnonymizer(policy({ IP: false }), NONE);
    expect(a.apply("10.0.0.5")).toBe("10.0.0.5");
  });
});

describe("anonymizer — public IPs", () => {
  it("tokenizes public IPs as EXTIP and internal ones as IP; restore reverses both", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("victim 10.0.0.5 beaconed to 45.61.136.10");
    expect(out).not.toContain("10.0.0.5");
    expect(out).not.toContain("45.61.136.10");
    expect(out).toMatch(/ANON_IP_1/);
    expect(out).toMatch(/ANON_EXTIP_1/);
    expect(a.restore(out)).toBe("victim 10.0.0.5 beaconed to 45.61.136.10");
  });

  it("preserves public IPs when maskPublicIps is off", () => {
    const a = createAnonymizer({ ...policy({ IP: true }), maskPublicIps: false }, NONE);
    const out = a.apply("victim 10.0.0.5 beaconed to 45.61.136.10");
    expect(out).toContain("45.61.136.10");
    expect(out).toMatch(/ANON_IP_1/);
  });

  it("tokenizes public IPv6 as EXTIP", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("callback to 2001:db8::1");
    expect(out).not.toContain("2001:db8::1");
    expect(out).toMatch(/ANON_EXTIP_1/);
    expect(a.restore(out)).toBe("callback to 2001:db8::1");
  });

  it("leaves octet-invalid and reserved dotted quads alone", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("build 999.1.1.1 and group 224.0.0.251 and zero 0.1.2.3");
    expect(out).toContain("999.1.1.1");
    expect(out).toContain("224.0.0.251");
    expect(out).toContain("0.1.2.3");
  });
});

describe("isMaskableIpv4", () => {
  it("accepts routable public addresses", () => {
    expect(isMaskableIpv4("45.61.136.10")).toBe(true);
    expect(isMaskableIpv4("8.8.8.8")).toBe(true);
  });
  it("rejects octets above 255, 0/8, multicast and reserved", () => {
    expect(isMaskableIpv4("999.1.1.1")).toBe(false);
    expect(isMaskableIpv4("1.2.3.999")).toBe(false);
    expect(isMaskableIpv4("0.1.2.3")).toBe(false);
    expect(isMaskableIpv4("224.0.0.251")).toBe(false);
    expect(isMaskableIpv4("255.255.255.255")).toBe(false);
  });
});

describe("isMaskableIpv6", () => {
  it("accepts globally routable 2000::/3 addresses", () => {
    expect(isMaskableIpv6("2001:4860:4860::8888")).toBe(true); // Google DNS
    expect(isMaskableIpv6("2606:4700:4700::1111")).toBe(true); // Cloudflare DNS
    expect(isMaskableIpv6("2001:db8::1")).toBe(true); // documentation range
    expect(isMaskableIpv6("[2001:db8::1]")).toBe(true); // bracketed URL form
    expect(isMaskableIpv6("3fff:ffff::1")).toBe(true); // top of 2000::/3
  });

  it("rejects the IPV6_RE false positives that ordinary text is full of", () => {
    // Each of these is a real IPV6_RE match taken from a real string: "[Convert]::FromBase64String("
    // yields "::F", "[System.Text.Encoding]::ASCII" yields "::A", "WIN11::admin" yields "11::ad",
    // "std::cout" yields "::c". They are syntactically legal IPv6 literals, which is exactly why a
    // syntax-only check cannot reject them — only the 2000::/3 routability test can.
    expect(isMaskableIpv6("::F")).toBe(false);
    expect(isMaskableIpv6("::A")).toBe(false);
    expect(isMaskableIpv6("::c")).toBe(false);
    expect(isMaskableIpv6("11::ad")).toBe(false);
    expect(isMaskableIpv6("ac::ad")).toBe(false);
    expect(isMaskableIpv6("abc::def")).toBe(false);
    expect(isMaskableIpv6("not-an-address")).toBe(false);
  });

  it("judges an IPv4-mapped address by its embedded IPv4, in either spelling", () => {
    expect(isMaskableIpv6("::ffff:8.8.8.8")).toBe(true);
    expect(isMaskableIpv6("::ffff:808:808")).toBe(true); // hex-canonical form of the same
    expect(isMaskableIpv6("::ffff:0.1.2.3")).toBe(false); // 0/8 — isMaskableIpv4 rejects it
    expect(isMaskableIpv6("::ffff:224.0.0.251")).toBe(false); // multicast
  });

  // 64:ff9b::/96 has first group 0x0064, so the plain 2000::/3 test rejected it, and
  // embeddedIpv4() only knows the all-zero mapped/compatible prefixes — the address was left
  // completely untouched. It is a real allocated prefix (RFC 6052), seen wherever an IPv6-only
  // network reaches IPv4.
  it("judges a NAT64 64:ff9b::/96 address by its embedded IPv4", () => {
    expect(isMaskableIpv6("64:ff9b::c000:201")).toBe(true); // 192.0.2.1, public
    expect(isMaskableIpv6("64:ff9b::808:808")).toBe(true); // 8.8.8.8
    expect(isMaskableIpv6("64:ff9b::e000:fb")).toBe(false); // 224.0.0.251 multicast
    expect(isMaskableIpv6("64:ff9b::1:203")).toBe(false); // 0.1.2.3 — 0/8
    // Network-specific / RFC 8215 prefixes stay out of scope: the embedded IPv4's position is
    // not recoverable from the text, so they fall through to the 2000::/3 test as before.
    expect(isMaskableIpv6("64:ff9b:1::c000:201")).toBe(false);
  });
});

describe("isInternalIpv6 — NAT64", () => {
  it("fails CLOSED when the NAT64 destination is an internal address", () => {
    expect(isInternalIpv6("64:ff9b::a00:5")).toBe(true); // 10.0.0.5
    expect(isInternalIpv6("64:ff9b::c0a8:114")).toBe(true); // 192.168.1.20
    expect(isInternalIpv6("64:ff9b::c000:201")).toBe(false); // 192.0.2.1 is public
  });
});

describe("anonymizer — NAT64 addresses", () => {
  it("tokenizes an external NAT64 destination as EXTIP and an internal one as IP", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("egress 64:ff9b::a00:5 then 64:ff9b::c000:201");
    expect(out, "internal NAT64 destination leaked").not.toContain("64:ff9b::a00:5");
    expect(out, "external NAT64 destination leaked").not.toContain("64:ff9b::c000:201");
    expect(out).toMatch(/ANON_IP_1/);
    expect(out).toMatch(/ANON_EXTIP_1/);
    expect(a.restore(out)).toBe("egress 64:ff9b::a00:5 then 64:ff9b::c000:201");
  });

  it("keeps an external NAT64 destination visible on the redacted-export policy", () => {
    const a = createAnonymizer({ ...policy({ IP: true }), maskPublicIps: false }, NONE);
    const out = a.apply("egress 64:ff9b::a00:5 then 64:ff9b::c000:201");
    expect(out).toContain("64:ff9b::c000:201"); // adversary infrastructure stays actionable
    expect(out).not.toContain("64:ff9b::a00:5"); // the victim address still goes
    expect(out).toMatch(/ANON_IP_1/);
  });
});

describe("token category coverage", () => {
  // Parameterised over SCRIPT as well as category. The ASCII-only "marker" is why the
  // \b-based exact-match regex shipped: JS \b is defined against ASCII \w, so a value whose
  // first or last character is a Hebrew/Cyrillic letter (or a leading "+") sat between two
  // non-word characters and could NEVER match — the value went to the provider in cleartext
  // while the analyst was told it was tokenized. This branch ships Israeli detectors, so
  // non-Latin values are the target domain and every category must cover every script.
  const SCRIPTS = ["marker", "יוסי כהן", "Иван Петров", "+972 50 123 4567"];
  it("mints and restores a token for every declared category, in every script", () => {
    for (const category of ALL_TOKEN_CATEGORIES) {
      for (const value of SCRIPTS) {
        const known: KnownEntities = {
          hosts: [],
          accounts: [],
          internalDomains: [],
          custom: [{ value, category }],
        };
        const a = createAnonymizer(policy(), known);
        const out = a.apply(`left ${value} right`);
        expect(out, `category ${category} did not tokenize ${value}`).toContain(`ANON_${category}_1`);
        expect(out, `category ${category} leaked ${value} verbatim`).not.toContain(value);
        expect(a.restore(out), `category ${category} did not restore ${value}`).toBe(`left ${value} right`);
      }
    }
  });

  it("still refuses to match a custom entity inside a longer word (any script)", () => {
    const cases: Array<[string, string]> = [
      ["Jane", "Janes"],
      ["יוסי", "יוסיפון"],
      ["Иван", "Иванов"],
    ];
    for (const [value, longer] of cases) {
      const known: KnownEntities = {
        hosts: [],
        accounts: [],
        internalDomains: [],
        custom: [{ value, category: "PERSON" }],
      };
      const a = createAnonymizer(policy(), known);
      const out = a.apply(`${longer} and ${value}`);
      expect(out, `${value} wrongly fired inside ${longer}`).toContain(longer);
      expect(out).toContain("ANON_PERSON_1");
    }
  });

  it("tokenizes a non-Latin known host and internal domain", () => {
    const known: KnownEntities = { hosts: ["שרת-קבצים"], accounts: [], internalDomains: ["חברה.local"] };
    const a = createAnonymizer(policy({ HOST: true, DOMAIN: true }), known);
    const out = a.apply("event on שרת-קבצים in חברה.local today");
    expect(out, "non-Latin host was not tokenized").not.toContain("שרת-קבצים");
    expect(out, "non-Latin domain was not tokenized").not.toContain("חברה.local");
    expect(out).toContain("ANON_HOST_1");
    expect(out).toContain("ANON_DOMAIN_1");
    expect(a.restore(out)).toBe("event on שרת-קבצים in חברה.local today");
  });

  it("still refuses to match a known host inside a longer host name", () => {
    const a = createAnonymizer(policy({ HOST: true }), {
      hosts: ["DC01"],
      accounts: [],
      internalDomains: [],
    });
    const out = a.apply("host DC01X and DC01 here");
    expect(out).toContain("DC01X");
    expect(out).toContain("ANON_HOST_1");
  });

  it("survives a custom entity full of regex metacharacters (the `u` flag must not reject it)", () => {
    // Every character escapeRegExp() escapes is a SyntaxCharacter, so it stays a legal identity
    // escape in Unicode mode. If that ever stops being true, this throws rather than silently
    // failing to mask.
    const value = "a.b*c(d)[e]{f}|g^h$i+j?k\\l";
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value, category: "OTHER" }],
    };
    const a = createAnonymizer(policy(), known);
    const out = a.apply(`x ${value} y`);
    expect(out).toBe("x ANON_OTHER_1 y");
    expect(a.restore(out)).toBe(`x ${value} y`);
  });

  it("masks a non-Latin entity on the redacted-export policy too (maskPublicIps off)", () => {
    // The redacted ZIP is built to LEAVE THE MACHINE, so a silent miss there is the worst case.
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "יוסי כהן", category: "PERSON" }],
    };
    const a = createAnonymizer({ ...policy(), maskPublicIps: false }, known);
    expect(a.apply("victim יוסי כהן reported")).toBe("victim ANON_PERSON_1 reported");
  });

  it("recognises every category token via isAnonToken", () => {
    for (const category of ALL_TOKEN_CATEGORIES) {
      expect(isAnonToken(`ANON_${category}_7`), `category ${category}`).toBe(true);
    }
    expect(isAnonToken("ANON_NOTACATEGORY_1")).toBe(false);
    expect(isAnonToken("hostname-01")).toBe(false);
  });
});

const ADATUM: KnownEntities = { hosts: [], accounts: [], internalDomains: ["adatumlab", "adatumlab.local"] };

describe("anonymizer — emails", () => {
  it("tokenizes email addresses and restores them", () => {
    const a = createAnonymizer(policy({ EMAIL: true }), NONE);
    const out = a.apply("phish from attacker@evil.com to jdoe@victim.com");
    expect(out).not.toContain("attacker@evil.com");
    expect(out).not.toContain("jdoe@victim.com");
    expect(out).toMatch(/ANON_EMAIL_1/);
    expect(out).toMatch(/ANON_EMAIL_2/);
    expect(a.restore(out)).toBe("phish from attacker@evil.com to jdoe@victim.com");
  });
});

describe("anonymizer — accounts/usernames", () => {
  it("tokenizes NETBIOS DOMAIN\\user", () => {
    const a = createAnonymizer(policy({ USER: true }), ADATUM);
    const out = a.apply("logon by ADATUMLAB\\srv on the DC");
    expect(out).not.toContain("ADATUMLAB\\srv");
    expect(out).toMatch(/ANON_USER_1/);
    expect(a.restore(out)).toBe("logon by ADATUMLAB\\srv on the DC");
  });
  it("tokenizes an internal UPN as USER but leaves a third-party address for EMAIL", () => {
    const a = createAnonymizer(policy({ USER: true, EMAIL: true }), ADATUM);
    const out = a.apply("admin@adatumlab.local phished by attacker@evil.com");
    expect(out).toMatch(/ANON_USER_1/); // internal UPN
    expect(out).toMatch(/ANON_EMAIL_1/); // external sender
    expect(out).not.toContain("admin@adatumlab.local");
    expect(out).not.toContain("attacker@evil.com");
    expect(a.restore(out)).toBe("admin@adatumlab.local phished by attacker@evil.com");
  });
  it("does NOT treat a Windows path segment as DOMAIN\\user", () => {
    const a = createAnonymizer(policy({ USER: true }), ADATUM);
    expect(a.apply("path C:\\Users\\srv reading")).toContain("C:\\Users\\srv");
  });
});

describe("anonymizer — user paths", () => {
  it("tokenizes only the username segment, preserving the rest of the path", () => {
    const a = createAnonymizer(policy({ PATH: true }), NONE);
    const out = a.apply("dropped C:\\Users\\srv\\Downloads\\Rubeus.exe");
    expect(out).toContain("\\Downloads\\Rubeus.exe");
    expect(out).not.toMatch(/Users\\srv/);
    expect(out).toMatch(/Users\\ANON_USER_1\\Downloads/);
    expect(a.restore(out)).toBe("dropped C:\\Users\\srv\\Downloads\\Rubeus.exe");
  });
  it("leaves well-known profile names alone", () => {
    const a = createAnonymizer(policy({ PATH: true }), NONE);
    expect(a.apply("C:\\Users\\Public\\x")).toContain("Users\\Public");
    expect(a.apply("C:\\Users\\SYSTEM\\x")).toContain("Users\\SYSTEM");
    expect(a.apply("C:\\Users\\Guest\\x")).toContain("Users\\Guest");
  });
  it("handles POSIX home paths", () => {
    const a = createAnonymizer(policy({ PATH: true }), NONE);
    const out = a.apply("/home/alice/.ssh/id_rsa");
    expect(out).toMatch(/\/home\/ANON_USER_1\/\.ssh/);
  });
});

describe("anonymizer — hosts", () => {
  it("tokenizes known hostnames and FQDNs (case-insensitive), restores them", () => {
    const known: KnownEntities = {
      hosts: ["dc01.adatumlab.local", "ALCLIENT07"],
      accounts: [],
      internalDomains: [],
    };
    const a = createAnonymizer(policy({ HOST: true }), known);
    const out = a.apply("logon on ALCLIENT07 then to dc01.adatumlab.local");
    expect(out).not.toContain("ALCLIENT07");
    expect(out).not.toContain("dc01.adatumlab.local");
    expect(out).toMatch(/ANON_HOST_/);
    expect(a.restore(out)).toBe("logon on ALCLIENT07 then to dc01.adatumlab.local");
  });
  it("restores hostnames in the text's own casing (round-trip on case mismatch)", () => {
    const known: KnownEntities = { hosts: ["DC01"], accounts: [], internalDomains: [] };
    const a = createAnonymizer(policy({ HOST: true }), known);
    const out = a.apply("logon on dc01");
    expect(out).not.toContain("dc01");
    expect(a.restore(out)).toBe("logon on dc01");
  });

  // Investigated as part of the veridia-deep-pass false positive (2026-07-22): the model's own synthesis
  // guessed "anonymization-token collision" as the cause of two hostnames being conflated in an IOC list.
  // Traced to assign() in anonymize.ts, which keys the token map by the lowercased REAL value (not by an
  // index alone) — so two distinct real hosts can never be minted the same token within one Anonymizer
  // instance, and every apply() call gets a fresh instance whose response is restored before persisting
  // (pipeline.ts analyzeRestored). No collision was found; this locks in the invariant.
  it("never assigns the same token to two different real hosts", () => {
    const known: KnownEntities = {
      hosts: ["ws-mktg-01.veridia.io", "ws-dev-01.veridia.io"],
      accounts: [],
      internalDomains: [],
    };
    const a = createAnonymizer(policy({ HOST: true }), known);
    const out = a.apply("seen on ws-mktg-01.veridia.io and separately on ws-dev-01.veridia.io");
    const tokens = out.match(/ANON_HOST_\d+/g) ?? [];
    expect(new Set(tokens).size).toBe(2); // two distinct real hosts → two distinct tokens
    expect(a.restore(out)).toBe("seen on ws-mktg-01.veridia.io and separately on ws-dev-01.veridia.io");
  });
});

describe("anonymizer — internal domains", () => {
  it("tokenizes internal domains but preserves a public/adversary domain", () => {
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: ["adatumlab.local", "adatumlab"],
    };
    const a = createAnonymizer(policy({ DOMAIN: true }), known);
    const out = a.apply("auth in ADATUMLAB to adatumlab.local; C2 at evil-c2.com");
    expect(out).toContain("evil-c2.com"); // adversary preserved
    expect(out).not.toMatch(/adatumlab\.local/i);
    expect(out).toMatch(/ANON_DOMAIN_/);
    expect(a.restore(out)).toBe("auth in ADATUMLAB to adatumlab.local; C2 at evil-c2.com");
  });
});

describe("anonymizer — secret redaction (one-way)", () => {
  it("redacts AWS keys, JWTs and key=value credentials", () => {
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply(
      "AKIAIOSFODNN7EXAMPLE and password=Hunter2! token: eyJabc12345.eyJdef67890.sigsigsig9",
    );
    expect(out).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(out).not.toContain("Hunter2!");
    expect(out).toContain(SECRET_PLACEHOLDER);
    expect(out).toContain("password="); // key name kept, value redacted
    expect(a.restore(out)).toBe(out); // one-way: nothing to restore
  });
  it("PRESERVES a SHA-256 hash (it's an IOC, not a secret)", () => {
    const sha = "2eeba4c80a6f91f06784c0c699512c22ff132233c71af336a423414cc84f574a";
    const a = createAnonymizer(policy({}, true), NONE);
    expect(a.apply(`malware sha256 ${sha}`)).toContain(sha);
  });
  it("redacts a URL userinfo password", () => {
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply("conn https://svc:s3cr3tPW@10.0.0.5/api"); // trufflehog:ignore
    expect(out).not.toContain("s3cr3tPW");
    expect(out).toContain(SECRET_PLACEHOLDER);
  });
  it("redacts an opaque (non-JWT) Bearer token in an Authorization header", () => {
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply("Authorization: Bearer ABCDEF1234567890ABCDEF");
    expect(out).not.toContain("ABCDEF1234567890ABCDEF");
    expect(out).toContain(SECRET_PLACEHOLDER);
  });
  // Every armor a private key realistically arrives in. All fixture bodies below are fake.
  const KEY_BODY = "MIIEowIBAAKCAQEAnotarealkey";
  const keyForms: [string, string][] = [
    ["RSA", `-----BEGIN RSA PRIVATE KEY-----\n${KEY_BODY}\n-----END RSA PRIVATE KEY-----`],
    ["EC", `-----BEGIN EC PRIVATE KEY-----\n${KEY_BODY}\n-----END EC PRIVATE KEY-----`],
    ["DSA", `-----BEGIN DSA PRIVATE KEY-----\n${KEY_BODY}\n-----END DSA PRIVATE KEY-----`],
    ["OPENSSH", `-----BEGIN OPENSSH PRIVATE KEY-----\n${KEY_BODY}\n-----END OPENSSH PRIVATE KEY-----`],
    ["PKCS#8 bare", `-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n-----END PRIVATE KEY-----`],
    [
      "PKCS#8 encrypted",
      `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${KEY_BODY}\n-----END ENCRYPTED PRIVATE KEY-----`,
    ],
    // PGP's armor ends "PRIVATE KEY BLOCK", not "PRIVATE KEY" — a pattern written for the PEM
    // spelling silently misses every PGP key.
    ["PGP armor", `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${KEY_BODY}\n-----END PGP PRIVATE KEY BLOCK-----`],
    // SSH2 export uses FOUR dashes and spaces inside the delimiter.
    [
      "SSH2 export",
      `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n${KEY_BODY}\n---- END SSH2 ENCRYPTED PRIVATE KEY ----`,
    ],
    [
      "with Proc-Type",
      `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n${KEY_BODY}\n-----END RSA PRIVATE KEY-----`,
    ],
    ["all on one line", `-----BEGIN OPENSSH PRIVATE KEY----- ${KEY_BODY} -----END OPENSSH PRIVATE KEY-----`],
  ];
  it.each(keyForms)("redacts a %s private key block", (_name, key) => {
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply(`found key: ${key} in log`);
    expect(out).not.toContain(KEY_BODY);
    expect(out).toContain(SECRET_PLACEHOLDER);
  });

  it("redacts a TRUNCATED key block that never reaches its END delimiter", () => {
    // The case that matters most in a log: the line was cut off. Requiring a matching END marker
    // would redact nothing at all here and ship the whole body to the model in cleartext.
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply(`2026-07-24 ERROR key=-----BEGIN RSA PRIVATE KEY-----\n${KEY_BODY}`);
    expect(out).not.toContain(KEY_BODY);
    expect(out).toContain(SECRET_PLACEHOLDER);
  });

  it("does not let a stray key header swallow the log text that follows it", () => {
    // The truncated-key fallback is length-bounded and stops at the first non-base64 character, so
    // it takes the key material without eating the rest of the artifact.
    const a = createAnonymizer(policy({}, true), NONE);
    const out = a.apply(`-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n\nchild process: rundll32.exe /s\n`);
    expect(out).not.toContain(KEY_BODY);
    expect(out).toContain("rundll32.exe");
  });

  it("scans a log full of key headers in linear time", () => {
    // A lazy scan with no length bound re-walks the rest of the input for every BEGIN marker, so
    // artifact text full of them costs O(n^2). Measured with the shared growth harness
    // (tests/helpers/growth.ts, from loadTest): CPU time, batched, best-of-3. Over an 8x input,
    // linear is ~8x and quadratic ~64x; the limit is 32x the baseline + 25 CPU-ms (#2444).
    const a = createAnonymizer(policy({}, true), NONE);
    const bait = (n: number) => "-----BEGIN PRIVATE KEY-----\n.\n".repeat(n);
    expectLinearScan("anonymizer key-header scan", (n) => a.apply(bait(n)), 500);
  });
});

describe("deriveKnownEntities", () => {
  it("pulls hosts from asset, accounts + internal domains from descriptions and FQDNs", () => {
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "",
        description: "logon ADATUMLAB\\srv",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "dc01.adatumlab.local",
      },
    ];
    const k = deriveKnownEntities(s);
    expect(k.hosts).toContain("dc01.adatumlab.local");
    expect(k.accounts).toContain("ADATUMLAB\\srv");
    expect(k.internalDomains).toContain("adatumlab"); // NETBIOS domain
    expect(k.internalDomains).toContain("adatumlab.local"); // from the FQDN host
  });

  describe("IP-literal hosts never yield an internal domain (#2624)", () => {
    const ev = (id: string, asset: string) => ({
      id,
      timestamp: "",
      description: "x",
      severity: "High" as const,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
    });

    it("keeps the IPv4 asset as a host but derives no parent domain", () => {
      const s = emptyState("c1");
      s.forensicTimeline = [ev("e1", "203.0.113.10")];
      const k = deriveKnownEntities(s);
      expect(k.hosts).toContain("203.0.113.10");
      expect(k.internalDomains).toEqual([]);
    });

    it("derives nothing from an IPv4-mapped IPv6 asset or a bracketed IPv6", () => {
      const s = emptyState("c1");
      s.forensicTimeline = [ev("e1", "::ffff:10.1.2.3"), ev("e2", "[fe80::1]")];
      const k = deriveKnownEntities(s);
      expect(k.hosts).toContain("::ffff:10.1.2.3");
      expect(k.internalDomains).toEqual([]);
    });

    it("still derives the real parent domain next to an IP host", () => {
      const s = emptyState("c1");
      s.forensicTimeline = [ev("e1", "203.0.113.10"), ev("e2", "dc01.corp.local")];
      expect(deriveKnownEntities(s).internalDomains).toEqual(["corp.local"]);
    });

    it("derives no domain from an IP-valued IOC or a UPN on an IP", () => {
      const s = emptyState("c1");
      s.forensicTimeline = [{ ...ev("e1", ""), description: "logon user@10.0.0.1" }];
      s.iocs = [{ id: "i1", type: "domain", value: "198.51.100.7" } as never];
      expect(deriveKnownEntities(s).internalDomains).toEqual([]);
    });
  });

  it("derives internal domains from IOC values too (redacted-export PII leak #17)", () => {
    // A victim internal AD domain that appears ONLY as an IOC (not as any event.asset) must
    // still contribute its parent to internalDomains so the redacted-export anonymizer
    // tokenizes it. Previously the demo case's globaltech.local survived unredacted because
    // the FQDN host lived in state.iocs, not state.forensicTimeline[].asset.
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "",
        description: "compromise observed",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "DC01",
      },
    ];
    s.iocs = [{ id: "i1", type: "domain", value: "dc01.globaltech.local", firstSeen: "" }];
    const k = deriveKnownEntities(s);
    expect(k.hosts).toContain("dc01.globaltech.local");
    expect(k.internalDomains).toContain("globaltech.local");
  });

  it("leaves an adversary domain/url IOC alone — a redacted export that hides the C2 is useless intel", () => {
    // Most domain/url IOCs are attacker infrastructure. Taking them into hosts/internalDomains
    // makes anonHosts/anonDomains tokenize the C2 to ANON_HOST_n in the redacted export, which
    // strips out the very indicators the recipient needs (same reasoning as the public-IP rule).
    const s = emptyState("c1");
    s.iocs = [
      { id: "i1", type: "url", value: "https://c2.evil.example/path", firstSeen: "" },
      { id: "i2", type: "domain", value: "payload.badguys.net", firstSeen: "" },
    ];
    const k = deriveKnownEntities(s);
    expect(k.hosts).toEqual([]);
    expect(k.internalDomains).toEqual([]);
  });

  it("takes an IOC host that sits under a domain the accounts pass already proved internal", () => {
    // victim.com is established as internal by the UPN account, so fs01.victim.com is victim
    // infrastructure even though its TLD is public.
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "",
        description: "logon by jdoe@victim.com",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WS-1",
      },
    ];
    s.iocs = [{ id: "i1", type: "domain", value: "fs01.victim.com", firstSeen: "" }];
    const k = deriveKnownEntities(s);
    expect(k.hosts).toContain("fs01.victim.com");
    expect(k.internalDomains).toContain("victim.com");
  });

  it("ignores IOC types that aren't host-shaped (hash, ip, file, process, sid)", () => {
    const s = emptyState("c1");
    s.iocs = [
      { id: "i1", type: "hash", value: "a".repeat(64), firstSeen: "" },
      { id: "i2", type: "ip", value: "10.0.0.5", firstSeen: "" },
      { id: "i3", type: "sid", value: "S-1-5-21-1", firstSeen: "" },
      { id: "i4", type: "process", value: "powershell.exe", firstSeen: "" },
    ];
    const k = deriveKnownEntities(s);
    expect(k.hosts).toEqual([]);
    expect(k.internalDomains).toEqual([]);
  });
});

describe("isNoiseDomain / isNoiseAccount", () => {
  it("flags Windows principals, registry hives and ATT&CK tactic words as noise", () => {
    for (const d of [
      "builtin",
      "authority",
      "service",
      "hku",
      "hklm",
      "persistence",
      "escalation",
      "execution",
      "discovery",
      "movement",
      "evasion",
      "ransomware",
      "defender",
      "explorer",
      "vgauth",
      "access",
      "impact",
      "tools",
      "code",
      "local",
    ]) {
      expect(isNoiseDomain(d)).toBe(true);
    }
  });
  it("keeps real victim domains — single-label NETBIOS and dotted FQDNs", () => {
    for (const d of ["windomain.local", "acme", "artifacts-main", "evtx-main", "win11", "adatumlab"]) {
      expect(isNoiseDomain(d)).toBe(false);
    }
  });
  it("isNoiseAccount keys off the DOMAIN / UPN-domain half", () => {
    expect(isNoiseAccount("HKU\\Software")).toBe(true);
    expect(isNoiseAccount("BUILTIN\\Administrators")).toBe(true);
    expect(isNoiseAccount("AUTHORITY\\SYSTEM")).toBe(true); // captured from "NT AUTHORITY\SYSTEM"
    expect(isNoiseAccount("ACME\\jdoe")).toBe(false);
    expect(isNoiseAccount("jdoe@acme.local")).toBe(false);
  });
});

describe("deriveKnownEntities — FQDN short names (#2056)", () => {
  function stateWithAsset(asset: string, description = "") {
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "",
        description,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset,
      },
    ];
    return s;
  }

  it("adds the short label of an FQDN asset so the bare name is tokenized too", () => {
    const k = deriveKnownEntities(stateWithAsset("DC-QA-01.sub.example", "SUB\\svc_backup"));
    expect(k.hosts).toContain("DC-QA-01");
    expect(k.hosts[0]).toBe("DC-QA-01.sub.example"); // longest first: the FQDN claims its span
    const a = createAnonymizer(redactedExportPolicy(), k);
    for (const text of ["on dc-qa-01 itself", "ANON_IP_2 (dc-qa-01.sub.ex...", "DC-QA-01$ logon"]) {
      expect(a.apply(text).toLowerCase()).not.toContain("dc-qa-01");
    }
    expect(a.apply("DC-QA-01.sub.example")).toMatch(/^ANON_HOST_\d+$/);
  });

  it("keeps a common-word label like 'server' out of the host list", () => {
    const k = deriveKnownEntities(stateWithAsset("server.corp.local"));
    expect(k.hosts.map((h) => h.toLowerCase())).not.toContain("server");
    expect(createAnonymizer(redactedExportPolicy(), k).apply("the server restarted")).toBe(
      "the server restarted",
    );
  });

  it("skips a label that is itself a known internal domain", () => {
    const k = deriveKnownEntities(stateWithAsset("acme.acme.local", "ACME\\jdoe"));
    expect(k.hosts.map((h) => h.toLowerCase())).not.toContain("acme");
  });

  it("adds the short label of a victim-side IOC FQDN", () => {
    const s = emptyState("c1");
    s.iocs = [{ id: "i1", type: "domain", value: "fs01.victim.local", firstSeen: "" }];
    expect(deriveKnownEntities(s).hosts).toContain("fs01");
  });

  it("does not split an IPv4 asset into a numeric label", () => {
    const k = deriveKnownEntities(stateWithAsset("10.1.2.3"));
    expect(k.hosts).toEqual(["10.1.2.3"]);
  });
});

describe("deriveKnownEntities — noise filtering", () => {
  it("drops registry hives, Windows principals and tactic folders; keeps real entities", () => {
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "",
        description:
          "HKU\\Software autorun; BUILTIN\\Administrators; NT AUTHORITY\\SYSTEM ran from Execution\\evil.exe",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "win11.windomain.local",
      },
      {
        id: "e2",
        timestamp: "",
        description: "logon ACME\\jdoe",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    ];
    const k = deriveKnownEntities(s);
    expect(k.internalDomains).toContain("acme"); // real NETBIOS domain kept
    expect(k.internalDomains).toContain("windomain.local"); // real FQDN parent kept
    for (const noise of ["hku", "builtin", "authority", "execution"]) {
      expect(k.internalDomains).not.toContain(noise);
    }
    expect(k.accounts).toContain("ACME\\jdoe");
    expect(k.accounts).not.toContain("HKU\\Software");
    expect(k.accounts).not.toContain("BUILTIN\\Administrators");
  });
});

describe("isLocalAiProvider", () => {
  it("treats a loopback base URL as local", () => {
    expect(isLocalAiProvider("ollama", "http://localhost:11434/v1")).toBe(true);
    expect(isLocalAiProvider("openai", "http://127.0.0.2:1234/v1")).toBe(true);
    expect(isLocalAiProvider("openai", "http://[::1]:8080/v1")).toBe(true);
    expect(isLocalAiProvider("openrouter", "https://openrouter.ai/api/v1")).toBe(false);
  });

  // #3106: with no base URL the ollama provider sends to hosted Ollama Cloud.
  it("treats ollama with no base URL, or a public one, as external", () => {
    expect(isLocalAiProvider("ollama", undefined)).toBe(false);
    expect(isLocalAiProvider("ollama", "  ")).toBe(false);
    expect(isLocalAiProvider("ollama", "https://ollama.com/v1")).toBe(false);
  });

  it("keeps litellm with no base URL external: the proxy may forward to a hosted model", () => {
    expect(isLocalAiProvider("litellm", undefined)).toBe(false);
  });

  // #3124: the base URL is the proxy's address, not the model's. A loopback proxy is local only for a
  // model the analyst lists in DFIR_AI_LITELLM_LOCAL_MODELS.
  describe("litellm on a loopback proxy", () => {
    const proxy = "http://127.0.0.1:4000/v1";
    const listed = litellmLocalModels({ DFIR_AI_LITELLM_LOCAL_MODELS: " llava , vision-prod,," });

    it("is external for a model the analyst has not listed, whatever its name says", () => {
      expect(isLocalAiProvider("litellm", proxy, "gpt-4o")).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, "ollama/llama3.1")).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, "gpt-4o", listed)).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, undefined, listed)).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, "  ", listed)).toBe(false);
    });

    it("is local for a listed model, matched exactly after trimming", () => {
      expect(isLocalAiProvider("litellm", proxy, "llava", listed)).toBe(true);
      expect(isLocalAiProvider("litellm", proxy, " vision-prod ", listed)).toBe(true);
      expect(isLocalAiProvider("LiteLLM", proxy, "llava", listed)).toBe(true);
      expect(isLocalAiProvider("litellm", proxy, "LLaVA", listed)).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, "llava2", listed)).toBe(false);
    });

    it("keeps the other gates: a listed model on a hosted proxy or with a cloud tag stays external", () => {
      const cloud = litellmLocalModels({ DFIR_AI_LITELLM_LOCAL_MODELS: "llava,glm-4.6:cloud" });
      expect(isLocalAiProvider("litellm", "https://proxy.example.com/v1", "llava", cloud)).toBe(false);
      expect(isLocalAiProvider("litellm", undefined, "llava", cloud)).toBe(false);
      expect(isLocalAiProvider("litellm", proxy, "glm-4.6:cloud", cloud)).toBe(false);
    });

    it("does not let the list mark another provider's model, nor a wildcard every model", () => {
      const star = litellmLocalModels({ DFIR_AI_LITELLM_LOCAL_MODELS: "*" });
      expect(isLocalAiProvider("litellm", proxy, "gpt-4o", star)).toBe(false);
      expect(isLocalAiProvider("claude-code", proxy, "llava", listed)).toBe(false);
      expect(isLocalAiProvider("openai", "https://api.openai.com/v1", "llava", listed)).toBe(false);
    });
  });

  it("decides from the host, not from 'localhost' text elsewhere in the URL", () => {
    expect(isLocalAiProvider("openai", "https://api.example.com/localhost/v1")).toBe(false);
    expect(isLocalAiProvider("openai", "https://api.example.com/v1?h=127.0.0.1")).toBe(false);
    expect(isLocalAiProvider("openai", "https://user@api.example.com/v1#localhost")).toBe(false);
    expect(isLocalAiProvider("openai", "not a url localhost")).toBe(false);
    expect(isLocalAiProvider("openai", "file://localhost/x")).toBe(false);
  });

  it("never treats a CLI provider as local, even with a stale loopback base URL", () => {
    expect(isLocalAiProvider("claude-code", "http://localhost:11434/v1")).toBe(false);
    expect(isLocalAiProvider("codex", "http://localhost:11434/v1")).toBe(false);
    expect(isLocalAiProvider(undefined, "http://localhost:11434/v1")).toBe(false);
  });
  // #3106: a local Ollama daemon forwards a ":cloud" / "-cloud" tagged model to Ollama Cloud.
  it("treats a cloud-tagged model as external even on a loopback base URL", () => {
    const local = "http://localhost:11434/v1";
    expect(isLocalAiProvider("ollama", local, "gpt-oss:120b-cloud")).toBe(false);
    expect(isLocalAiProvider("ollama", local, "glm-4.6:cloud")).toBe(false);
    expect(isLocalAiProvider("litellm", local, "ollama/qwen3-coder:480b-cloud")).toBe(false);
    expect(isLocalAiProvider("ollama", local, "llama3.2-vision:11b")).toBe(true);
    expect(isLocalAiProvider("ollama", local, "cloudy-model")).toBe(true);
  });
});

describe("visionAiIsLocal", () => {
  it("reads the per-provider base URL the vision provider actually sends to", () => {
    expect(
      visionAiIsLocal({
        DFIR_VISION_PROVIDER: "ollama",
        DFIR_AI_BASE_URL_OLLAMA: "http://localhost:11434/v1",
      }),
    ).toBe(true);
  });
  it("is external for a cloud-tagged vision model on a local Ollama", () => {
    expect(
      visionAiIsLocal({
        DFIR_VISION_PROVIDER: "ollama",
        DFIR_VISION_MODEL: "qwen3-vl:235b-cloud",
        DFIR_AI_BASE_URL_OLLAMA: "http://localhost:11434/v1",
      }),
    ).toBe(false);
  });
  it("is external for ollama with no base URL (hosted Ollama Cloud)", () => {
    expect(visionAiIsLocal({ DFIR_VISION_PROVIDER: "ollama" })).toBe(false);
  });
  it("is external for litellm on a loopback proxy unless the vision model is listed as local (#3124)", () => {
    const env = {
      DFIR_VISION_PROVIDER: "litellm",
      DFIR_VISION_MODEL: "llava",
      DFIR_AI_BASE_URL_LITELLM: "http://localhost:4000/v1",
    };
    expect(visionAiIsLocal(env)).toBe(false);
    expect(visionAiIsLocal({ ...env, DFIR_AI_LITELLM_LOCAL_MODELS: "llava" })).toBe(true);
  });
  it("lets an explicit remote vision URL win over a saved loopback provider URL", () => {
    expect(
      visionAiIsLocal({
        DFIR_VISION_PROVIDER: "ollama",
        DFIR_VISION_BASE_URL: "https://ollama.com/v1",
        DFIR_AI_BASE_URL_OLLAMA: "http://localhost:11434/v1",
      }),
    ).toBe(false);
  });
});

describe("anonymizer — custom entities", () => {
  it("tokenizes analyst-added exact-match entities even when that category's detector is OFF", () => {
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [
        { value: "203.0.113.9", category: "IP" }, // public IP the analyst marks as theirs
        { value: "ProjectFalcon", category: "OTHER" }, // free-form codename
      ],
    };
    const a = createAnonymizer(policy({ IP: false }), known); // IP pattern detector OFF — custom still applies
    const out = a.apply("beacon from 203.0.113.9 tagged ProjectFalcon");
    expect(out).not.toContain("203.0.113.9");
    expect(out).not.toContain("ProjectFalcon");
    expect(out).toMatch(/ANON_IP_1/);
    expect(out).toMatch(/ANON_OTHER_1/);
    expect(a.restore(out)).toBe("beacon from 203.0.113.9 tagged ProjectFalcon");
  });
  it("no custom entities → unchanged", () => {
    const a = createAnonymizer(policy({}), NONE);
    expect(a.apply("nothing here")).toBe("nothing here");
  });

  it("never tokenizes a persisted EXTIP custom entity when maskPublicIps is off (redacted export)", () => {
    // A public IP discovered earlier (e.g. from a screenshot) and persisted into known.custom as
    // category EXTIP must NOT be exact-match-tokenized by the redacted export policy, which always
    // sets maskPublicIps: false so adversary infrastructure stays visible/actionable to the
    // recipient. anonCustom() runs unconditionally in apply(), before any category gate, so this
    // guard has to live there — filtering it only at a caller (e.g. the export builder) would miss
    // every other caller that reuses the same known.custom list.
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "45.61.136.10", category: "EXTIP" }],
    };
    const a = createAnonymizer({ ...policy({ IP: true }), maskPublicIps: false }, known);
    const out = a.apply("C2 was 45.61.136.10 and 1.1.1.1");
    expect(out).toBe("C2 was 45.61.136.10 and 1.1.1.1");
  });

  it("still tokenizes a persisted EXTIP custom entity when maskPublicIps is on (AI wire)", () => {
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "45.61.136.10", category: "EXTIP" }],
    };
    const a = createAnonymizer(policy({ IP: true }), known); // maskPublicIps: true by default
    const out = a.apply("C2 was 45.61.136.10");
    expect(out).toBe("C2 was ANON_EXTIP_1");
    expect(a.restore(out)).toBe("C2 was 45.61.136.10");
  });

  it("does not let a known.custom IPv4 value corrupt an IPv4-mapped IPv6 literal it happens to be embedded in", () => {
    // pipeline.ts persists auto-discovered IPs into known.custom and re-injects them as exact-match
    // rules on the next call (discoveredStore -> known.custom). anonCustom() runs BEFORE anonIps(),
    // so a custom value of "10.0.0.5" would, without protection, substring-match and tokenize the
    // embedded quad inside "::ffff:10.0.0.5" on its own — the SAME corruption class as the
    // IPV4_RE-vs-IPV6_RE bug above, just reached through anonCustom instead. The IPv6 literal must
    // stay atomic: it is reserved before anonCustom ever runs, so the custom entity here correctly
    // does NOT fire on the embedded substring — the whole address is classified as one internal
    // IPv6 unit instead, which is the CORRECT outcome (10.0.0.5 is internal either way).
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "10.0.0.5", category: "IP" }],
    };
    const a = createAnonymizer(policy({ IP: true }), known);
    const out = a.apply("session from ::ffff:10.0.0.5 established");
    expect(out).toBe("session from ANON_IP_1 established");
    expect(a.discoveries()).toEqual([{ value: "::ffff:10.0.0.5", category: "IP" }]);
    expect(a.restore(out)).toBe("session from ::ffff:10.0.0.5 established");
  });

  it("still lets a known.custom value win OUTSIDE any IPv6 literal, even in the same string", () => {
    // The IPv6-atomicity guard must not demote anonCustom's "analyst-added entities always win"
    // property for occurrences that are NOT inside an IPv6 literal — only the embedded one is
    // protected.
    //
    // The custom category is deliberately HOST, not IP: with category IP this test could not tell
    // "anonCustom won" from "the IP pass got there first", because anonIpv4() would label the bare
    // 10.0.0.5 as IP anyway. Moving anonCustom after the IP pass would then still produce a passing
    // run. HOST is a category no detector in this string can mint, so the token itself proves which
    // pass claimed the value — hence the exact-token assertion rather than a not.toContain.
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "10.0.0.5", category: "HOST" }],
    };
    const a = createAnonymizer(policy({ IP: true }), known);
    const out = a.apply("bare 10.0.0.5 and mapped ::ffff:10.0.0.5");
    expect(out).toBe("bare ANON_HOST_1 and mapped ANON_IP_1");
    expect(a.discoveries()).toEqual([
      { value: "10.0.0.5", category: "HOST" },
      { value: "::ffff:10.0.0.5", category: "IP" },
    ]);
    expect(a.restore(out)).toBe("bare 10.0.0.5 and mapped ::ffff:10.0.0.5");
  });
});

describe("anonymizer — suppression (analyst removed a wrong entity)", () => {
  it("never tokenizes a suppressed value, even when a pattern would match it", () => {
    // config\PowershellInfo.log is a relative path the USER (DOMAIN\user) pattern mis-matches.
    const known: KnownEntities = { ...NONE, suppressed: ["config\\powershellinfo.log"] };
    const a = createAnonymizer(policy({ USER: true }), known);
    const out = a.apply("Out-File config\\PowershellInfo.log by WIN11\\vagrant");
    expect(out).toContain("config\\PowershellInfo.log"); // suppressed → left verbatim
    expect(out).not.toContain("WIN11\\vagrant"); // a real account is still tokenized
    expect(out).toMatch(/ANON_USER_1/);
  });
  // #1822: a value that is both custom ("Hide from AI") and suppressed ("Leave visible") is masked.
  // The stricter choice wins, whatever wrote the veto — a stale tab, the bulk action, or the auto list.
  it("never lets a suppression unmask a custom entity", () => {
    const a = createAnonymizer(policy(), {
      ...NONE,
      custom: [{ value: "Jane Doe", category: "PERSON" }],
      suppressed: ["jane doe"],
    });
    const out = a.apply("logon by Jane Doe");
    expect(out).toBe("logon by ANON_PERSON_1");
    expect(a.restore(out)).toBe("logon by Jane Doe");
  });
  it("suppression is case-insensitive", () => {
    const a = createAnonymizer(policy({ HOST: true }), {
      hosts: ["WIN11"],
      accounts: [],
      internalDomains: [],
      suppressed: ["win11"],
    });
    expect(a.apply("host WIN11 online")).toBe("host WIN11 online");
  });
});

describe("anonymizer — discoveries()", () => {
  it("reports each tokenized entity with its category, deduped", () => {
    const a = createAnonymizer(policy({ USER: true, IP: true }), NONE);
    a.apply("WIN11\\vagrant on 10.0.0.5");
    a.apply("WIN11\\vagrant again"); // dup → not repeated
    const disc = a.discoveries();
    // #1780: the account is tokenized as its two halves, so one person keeps one USER token.
    expect(disc).toContainEqual({ value: "vagrant", category: "USER" });
    expect(disc).toContainEqual({ value: "WIN11", category: "DOMAIN" });
    expect(disc).toContainEqual({ value: "10.0.0.5", category: "IP" });
    expect(disc.filter((e) => e.value === "vagrant")).toHaveLength(1);
  });
  it("never reports one-way secrets (they are placeholder-redacted, not tokenized)", () => {
    const a = createAnonymizer(policy({}, true), NONE);
    a.apply("password = hunter2trustno1");
    expect(a.discoveries()).toEqual([]);
  });
});

describe("anonymizer — pairs() (#2531)", () => {
  it("returns each minted token with the real value restore() maps it back to", () => {
    const a = createAnonymizer(policy({ USER: true, IP: true }, true), NONE);
    const masked = a.apply("WIN11\\vagrant on 10.0.0.5 password = hunter2trustno1");
    const pairs = a.pairs();
    expect(pairs).toContainEqual({ token: "ANON_USER_1", value: "vagrant", category: "USER" });
    expect(pairs).toContainEqual({ token: "ANON_IP_1", value: "10.0.0.5", category: "IP" });
    for (const p of pairs) expect(a.restore(p.token)).toBe(p.value);
    for (const p of pairs) expect(masked).toContain(p.token);
    // One-way secrets have no pair.
    expect(pairs.some((p) => p.value.includes("hunter2"))).toBe(false);
  });
});

describe("anonymizer — token-shaped literals already in the text (#2569)", () => {
  const HOST: KnownEntities = { hosts: ["WS-FIN-07"], accounts: [], internalDomains: [] };

  it("never mints a token that is already in the input as a literal", () => {
    const a = createAnonymizer(policy({ HOST: true }), HOST);
    expect(a.apply("ANON_HOST_1 on WS-FIN-07")).toBe("ANON_HOST_1 on ANON_HOST_2");
    const pair = a.pairs().find((p) => p.value === "WS-FIN-07");
    expect(pair?.token).toBe("ANON_HOST_2");
  });

  it("restore() brings back only minted tokens, in any letter case", () => {
    const a = createAnonymizer(policy({ HOST: true }), HOST);
    a.apply("ANON_HOST_1 on WS-FIN-07 and anon_host_1");
    expect(a.restore("planted ANON_HOST_1, real ANON_HOST_2, lower anon_host_1")).toBe(
      "planted ANON_HOST_1, real WS-FIN-07, lower anon_host_1",
    );
  });

  it("a literal equal to a token minted by an EARLIER apply() call is escaped, and restores as itself", () => {
    const a = createAnonymizer(policy({ HOST: true }), HOST);
    expect(a.apply("logon WS-FIN-07")).toBe("logon ANON_HOST_1");
    const masked = a.apply("cmd ANON_HOST_1");
    expect(masked).toBe("cmd ANON-LITERAL_HOST_1");
    // #3001: restore() undoes its own escape, once; never the real host (#2569).
    expect(a.restore(masked)).toBe("cmd ANON_HOST_1");
  });

  it("a lower-case literal reserves its number too", () => {
    const a = createAnonymizer(policy({ HOST: true }), HOST);
    expect(a.apply("anon_host_1 WS-FIN-07")).toBe("anon_host_1 ANON_HOST_2");
  });

  it("custom (Presidio-approved) entities skip a reserved number as well", () => {
    const known: KnownEntities = { ...NONE, custom: [{ value: "Alice Smith", category: "PERSON" }] };
    const a = createAnonymizer(policy(), known);
    expect(a.apply("ANON_PERSON_1 met Alice Smith")).toBe("ANON_PERSON_1 met ANON_PERSON_2");
    expect(a.restore("ANON_PERSON_1 met ANON_PERSON_2")).toBe("ANON_PERSON_1 met Alice Smith");
  });

  it("an unknown category is not token-shaped: it passes through and reserves nothing", () => {
    const a = createAnonymizer(policy({ HOST: true }), HOST);
    expect(a.apply("ANON_FOO_1 on WS-FIN-07")).toBe("ANON_FOO_1 on ANON_HOST_1");
  });
});

describe("anonymizer — encoded command-line blobs (CMD)", () => {
  const B64 = "aQBlAHgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=";
  it("tokenizes the base64 after -enc but keeps the readable command; restore reverses", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    const out = a.apply(`powershell -enc ${B64}`);
    expect(out).not.toContain(B64);
    expect(out).toMatch(/^powershell -enc ANON_CMD_1$/);
    expect(a.restore(out)).toBe(`powershell -enc ${B64}`);
  });
  it("matches the -e / -ec / -EncodedCommand variants case-insensitively", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    expect(a.apply(`pwsh -e ${B64}`)).toMatch(/-e ANON_CMD_1/);
    expect(a.apply(`pwsh -ec ${B64}`)).toMatch(/-ec ANON_CMD_1/);
    expect(a.apply(`pwsh -EncodedCommand ${B64}`)).toMatch(/-EncodedCommand ANON_CMD_1/);
  });
  it("tokenizes the blob inside FromBase64String('…')", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    const out = a.apply(`[Convert]::FromBase64String('${B64}')`);
    expect(out).not.toContain(B64);
    expect(out).toMatch(/FromBase64String\('ANON_CMD_1'\)/);
    expect(a.restore(out)).toBe(`[Convert]::FromBase64String('${B64}')`);
  });
  it("does NOT touch a short flag like -Encoding UTF8", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    expect(a.apply("Out-File -Encoding UTF8 out.txt")).toBe("Out-File -Encoding UTF8 out.txt");
  });
  it("no-op when CMD is disabled", () => {
    const a = createAnonymizer(policy({ CMD: false }), NONE);
    expect(a.apply(`powershell -enc ${B64}`)).toBe(`powershell -enc ${B64}`);
  });
});

describe("anonymizer — user SIDs (REG)", () => {
  const SID = "S-1-5-21-1004336348-1177238915-682003330-1003";
  it("tokenizes a machine/domain-issued SID and restores it", () => {
    const a = createAnonymizer(policy({ REG: true }), NONE);
    const out = a.apply(`profile ${SID} loaded`);
    expect(out).not.toContain(SID);
    expect(out).toMatch(/profile ANON_REG_1 loaded/);
    expect(a.restore(out)).toBe(`profile ${SID} loaded`);
  });
  it("PRESERVES well-known SIDs (not victim-identifying)", () => {
    const a = createAnonymizer(policy({ REG: true }), NONE);
    expect(a.apply("ran as S-1-5-18")).toContain("S-1-5-18");
    expect(a.apply("group S-1-5-32-544")).toContain("S-1-5-32-544");
  });
  it("no-op when REG is disabled", () => {
    const a = createAnonymizer(policy({ REG: false }), NONE);
    expect(a.apply(`profile ${SID}`)).toBe(`profile ${SID}`);
  });
});

describe("anonymizer — IPv6 internal IPs", () => {
  it("tokenizes unique-local IPv6 addresses", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("connected from fd00:db8::1 to fd00:db8::a3c");
    expect(out).not.toContain("fd00:db8::1");
    expect(out).not.toContain("fd00:db8::a3c");
    expect(out).toMatch(/ANON_IP_1/);
    expect(out).toMatch(/ANON_IP_2/);
  });

  it("tokenizes link-local IPv6 addresses", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("gateway fe80::1");
    expect(out).not.toContain("fe80::1");
    expect(out).toMatch(/ANON_IP_1/);
  });

  it("tokenizes IPv4-mapped IPv6 loopback", () => {
    // Asserts the FULL output string, not just toContain/toMatch: the embedded dotted quad
    // "127.0.0.1" must be consumed as part of ONE ipv6-mapped match, not tokenized separately by
    // IPV4_RE first — that ordering bug used to leave a dangling "::ffff:" for IPV6_RE to (mis)match
    // on a later pass, corrupting the just-minted token (e.g. "ANON_EXTIP_1:ANON_IP_1" instead of
    // one clean token). A toContain/toMatch check here would not have caught that regression.
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("mapped ::ffff:127.0.0.1");
    expect(out).toBe("mapped ANON_IP_1");
    expect(a.discoveries()).toEqual([{ value: "::ffff:127.0.0.1", category: "IP" }]);
    expect(a.restore(out)).toBe("mapped ::ffff:127.0.0.1");
  });

  it("still tokenizes an internal IPv6 address abutting a word character — must fail CLOSED, not open", () => {
    // Regression for a bug introduced (then reverted) while fixing the mapped-loopback corruption
    // above: a candidate fix added a trailing \b to IPV6_RE. Since every branch of that alternation
    // ends in a hex character class, requiring a trailing boundary meant an address followed
    // directly by a word character (no space) failed to match AT ALL — isInternalIpv6 was never
    // even called, so a victim IPv6 address reached the AI wire completely untokenized. That is
    // the opposite of the corruption bug: silent failure to redact, not a corrupted token. No
    // \b was ever needed — the real fix was reordering IPV6_RE/IPV4_RE and its branches (see
    // above) — so this asserts the ORIGINAL (correct) fail-CLOSED behavior stays locked in: the
    // matcher still finds and tokenizes as much of the address as forms a valid IPv6 literal, even
    // when it runs directly into trailing text with no separator.
    const a1 = createAnonymizer(policy({ IP: true }), NONE);
    const out1 = a1.apply("addr fd00:db8::1x");
    expect(out1).toBe("addr ANON_IP_1x");
    expect(a1.discoveries()).toContainEqual({ value: "fd00:db8::1", category: "IP" });

    const a2 = createAnonymizer(policy({ IP: true }), NONE);
    const out2 = a2.apply("addr fd00:db8::1_suffix");
    expect(out2).toBe("addr ANON_IP_1_suffix");
    expect(a2.discoveries()).toContainEqual({ value: "fd00:db8::1", category: "IP" });

    const a3 = createAnonymizer(policy({ IP: true }), NONE);
    const out3 = a3.apply("host fe80::1abcd");
    expect(out3).toBe("host ANON_IP_1d");
    expect(a3.discoveries()).toContainEqual({ value: "fe80::1abc", category: "IP" });
  });

  it("tokenizes an IPv4-mapped IPv6 address given in hex-canonical form (not just dotted)", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("mapped ::ffff:7f00:1"); // hex-canonical form of ::ffff:127.0.0.1
    expect(out).not.toContain("::ffff:7f00:1");
    expect(out).toMatch(/ANON_IP_1/);
  });

  it("restores IPv6 tokens back to real values", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const orig = "from fd00:db8::1";
    expect(a.restore(a.apply(orig))).toBe(orig);
  });
});

// IPV6_RE is a DETECTOR: it fires on any "::" followed by hex, so ordinary forensic text is full
// of matches that are legal IPv6 literals but are not addresses. Reserving a match hides it from
// every later pass, so an unvalidated reservation both mints a garbage ANON_EXTIP_n AND blinds
// whichever detector actually owned that text. isMaskableIpv6() is the gate that stops it; each
// test below asserts the FULL output string, because a toContain-style assertion cannot see the
// difference between "tokenized correctly" and "tokenized the wrong substring".
describe("anonymizer — IPv6 detector false positives must not blind other detectors", () => {
  it("tokenizes an encoded-command payload even though '::F' looks like an IPv6 literal", () => {
    // The one that matters most: "[Convert]::FromBase64String(" contains the IPv6 match "::F", and
    // "[System.Text.Encoding]::ASCII" contains "::A". Reserving those swallowed FROM_B64_RE's
    // literal anchor, so the base64 payload — which is where victim data hides — went to the
    // external provider IN CLEARTEXT while two garbage EXTIP tokens were minted and persisted.
    const a = createAnonymizer(policy({ IP: true, CMD: true }), NONE);
    const src =
      "IEX ([System.Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('QUJDREVGR0hJSktMTU5PUA==')))";
    const out = a.apply(src);
    expect(out).toBe(
      "IEX ([System.Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('ANON_CMD_1')))",
    );
    expect(a.discoveries()).toEqual([{ value: "QUJDREVGR0hJSktMTU5PUA==", category: "CMD" }]);
    expect(a.restore(out)).toBe(src);
  });

  it("tokenizes a hostname that runs into a '::' sequence", () => {
    // "WIN11::admin" yields the IPv6 match "11::ad", which straddles the hostname AND the text
    // after it: reserving it left "WIN" + a garbage token, so anonHosts never saw WIN11 at all and
    // discoveries() reported no HOST.
    const a = createAnonymizer(policy({ IP: true, HOST: true }), {
      hosts: ["WIN11"],
      accounts: [],
      internalDomains: [],
    });
    const out = a.apply("WIN11::admin logged in");
    expect(out).toBe("ANON_HOST_1::admin logged in");
    expect(a.discoveries()).toEqual([{ value: "WIN11", category: "HOST" }]);
    expect(a.restore(out)).toBe("WIN11::admin logged in");
  });

  it("tokenizes an internal domain that runs into a '::' sequence", () => {
    const a = createAnonymizer(policy({ IP: true, DOMAIN: true }), {
      hosts: [],
      accounts: [],
      internalDomains: ["corp.local"],
    });
    const out = a.apply("srv::corp.local"); // IPV6_RE match: "::c"
    expect(out).toBe("srv::ANON_DOMAIN_1");
    expect(a.discoveries()).toEqual([{ value: "corp.local", category: "DOMAIN" }]);
    expect(a.restore(out)).toBe("srv::corp.local");
  });

  it("tokenizes the WHOLE account, not a truncated tail, next to a '::' sequence", () => {
    // "ac::admin@corp.local" yields the match "ac::ad". Reserving it did not stop UPN_ACCT firing —
    // it made it fire on the REMNANT, tokenizing "min@corp.local" and persisting that mangled value
    // into the case's auto-discovery store as a USER.
    const a = createAnonymizer(policy({ IP: true, USER: true }), {
      hosts: [],
      accounts: [],
      internalDomains: ["corp.local"],
    });
    const out = a.apply("ac::admin@corp.local");
    expect(out).toBe("ac::ANON_USER_1@ANON_DOMAIN_1");
    expect(a.discoveries()).toEqual([
      { value: "admin", category: "USER" },
      { value: "corp.local", category: "DOMAIN" },
    ]);
    expect(a.restore(out)).toBe("ac::admin@corp.local");
  });

  it("tokenizes the WHOLE email, not a truncated tail, next to a '::' sequence", () => {
    const a = createAnonymizer(policy({ IP: true, EMAIL: true }), NONE);
    const out = a.apply("ab::bob@evil.com"); // IPV6_RE match: "ab::b"
    expect(out).toBe("ab::ANON_EMAIL_1");
    expect(a.discoveries()).toEqual([{ value: "bob@evil.com", category: "EMAIL" }]);
    expect(a.restore(out)).toBe("ab::bob@evil.com");
  });

  it("tokenizes a user path containing a '::' sequence and stays restorable", () => {
    // The worst shape: the reserved placeholder itself landed inside the username capture, so the
    // minted USER token stood for the literal text "\uE000IPV6" and restore() produced a path that
    // never existed. Round-trip integrity, not just the token, is the assertion here.
    const a = createAnonymizer(policy({ IP: true, PATH: true }), NONE);
    const out = a.apply("C:\\Users\\abc::def\\x.txt"); // IPV6_RE match: "abc::de"
    expect(out).toBe("C:\\Users\\ANON_USER_1::def\\x.txt");
    expect(a.discoveries()).toEqual([{ value: "abc", category: "USER" }]);
    expect(a.restore(out)).toBe("C:\\Users\\abc::def\\x.txt");
  });

  it("tokenizes an analyst-added custom entity that a '::' match would otherwise swallow", () => {
    const known: KnownEntities = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "deadbeef", category: "OTHER" }],
    };
    const a = createAnonymizer(policy({ IP: true }), known);
    const out = a.apply("ab::deadbeef"); // IPV6_RE match: "ab::dead"
    expect(out).toBe("ab::ANON_OTHER_1");
    expect(a.discoveries()).toEqual([{ value: "deadbeef", category: "OTHER" }]);
    expect(a.restore(out)).toBe("ab::deadbeef");
  });

  it("tokenizes a user SID sitting next to a PowerShell '::' accessor", () => {
    // A SID cannot itself be straddled by an IPV6_RE match (its pattern contains no colon and
    // starts with 'S', which is not a hex digit), so the REG token survived even before the fix —
    // but the surrounding text did not: "[IO.File]::Exists" was rewritten to
    // "[IO.File]ANON_EXTIP_1xists", which is why this asserts the whole line.
    const SID = "S-1-5-21-1004336348-1177238915-682003330-1003";
    const a = createAnonymizer(policy({ IP: true, REG: true }), NONE);
    const out = a.apply(`profile ${SID} via [IO.File]::Exists`);
    expect(out).toBe("profile ANON_REG_1 via [IO.File]::Exists");
    expect(a.discoveries()).toEqual([{ value: SID, category: "REG" }]);
    expect(a.restore(out)).toBe(`profile ${SID} via [IO.File]::Exists`);
  });

  it("leaves a C++ scope operator completely alone instead of minting a token for it", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    expect(a.apply("std::cout << x; [System.Net]::Dns")).toBe("std::cout << x; [System.Net]::Dns");
    expect(a.discoveries()).toEqual([]);
  });

  it("still masks a REAL public IPv6 — rejecting false positives must not fail open", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply("beacon to 2606:4700:4700::1111 and 2001:db8::1");
    expect(out).toBe("beacon to ANON_EXTIP_1 and ANON_EXTIP_2");
    expect(a.restore(out)).toBe("beacon to 2606:4700:4700::1111 and 2001:db8::1");
  });
});

describe("anonymizer — forged IPv6 placeholders in attacker-influenced case text", () => {
  // The reservation placeholder is delimited by \uE000. Case text comes from logs, screenshots and
  // imported evidence, so "it never occurs in real text" is an assumption an attacker gets to
  // break: a forged "\uE000IPV6:0\uE000" used to index the literals table and either crash apply()
  // or make restore() invent a victim IP in text that never contained one.
  const forged = "\uE000IPV6:0\uE000";

  it("does not crash when the input contains a forged placeholder and no real IPv6", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply(`evil ${forged} marker`);
    expect(out).toBe("evil IPV6:0 marker"); // sentinel stripped, nothing minted
    expect(a.discoveries()).toEqual([]);
  });

  it("never lets a forged placeholder borrow a real address from the literals table", () => {
    const a = createAnonymizer(policy({ IP: true }), NONE);
    const out = a.apply(`real fd00::1 evil ${forged} marker`);
    expect(out).toBe("real ANON_IP_1 evil IPV6:0 marker");
    expect(a.discoveries()).toEqual([{ value: "fd00::1", category: "IP" }]);
    // The decisive assertion: restore() must NOT re-materialise fd00::1 at the forged site.
    expect(a.restore(out)).toBe("real fd00::1 evil IPV6:0 marker");
  });
});

describe("isInternalIpv6", () => {
  it("detects loopback, unique-local, link-local, and IPv4-mapped", () => {
    expect(isInternalIpv6("::1")).toBe(true);
    expect(isInternalIpv6("fd00:db8::1")).toBe(true);
    expect(isInternalIpv6("fc00::1")).toBe(true);
    expect(isInternalIpv6("fe80::1")).toBe(true);
    expect(isInternalIpv6("fe90::1")).toBe(true);
    expect(isInternalIpv6("fea0::1")).toBe(true);
    expect(isInternalIpv6("::ffff:127.0.0.1")).toBe(true);
    expect(isInternalIpv6("::ffff:10.0.0.1")).toBe(true);
  });

  // #2959: fc00::/7 is a 16-bit first group of fc00-fdff, so it is always four hex digits.
  it("judges unique-local by the whole first group, not its first characters", () => {
    for (const ip of ["fd00::1", "fc00:1::5", "FD00::1", "[fd00::1]", "fdff:1:2:3:4:5:6:7", "fd00::"]) {
      expect(isInternalIpv6(ip)).toBe(true);
    }
    for (const ip of ["fd:3a:11:22:33:44:55:66", "fd0::1", "fc::1", "fc:1::5"]) {
      expect(isInternalIpv6(ip)).toBe(false);
    }
  });

  // #2966: fe80::/10 is a 16-bit first group of fe80-febf, so it is always four hex digits too.
  it("judges link-local by the whole first group, not its first characters", () => {
    for (const ip of ["fe80::1", "febf::1", "FE80::1", "[fe80::1]", "fe80::"]) {
      expect(isInternalIpv6(ip)).toBe(true);
    }
    for (const ip of ["fe8::1", "fe9:1::5", "fea:3a:11:22:33:44:55:66", "feb::"]) {
      expect(isInternalIpv6(ip)).toBe(false);
    }
  });

  it("preserves public IPv6", () => {
    expect(isInternalIpv6("2001:4860:4860::8888")).toBe(false);
    expect(isInternalIpv6("2606:4700:4700::1111")).toBe(false);
  });

  // A naive IPv4-mapped check that only recognizes the dotted-decimal spelling
  // ("::ffff:127.0.0.1") misses the hex-canonical form of the SAME address ("::ffff:7f00:1") —
  // the form anything that re-serializes an IPv6 address (e.g. new URL(), or some logging
  // libraries) always produces. A victim IPv6 address logged/serialized in that form would
  // otherwise reach the external AI provider unredacted.
  it("detects IPv4-mapped/compatible addresses in their hex-canonical form, not just dotted", () => {
    expect(isInternalIpv6("::ffff:7f00:1")).toBe(true); // hex form of ::ffff:127.0.0.1
    expect(isInternalIpv6("::ffff:a00:1")).toBe(true); // hex form of ::ffff:10.0.0.1
    expect(isInternalIpv6("::ffff:808:808")).toBe(false); // hex form of ::ffff:8.8.8.8 — public
  });
});

describe("anonymizer — base64url encoded commands", () => {
  it("tokenizes base64url-encoded PowerShell commands (using - and _)", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    const b64url = "SQBFAFgAIAAtAGkAcAAgAEgAdAB0AHAAOgAvAC8AZQB2AGkAbAAuAGMAbwBt";
    const out = a.apply(`powershell -enc ${b64url}`);
    expect(out).not.toContain(b64url);
    expect(out).toMatch(/ANON_CMD_1/);
    expect(a.restore(out)).toBe(`powershell -enc ${b64url}`);
  });

  it("tokenizes FromBase64String with base64url alphabet", () => {
    const a = createAnonymizer(policy({ CMD: true }), NONE);
    const b64url = "dwBoAG8AYQBtAGkAXwBzAGMAaABlAG0AYQAtAA";
    const out = a.apply(`[System.Convert]::FromBase64String("${b64url}")`);
    expect(out).not.toContain(b64url);
    expect(out).toMatch(/ANON_CMD_1/);
  });
});

describe("anonymizer — /root/ paths", () => {
  it("tokenizes the username in /root/ paths", () => {
    const a = createAnonymizer(policy({ PATH: true }), NONE);
    const out = a.apply("copied from /root/secret/file");
    expect(out).not.toContain("/root/secret");
    expect(out).toMatch(/\/root\/ANON_USER_1/);
  });
});

describe("anonymizer — IDN/Punycode emails", () => {
  it("tokenizes emails with Punycode IDN domains", () => {
    const a = createAnonymizer(policy({ EMAIL: true }), NONE);
    const out = a.apply("contact user@example.xn--caf-dma.com");
    expect(out).not.toContain("user@example.xn--caf-dma.com");
    expect(out).toMatch(/ANON_EMAIL_1/);
  });

  it("still tokenizes standard ASCII emails", () => {
    const a = createAnonymizer(policy({ EMAIL: true }), NONE);
    const out = a.apply("contact user@victim.example.com");
    expect(out).not.toContain("user@victim.example.com");
    expect(out).toMatch(/ANON_EMAIL_1/);
  });
});
