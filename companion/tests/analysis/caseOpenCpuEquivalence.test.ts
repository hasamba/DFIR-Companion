import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  emptyState,
  type ForensicEvent,
  type IOC,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";
import { extractCaseDomains } from "../../src/analysis/customerExposure.js";
import { isNoiseDomain } from "../../src/analysis/anonymize.js";
import { buildAssetGraph, extractAccounts, learnableAccounts } from "../../src/analysis/assetGraph.js";
import { rankHosts } from "../../src/analysis/hostRanking.js";
import { rankConnectiveIocs, shortHost } from "../../src/analysis/iocAnchors.js";
import { scoreIocs, scoreIocsFromState } from "../../src/analysis/iocRiskScore.js";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";
import { wordRunBefore } from "../../src/analysis/wordRunBefore.js";

// #3619: one case open ran these functions for seconds each on the server's main thread. The fix
// makes them cheaper per call and must change NO output. The inline snapshots below were written by
// the code before the fix, on the same synthetic input, so a later edit that changes any answer
// fails here. All names are synthetic (example/test TLDs, RFC 5737 addresses).

// Count asset-graph builds without changing what they return.
vi.mock("../../src/analysis/assetGraph.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../src/analysis/assetGraph.js")>();
  return { ...actual, buildAssetGraph: vi.fn(actual.buildAssetGraph) };
});
const graphBuilds = vi.mocked(buildAssetGraph);
beforeEach(() => {
  graphBuilds.mockClear();
});

// Small deterministic generator, so the large fixtures are the same on every run.
function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

function ev(
  i: number,
  asset: string | undefined,
  description: string,
  extra: Partial<ForensicEvent> = {},
): ForensicEvent {
  return {
    id: `e${i}`,
    timestamp: `2026-03-0${(i % 9) + 1}T1${i % 10}:00:00Z`,
    description,
    severity: (["Critical", "High", "Medium", "Low", "Info"] as const)[i % 5],
    mitreTechniques: i % 3 === 0 ? [`T10${i % 7}0`] : [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(asset === undefined ? {} : { asset }),
    sources: [i % 2 ? "Sysmon" : "Velociraptor"],
    ...extra,
  };
}

function ioc(id: string, type: IOC["type"], value: string, verdict?: "malicious" | "suspicious"): IOC {
  return {
    id,
    type,
    value,
    firstSeen: "2026-03-01T00:00:00Z",
    ...(verdict ? { enrichments: [{ source: "VirusTotal", verdict, score: "", fetchedAt: "" }] } : {}),
  };
}

describe("extractCaseDomains — same domains, same order, same IOC exclusions (#3619)", () => {
  const ASSETS = [
    "ws1.corp-example.test",
    "WS2.Corp-Example.Test ",
    "dc01.ad.corp-example.test",
    "srv.a.b.evil-example.net", // under a domain IOC's parent
    "c2.evil-example.net", // the domain IOC itself
    "web.drop.bad-example.com", // under a URL IOC's host
    "drop.bad-example.com",
    "cdn.bad-example.com", // under the URL IOC host's parent
    "evil-example.net.corp-example.test", // IOC text as a prefix, not a suffix — kept
    "mail.partner-example.org",
    "x.example", // bare TLD left after the first label
    "plainhost", // single label
    ".leading-dot.example.test",
    "203.0.113.9", // an IP asset that is also an IP IOC
    "10.1.2.3", // an IP asset with no matching IOC — gives no domain (#3650)
    "db.trail-example.test.", // trailing dot, matched by a trailing-dot IOC
    "fs.hklm.corp-example.test",
    "app.sub.partner-example.org",
    "",
    "   ",
  ];
  const IOCS = [
    ioc("i1", "domain", "c2.evil-example.net"),
    ioc("i2", "url", "https://drop.bad-example.com/x/payload.bin"),
    ioc("i3", "ip", "203.0.113.9"),
    ioc("i4", "domain", "Trail-Example.Test."),
    ioc("i5", "url", "not a url at all.example"),
    ioc("i6", "process", "rundll32.exe"),
  ];

  function domainState(events: number, seed: number): InvestigationState {
    const r = lcg(seed);
    const s = emptyState("c3619");
    s.iocs.push(...IOCS);
    for (let i = 0; i < events; i++) {
      const a = ASSETS[Math.floor(r() * ASSETS.length)];
      s.forensicTimeline.push(ev(i, i % 11 === 0 ? undefined : a, "synthetic event"));
    }
    return s;
  }

  it("matches the pre-fix output on a shuffled 5k-event case", () => {
    expect(extractCaseDomains(domainState(5000, 7))).toMatchInlineSnapshot(`
      [
        "corp-example.test",
        "sub.partner-example.org",
        "partner-example.org",
        "net.corp-example.test",
        "hklm.corp-example.test",
        "ad.corp-example.test",
      ]
    `);
  });

  it("matches the pre-fix output when the first occurrences come in another order", () => {
    expect(extractCaseDomains(domainState(400, 99))).toMatchInlineSnapshot(`
      [
        "corp-example.test",
        "sub.partner-example.org",
        "ad.corp-example.test",
        "hklm.corp-example.test",
        "net.corp-example.test",
        "partner-example.org",
      ]
    `);
  });

  it("matches the pre-fix output with no IOCs", () => {
    const s = domainState(300, 3);
    expect(extractCaseDomains({ ...s, iocs: [] })).toMatchInlineSnapshot(`
      [
        "sub.partner-example.org",
        "trail-example.test.",
        "bad-example.com",
        "corp-example.test",
        "a.b.evil-example.net",
        "drop.bad-example.com",
        "evil-example.net",
        "partner-example.org",
        "ad.corp-example.test",
        "net.corp-example.test",
        "hklm.corp-example.test",
      ]
    `);
  });
});

// The scan as it was before #3619, copied verbatim: every event checked against every IOC host and
// parent with `some(endsWith)`. The OPSEC boundary (#30) — the result goes to breach-check APIs.
function referenceCaseDomains(state: InvestigationState): string[] {
  const parentDomain = (host: string): string => {
    const parts = host.toLowerCase().split(".");
    return parts.length >= 2 ? parts.slice(-2).join(".") : host;
  };
  const isPublicSuffixOrTld = (domain: string): boolean => {
    const d = domain.toLowerCase().trim();
    return !d || !d.includes(".");
  };
  const hosts = new Set<string>();
  for (const i of state.iocs) {
    const v = i.value.toLowerCase().trim();
    if (!v) continue;
    let host = v;
    if (i.type === "url") {
      try {
        host = new URL(v).hostname;
      } catch {
        /* not a URL */
      }
    }
    if (!host || !host.includes(".")) continue;
    hosts.add(host);
    hosts.add(parentDomain(host));
  }
  const excluded = [...hosts];
  const isAtOrUnder = (c: string): boolean => excluded.some((e) => c === e || c.endsWith("." + e));
  const domains = new Set<string>();
  for (const e of state.forensicTimeline) {
    const host = e.asset?.trim().toLowerCase();
    if (!host) continue;
    const dot = host.indexOf(".");
    if (dot <= 0) continue;
    const domain = host.slice(dot + 1);
    if (isNoiseDomain(domain)) continue;
    if (isPublicSuffixOrTld(domain)) continue;
    if (isAtOrUnder(domain) || isAtOrUnder(host)) continue;
    domains.add(domain);
  }
  return [...domains];
}

describe("extractCaseDomains — randomized against the pre-fix scan (#3619)", () => {
  it("keeps exactly the same domains out, in the same order", () => {
    // A tiny label alphabet so that an asset at or under an IOC name is common, plus the odd shapes:
    // empty labels (doubled and trailing dots), upper case, padding, URL IOCs with ports and paths.
    const LABELS = ["a", "b", "ab", "x", "", "A", "test", "example"];
    const r = lcg(30);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
    const name = (): string => Array.from({ length: 1 + Math.floor(r() * 4) }, () => pick(LABELS)).join(".");
    for (let round = 0; round < 300; round++) {
      const s = emptyState("c3619r");
      for (let k = 0; k < 1 + Math.floor(r() * 4); k++) {
        const n = name();
        const shape = Math.floor(r() * 4);
        if (shape === 0) s.iocs.push(ioc(`i${k}`, "url", `https://${n}:8443/p?q=1`));
        else if (shape === 1) s.iocs.push(ioc(`i${k}`, "url", `http://${n}./`));
        else s.iocs.push(ioc(`i${k}`, shape === 2 ? "domain" : "ip", ` ${n} `));
      }
      for (let i = 0; i < 60; i++) {
        const a = name();
        s.forensicTimeline.push(ev(i, r() < 0.2 ? ` ${a.toUpperCase()} ` : a, "synthetic"));
      }
      expect(extractCaseDomains(s)).toEqual(referenceCaseDomains(s));
    }
  });
});

describe("extractAccounts / learnableAccounts — same accounts (#3619)", () => {
  const ASTRAL = "\u{1D400}"; // MATHEMATICAL BOLD CAPITAL A — a letter outside the BMP
  const LINES = [
    "Logon by CORP\\jdoe from WS1",
    "Sysmon EID 1 — Image=C:\\Windows\\System32\\svchost.exe ParentImage=C:\\Program Files\\Vendor App\\agent.exe User=CORP\\svc_7 CommandLine=svchost.exe -k netsvcs",
    `${ASTRAL}${ASTRAL}CORP\\jdoe signed in`,
    `x${ASTRAL}bc\\user1 logon`,
    "\u{1F642}CORP\\jdoe smiled", // an emoji is not a letter
    "éCORP\\jdoe (#3058)",
    "ÉquipeA\\marie logged on",
    "٣٤CORP\\admin", // Arabic-Indic digits are \p{N} but not \w
    `${"é".repeat(300)}AB\\user1`, // the word run reaches past the 256-unit read-back
    `x ${ASTRAL.repeat(130)}éCD\\user3`, // the 256-unit cut lands inside a surrogate pair
    `${ASTRAL.repeat(3)}éCD\\u4 done`,
    "\uD835CORP\\jdoe lone high surrogate",
    "\uDC00CORP\\jdoe lone low surrogate",
    "C:\\Users\\éric\\AppData\\Local\\Temp\\a.ps1",
    "CORP\\averyveryverylongusername_exceeding20 logon",
    "Mail from user.name@corp-example.test to CORP\\svc_backup",
    "Registry set: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders\\Common Startup",
    "ImageLoaded=C:\\Program Files\\Windows Defender\\MpOAV.dll by CORP\\jdoe",
    "USBSTOR\\Disk&Ven_Example",
    "ünïcödé-NAME\\ölaf and ÜNÏ\\bob",
  ];

  it("matches the pre-fix output line by line", () => {
    expect(LINES.map((l) => [extractAccounts(l), learnableAccounts(l)])).toMatchInlineSnapshot(`
      [
        [
          [
            "CORP\\jdoe",
          ],
          [
            "CORP\\jdoe",
          ],
        ],
        [
          [
            "CORP\\svc_7",
          ],
          [
            "CORP\\svc_7",
          ],
        ],
        [
          [
            "𝐀𝐀CORP\\jdoe",
          ],
          [
            "𝐀𝐀CORP\\jdoe",
            "CORP\\jdoe",
          ],
        ],
        [
          [
            "x𝐀bc\\user1",
          ],
          [
            "x𝐀bc\\user1",
            "bc\\user1",
          ],
        ],
        [
          [
            "CORP\\jdoe",
          ],
          [
            "CORP\\jdoe",
          ],
        ],
        [
          [
            "éCORP\\jdoe",
          ],
          [
            "éCORP\\jdoe",
            "CORP\\jdoe",
          ],
        ],
        [
          [
            "ÉquipeA\\marie",
          ],
          [
            "ÉquipeA\\marie",
            "quipeA\\marie",
          ],
        ],
        [
          [
            "٣٤CORP\\admin",
          ],
          [
            "٣٤CORP\\admin",
            "CORP\\admin",
          ],
        ],
        [
          [
            "éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééAB\\user1",
          ],
          [
            "éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééAB\\user1",
            "AB\\user1",
          ],
        ],
        [
          [
            "𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀éCD\\user3",
          ],
          [
            "𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀𝐀éCD\\user3",
            "CD\\user3",
          ],
        ],
        [
          [
            "𝐀𝐀𝐀éCD\\u4",
          ],
          [
            "𝐀𝐀𝐀éCD\\u4",
            "CD\\u4",
          ],
        ],
        [
          [
            "CORP\\jdoe",
          ],
          [
            "CORP\\jdoe",
          ],
        ],
        [
          [
            "CORP\\jdoe",
          ],
          [
            "CORP\\jdoe",
          ],
        ],
        [
          [],
          [],
        ],
        [
          [
            "CORP\\averyveryverylongusername_exceeding20",
          ],
          [
            "CORP\\averyveryverylongusername_exceeding20",
          ],
        ],
        [
          [
            "CORP\\svc_backup",
            "user.name@corp-example.test",
          ],
          [
            "CORP\\svc_backup",
            "user.name@corp-example.test",
          ],
        ],
        [
          [],
          [],
        ],
        [
          [
            "CORP\\jdoe",
          ],
          [
            "CORP\\jdoe",
          ],
        ],
        [
          [],
          [
            "USBSTOR\\Disk",
          ],
        ],
        [
          [
            "ünïcödé-NAME\\ölaf",
          ],
          [
            "ünïcödé-NAME\\ölaf",
            "ÜNÏ\\bob",
          ],
        ],
      ]
    `);
  });

  // The back-read used to be `/[\p{L}\p{N}]+$/u` on the 256 UTF-16 units before the match.
  const reference = (text: string, end: number): string =>
    /[\p{L}\p{N}]+$/u.exec(text.slice(Math.max(0, end - 256), end))?.[0] ?? "";

  it("wordRunBefore equals the old regex back-read on random text", () => {
    const parts = [
      "a",
      "Z",
      "é",
      "Ü",
      ASTRAL,
      "\uD835",
      "\uDC00",
      "1",
      "٣",
      " ",
      "\\",
      "-",
      "_",
      "\u{1F642}",
      ".",
    ];
    const r = lcg(3619);
    for (let n = 0; n < 4000; n++) {
      let text = "";
      const len = Math.floor(r() * 320);
      for (let k = 0; k < len; k++) text += parts[Math.floor(r() * parts.length)];
      const end = Math.floor(r() * (text.length + 1));
      expect(wordRunBefore(text, end)).toBe(reference(text, end));
    }
  });
});

function hostCase(): InvestigationState {
  const s = emptyState("c3619h");
  s.iocs.push(
    ioc("i1", "ip", "198.51.100.23", "malicious"),
    ioc("i2", "domain", "update.evil-example.net", "suspicious"),
    ioc("i3", "hash", "d41d8cd98f00b204e9800998ecf8427e"),
    ioc("i4", "ip", "10.20.30.40", "malicious"), // internal — a conflicted verdict
    ioc("i5", "domain", "ws-dev-01.corp-example.test", "malicious"), // the case's own host
    ioc("i6", "process", "beacon.exe"),
  );
  s.findings.push({
    id: "f1",
    title: "Beacon",
    description: "",
    severity: "High",
    relatedIocs: ["i6"],
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: "2026-03-01T00:00:00Z",
    lastUpdated: "2026-03-01T00:00:00Z",
    status: "open",
  });
  const hosts = [
    "WS-DEV-01",
    "ws-dev-01.corp-example.test",
    "Ws-Dev-01",
    "DC01",
    "dc01.corp-example.test",
    "FS02",
    "203.0.113.5",
    undefined,
    "  ",
  ];
  const descs = [
    "Outbound to 198.51.100.23:443 by CORP\\jdoe",
    "DNS query update.evil-example.net",
    "Hash d41d8cd98f00b204e9800998ecf8427e seen; user CORP\\svc_backup",
    "Connection 10.20.30.40 from beacon.exe",
    "Lateral move to ws-dev-01.corp-example.test via CORP\\admin",
    "Benign heartbeat",
  ];
  for (let i = 0; i < 45; i++) {
    const extra: Partial<ForensicEvent> =
      i % 8 === 0 ? { relatedFindingIds: ["f1"], processName: "beacon.exe" } : {};
    s.forensicTimeline.push(ev(i, hosts[i % hosts.length], descs[i % descs.length], extra));
  }
  return s;
}

describe("rankHosts — same ranking, one asset-graph build (#3619)", () => {
  const aliasIndex = buildHostAliasIndex([], { "ws-dev-01": "ws-dev-01.corp-example.test" });

  it("matches the pre-fix output with an alias index", () => {
    expect(rankHosts(hostCase(), { aliasIndex })).toMatchInlineSnapshot(`
      {
        "ranks": [
          {
            "connectiveIocs": 6,
            "critical": 3,
            "eventIds": [
              "e0",
              "e1",
              "e2",
              "e9",
              "e10",
              "e11",
              "e18",
              "e19",
              "e20",
              "e27",
              "e28",
              "e29",
              "e36",
              "e37",
              "e38",
            ],
            "firstSeen": "2026-03-01T10:00:00Z",
            "high": 3,
            "iocIds": [
              "i6",
              "i1",
              "i2",
              "i3",
              "i4",
              "i5",
            ],
            "lastSeen": "2026-03-03T19:00:00Z",
            "medium": 3,
            "name": "ws-dev-01.corp-example.test",
            "score": 55,
            "techniques": 5,
            "total": 15,
            "type": "host",
          },
          {
            "connectiveIocs": 0,
            "critical": 2,
            "eventIds": [
              "e0",
              "e6",
              "e12",
              "e18",
              "e24",
              "e30",
              "e36",
              "e42",
            ],
            "firstSeen": "2026-03-01T10:00:00Z",
            "high": 2,
            "iocIds": [
              "i6",
              "i1",
            ],
            "lastSeen": "2026-03-07T16:00:00Z",
            "medium": 2,
            "name": "CORP\\jdoe",
            "score": 32,
            "techniques": 7,
            "total": 8,
            "type": "account",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e6",
              "e15",
              "e24",
              "e33",
              "e42",
            ],
            "firstSeen": "2026-03-07T12:00:00Z",
            "high": 1,
            "iocIds": [
              "i1",
              "i4",
              "i6",
            ],
            "lastSeen": "2026-03-07T16:00:00Z",
            "medium": 1,
            "name": "203.0.113.5",
            "score": 28,
            "techniques": 5,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e3",
              "e12",
              "e21",
              "e30",
              "e39",
            ],
            "firstSeen": "2026-03-04T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i4",
              "i6",
              "i1",
            ],
            "lastSeen": "2026-03-04T19:00:00Z",
            "medium": 1,
            "name": "dc01",
            "score": 28,
            "techniques": 5,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e4",
              "e13",
              "e22",
              "e31",
              "e40",
            ],
            "firstSeen": "2026-03-05T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i5",
              "i2",
              "i6",
            ],
            "lastSeen": "2026-03-05T14:00:00Z",
            "medium": 1,
            "name": "dc01.corp-example.test",
            "score": 18,
            "techniques": 0,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 2,
            "critical": 1,
            "eventIds": [
              "e5",
              "e14",
              "e23",
              "e32",
              "e41",
            ],
            "firstSeen": "2026-03-06T11:00:00Z",
            "high": 1,
            "iocIds": [
              "i3",
              "i6",
            ],
            "lastSeen": "2026-03-06T15:00:00Z",
            "medium": 1,
            "name": "fs02",
            "score": 15,
            "techniques": 0,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 0,
            "critical": 2,
            "eventIds": [
              "e4",
              "e10",
              "e16",
              "e22",
              "e28",
              "e34",
              "e40",
            ],
            "firstSeen": "2026-03-02T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i5",
              "i6",
            ],
            "lastSeen": "2026-03-08T16:00:00Z",
            "medium": 1,
            "name": "CORP\\admin",
            "score": 14,
            "techniques": 0,
            "total": 7,
            "type": "account",
          },
          {
            "connectiveIocs": 0,
            "critical": 1,
            "eventIds": [
              "e2",
              "e8",
              "e14",
              "e20",
              "e26",
              "e32",
              "e38",
              "e44",
            ],
            "firstSeen": "2026-03-03T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i3",
              "i6",
            ],
            "lastSeen": "2026-03-09T18:00:00Z",
            "medium": 2,
            "name": "CORP\\svc_backup",
            "score": 10,
            "techniques": 0,
            "total": 8,
            "type": "account",
          },
        ],
        "suggestedWindow": {
          "end": "2026-03-07T16:00:00Z",
          "start": "2026-03-01T10:00:00Z",
        },
        "topHosts": [
          "ws-dev-01.corp-example.test",
          "203.0.113.5",
          "dc01",
          "dc01.corp-example.test",
          "fs02",
        ],
      }
    `);
  });

  it("matches the pre-fix output without an alias index", () => {
    expect(rankHosts(hostCase())).toMatchInlineSnapshot(`
      {
        "ranks": [
          {
            "connectiveIocs": 4,
            "critical": 2,
            "eventIds": [
              "e0",
              "e2",
              "e9",
              "e11",
              "e18",
              "e20",
              "e27",
              "e29",
              "e36",
              "e38",
            ],
            "firstSeen": "2026-03-01T10:00:00Z",
            "high": 2,
            "iocIds": [
              "i6",
              "i1",
              "i3",
              "i4",
            ],
            "lastSeen": "2026-03-03T19:00:00Z",
            "medium": 2,
            "name": "WS-DEV-01",
            "score": 40,
            "techniques": 5,
            "total": 10,
            "type": "host",
          },
          {
            "connectiveIocs": 0,
            "critical": 2,
            "eventIds": [
              "e0",
              "e6",
              "e12",
              "e18",
              "e24",
              "e30",
              "e36",
              "e42",
            ],
            "firstSeen": "2026-03-01T10:00:00Z",
            "high": 2,
            "iocIds": [
              "i6",
              "i1",
            ],
            "lastSeen": "2026-03-07T16:00:00Z",
            "medium": 2,
            "name": "CORP\\jdoe",
            "score": 32,
            "techniques": 7,
            "total": 8,
            "type": "account",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e6",
              "e15",
              "e24",
              "e33",
              "e42",
            ],
            "firstSeen": "2026-03-07T12:00:00Z",
            "high": 1,
            "iocIds": [
              "i1",
              "i4",
              "i6",
            ],
            "lastSeen": "2026-03-07T16:00:00Z",
            "medium": 1,
            "name": "203.0.113.5",
            "score": 28,
            "techniques": 5,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e3",
              "e12",
              "e21",
              "e30",
              "e39",
            ],
            "firstSeen": "2026-03-04T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i4",
              "i6",
              "i1",
            ],
            "lastSeen": "2026-03-04T19:00:00Z",
            "medium": 1,
            "name": "DC01",
            "score": 28,
            "techniques": 5,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 3,
            "critical": 1,
            "eventIds": [
              "e4",
              "e13",
              "e22",
              "e31",
              "e40",
            ],
            "firstSeen": "2026-03-05T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i5",
              "i2",
              "i6",
            ],
            "lastSeen": "2026-03-05T14:00:00Z",
            "medium": 1,
            "name": "dc01.corp-example.test",
            "score": 18,
            "techniques": 0,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 2,
            "critical": 1,
            "eventIds": [
              "e5",
              "e14",
              "e23",
              "e32",
              "e41",
            ],
            "firstSeen": "2026-03-06T11:00:00Z",
            "high": 1,
            "iocIds": [
              "i3",
              "i6",
            ],
            "lastSeen": "2026-03-06T15:00:00Z",
            "medium": 1,
            "name": "FS02",
            "score": 15,
            "techniques": 0,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 2,
            "critical": 1,
            "eventIds": [
              "e1",
              "e10",
              "e19",
              "e28",
              "e37",
            ],
            "firstSeen": "2026-03-02T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i2",
              "i5",
            ],
            "lastSeen": "2026-03-02T19:00:00Z",
            "medium": 1,
            "name": "ws-dev-01.corp-example.test",
            "score": 15,
            "techniques": 0,
            "total": 5,
            "type": "host",
          },
          {
            "connectiveIocs": 0,
            "critical": 2,
            "eventIds": [
              "e4",
              "e10",
              "e16",
              "e22",
              "e28",
              "e34",
              "e40",
            ],
            "firstSeen": "2026-03-02T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i5",
              "i6",
            ],
            "lastSeen": "2026-03-08T16:00:00Z",
            "medium": 1,
            "name": "CORP\\admin",
            "score": 14,
            "techniques": 0,
            "total": 7,
            "type": "account",
          },
          {
            "connectiveIocs": 0,
            "critical": 1,
            "eventIds": [
              "e2",
              "e8",
              "e14",
              "e20",
              "e26",
              "e32",
              "e38",
              "e44",
            ],
            "firstSeen": "2026-03-03T10:00:00Z",
            "high": 1,
            "iocIds": [
              "i3",
              "i6",
            ],
            "lastSeen": "2026-03-09T18:00:00Z",
            "medium": 2,
            "name": "CORP\\svc_backup",
            "score": 10,
            "techniques": 0,
            "total": 8,
            "type": "account",
          },
        ],
        "suggestedWindow": {
          "end": "2026-03-07T16:00:00Z",
          "start": "2026-03-01T10:00:00Z",
        },
        "topHosts": [
          "WS-DEV-01",
          "203.0.113.5",
          "DC01",
          "dc01.corp-example.test",
          "FS02",
        ],
      }
    `);
  });

  it("builds the asset graph once", () => {
    rankHosts(hostCase(), { aliasIndex });
    expect(graphBuilds).toHaveBeenCalledTimes(1);
  });
});

describe("rankConnectiveIocs — a supplied graph changes nothing (#3619)", () => {
  it("equals the result that builds its own graph, scoped and unscoped", () => {
    const s = hostCase();
    const aliasIndex = buildHostAliasIndex([], { "ws-dev-01": "ws-dev-01.corp-example.test" });
    for (const scoped of [s.forensicTimeline, s.forensicTimeline.slice(0, 20)]) {
      const own = rankConnectiveIocs(s, scoped, { max: 50, aliasIndex });
      const graph = buildAssetGraph({ ...s, forensicTimeline: scoped }, undefined, aliasIndex);
      expect(rankConnectiveIocs(s, scoped, { max: 50, aliasIndex, graph })).toEqual(own);
    }
  });
});

describe("scoreIocsFromState — same scores without building the asset graph (#3619)", () => {
  it("equals scoring with the asset graph's host names", () => {
    const s = hostCase();
    const hostNames = new Set(
      buildAssetGraph(s)
        .assets.filter((a) => a.type === "host")
        .map((a) => shortHost(a.name)),
    );
    const expected = scoreIocs(s.iocs, s.forensicTimeline, {
      hostNames,
      nsrlHashes: new Set(),
      whitelistRules: [],
    });
    expect(scoreIocsFromState(s)).toEqual(expected);
    expect(scoreIocsFromState(s)).toMatchInlineSnapshot(`
      {
        "i1": {
          "factors": [
            "intel verdict (1 named origin: VirusTotal) carried by a Medium+ event in this case (current reputation)",
          ],
          "role": "indicator",
          "score": "high",
        },
        "i2": {
          "factors": [
            "intel verdict (1 named origin: VirusTotal) carried by a Medium+ event in this case (current reputation)",
            "seen in a Critical event",
          ],
          "independentTools": 1,
          "role": "indicator",
          "score": "critical",
        },
        "i3": {
          "factors": [
            "seen in a Critical event",
          ],
          "independentTools": 1,
          "role": "indicator",
          "score": "medium",
        },
        "i4": {
          "factors": [
            "threat-intel verdict on the case's OWN/internal infrastructure — most likely stale (current reputation)",
            "seen in a Critical event",
          ],
          "independentTools": 1,
          "role": "indicator",
          "score": "low",
        },
        "i5": {
          "factors": [
            "threat-intel verdict on the case's OWN/internal infrastructure — most likely stale (current reputation)",
            "seen in a Critical event",
          ],
          "independentTools": 1,
          "role": "indicator",
          "score": "low",
        },
        "i6": {
          "factors": [
            "seen in a Critical event",
          ],
          "independentTools": 1,
          "role": "indicator",
          "score": "medium",
        },
      }
    `);
  });

  it("does not build the asset graph", () => {
    scoreIocsFromState(hostCase());
    expect(graphBuilds).not.toHaveBeenCalled();
  });
});
