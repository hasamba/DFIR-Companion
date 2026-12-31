// #1265: the `network.source.provenance` stamp. The contract — what edge-observed means, who
// stamps, who must gate, why a category filter cannot substitute — lives in ARCHITECTURE.md
// § "The `network.source.provenance` trust flag". This file is the enforcement, and its SITES /
// EXEMPT / READERS registries are the list of record for who writes and reads the field.
//
// WHAT THIS CHECKS. Every file under src/analysis/ is scanned for `source: { ... address: ... }`
// object literals. Each file that has one must appear in exactly one of two lists below:
//   - SITES: audited edge-observed, every literal must carry the stamp;
//   - EXEMPT: deliberately unstamped, with the reason recorded here, every literal must NOT carry
//     the stamp (so a stamp cannot creep in without revisiting the reason). A mixed file names the
//     address expression of each site that DOES stamp in `stamped`; every other site stays bare.
// A file with such a literal in neither list fails — that is the "new writer forgot to decide"
// case this sweep exists to catch. The registry here, not any prose, is the writer count: the
// audit's own hand-kept total drifted from it on the day it was written (#1314).
//
// WHAT THIS DOES NOT CHECK. It is plain-text, not AST-based: property shorthand (`{ address }`),
// a computed key, or a write routed through a helper that builds the object elsewhere are
// invisible to it, and a stray brace inside a string/comment within the literal can confuse the
// balanced-brace slice. Files outside src/analysis/ are not scanned. It verifies the two literals
// sit together, not that the stamped value is genuinely edge-observed — that judgement is the
// audit's, recorded per site in RECOMMENDATION-1265.md.
//
// READER SIDE (#1313). The writer sweep made every new writer decide; nothing made a new READER
// decide, and #1313 found one reader (dnsEndpointCrossUploadConnJoin.ts) resolving the address to
// a host name through the same resolveIpAtTime call #1265 guarded, with no gate. Every file under
// src/analysis/ that reads the field — property access `source?.address` / `source.address`, or
// the canonical path string "network.source.address" used as a VALUE (a fieldProvenance map KEY is
// a write, not a read) — must appear in READERS as one of:
//   - gated: fail-closes on `provenance === "edge-observed"` — the identity-attribution class,
//     where the address becomes a HOST NAME claim; the guard's presence is asserted;
//   - agnostic: reads the value regardless of provenance, with the reason recorded here — display
//     attributes, join keys, search and already-caveated detections, where a wrong value degrades
//     a lead but never names a host, and where a gate would DROP genuine legacy sensor evidence
//     (Cisco ASA, Security Onion, memory netscan, legacy 4624) to defend against a forged-address
//     producer that does not exist on master; the guard's absence is asserted, so a gate cannot
//     creep in without revisiting the reason;
//   - tracked: the decision is deferred to a named open issue.
// Comments are stripped before scanning, so a header that merely mentions the field is not a read.
// Same plain-text limits as the writer sweep: a read through an intermediate variable
// (`const s = c.network?.source; s?.address`) or a helper is invisible to it.
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { EDGE_OBSERVED_IMPORTERS } from "../../src/analysis/canonicalProvenanceRestamp.js";
import { fileURLToPath } from "node:url";
import path from "node:path";

const ANALYSIS_DIR = fileURLToPath(new URL("../../src/analysis/", import.meta.url));

/** Where a failing sweep sends its author: the one home of the contract, not this file. */
const CONTRACT = 'the contract is ARCHITECTURE.md § "The `network.source.provenance` trust flag"';

/** Audited edge-observed writers: file -> number of `source: { address }` literals it holds.
 * The count makes a file with more than one site require every one to be stamped. */
const SITES: Record<string, number> = {
  // #1267's own audit (12 files)
  "awsImport.ts": 1,
  "awsComputeRow.ts": 1,
  "awsLineage.ts": 1,
  "awsSweeps.ts": 1, // CloudTrail sourceIPAddress, same basis as awsImport; only when the sweep has one address
  "azureStorageLogImport.ts": 1,
  "graphActivityImport.ts": 1, // #3689: Graph activity IPAddress / IpAddress, recorded by Graph's front end
  "cloudActivityImport.ts": 2,
  "gcpRow.ts": 1,
  "googleWorkspaceImport.ts": 2,
  "m365Import.ts": 1,
  "entraAuditImport.ts": 2,
  "exchangeAuditImport.ts": 1,
  "mailboxChain.ts": 1,
  "passwordSprayFanout.ts": 1,
  "mfaFatigue.ts": 1, // #2306 — the success sign-in's IP from the Entra sign-in store, same basis as passwordSprayFanout
  "signInAfterFailures.ts": 1, // #4010 — the success sign-in's IP from the sign-in store, same basis as mfaFatigue
  "dormantMfa.ts": 1, // the registration record's own address, read by readEntraAuditRecord: same field and basis as entraAuditImport
  "namedLocationMfaSkip.ts": 1, // #4011 — the success sign-in's IP from the Entra sign-in store, same basis as mfaFatigue
  // #993/#1156's own Zeek/Squid pair
  "webChainRows.ts": 1,
  "combinedLogImport.ts": 1,
  "appGatewayAccess.ts": 1, // App Gateway access ClientIp — the gateway's immediate TCP peer, same basis as the combined log (#3692)
  "iisLogRow.ts": 1, // IIS c-ip — the TCP peer IIS itself saw; X-Forwarded-For is never written here
  "webFileTransfers.ts": 1, // copies the srcIp of the web rows it counts, and those come only from the three files above
  // Found by this sweep, each verified against the file's own raw-field read (#1265):
  "siemImport.ts": 1, // Windows EVTX IpAddress/SourceIp/SourceAddress — OS kernel-level
  "awsFlowLogImport.ts": 1, // VPC Flow Log srcaddr — AWS network plane
  "azureFlowLogImport.ts": 1, // VNet flow tuple srcIp — Azure network plane (#1294)
  "azureTrafficAnalytics.ts": 1, // traffic analytics flow pair src — Azure network plane (#3693)
  "gcpFlowLogImport.ts": 1, // VPC Flow Log connection.src_ip — Google network plane (#1294)
  "sentinelLinuxImport.ts": 1, // VMConnection (VM Insights) SourceIp — Azure Monitor flow record (#2098)
  "dnsWireRows.ts": 1, // Zeek dns.log id.orig_h
  "exporterFlowImport.ts": 1, // nfdump src4_addr — exporter-observed
  "networkImport.ts": 2, // Zeek notice.log src / Suricata eve src_ip
  "zeekConnFlows.ts": 1, // Zeek conn.log id.orig_h — moved out of networkImport.ts with the flow fold (#3294)
  "smbChainRows.ts": 1, // Suricata smb src_ip
  "tlsSession.ts": 1, // Zeek ssl.log id.orig_h (id.resp_h when flipped) / Suricata src_ip
  "auditdImport.ts": 1, // Linux auditd SOCKADDR saddr= — decoded from the kernel audit record
  "cloudRowCanonical.ts": 2, // #2485 — plain UAL ClientIP and Azure Activity callerIpAddress, the same #1184 basis as m365Import.ts / cloudActivityImport.ts
  "crowdstrikeCanonical.ts": 1, // Falcon sensor RemoteAddressIP4 (logon) / LocalAddressIP4 (connect) — endpoint-sensor-observed, same basis as ECAR (#2592)
  "firewallVpn.ts": 1, // FortiGate remip/srcip and GlobalProtect public IP on a VPN log-in — the gateway's own connection peer (#3237)
  "ecarImport.ts": 1, // ECAR EDR src_ip — endpoint-sensor-observed (already trusted by #1267 as passwordSprayFanout input)
  // Not a writer of addresses — the read-time re-stamp (#1352): copies an existing address from an
  // envelope whose producer.importer is one of the files above (pinned below), and stamps it on their
  // audited basis. Registered here so the stamp it writes is itself asserted.
  "canonicalProvenanceRestamp.ts": 1,
};

/** Files in SITES whose `producer.importer` literals are the re-stamp allowlist's source of truth.
 * passwordSprayFanout.ts forwards its input row's importer (`meta.importer`) and declares none. */
const IMPORTER_ID = /\bimporter:\s*"([^"]+)"/g;
const RESTAMP_FILE = "canonicalProvenanceRestamp.ts";

/** Deliberately unstamped: file -> { occurrences, stamped?, why }. `stamped` lists the `address:`
 * expression of each site in the file that carries the stamp by recorded decision (a mixed file);
 * a site not named there must not stamp, and a name that matches no site is stale. */
const EXEMPT: Record<string, { occurrences: number; stamped?: string[]; why: string }> = {
  "elasticLinuxImport.ts": {
    occurrences: 1,
    why:
      "ECS `source.ip` of a proxy or firewall document (#4164). Elastic pipelines may fill it from a " +
      "forwarded-for header and the document does not say so, so the address can be client-written",
  },
  "canonicalEvent.ts": {
    occurrences: 2,
    stamped: ["logon.sourceIp"],
    why:
      "legacy ForensicEvent -> canonical upgrade path. The generic srcIp branch copies whatever the " +
      "ORIGINAL pre-canonical importer wrote, whose provenance is unknowable at upgrade time — " +
      "fail-closed is the honest answer, and this is the already-disclosed pre-#1265 persisted-data case. " +
      "The logon.sourceIp branch stamps (#1342): a 4624/4625 `IpAddress=` is only ever rendered from the " +
      "Security record's own field (renderer set pinned by hostBinding.test.ts), the basis siemImport.ts stamps on",
  },
};

/** Every `source: { ... }` object-literal slice that contains an `address:` key, found by
 * balanced-brace matching from each `source: {` so a multi-key literal is captured whole
 * regardless of key order. */
function sourceLiterals(source: string): string[] {
  const literals: string[] = [];
  const marker = /source:\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = marker.exec(source))) {
    const start = m.index + m[0].length - 1;
    let depth = 0;
    let end = -1;
    for (let i = start; i < source.length; i++) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}" && --depth === 0) {
        end = i;
        break;
      }
    }
    if (end < 0) throw new Error(`unbalanced source: { literal at offset ${start}`);
    const literal = source.slice(start, end + 1);
    if (/\baddress\s*:/.test(literal)) literals.push(literal);
  }
  return literals;
}

const STAMP = /provenance:\s*"edge-observed"/;
/** The `address:` expression of a `source: { ... }` literal, so a mixed EXEMPT file can name a site. */
const ADDRESS_EXPR = /\baddress\s*:\s*([^,}\s]+)/;
const read = (file: string): string => readFileSync(path.join(ANALYSIS_DIR, file), "utf8");

type ReaderKind = "gated" | "agnostic" | "tracked";

/** Readers of `canonical.network.source.address` (#1313 audit): file -> { kind, why }. */
const READERS: Record<string, { kind: ReaderKind; why: string }> = {
  "proxyWorkstationChain.ts": {
    kind: "gated",
    why: "address -> host name via resolveIpAtTime; the identity-attribution claim #1265 hardened (#1310)",
  },
  "dnsEndpointCrossUploadConnJoin.ts": {
    kind: "gated",
    why: "connection source -> host name via the same resolveIpAtTime call; the lead reports 'this host connected' (#1313)",
  },
  "hostBinding.ts": {
    kind: "gated",
    why: "IP -> workstation-name index (byIp) that both gated readers resolve against; the index side fail-closes on the stamp too since #1292 landed in #1342",
  },
  "trustedSourceMarks.ts": {
    kind: "gated",
    why: "an analyst-marked friendly IP tags the row trusted-activity (hideable, marked to synthesis); a claimed or unstamped address must never confer trust (#2561)",
  },
  "attackerAddressRaise.ts": {
    kind: "gated",
    why: "equality with an address the analyst labelled attacker (#4029), never a host claim; only a stamped address is worded as the source, any other as one the log does not confirm",
  },
  "synthExtensionCompletion.ts": {
    kind: "agnostic",
    why: "prompt-only: reads whether an Azure Activity record carries an address at all, to tell a call's start record from its completion record; the value is not compared or attributed (#4009)",
  },
  "timelineColumns.ts": {
    kind: "agnostic",
    why: "display, sort and CSV of the Source column (#4389): the address the row already states, never a host claim; a value only guessed from the description is left blank",
  },
  "azureCallFold.ts": {
    kind: "agnostic",
    why: "display text: the address one record of an Azure Run Command states, shown on that command's joined row (#4136); the network block is carried whole, stamp included, and never becomes a host claim",
  },
  "azureThreatMerge.ts": {
    kind: "agnostic",
    why: "join key: a traffic analytics flow's own addresses against an NTAIpDetails threat address (#3724); the result is a grade on that flow, never a host claim",
  },
  "dnsCrossUploadConnJoin.ts": {
    kind: "agnostic",
    why: "src|dst address-pair join key against a sensor DNS row's own client|answer; a wrong value yields a spurious pair, never a host claim, and the header already says 'never a proven same-host'",
  },
  "namedLocationCarry.ts": {
    kind: "agnostic",
    why: "display label: the Conditional Access named location an address falls in (#4011); never a host claim, and a claimed address is labelled only as the address the row already shows",
  },
  "loginGraph.ts": {
    kind: "agnostic",
    why: "sourceIp display attribute + risk hint on a parsed logon; it upgrades legacy logons itself to recover exactly this field, so a gate would empty sourceIp for every legacy 4624",
  },
  "cloudMetadataAccess.ts": {
    kind: "agnostic",
    why: "public-address modifier on an ARN-gated High finding with an in-band NAT caveat; falls back to flat e.srcIp, so a canonical-only gate is a no-op",
  },
  "cloudBulkRead.ts": {
    kind: "agnostic",
    why: "grouping/display sourceIp; already falls back to flat e.srcIp and to description parsing — the weakest trust class on purpose",
  },
  "evidenceGraphBuild.ts": {
    kind: "agnostic",
    why: "network_flow edge srcIp -> dstIp:port — a graph of what the records say, mapped through the legacy upgrader itself",
  },
  "accessIndexes.ts": {
    kind: "agnostic",
    why: "sourceAddress display detail on a logon-session index entry (sensitiveAccess.ts), scoped to authentication/logon",
  },
  "kerberoastChain.ts": {
    kind: "agnostic",
    why: "intra-chain address match between a 4769 ticket request and its family rows — an address-to-address cross-match, never a host name",
  },
  "remediationVerify.ts": {
    kind: "agnostic",
    why: "'does this event still mention IOC X' — one of six fields, description included, so weaker fields already count",
  },
  "caseSqliteWorkerSearch.ts": {
    kind: "agnostic",
    why: "search prefilter only: a row with a source address stays a candidate so the read-time 'edge-observed' restamp stays searchable (#1914) — a wider candidate set, never a host claim",
  },
  "huntQueryFields.ts": {
    kind: "agnostic",
    why: "analyst hunt field source.ip (fallback event.srcIp) and the free-text index — analyst search over what the records say",
  },
  "canonicalProvenanceRestamp.ts": {
    kind: "agnostic",
    why: "reads the address only as the presence test for the #1352 re-stamp and never names a host; the trust decision is the importer allowlist, not the value",
  },
  "synthExportCopies.ts": {
    kind: "agnostic",
    why: "an extra must-match field in the export-copy fold key (#3708): two copies of one Azure record carry the same address whatever its provenance, and a mismatch only blocks the fold — it never names a host",
  },
  "synthBusyPeriod.ts": {
    kind: "agnostic",
    why: "the fallback grouping key, for a cloud row naming no account, in the busiest-period density (#3828): it only caps how many of one address's rows count an hour and never names a host",
  },
  "synthSignInSeats.ts": {
    kind: "agnostic",
    why: "half of the account + source address pair key for the out-of-burst sign-in seats (#3733): it only groups a spray's rows into one seat per pair and never names a host",
  },
  "synthEvidence.ts": {
    kind: "agnostic",
    why: "renders the address into the prompt row's <net:src->dst:port> display tag, and only after the flat e.srcIp fallback — the model reads what the record says about a connection, never a host name; a gate would blank the tag for every legacy sensor row and put the model back to reasoning about an unattributed address, which is the #1530 failure this tag exists to fix",
  },
};

/** Fail-closed reader gate, as proxyWorkstationChain.ts writes it. */
const READER_GATE = /provenance\s*===\s*"edge-observed"/;
const MAP_KEY = /"network\.source\.address"\s*:/g;
const PATH_VALUE = /"network\.source\.address"/g;
const PROPERTY_READ = /\bsource\??\.address\b/g;

/** Comment-free source, so a header that mentions the field does not count as a read. */
function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
}

/** Number of reads of `canonical.network.source.address` in a file: property accesses plus the
 * canonical path string used as a value, never a fieldProvenance map key. */
function readCount(source: string): number {
  const code = stripComments(source).replace(MAP_KEY, "");
  const pathReads = (code.match(PATH_VALUE) ?? []).length;
  const propertyReads = (code.replace(PATH_VALUE, "").match(PROPERTY_READ) ?? []).length;
  return pathReads + propertyReads;
}

describe("network.source.address writers decide on provenance (#1265)", () => {
  const files = readdirSync(ANALYSIS_DIR).filter((f) => f.endsWith(".ts"));

  it("every src/analysis file with a source:{address} literal is registered in SITES or EXEMPT", () => {
    const unregistered = files.filter(
      (f) => !(f in SITES) && !(f in EXEMPT) && sourceLiterals(read(f)).length > 0,
    );
    expect(unregistered, `${CONTRACT} — register each file in SITES (stamped) or EXEMPT (with why)`).toEqual(
      [],
    );
  });

  it("nothing in SITES or EXEMPT names a file that no longer has such a literal", () => {
    const stale = [...Object.keys(SITES), ...Object.keys(EXEMPT)].filter(
      (f) => !files.includes(f) || sourceLiterals(read(f)).length === 0,
    );
    expect(stale).toEqual([]);
  });

  for (const [file, occurrences] of Object.entries(SITES)) {
    it(`${file} stamps provenance: "edge-observed" at every address write site`, () => {
      const literals = sourceLiterals(read(file));
      expect(literals.length).toBe(occurrences);
      for (const literal of literals) expect(literal).toMatch(STAMP);
    });
  }

  for (const [file, { occurrences, stamped = [] }] of Object.entries(EXEMPT)) {
    it(`${file} is deliberately unstamped at every address write site not named in stamped`, () => {
      const literals = sourceLiterals(read(file));
      expect(literals.length).toBe(occurrences);
      const exprs = literals.map((literal) => ADDRESS_EXPR.exec(literal)?.[1] ?? "");
      for (const name of stamped) expect(exprs, `stale stamped site ${name} in ${file}`).toContain(name);
      literals.forEach((literal, i) => {
        if (stamped.includes(exprs[i])) expect(literal).toMatch(STAMP);
        else expect(literal).not.toMatch(STAMP);
      });
    });
  }

  it("emailImport.ts does not write canonical.network.source.address at all (#1184's own fix, pinned)", () => {
    expect(sourceLiterals(read("emailImport.ts"))).toEqual([]);
  });

  // #1352: the read-time re-stamp trusts an envelope by its producer.importer. That allowlist is
  // sound only while it is exactly the set of ids the audited writers above declare — an id no
  // SITES file writes would stamp an unaudited producer's rows; an audited writer's id missing from
  // it leaves that writer's pre-stamp rows dropped, the very bug #1352 fixed.
  it("the #1352 re-stamp allowlist is exactly the producer.importer ids the SITES writers declare", () => {
    const declared = new Set<string>();
    for (const file of Object.keys(SITES)) {
      if (file === RESTAMP_FILE) continue;
      for (const m of stripComments(read(file)).matchAll(IMPORTER_ID)) declared.add(m[1]);
    }
    expect([...EDGE_OBSERVED_IMPORTERS].sort()).toEqual([...declared].sort());
  });

  it("no EXEMPT file, and not emailImport.ts, declares an importer id the #1352 re-stamp would trust", () => {
    for (const file of [...Object.keys(EXEMPT), "emailImport.ts"]) {
      for (const m of stripComments(read(file)).matchAll(IMPORTER_ID)) {
        expect(EDGE_OBSERVED_IMPORTERS.has(m[1]), `${file} declares ${m[1]}`).toBe(false);
      }
    }
  });
});

describe("network.source.address readers decide on provenance (#1313)", () => {
  const files = readdirSync(ANALYSIS_DIR).filter((f) => f.endsWith(".ts"));

  it("every src/analysis file that reads the field is registered in READERS", () => {
    const unregistered = files.filter((f) => !(f in READERS) && readCount(read(f)) > 0);
    expect(unregistered, `${CONTRACT} — register each file in READERS as gated, agnostic or tracked`).toEqual(
      [],
    );
  });

  it("nothing in READERS names a file that no longer reads the field", () => {
    const stale = Object.keys(READERS).filter((f) => !files.includes(f) || readCount(read(f)) === 0);
    expect(stale).toEqual([]);
  });

  it("counts code reads only: comments and fieldProvenance map keys are not reads", () => {
    expect(readCount('// c.network?.source?.address\n/* "network.source.address" */\n')).toBe(0);
    expect(readCount("const ip = c.network?.source?.address;")).toBe(1);
    expect(readCount('canonicalPath(event, "network.source.address")')).toBe(1);
    expect(readCount('{ "network.source.address": ["srcIp"] }')).toBe(0);
  });

  for (const [file, { kind }] of Object.entries(READERS)) {
    if (kind === "gated") {
      it(`${file} fail-closes on provenance === "edge-observed" before it names a host`, () => {
        expect(stripComments(read(file))).toMatch(READER_GATE);
      });
    } else {
      it(`${file} is provenance-agnostic by recorded decision (${kind}) and carries no reader gate`, () => {
        expect(stripComments(read(file))).not.toMatch(READER_GATE);
      });
    }
  }
});
