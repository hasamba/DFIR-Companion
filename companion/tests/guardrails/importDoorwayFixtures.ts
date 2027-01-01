// The files importDoorways*.test.ts bring in: one for each kind of outcome an import can have.
import type { Fixture } from "./importDoorways.js";
import { IMPORT_SAMPLES, TAGGED_SAMPLES } from "./importSamples.js";

export const ROWS = ["203.0.113.7", "198.51.100.7"].map((addr, i) => ({
  host: "ACME-WS01",
  addr,
  minute: 10 + i,
}));
const logons = ROWS.map((r) =>
  JSON.stringify({
    "@timestamp": "2026-05-14T12:10:00Z",
    computer_name: r.host,
    event_id: 4624,
    log_name: "Security",
    event_data: { TargetUserName: "alice", IpAddress: r.addr, LogonType: "3" },
  }),
).join("\n");

const leapp = IMPORT_SAMPLES.find((s) => s.kind === "leapp")!;

export const FIXTURES: readonly Fixture[] = [
  // Rows the importer and the content tagger grade up and tag.
  { name: "graded", kind: "siem", file: "process.json", text: TAGGED_SAMPLES[0].render(ROWS) },
  // Nothing above Low: indicators and rows no tagger rule raises.
  { name: "quiet", kind: "siem", file: "logons.ndjson", text: logons },
  // Super-timeline rows only: no forensic row and no indicator (an artifact listing).
  { name: "superonly", kind: "leapp", file: leapp.file, text: leapp.render(ROWS) },
  // Recognised, with no record in it.
  {
    name: "norows",
    kind: "hayabusa",
    file: "timeline.csv",
    text: "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details\n",
  },
  // A JSON shape nothing claims, read as SIEM on a guess.
  {
    name: "guessed",
    kind: "siem",
    file: "events.json",
    text: JSON.stringify(
      ROWS.map((r) => ({ when: "2026-05-14T12:10:00Z", colour: "red", server: r.host, peer: r.addr })),
    ),
  },
  // The last record is cut off mid-way.
  { name: "truncated", kind: "siem", file: "cut.ndjson", text: logons.slice(0, -40) },
  { name: "unrecognised", kind: "siem", file: "notes.json", text: "[1,2,3]" },
  { name: "empty", kind: "siem", file: "empty.txt", text: "\n\n" },
];
