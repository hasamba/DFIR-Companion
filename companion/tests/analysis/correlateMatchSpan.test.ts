import { describe, it, expect } from "vitest";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { correlateEvents, eventPath } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// The text a web attack matched is the client's own (#4302): a path in it is no file of the row.
// Synthetic requests only.

const FILE = "/var/backups/site/export.sql.gz";

const fileEvent = {
  id: "e1",
  timestamp: "2026-05-14T19:00:01.000Z",
  severity: "High",
  description: "File created",
  path: FILE,
  asset: "WEB01",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: ["edr.json"],
  sources: ["EDR"],
} as unknown as ForensicEvent;

const webRow = (event: object): ForensicEvent => ({ ...event, id: "w1", asset: "WEB01" }) as ForensicEvent;

describe("the matched text of a web attack is not read as an artifact (#4302)", () => {
  const query = "a=1%3Bcat%20/var/backups/site/export.sql.gz";
  const rows = {
    "combined log": () =>
      parseCombinedLog(
        `203.0.113.7 - - [14/May/2026:19:00:00 +0000] "GET /x.php?${query} HTTP/1.1" 200 5 "-" "curl/8"`,
      ).events[0],
    "IIS log": () =>
      parseCombinedLog(
        [
          "#Software: Microsoft Internet Information Services 10.0",
          "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken",
          `2026-05-14 19:00:00 10.0.0.5 GET /x.php ${query} 80 - 203.0.113.7 curl/8 200 0 0 5`,
        ].join("\n"),
      ).events[0],
  };
  for (const [name, read] of Object.entries(rows))
    it(`keeps a row of the ${name} apart from the file event`, () => {
      const web = webRow(read());
      expect(web.description).toContain(`match: "${";"}cat ${FILE}`);
      expect(eventPath(web)?.path).not.toBe(FILE);
      expect(correlateEvents([web, fileEvent])).toHaveLength(2);
    });
});
