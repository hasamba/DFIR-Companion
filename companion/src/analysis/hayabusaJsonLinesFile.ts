import { hayabusaJsonRecords, type HayabusaExtracted } from "./hayabusaImport.js";
import { siemRecordFromLine } from "./siemJsonLinesFile.js";
import { readDecodedText, textLines } from "./streamedTextFile.js";

type Row = Record<string, unknown>;

/**
 * A Hayabusa JSON Lines timeline read from disk line by line (#3594), for a file over the whole-read
 * cap — a hunt-wide Velociraptor Hayabusa result released from `drop/_held/` is always one at the
 * default limits. Before this the drop folder and Import-from-path refused such a file.
 *
 * The records are the whole-text parse's, exactly: the caller streams only a file whose first
 * non-blank line is one whole JSON object with more after it (`probeSiemJsonLinesHead`), so the text
 * path takes `extractRecords`' JSON Lines branch; each line here follows that branch's rule
 * (`siemRecordFromLine`); and the rows go through the same JSON record build and script-block rejoin
 * (`hayabusaJsonRecords`). Mapping, host renames, the record ledger and aggregation then run on the
 * records as the text path runs them (`parseHayabusaRecordsYielding`). Null when no line is a record.
 */
export async function readHayabusaJsonLinesFile(
  path: string,
  io: { signal?: AbortSignal; chunkBytes?: number } = {},
): Promise<HayabusaExtracted | null> {
  const rows: Row[] = [];
  for await (const line of textLines(readDecodedText(path, io).chunks)) {
    const rec = siemRecordFromLine(line);
    if (rec) rows.push(rec);
  }
  return rows.length ? { records: hayabusaJsonRecords(rows), format: "json" } : null;
}
