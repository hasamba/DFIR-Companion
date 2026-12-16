// The two ways an Azure traffic analytics export reaches the builder (#3693): a stored file read from
// disk one line at a time (a 221 MB NTANetAnalytics export is never held as one string), and the whole
// text of a smaller upload. Both feed the same AzureTrafficBuilder record by record, and each record's
// ledger identity is its canonical JSON — so the two paths import the same rows identically.

import { extractRecords } from "./siemImport.js";
import { siemRecordFromLine } from "./siemJsonLinesFile.js";
import { readDecodedText, textLines } from "./streamedTextFile.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import { readFile } from "node:fs/promises";
import {
  AzureTrafficBuilder,
  type AzureTrafficOptions,
  type AzureTrafficParseResult,
} from "./azureTrafficAnalytics.js";

/** Parse an export held as text (JSON Lines, a JSON array, or any shape `extractRecords` reads). */
export async function parseAzureTraffic(
  text: string,
  opts: AzureTrafficOptions = {},
): Promise<AzureTrafficParseResult> {
  const builder = new AzureTrafficBuilder(opts);
  for (const rec of extractRecords(text).records) await builder.add(rec);
  return builder.finish();
}

/**
 * Parse a stored export from disk, one JSON Lines record at a time. A file whose lines yield no record
 * (one pretty-printed JSON document) is read whole after all, as the SIEM streamed parser does.
 */
export async function parseAzureTrafficFile(
  path: string,
  opts: AzureTrafficOptions = {},
  io: { signal?: AbortSignal; chunkBytes?: number } = {},
): Promise<AzureTrafficParseResult> {
  const builder = new AzureTrafficBuilder(opts);
  let records = 0;
  for await (const line of textLines(readDecodedText(path, io).chunks)) {
    const rec = siemRecordFromLine(line);
    if (!rec) continue;
    records++;
    await builder.add(rec);
  }
  if (records === 0) return parseAzureTraffic(decodeImportedText(await readFile(path)), opts);
  return builder.finish();
}
