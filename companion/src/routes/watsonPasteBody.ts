import { WATSON_PASTE_MAX_BYTES } from "../analysis/ai/watson/pasteSearch.js";
import { decodeImportedText } from "../ingest/decodeText.js";

// The body of POST /cases/:id/watson/paste (#3243). Typed or pasted text arrives as `text`: it has
// no original file, so the stored copy is that text as UTF-8. An attached file arrives as
// `fileBase64`: its bytes are the evidence, so they are stored and hashed exactly as they are,
// and only the parse, the line count and Watson's prompt use the BOM-aware decoded text.

export interface PasteBody {
  /** The text Watson reads and the importer parses. */
  text: string;
  /** The size of what is stored: the original file's bytes, or the UTF-8 text. */
  bytes: number;
  /** An attached file's original bytes, stored verbatim. Absent for typed text. */
  original?: Buffer;
}

export interface PasteBodyRefusal {
  status: number;
  error: string;
}

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const UNREADABLE = "The attached file could not be read.";
const TEXT_REQUIRED = "text is required";
const tooLarge = (): PasteBodyRefusal => ({
  status: 413,
  error: `The pasted text is larger than ${WATSON_PASTE_MAX_BYTES} bytes.`,
});

/** Read the text or the attached file from a paste body, or say why it is refused. */
export function readPasteBody(body: unknown): PasteBody | PasteBodyRefusal {
  const b = (body ?? {}) as Record<string, unknown>;
  if (typeof b.fileBase64 === "string" && b.fileBase64) return readAttachment(b.fileBase64);
  const text = typeof b.text === "string" ? b.text : "";
  if (!text.trim()) return { status: 400, error: TEXT_REQUIRED };
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > WATSON_PASTE_MAX_BYTES) return tooLarge();
  return { text, bytes };
}

function readAttachment(b64: string): PasteBody | PasteBodyRefusal {
  if (b64.length % 4 !== 0 || !BASE64.test(b64)) return { status: 400, error: UNREADABLE };
  const original = Buffer.from(b64, "base64");
  if (!original.length) return { status: 400, error: UNREADABLE };
  if (original.length > WATSON_PASTE_MAX_BYTES) return tooLarge();
  const text = decodeImportedText(original);
  if (!text.trim()) return { status: 400, error: TEXT_REQUIRED };
  return { text, bytes: original.length, original };
}

export const isPasteRefusal = (r: PasteBody | PasteBodyRefusal): r is PasteBodyRefusal => "status" in r;
