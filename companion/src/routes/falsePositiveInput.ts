import { FALSE_POSITIVE_REASONS, markerId, type FalsePositiveMarker } from "../analysis/falsePositive.js";
import { isDeterministicFindingId } from "../analysis/responseSchema.js";

/**
 * Request body → false-positive markers, shared by the mark routes (routes/findings.ts) and the preview
 * route (routes/falsePositivePreview.ts, #3233) so a preview reads a body exactly as the save will.
 */
export interface FalsePositiveItemInput {
  kind?: unknown;
  ref?: unknown;
  reason?: unknown;
  note?: unknown;
  label?: unknown;
  markedBy?: unknown;
  /** The id of the finding the mark is put on; kept only for a finding a rule wrote (#4192). */
  findingId?: unknown;
}

const MAX_FINDING_ID_LENGTH = 500;

/** The finding id a mark may carry. An AI finding gets a new id on each run, so its mark has none. */
function ruleFindingId(kind: FalsePositiveMarker["kind"], raw: unknown): string | undefined {
  if (kind !== "finding" || typeof raw !== "string") return undefined;
  const id = raw.trim();
  return id.length <= MAX_FINDING_ID_LENGTH && isDeterministicFindingId(id) ? id : undefined;
}

// Build a marker from one request item (kind/ref/reason/note/label/markedBy/findingId). Returns null when ref is
// empty, or when reason is "other" with no note, so the caller can reject (single) or skip (batch).
export function buildFalsePositiveMarker(item: FalsePositiveItemInput): FalsePositiveMarker | null {
  // A nested value would be saved as the text "[object Object]" and hide nothing the analyst named.
  if ([item?.ref, item?.note, item?.label, item?.markedBy].some((v) => typeof v === "object" && v !== null))
    return null;
  const rawKind = item?.kind;
  const kind: FalsePositiveMarker["kind"] =
    rawKind === "ioc" ? "ioc" : rawKind === "event" ? "event" : "finding";
  const ref = String(item?.ref ?? "").trim();
  if (!ref) return null;
  const rawReason = item?.reason;
  const reason: FalsePositiveMarker["reason"] = (FALSE_POSITIVE_REASONS as readonly string[]).includes(
    String(rawReason),
  )
    ? (rawReason as FalsePositiveMarker["reason"])
    : "other";
  const note = String(item?.note ?? "");
  if (reason === "other" && !note.trim()) return null;
  // Optional human-readable label (e.g. a forensic event's description) so the
  // "False Positives" panel can show something meaningful for opaque ids.
  const label = item?.label != null ? String(item.label) : undefined;
  const markedBy = String(item?.markedBy ?? "").trim() || "anonymous";
  const findingId = ruleFindingId(kind, item?.findingId);
  return {
    id: markerId(kind, ref, findingId),
    kind,
    ref,
    ...(findingId ? { findingId } : {}),
    reason,
    note,
    markedAt: new Date().toISOString(),
    markedBy,
    ...(label ? { label } : {}),
  };
}

/** The batch body ({ items, reason?, note?, markedBy? }) → the valid markers; top-level fields are fallbacks. */
export function buildBatchMarkers(body: unknown): FalsePositiveMarker[] {
  const b = (body ?? {}) as { items?: unknown; reason?: unknown; note?: unknown; markedBy?: unknown };
  const rawItems: FalsePositiveItemInput[] = Array.isArray(b.items) ? b.items : [];
  const fallbackNote = b.note != null ? String(b.note) : "";
  return rawItems
    .map((it) =>
      buildFalsePositiveMarker({
        ...it,
        reason: it?.reason ?? b.reason,
        note: it?.note ?? fallbackNote,
        markedBy: it?.markedBy ?? b.markedBy,
      }),
    )
    .filter((m): m is FalsePositiveMarker => m !== null);
}
