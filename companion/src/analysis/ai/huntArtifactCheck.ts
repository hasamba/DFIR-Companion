// #3211: fleet ("Suggest hunts") and technique hunts are written by the model without the server's
// artifact list, so a VQL that calls `Artifact.<Name>()` may name an artifact the connected
// Velociraptor server does not have. Velociraptor refuses that query at compile, and the analyst sees
// a failed launch. This is the deterministic check that runs AFTER the model answers: the hunt is kept,
// but each artifact it calls that is not in the server's client artifact catalog is listed on it, so
// the dashboard can say so and hold Deploy until the analyst edits the VQL.
//
// Pure: no I/O. The route fetches the catalog (routes/huntArtifactFlags.ts).
import { tokenizeVql, type VqlToken } from "./watson/velo/vqlTokens.js";

/**
 * The artifact names a VQL CALLS — `Artifact.Windows.System.Pslist(...)` gives
 * "Windows.System.Pslist" — once each, in order of first use.
 *
 * Uses the VQL tokenizer, so a name inside a string literal or a comment is not a call, and a comment
 * between the name and its `(` does not hide one. A VQL the tokenizer cannot classify gives [] — the
 * check is inconclusive there, and an inconclusive check never flags (a false flag blocks Deploy).
 */
export function artifactRefs(vql: string): string[] {
  const res = tokenizeVql(String(vql ?? ""));
  if (!res.ok) return [];
  const names: string[] = [];
  const toks = res.tokens;
  for (let i = 0; i < toks.length; i++) {
    const call = artifactCallAt(toks, i);
    if (call && !names.includes(call)) names.push(call);
  }
  return names;
}

/** The artifact name when `Artifact . A . B ... (` starts at token `i`, else undefined. */
function artifactCallAt(toks: readonly VqlToken[], i: number): string | undefined {
  if (toks[i].kind !== "ident" || toks[i].text !== "Artifact") return undefined;
  if (i > 0 && isPunct(toks[i - 1], ".")) return undefined; // `x.Artifact.Foo(` is a field, not the plugin
  const parts: string[] = [];
  let j = i + 1;
  while (isPunct(toks[j], ".") && toks[j + 1]?.kind === "ident") {
    parts.push(toks[j + 1].text);
    j += 2;
  }
  return parts.length && isPunct(toks[j], "(") ? parts.join(".") : undefined;
}

const isPunct = (t: VqlToken | undefined, text: string): boolean => t?.kind === "punct" && t.text === text;

/** A hunt suggestion, flagged when it calls artifacts the server's catalog does not list. */
export type ArtifactFlagged<T> = T & { unknownArtifacts?: string[] };

/**
 * Flag each suggestion that calls an artifact missing from `serverNames` (the server's FULL client
 * artifact catalog, never the 150-name prompt cap). Exact spelling: Velociraptor looks artifacts up
 * by exact name. Returns new objects; the hunt is kept either way. An empty `serverNames` means no
 * list could be read (not connected, or the read failed) and flags nothing.
 */
export function flagUnknownArtifacts<T extends { vql: string }>(
  suggestions: readonly T[],
  serverNames: readonly string[],
): ArtifactFlagged<T>[] {
  if (!serverNames.length) return suggestions.map((s) => ({ ...s }));
  const known = new Set(serverNames);
  return suggestions.map((s) => {
    const missing = artifactRefs(s.vql).filter((n) => !known.has(n));
    return missing.length ? { ...s, unknownArtifacts: missing } : { ...s };
  });
}

/** True when any suggestion calls an artifact — only then is the server's catalog worth reading. */
export function anyArtifactCall(suggestions: readonly { vql: string }[]): boolean {
  return suggestions.some((s) => artifactRefs(s.vql).length > 0);
}
