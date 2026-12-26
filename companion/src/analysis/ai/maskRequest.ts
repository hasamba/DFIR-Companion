import type { AnalyzeRequest } from "../../providers/provider.js";
import {
  createAnonymizer,
  deriveKnownEntities,
  type AnonPair,
  type Anonymizer,
  type KnownEntities,
} from "../anonymize.js";
import { asAnalystEntities } from "../anonEntities.js";
import { toAnonPolicy, type AnonControl } from "../anonControl.js";
import { keyRowMasker, promotedKeyLines } from "../keyRows.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import { splitAiSpans } from "./aiSpan.js";
import { maskSegments, type AuthoredSpan } from "./presidioAuthoredText.js";
import type { ProviderCallContext } from "./providerCallContext.js";

/**
 * The masking half of the AI-call gate (#418), split out for #2491.
 *
 * The real call (providerCall.ts `prepareCall`) and "Preview what the AI will see" both build the
 * prompt text the provider receives through THIS function. That is the whole guarantee the preview
 * gives: a copy of the masking could show a safer result than the real send and give false
 * assurance, so there is no copy — one function, two callers.
 *
 * What it does, in order: strip the AI-field markers (aiSpan.ts — they never leave the process),
 * load the case's control and policy, and — when anonymization is on — derive the known entities and
 * mask the prompt with the case's anonymizer. Image OCR redaction and the Presidio gate are NOT here:
 * the real path runs them after this, and the preview reports them without running their side
 * effects. Text masking never depends on OCR output: `known` and the anonymizer are built before any
 * image is read, so masking before or after OCR gives the same text.
 */
export interface MaskedRequest {
  readonly control: AnonControl | null;
  readonly policy: ReturnType<typeof toAnonPolicy>;
  /** The prompt with the AI-field markers removed: the clear text. */
  readonly plainPrompt: string;
  /** The text the provider receives. Equal to plainPrompt when anonymization is off. */
  readonly maskedPrompt: string;
  /** Where the AI-written text sits inside maskedPrompt, for the Presidio gate. */
  readonly spans: AuthoredSpan[];
  /** null when anonymization is off for the case. */
  readonly known: KnownEntities | null;
  readonly anon: Anonymizer | null;
  /**
   * The cache prefix as the provider receives it, set only when maskedPrompt starts with it: masked with
   * anonymization on (#2658), the clear prefix with markers removed when it is off (#2675).
   */
  readonly sentCachePrefix?: string;
}

/**
 * Entities found in THIS request's own text that the case state does not know yet (Watson pastes).
 * They are masked for this call only: never saved, never added to auto-discovery. They join the
 * state-derived hosts and usernames, not `custom`, so an analyst's "leave visible" still wins.
 */
export interface PromptEntities {
  readonly hosts: readonly string[];
  readonly usernames: readonly string[];
  /** #3140: parent domains of the hosts above, so the case's internal-domain setting covers them too. */
  readonly internalDomains?: readonly string[];
}

/**
 * An AnalyzeRequest as the AI-call gate accepts it. `promptEntities` rides on the request (not a new
 * positional argument) so every binding of `analyzeRestored` forwards it unchanged; prepareCall
 * strips it before the provider sees the request. `beforeSend` rides the same way: it runs after
 * masking and Presidio, immediately before the send, and a throw stops the send. `maskRows` are rows the
 * prompt holds that are not in the state (raw rows): the masker reads them, and nothing else does (#4277).
 * `maskKeyLines` are key lines the caller read from the whole text the prompt was cut from (#4284).
 */
export type GatedAnalyzeRequest = AnalyzeRequest & {
  promptEntities?: PromptEntities;
  beforeSend?: () => Promise<void>;
  maskRows?: readonly ForensicEvent[];
  maskKeyLines?: readonly string[];
};

const byLenDesc = (a: string, b: string): number => b.length - a.length || a.localeCompare(b);

export function withPromptEntities(known: KnownEntities, extra: PromptEntities | undefined): KnownEntities {
  const domains = extra?.internalDomains ?? [];
  if (!extra || (extra.hosts.length === 0 && extra.usernames.length === 0 && domains.length === 0))
    return known;
  return {
    ...known,
    hosts: [...new Set([...known.hosts, ...extra.hosts])].sort(byLenDesc),
    usernames: [...new Set([...(known.usernames ?? []), ...extra.usernames])].sort(byLenDesc),
    ...(domains.length
      ? { internalDomains: [...new Set([...known.internalDomains, ...domains])].sort(byLenDesc) }
      : {}),
  };
}

/**
 * Watson D6 (review I1): every value an earlier send of the round masked stays known, so it keeps its
 * token on every later send even when this call's entities no longer name it. Hosts, domains and
 * usernames join the known lists; every other value is an exact custom entity.
 */
function withSeedEntities(known: KnownEntities, seed: readonly AnonPair[] | undefined): KnownEntities {
  if (!seed?.length) return known;
  const of = (category: string) => seed.filter((p) => p.category === category).map((p) => p.value);
  const merge = (a: readonly string[] | undefined, b: string[]) =>
    [...new Set([...(a ?? []), ...b])].sort(byLenDesc);
  // Hosts, domains and users go on the lists the account pass reads, never on the custom list: a
  // custom qualifier is masked BEFORE the account pass, which then misses `CORP\\admin` (R1-I1).
  const others = seed
    .filter((p) => !SEED_LISTED.has(p.category))
    .map((p) => ({ value: p.value, category: p.category }));
  return {
    ...known,
    hosts: merge(known.hosts, of("HOST")),
    internalDomains: merge(
      known.internalDomains,
      of("DOMAIN").map((d) => d.toLowerCase()),
    ),
    usernames: merge(known.usernames, of("USER")),
    custom: [...(known.custom ?? []), ...others],
  };
}

const SEED_LISTED: ReadonlySet<string> = new Set(["HOST", "DOMAIN", "USER"]);

/** The case's known entities: derived from the state, Watson's roster, custom and auto-discovered ones. */
export async function knownEntitiesFor(
  ctx: ProviderCallContext,
  caseId: string,
  state: InvestigationState,
  extra?: PromptEntities,
): Promise<KnownEntities> {
  // Watson's roster (H3): raw-only names an applied Watson item may carry into any prompt.
  const rawNames = ctx.opts.rawNamesStore ? await ctx.opts.rawNamesStore.load(caseId) : undefined;
  const known = withPromptEntities(withPromptEntities(deriveKnownEntities(state), extra), rawNames);
  const custom = ctx.opts.customEntitiesStore ? await ctx.opts.customEntitiesStore.load(caseId) : [];
  // Auto-discovered screenshot entities are tokenized too; suppressed ones are never tokenized.
  const disc = ctx.opts.discoveredStore
    ? await ctx.opts.discoveredStore.load(caseId)
    : { discovered: [], suppressed: [] };
  known.custom = [...asAnalystEntities(custom), ...disc.discovered]; // #3105: the analyst's are flagged
  known.suppressed = disc.suppressed;
  return known;
}

/**
 * The case's masker: its control and policy and — when anonymization is on — its known entities and
 * anonymizer. THE one place that builds them (#2515): `maskRequest` (every gated AI call and the
 * preview), the import pre-scan and the Jev routes all come here. `mask` is the anonymizer's own
 * `apply`, or the identity function when anonymization is off for the case. Writes nothing.
 */
export interface CaseMasker {
  readonly control: AnonControl | null;
  readonly policy: ReturnType<typeof toAnonPolicy>;
  /** null when anonymization is off for the case. */
  readonly known: KnownEntities | null;
  readonly anon: Anonymizer | null;
  readonly mask: (text: string) => string;
}

export async function caseMasker(
  ctx: ProviderCallContext,
  caseId: string,
  state: InvestigationState,
  extra?: PromptEntities,
  seed?: readonly AnonPair[], // Watson D6: an earlier send's pairs, so its tokens keep their meaning
  identity?: readonly AnonPair[], // #2657: the case's saved map, as read under its lock by a send
  maskRows: readonly ForensicEvent[] = [], // #4277: read for key lines only, never put in a prompt
  maskKeyLines: readonly string[] = [], // #4284: textKeyLines of the texts behind the prompt
): Promise<CaseMasker> {
  const control = ctx.opts.anonStore ? await ctx.opts.anonStore.load(caseId) : null;
  const policy = toAnonPolicy(control);
  // Off: no entity list is read at all, and Presidio (which needs `known`) does not run either.
  if (!policy.enabled) return { control, policy, known: null, anon: null, mask: (t) => t };
  const known = withSeedEntities(await knownEntitiesFor(ctx, caseId, state, extra), seed);
  // The saved map picks WHICH token a masked value gets, never whether it is masked (#2657). A reader
  // with no lock (preview, Jev, the import pre-scan) reuses the saved tokens; its new ones are its own.
  const saved = identity ?? (ctx.opts.anonMapStore ? (await ctx.opts.anonMapStore.load(caseId)).pairs : []);
  const base = createAnonymizer(policy, known, seed, saved);
  // #4277: a key printed one row per line has no BEGIN line beside its body lines in a prompt, so the
  // rows (or the whole source text) say which text is a key line. Hidden one way, before the anonymizer.
  const rows = [...state.forensicTimeline, ...maskRows];
  // #4291: a promoted row can hold a key line whose BEGIN row stayed in the super-timeline.
  const hide = policy.redactSecrets ? keyRowMasker(rows, [...maskKeyLines, ...promotedKeyLines(rows)]) : null;
  const anon: Anonymizer = hide ? { ...base, apply: (t) => base.apply(hide(t)) } : base;
  return { control, policy, known, anon, mask: (t) => anon.apply(t) };
}

/** Mask one request's user prompt exactly as the provider will receive it. Writes nothing. */
export async function maskRequest(
  ctx: ProviderCallContext,
  caseId: string,
  state: InvestigationState,
  req: Pick<
    GatedAnalyzeRequest,
    "userPrompt" | "promptEntities" | "cachePrefix" | "maskRows" | "maskKeyLines"
  > & {
    anonSeed?: readonly AnonPair[];
    anonIdentity?: readonly AnonPair[];
  },
): Promise<MaskedRequest> {
  const { promptEntities: extra, anonSeed, anonIdentity, maskRows, maskKeyLines } = req;
  const m = await caseMasker(ctx, caseId, state, extra, anonSeed, anonIdentity, maskRows, maskKeyLines);
  const { control, policy, known, anon, mask } = m;
  // The AI-field markers (aiSpan.ts) come out first, whatever happens next: nothing is sent with them.
  const segments = splitAiSpans(req.userPrompt);
  const plainPrompt = segments.map((sg) => sg.text).join("");
  const prefix = req.cachePrefix && req.userPrompt.startsWith(req.cachePrefix) ? req.cachePrefix : "";
  if (!known || !anon) {
    // #2675: off, the provider gets clear text anyway, so the clear prefix (markers removed) is cached.
    const clearPrefix = prefix
      ? splitAiSpans(prefix)
          .map((sg) => sg.text)
          .join("")
      : "";
    const cached = clearPrefix && plainPrompt.startsWith(clearPrefix) ? { sentCachePrefix: clearPrefix } : {};
    return {
      control,
      policy,
      plainPrompt,
      maskedPrompt: plainPrompt,
      spans: [],
      known: null,
      anon: null,
      ...cached,
    };
  }
  // #2658: the cacheable prefix is masked FIRST, with this same anonymizer, so the full prompt below gives
  // its leading text the very same tokens. It is kept only when the masked prompt really starts with it.
  const maskedPrefix = prefix ? maskSegments(splitAiSpans(prefix), mask).masked : "";
  // Mask FIRST, then let Presidio look at the result. It never sees a real hostname, IP,
  // username, email, SID or secret — only what our own detectors could not find.
  const { masked, spans } = maskSegments(segments, mask);
  const cached = maskedPrefix && masked.startsWith(maskedPrefix) ? { sentCachePrefix: maskedPrefix } : {};
  return { control, policy, plainPrompt, maskedPrompt: masked, spans, known, anon, ...cached };
}

/**
 * A real send's masking (#2657): under the case's masking-map lock when the map is wired, so the tokens
 * this send mints are saved before any other call can mint, and the token sent is the token saved. The
 * preview and the pre-scans call maskRequest directly and write nothing.
 */
export function withSendMasking<T>(
  ctx: ProviderCallContext,
  caseId: string,
  mask: (identity: readonly AnonPair[] | undefined) => Promise<{ anon: Anonymizer | null; result: T }>,
): Promise<T> {
  const store = ctx.opts.anonMapStore;
  if (!store) return mask(undefined).then((r) => r.result);
  return store.withAnonMap(caseId, (identity) => mask(identity));
}
