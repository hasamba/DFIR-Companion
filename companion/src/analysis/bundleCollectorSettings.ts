// The "Offline collector" settings of a bundle (#3336): how an offline collector built from it
// encrypts, formats, compresses and names its output. Bundles are GLOBAL and shared across cases, so
// a password is NEVER part of these settings — only the encryption MODE is. The auto password lives
// per case, per build (collectorBuildStore.ts); a password the analyst types is never stored.

export type CollectorEncryption = "auto" | "analyst" | "none";
export type CollectorFormat = "jsonl" | "csv";

export interface BundleCollectorSettings {
  encryption?: CollectorEncryption; // default "auto"
  format?: CollectorFormat; // JSON lines (default) or CSV and JSON
  compression?: number; // 0–9, default 5
  fileNameTemplate?: string; // %Hostname% and %TIMESTAMP% allowed; default Collection-%Hostname%-%TIMESTAMP%
  outputDirectory?: string; // on the host; blank = next to the collector program
  cpuLimit?: number; // percent, 0–100, 0 = no limit
}

export const DEFAULT_COLLECTOR_FILE_TEMPLATE = "Collection-%Hostname%-%TIMESTAMP%";

export const COLLECTOR_DEFAULTS: Required<BundleCollectorSettings> = {
  encryption: "auto",
  format: "jsonl",
  compression: 5,
  fileNameTemplate: DEFAULT_COLLECTOR_FILE_TEMPLATE,
  outputDirectory: "",
  cpuLimit: 0,
};

const MAX_TEMPLATE = 120;
const MAX_DIRECTORY = 260; // MAX_PATH: a folder longer than Windows allows cannot be created anyway

/** A refused collector setting — the bundle editor's input, so the route answers 400 naming it. */
export class CollectorSettingsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CollectorSettingsError";
  }
}

const CONTROL = /[\x00-\x1f\x7f]/;

function intIn(v: unknown, lo: number, hi: number, what: string): number | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < lo || n > hi)
    throw new CollectorSettingsError(`${what} must be a whole number from ${lo} to ${hi}`);
  return n;
}

function fileTemplate(v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined;
  const t = String(v).trim();
  if (!t) return undefined;
  if (t.length > MAX_TEMPLATE)
    throw new CollectorSettingsError(`the output file name is too long (max ${MAX_TEMPLATE} characters)`);
  // A name, not a path: the folder is its own setting, and a separator here would write elsewhere.
  if (CONTROL.test(t) || /[\\/:*?"<>|]/.test(t))
    throw new CollectorSettingsError(
      'the output file name cannot contain \\ / : * ? " < > | or control characters — set the folder separately',
    );
  return t;
}

function directory(v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined;
  const d = String(v).trim();
  if (!d) return undefined;
  if (d.length > MAX_DIRECTORY || CONTROL.test(d))
    throw new CollectorSettingsError(
      `the output folder must be a single line of at most ${MAX_DIRECTORY} characters`,
    );
  return d;
}

/**
 * Validate the collector settings as saved on a bundle. Only what differs from nothing is kept, so a
 * bundle with default settings stays clean on disk. Throws CollectorSettingsError on bad input.
 */
export function sanitizeCollectorSettings(raw: unknown): BundleCollectorSettings | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  const out: BundleCollectorSettings = {};
  if (r.encryption !== undefined && r.encryption !== "") {
    if (r.encryption !== "auto" && r.encryption !== "analyst" && r.encryption !== "none")
      throw new CollectorSettingsError("encryption must be auto, analyst or none");
    out.encryption = r.encryption;
  }
  if (r.format !== undefined && r.format !== "") {
    if (r.format !== "jsonl" && r.format !== "csv")
      throw new CollectorSettingsError("format must be jsonl or csv");
    out.format = r.format;
  }
  const compression = intIn(r.compression, 0, 9, "compression level");
  if (compression !== undefined) out.compression = compression;
  const cpu = intIn(r.cpuLimit, 0, 100, "CPU limit");
  if (cpu !== undefined) out.cpuLimit = cpu;
  const tpl = fileTemplate(r.fileNameTemplate);
  if (tpl) out.fileNameTemplate = tpl;
  const dir = directory(r.outputDirectory);
  if (dir) out.outputDirectory = dir;
  return Object.keys(out).length ? out : undefined;
}

/** The settings a build uses: the bundle's own, with the defaults filled in. */
export function resolveCollectorSettings(
  settings: BundleCollectorSettings | undefined,
): Required<BundleCollectorSettings> {
  return { ...COLLECTOR_DEFAULTS, ...(settings ?? {}) };
}
