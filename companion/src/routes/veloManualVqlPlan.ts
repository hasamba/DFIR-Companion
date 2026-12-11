/**
 * "Copy as VQL" (Fleet Collection bundle card): the hunt or offline collector of a bundle as a program
 * the analyst pastes into a Velociraptor notebook, for a companion with no connection to the server.
 * This module builds the program, the steps and the notes. It never calls Velociraptor.
 *
 * WHAT IS LOST WITHOUT A CONNECTION, AND SAID: the companion cannot read the server's artifact
 * definitions, so a time window reaches only artifacts whose date parameters were saved on the bundle;
 * it cannot follow or collect the hunt; it cannot apply the bundle's hunt filters, and a hunt export
 * zip does not carry the bundle's super-timeline-only setting (the analyst chose a warning for that).
 */
import { randomBytes, randomUUID } from "node:crypto";
import type { ArtifactBundle as StoredBundle } from "../analysis/artifactBundleStore.js";
import { resolveCollectorSettings } from "../analysis/bundleCollectorSettings.js";
import { bundleHuntOs, bundleOsLabel, type BundleOs } from "../analysis/bundleOs.js";
import type { CollectorArch, CollectorBuild } from "../analysis/collectorBuildStore.js";
import { buildTimeScopePlan, type TimeScope } from "../analysis/veloTimeScope.js";
import { GENERIC_COLLECTOR_OS, initialCollectorOs } from "../integrations/velociraptor/collectorProgram.js";
import {
  buildCollectorEnv,
  buildIdSuffix,
  generateCollectorPassword,
} from "../integrations/velociraptor/collectorSpec.js";
import { osLeftOutNote } from "../integrations/velociraptor/huntTarget.js";
import { bundleHuntParts } from "../integrations/velociraptor/huntProgram.js";
import { manualCollectorProgram, manualHuntProgram } from "../integrations/velociraptor/manualVql.js";
import { runBundleTimings } from "./runBundleTimings.js";
import {
  analystPassword,
  buildEncryption,
  CollectorRequestError,
  NO_OS_REASON,
  resolveWindow,
} from "./veloCollectorBuild.js";

/** A bundle already scoped to its OS (scopeBundleToOs). */
export type ArtifactBundle = StoredBundle & { osExcludedArtifacts: string[] };

export interface ManualVqlAnswer {
  vql: string;
  steps: string[];
  notes: string[];
}

const PASTE_STEP =
  "In the Velociraptor GUI open Notebooks, create a notebook, add a VQL cell, paste this program into it and run it once. Running it again starts a second one.";
const LEFT_OUT_STEP =
  "If a table lists artifacts that are not on this server, they were left out. Every other artifact still runs.";
const PASSWORD_NOTE =
  "The program holds the collection password (base64-encoded, not encrypted). Anyone who can read the notebook can read it: delete the cell, or the notebook, after the build.";

/** The bundle's time window, through only the date parameters saved on the bundle (no server to read). */
function scopedParams(bundle: ArtifactBundle, scope: TimeScope | undefined) {
  if (!scope) return { params: bundle.params, notes: [] as string[] };
  const plan = buildTimeScopePlan({
    artifacts: bundle.artifacts,
    definitions: [], // offline: nothing to auto-detect from
    scope,
    corrections: bundle.timeScopeParamNames,
    bundleParams: bundle.params,
  });
  const note = plan.scoped.length
    ? `Time window sent to ${plan.scoped.length} of ${bundle.artifacts.length} artifact(s), through the date parameters saved on this bundle. The others collect all time: without the server, DFIR Companion cannot read their date parameters.`
    : "Time window not applied: without the server, DFIR Companion cannot read the artifacts' date parameters, and this bundle has none saved. Every artifact collects all time.";
  return { params: plan.params, notes: [note] };
}

function commonNotes(bundle: ArtifactBundle): string[] {
  const notes: string[] = [];
  const filtered = Object.keys(bundle.filters ?? {});
  if (filtered.length)
    notes.push(
      `Hunt filters are not applied (${filtered.length} artifact(s): ${filtered.join(", ")}): the results hold every row.`,
    );
  if (bundle.osExcludedArtifacts.length)
    notes.push(`${bundle.osExcludedArtifacts.length} artifact(s) for another OS are left out.`);
  if (bundle.upstream)
    notes.push(
      "The LTH artifacts on the server are not updated first, and no LTH notebooks are built: the program uses the artifacts the server already has.",
    );
  return notes;
}

const labelList = (raw: unknown): string[] =>
  (Array.isArray(raw) ? raw : String(raw ?? "").split(","))
    .map((l) => String(l ?? "").trim())
    .filter(Boolean);

/** The hunt Run would start, as a notebook program. Throws HuntSpecError / CollectorRequestError (400). */
export function manualHuntAnswer(bundle: ArtifactBundle, body: Record<string, unknown>): ManualVqlAnswer {
  const timeScope = resolveWindow(body.timeScope);
  const { timeoutSeconds, expirySeconds, cpuLimit } = runBundleTimings(bundle, body);
  const scoped = scopedParams(bundle, timeScope);
  const parts = bundleHuntParts({
    artifacts: bundle.artifacts,
    description: bundle.name,
    target: {
      includeLabels: labelList(body.includeLabels),
      excludeLabels: labelList(body.excludeLabels),
      os: bundleHuntOs(bundle, body.os),
    },
    timeoutSeconds,
    cpuLimit,
    expirySeconds,
    params: scoped.params,
  });
  const notes = [
    ...(bundle.superTimelineOnly
      ? [
          "This bundle is set to super-timeline only, but a hunt export zip does not carry that setting: its rows are imported into the forensic timeline. To keep the setting, use the offline collector with a random password.",
        ]
      : []),
    ...(parts.targeting.osLeftOut ? [`Target: ${osLeftOutNote(parts.targeting.osLeftOut)}.`] : []),
    ...scoped.notes,
    ...commonNotes(bundle),
    "DFIR Companion does not follow this hunt: it does not collect, import or analyse the results by itself.",
  ];
  return {
    vql: manualHuntProgram(parts),
    steps: [
      PASTE_STEP,
      LEFT_OUT_STEP,
      "The last table gives the hunt ID. When the hunt is done, open it under Hunts, prepare the full download of its results on the Overview tab, and download the zip.",
      "Bring the zip to this machine and import it into this case: the Import button, or the case's drop folder.",
    ],
    notes,
  };
}

export interface ManualCollector {
  answer: ManualVqlAnswer;
  build: CollectorBuild;
  password?: string; // the AUTO password, returned once
}

/** The collector Create collector would build, plus the record that lets its zip import. */
export function manualCollector(
  bundle: ArtifactBundle,
  body: Record<string, unknown>,
  who: { createdBy: string; serverSetId: string },
): ManualCollector {
  if (!bundle.os) throw new CollectorRequestError(400, NO_OS_REASON);
  const arch = String(body.arch ?? "");
  const first = initialCollectorOs(bundle.os, arch);
  if (!first) throw new CollectorRequestError(400, `"${arch}" is not a CPU type for this bundle's OS`);
  const collectorOs = body.generic === true ? GENERIC_COLLECTOR_OS : first; // macOS is always Generic
  const kind = collectorOs === GENERIC_COLLECTOR_OS ? "package" : "embedded";
  const base = resolveCollectorSettings(bundle.collector);
  const settings = { ...base, encryption: buildEncryption(body.encryption, base) };
  const password =
    settings.encryption === "analyst"
      ? analystPassword(body.password)
      : settings.encryption === "auto"
        ? generateCollectorPassword(randomBytes)
        : undefined;
  const timeScope = resolveWindow(body.timeScope);
  const scoped = scopedParams(bundle, timeScope);
  const buildId = randomUUID();
  const outputFileTemplate = `${settings.fileNameTemplate}${buildIdSuffix(buildId)}`;
  const env = buildCollectorEnv({
    collectorOs,
    artifacts: bundle.artifacts,
    parameters: scoped.params,
    settings,
    outputFileTemplate,
    timeoutSeconds: bundle.timeoutSeconds,
    password,
  });
  const build: CollectorBuild = {
    buildId,
    bundleId: bundle.id,
    bundleName: bundle.name,
    os: bundle.os,
    arch: arch as CollectorArch,
    collectorOs,
    kind,
    manual: true,
    artifacts: [...bundle.artifacts],
    superTimelineOnly: bundle.superTimelineOnly === true,
    ...(timeScope ? { timeScope } : {}),
    encryption: settings.encryption,
    format: settings.format,
    outputFileTemplate,
    filtersNotApplied: Object.keys(bundle.filters ?? {}),
    osExcludedArtifacts: bundle.osExcludedArtifacts,
    serverSetId: who.serverSetId,
    state: "ready",
    createdAt: new Date().toISOString(),
    createdBy: who.createdBy,
  };
  return {
    answer: {
      vql: manualCollectorProgram(env),
      steps: collectorSteps(bundle.os, kind),
      notes: [
        ...(password ? [PASSWORD_NOTE] : []),
        ...collectorNotes(bundle, settings.encryption),
        ...scoped.notes,
        ...commonNotes(bundle),
      ],
    },
    build,
    ...(settings.encryption === "auto" ? { password } : {}),
  };
}

function collectorSteps(bundleOs: BundleOs, kind: "embedded" | "package"): string[] {
  const os = bundleOsLabel(bundleOs);
  const run =
    kind === "package"
      ? `This is Velociraptor's Generic collector: a package file plus the Velociraptor program that runs it. Download the ${os} Velociraptor program of the server's version (the server's Tools page, or github.com/Velocidex/velociraptor/releases; check its SHA-256), put both in one folder on the endpoint and run: <program> -- --embedded_config <package> (as administrator / with sudo).`
      : `Run the collector on the ${os} endpoint as administrator (sudo on Linux).`;
  return [
    PASTE_STEP,
    LEFT_OUT_STEP,
    "The last table gives the flow ID. Open Server Artifacts, select that Server.Utils.CreateCollector flow and download the collector from Uploaded Files.",
    ...(kind === "embedded"
      ? [
          "If the cell log says the config file is too large to embed, copy the VQL again with Generic collector chosen.",
        ]
      : []),
    run,
    "Bring the returned Collection zip to this machine and import it into this case: the Import button, or the case's drop folder.",
  ];
}

function collectorNotes(bundle: ArtifactBundle, encryption: string): string[] {
  const notes = [
    encryption === "auto"
      ? "The random password is saved in this case: DFIR Companion opens the returned zip with it on import."
      : encryption === "analyst"
        ? "Your own password is not saved: you will be asked for it when you import the returned zip."
        : "No password: the returned zip is not encrypted.",
  ];
  if (bundle.superTimelineOnly && encryption !== "auto")
    notes.push(
      "This bundle is set to super-timeline only. Only a random password lets DFIR Companion confirm on import that the zip came from this collector, so with this choice its rows go into the forensic timeline.",
    );
  return notes;
}
