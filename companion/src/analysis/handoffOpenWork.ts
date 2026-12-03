// Open unknowns that live in other panels, brought into the handoff brief (#3239): collection
// requests no import has satisfied yet, and Velociraptor hunts suggested for playbook tasks that
// have not been deployed. Lists are capped like the rest of the brief; the rest are counted.
//
// PURE. Inputs arrive as plain shapes (the route computes them); a section whose input was not
// supplied is absent from the brief, so an older caller (the report section) renders nothing.

import type { Severity } from "./stateTypes.js";
import { SEVERITY_RANK } from "./stateTypes.js";

export interface OpenWorkExtras {
  collections?: readonly { summary: string; host: string; source: string; from: string; question?: string }[];
  hunts?: readonly { title: string; severity: Severity; mode: string; targetHost?: string }[];
}

export interface OpenWorkSections {
  openCollections?: { summary: string; host: string; question?: string }[];
  openCollectionsNotShown?: number;
  huntsNotDeployed?: { title: string; severity: Severity; mode: string; targetHost?: string }[];
  huntsNotDeployedNotShown?: number;
}

const TEXT_MAX = 300;
const clip = (s: string | undefined): string => {
  const t = String(s ?? "")
    .replace(/\s+/g, " ")
    .trim();
  return t.length > TEXT_MAX ? `${t.slice(0, TEXT_MAX - 1)}…` : t;
};

export function openWorkSections(extras: OpenWorkExtras, listMax: number): OpenWorkSections {
  const out: OpenWorkSections = {};
  if (extras.collections) {
    const all = extras.collections.map((c) => ({
      summary: clip(c.summary),
      host: clip(c.host),
      ...(c.question ? { question: clip(c.question) } : {}),
    }));
    out.openCollections = all.slice(0, listMax);
    out.openCollectionsNotShown = Math.max(0, all.length - listMax);
  }
  if (extras.hunts) {
    const all = [...extras.hunts]
      .sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9))
      .map((h) => ({
        title: clip(h.title),
        severity: h.severity,
        mode: h.mode,
        ...(h.targetHost ? { targetHost: clip(h.targetHost) } : {}),
      }));
    out.huntsNotDeployed = all.slice(0, listMax);
    out.huntsNotDeployedNotShown = Math.max(0, all.length - listMax);
  }
  return out;
}
