// Orchestrates a Companion finding → Jira issue push. Re-push is idempotent by remembering the
// created issue key per (caseId, findingId) in a per-case store.

import { getEffectiveSeverity, type Finding } from "../../analysis/stateTypes.js";
import { JiraApiError, type JiraClientLike, type JiraIssueRef } from "./jiraClient.js";
import { ticketSeverityLines } from "../ticketSeverity.js";

export interface JiraPushInput {
  caseId: string;
  projectKey: string;
  issueType?: string;
  finding: Finding;
}

export interface JiraPushResult {
  created: boolean;
  updated: boolean;
  issue: JiraIssueRef;
  warnings: string[];
}

export interface JiraExportStoreLike {
  load(caseId: string): Promise<{ issueRefs: Record<string, JiraIssueRef>; lastExportedAt: string }>;
  save(caseId: string, refs: Record<string, JiraIssueRef>): Promise<void>;
}

// Map Companion severity to Jira priority names. Info maps to a real priority (#3199): an omitted
// priority would leave an already-open ticket at its old, higher priority on re-push.
function jiraPriority(severity: string): string | undefined {
  switch (severity.toLowerCase()) {
    case "critical":
      return "Highest";
    case "high":
      return "High";
    case "medium":
      return "Medium";
    case "low":
      return "Low";
    case "info":
      return "Lowest";
    default:
      return undefined;
  }
}

function issueSummary(caseId: string, finding: Finding): string {
  return `[DFIR ${caseId}] ${finding.title}`.slice(0, 255);
}

function issueDescription(finding: Finding, _caseId: string): string {
  const lines = [
    `Finding ID: ${finding.id}`,
    ...ticketSeverityLines(finding),
    `Confidence: ${finding.confidence ?? "unknown"}`,
    `MITRE: ${finding.mitreTechniques.join(", ") || "none"}`,
    `IOCs: ${finding.relatedIocs.join(", ") || "none"}`,
    "",
    finding.description,
  ];
  return lines.join("\n");
}

// The project a saved ref belongs to. Refs saved before #3196 carry no projectKey, so read it from
// the issue key (Jira keys are PROJECT-N).
function refProject(ref: JiraIssueRef): string {
  if (ref.projectKey) return ref.projectKey;
  const dash = ref.key.lastIndexOf("-");
  return dash > 0 ? ref.key.slice(0, dash) : "";
}

// A saved ref may be updated only in the same project on the same Jira site (#3196). Jira cannot
// move an issue between projects on edit, so a different project (or site) means a new issue.
// The site check is skipped when either side does not know its site.
function canUpdateRef(ref: JiraIssueRef, projectKey: string, siteUrl: string | undefined): boolean {
  if (refProject(ref).toLowerCase() !== projectKey.toLowerCase()) return false;
  if (!siteUrl || !ref.url) return true;
  return ref.url.startsWith(`${siteUrl.replace(/\/+$/, "")}/`);
}

// Update the remembered issue, or answer null when Jira says it is gone (#3792): a deleted issue
// (or one the token can no longer browse) answers 404 on every retry, so the finding could never
// be pushed again. Every other failure still throws.
async function updateUnlessGone(
  client: JiraClientLike,
  target: string,
  body: Parameters<JiraClientLike["updateIssue"]>[1],
): Promise<JiraIssueRef | null> {
  try {
    return await client.updateIssue(target, body);
  } catch (err) {
    if (err instanceof JiraApiError && err.kind === "notfound") return null;
    throw err;
  }
}

export async function pushFindingToJira(
  client: JiraClientLike,
  store: JiraExportStoreLike,
  input: JiraPushInput,
): Promise<JiraPushResult> {
  const warnings: string[] = [];
  const existing = await store.load(input.caseId);
  const previous = existing.issueRefs[input.finding.id];

  // Auth check.
  await client.me();

  const body = {
    projectKey: input.projectKey,
    issueType: input.issueType,
    summary: issueSummary(input.caseId, input.finding),
    description: issueDescription(input.finding, input.caseId),
    priority: jiraPriority(getEffectiveSeverity(input.finding)),
    labels: ["dfir-companion", input.caseId],
  };

  // Re-push UPDATES the issue we created for this finding (by remembered key) instead of
  // duplicating it — the same contract as the ClickUp playbook push.
  const target = previous ? previous.key || previous.id : "";
  const sameProject = Boolean(previous && target && canUpdateRef(previous, input.projectKey, client.siteUrl));
  if (previous && sameProject) {
    const ref = await updateUnlessGone(client, target, body);
    if (ref) {
      // The edit endpoint answers 204, so keep whatever the create response told us.
      const issue: JiraIssueRef = {
        id: ref.id || previous.id,
        key: ref.key || previous.key,
        url: ref.url ?? previous.url,
        projectKey: refProject(previous),
      };
      await store.save(input.caseId, { ...existing.issueRefs, [input.finding.id]: issue });
      return { created: false, updated: true, issue, warnings };
    }
  }

  const created = await client.createIssue(body);
  const issue: JiraIssueRef = { ...created, projectKey: input.projectKey };
  if (previous && target) {
    warnings.push(
      sameProject
        ? `${target} no longer exists in Jira (deleted or not visible); filed ${issue.key} instead`
        : `finding was already filed as ${target} in ${refProject(previous) || "another project"}; ` +
            `filed ${issue.key} in ${input.projectKey}; ${target} was not changed`,
    );
  }
  await store.save(input.caseId, { ...existing.issueRefs, [input.finding.id]: issue });
  return { created: true, updated: false, issue, warnings };
}

export interface JiraBulkPushInput {
  caseId: string;
  projectKey: string;
  issueType?: string;
  findings: Finding[];
}

export interface JiraBulkPushResult {
  created: number;
  updated: number;
  skipped: number;
  issues: Array<JiraIssueRef & { findingId: string }>;
  issueUrl?: string; // first issue url, for an "Open in Jira" link on the batch
  warnings: string[];
}

// Push a batch of findings, one issue each. Sequential on purpose: every push loads and rewrites
// the same per-case export store, so overlapping writes would lose issue keys. A finding the API
// refuses is counted as skipped with the reason kept — the batch never aborts on one bad ticket,
// the same contract as the ClickUp playbook push.
export async function pushFindingsToJira(
  client: JiraClientLike,
  store: JiraExportStoreLike,
  input: JiraBulkPushInput,
): Promise<JiraBulkPushResult> {
  const warnings: string[] = [];
  const issues: Array<JiraIssueRef & { findingId: string }> = [];
  let created = 0,
    updated = 0,
    skipped = 0;
  let issueUrl: string | undefined;

  for (const finding of input.findings) {
    try {
      const result = await pushFindingToJira(client, store, {
        caseId: input.caseId,
        projectKey: input.projectKey,
        issueType: input.issueType,
        finding,
      });
      if (result.created) created += 1;
      else updated += 1;
      issues.push({ ...result.issue, findingId: finding.id });
      issueUrl ??= result.issue.url;
      warnings.push(...result.warnings);
    } catch (err) {
      skipped += 1;
      warnings.push(`finding "${finding.title}": ${(err as Error).message}`);
    }
  }

  return { created, updated, skipped, issues, issueUrl, warnings };
}
