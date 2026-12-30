/**
 * The route-registration sequence: every `registerXRoutes(app, ctx)` call, in order, plus the two
 * non-route mounts that are interleaved with them. Lifted out of createApp by #416.
 *
 * THE ORDER IS THE CONTRACT, for three separate reasons, and each is called out at its line below:
 *   a GATE only covers what is registered after it (mountAiRateLimit),
 *   a GREEDY route makes a later one unreachable (interactive report before reports-export),
 *   a HOOK must exist before the first write it is meant to observe (custody on store).
 * tests/architecture/routeInventory.test.ts records the whole interleaved layer list, so a
 * reordering here shows up as a diff in review rather than as a silently unreachable route.
 *
 * This file has one job and takes no decisions: everything it needs is already on `ctx`.
 */
import type { Express } from "express";
import type { RouteContext } from "../routes/context.js";
import { createCaseExistsGate } from "../analysis/caseExistsGate.js";
import { mountCaseWriteExistsGate } from "./caseWriteExistsGate.js";
import { mountAiRateLimit } from "./aiRateLimit.js";
import { mountCaseWriteGuard } from "./caseWriteGuard.js";
import { mountAiOffGate } from "./aiOffGate.js";
import { mountCaseHeavyReadGate } from "./heavyReadWiring.js";
import { mountDocxPreflight } from "./docxPreflightGate.js";
import { registerSystemRoutes } from "../routes/system.js";
import { registerSupportBundleRoutes } from "../routes/supportBundleRoutes.js";
import { registerGeoTileRoutes } from "../routes/geoTiles.js";
import { registerAiModelRoutes } from "../routes/aiModels.js";
import { registerServerSetRoutes } from "../routes/serverSets.js";
import { registerServerSetTempArtifactRoutes } from "../routes/serverSetTempArtifacts.js";
import { registerCloudAccountRoutes } from "../routes/cloudAccounts.js";
import { registerCaseCloudAccountRoutes } from "../routes/cloudAccountsCase.js";
import { registerCloudCollectRoutes } from "../routes/cloudCollect.js";
import { registerCaptureRoutes } from "../routes/captures.js";
import { registerPushNotifyRoutes } from "../routes/pushNotify.js";
import { registerAuditExportRoutes } from "../routes/auditExport.js";
import { registerTemplatesViewsRoutes } from "../routes/templatesViews.js";
import { registerToolsRoutes } from "../routes/tools.js";
import { registerToolRescan } from "./toolRescanWiring.js";
import { registerImportRoutes } from "../routes/import.js";
import { registerDropHeldRoutes } from "../routes/dropHeldRoutes.js";
import { registerDropReviewRoutes } from "../routes/dropReviewRoutes.js";
import { registerDropEncryptedRoutes } from "../routes/dropEncryptedRoutes.js";
import { registerVelociraptorRoutes } from "../routes/velociraptor.js";
import { registerVeloHuntCancelRoutes } from "../routes/veloHuntCancel.js";
import { registerVeloCollectorRoutes } from "../routes/veloCollector.js";
import { registerAiAgentForensicsRoutes } from "../routes/aiAgentForensics.js";
import { registerAiAgentPackRoutes } from "../routes/aiAgentPack.js";
import { registerThreatIntelRoutes } from "../routes/threatIntel.js";
import { registerEnrichmentTestRoutes } from "../routes/enrichmentTest.js";
import { registerAnonymizationRoutes } from "../routes/anonymization.js";
import { registerTimelineRoutes } from "../routes/timeline.js";
import { registerAnalysisGraphRoutes } from "../routes/analysisGraph.js";
import { registerSourceRecordRoutes } from "../routes/sourceRecords.js";
import { registerAttackMatrixRoutes } from "../routes/attackMatrix.js";
import { registerSessionSegmentationRoutes } from "../routes/sessionSegmentation.js";
import { registerFindingsRoutes } from "../routes/findings.js";
import { registerFalsePositivePreviewRoutes } from "../routes/falsePositivePreview.js";
import { registerCaseMainSourceRoutes } from "../routes/caseMainSource.js";
import { registerIocAttributionRoutes } from "../routes/iocAttribution.js";
import { registerCloudWeaknessRoutes } from "../routes/cloudWeaknesses.js";
import { registerSignInLeadRoutes } from "../routes/signInLeads.js";
import { registerEntityAnnotationRoutes } from "../routes/entityAnnotations.js";
import { registerFindingOutcomeRoutes } from "../routes/findingOutcome.js";
import { registerFindingSeverityRestoreRoutes } from "../routes/findingSeverityRestore.js";
import { registerRemediationRoutes } from "../routes/remediation.js";
import { registerCampaignScopeRoutes } from "../routes/campaignScope.js";
import { registerServedExposureRoutes } from "../routes/servedExposure.js";
import { registerKerberoastChainRoutes } from "../routes/kerberoastChain.js";
import { registerSensitiveAccessRoutes } from "../routes/sensitiveAccess.js";
import { registerDataLeavingRoutes } from "../routes/dataLeaving.js";
import { registerIntelRetirementRoutes } from "../routes/intelRetirement.js";
import { registerTaggerRoutes } from "../routes/tagger.js";
import { registerTaggerUpdateRoutes } from "../routes/taggerUpdates.js";
import { registerSigmaRulesRoutes } from "../routes/sigmaRules.js";
import { registerSigmaSuzakuRoutes } from "../routes/sigmaSuzaku.js";
import { registerRulePackRoutes } from "../routes/rulePack.js";
import { registerSigmaRegradeRoutes } from "../routes/sigmaRegrade.js";
import { registerIndicatorCheckRoutes } from "../routes/indicatorCheck.js";
import { registerCustodyRoutes } from "../routes/custody.js";
import { registerMcpRoutes } from "../routes/mcp.js";
import { registerPlaybookHuntsRoutes } from "../routes/playbookHunts.js";
import { registerPlaybookMatchRoutes } from "../routes/playbookMatch.js";
import { registerAiSynthesisRoutes } from "../routes/aiSynthesis.js";
import { registerWatsonRoutes } from "../routes/watson.js";
import { registerWatsonMirrorRoutes } from "../routes/watsonMirror.js";
import { startAppWatsonMirror } from "./watsonMirrorWiring.js";
import type { WatsonMirror } from "../integrations/telegram/watsonMirror.js";
import { registerAiPreviewRoutes } from "../routes/aiPreview.js";
import { registerHypothesisEvidenceRoutes } from "../routes/hypothesisEvidence.js";
import { registerFindingsDisplayRoutes } from "../routes/findingsDisplay.js";
import { registerReportsExportRoutes } from "../routes/reportsExport.js";
import { registerInteractiveReportRoutes } from "../routes/interactiveReport.js";
import { registerReportVersionsRoutes } from "../routes/reportVersions.js";
import { registerAnalysisRunRoutes } from "../routes/analysisRuns.js";
import { registerCasePasswordRoutes } from "../routes/casePassword.js";
import { registerCaseLifecycleRoutes } from "../routes/caseLifecycle.js";
import { registerAppShellRoutes } from "../routes/appShell.js";
import { registerJobRoutes } from "../routes/jobs.js";
import { registerDeepPassRoutes } from "../routes/deepPass.js";
import { registerJevReviewRoutes } from "../routes/jevReview.js";
import { registerJevPromoteRoutes } from "../routes/jevPromote.js";
import { registerContainmentCheckRoutes } from "../routes/containmentCheck.js";
import { registerCrowdstrikeSiemRoutes } from "../routes/crowdstrikeSiemSearch.js";
import { registerCrowdstrikeSiemTestRoutes } from "../routes/crowdstrikeSiemTest.js";
import { registerSecondLookRoutes } from "../routes/secondLook.js";
import { registerIncidentTypeRoutes } from "../routes/incidentTypes.js";
import { registerHuntCaseRoutes } from "../routes/huntCase.js";
import { registerHuntClientRoutes } from "../routes/huntClient.js";
import { registerHuntRegradeRoutes } from "../routes/huntRegrade.js";
import { registerClientProfileRoutes } from "../routes/clientProfiles.js";
import { registerCollectionPlanRoutes } from "../routes/collectionPlan.js";
import { registerKevEntryPointRoutes } from "../routes/kevEntryPoints.js";
import { registerHostScopeRoutes } from "../routes/hostScope.js";
import { registerContainmentRoutes } from "../routes/containment.js";
import { registerEvidenceAttestationRoutes } from "../routes/evidenceAttestation.js";
import { registerHuntRequirementRoutes } from "../routes/huntRequirements.js";
import { registerAttributionAssertionRoutes } from "../routes/attributionAssertions.js";
import { registerStaticReportAttestationRoutes } from "../routes/staticReportAttestations.js";
import { registerMobilePermissionChainRoutes } from "../routes/mobilePermissionChains.js";
import { registerCollectionGenerationRoutes } from "../routes/collectionGenerations.js";
import { registerMobileBackupGenerationRoutes } from "../routes/mobileBackupGenerations.js";
import { registerHostDuplicateRoutes } from "../routes/hostDuplicates.js";
import { registerProxyHostIdentityRoutes } from "../routes/proxyHostIdentity.js";
import { registerResolverEndpointIdentityRoutes } from "../routes/resolverEndpointIdentity.js";
import { registerTlsGraphRoutes } from "../routes/tlsGraph.js";
import { registerHandoffRoutes } from "../routes/handoff.js";
import { registerAttributionGapLeadsRoutes } from "../routes/attributionGapLeads.js";
import { registerDnsCrossUploadConnRoutes } from "../routes/dnsCrossUploadConnMatches.js";
import { registerDnsEndpointCrossUploadConnRoutes } from "../routes/dnsEndpointCrossUploadConnMatches.js";
import { registerAiStateRoutes } from "../routes/aiState.js";
import { registerClockSkewRoutes } from "../routes/clockSkew.js";
import {
  registerSlashCommandRoutes,
  startTelegramPolling,
  startSlackSocketMode,
} from "../routes/slashCommand.js";
import { registerComplianceRoutes } from "../routes/compliance.js";
import { registerCoachRoutes } from "../routes/coach.js";
import { registerCockpitRoutes } from "../routes/cockpit.js";
import { registerCrossCaseRoutes } from "../routes/crossCase.js";

/**
 * Handles for the opt-in outbound command transports (#235). Returned rather than written onto
 * `app.locals` here, because they are not routes and the host is what owns shutdown.
 */
export interface OutboundTransports {
  telegramPoller?: ReturnType<typeof startTelegramPolling>;
  slackSocketMode?: ReturnType<typeof startSlackSocketMode>;
  /** #2647: the Telegram mirror of the Watson chat; undefined in demo mode or without a bot. */
  watsonMirror?: WatsonMirror;
}

export function registerAllRoutes(app: Express, ctx: RouteContext): OutboundTransports {
  const { store, options } = ctx;
  const transports: OutboundTransports = {};
  // FIRST, ahead of every /cases/:id route: a write to a case that was never created is a 404,
  // never a new directory on disk (#1570). A gate only covers what is registered after it.
  mountCaseWriteExistsGate(app, store);
  // SECOND: a closed or archived case refuses every case-changing request that is not on the
  // allowlist (#2437, deny by default). Ahead of every /cases/:id route, cloud, push, tool and MCP
  // included, because a gate only covers what is registered after it. See composition/caseWriteGuard.ts.
  mountCaseWriteGuard(app, store);
  // THIRD: a case whose AI switch is off refuses every request that would call a model (#2757) —
  // ahead of the MCP agent and the AI rate limiter, so a refusal spends no budget. See aiOffGate.ts.
  mountAiOffGate(app, ctx.getControl, (id) => store.caseExists(id));
  registerSystemRoutes(app, ctx);
  registerSupportBundleRoutes(app, ctx);
  // The basemap under the Geographic Map panel, proxied so the dashboard keeps `img-src 'self'`
  // (see routes/geoTiles.ts). Mounted with the other unauthenticated-cost reads and BEFORE
  // mountAiRateLimit: one map view fetches dozens of tiles, and a limiter sized for AI routes
  // would blank the map it is meant to protect.
  registerGeoTileRoutes(app, ctx);
  registerAiModelRoutes(app, ctx);
  registerServerSetRoutes(app, ctx); // Settings → Server sets, and GET /cases/:id/server-set
  registerServerSetTempArtifactRoutes(app, ctx); // its temporary-artifact cleanup (#3334)
  registerCloudAccountRoutes(app, ctx); // Settings → Cloud accounts (#2307), instance admin view
  registerCaseCloudAccountRoutes(app, ctx); // a case's cloud accounts, case writers (#2308)
  registerCloudCollectRoutes(app, ctx); // live cloud collection jobs (#2311), case writers
  registerCaptureRoutes(app, ctx);
  registerPushNotifyRoutes(app, ctx);
  registerAuditExportRoutes(app, ctx);
  registerTemplatesViewsRoutes(app, ctx);
  registerToolsRoutes(app, ctx);
  registerToolRescan(app, ctx); // rule-update re-scan offer (#3175)
  registerMcpRoutes(app, ctx);

  // Rate-limit the AI-cost-bearing case routes so an attacker who knows a caseId cannot burn the
  // operator's AI budget. Mounted HERE — after the route families that need no limit, before
  // registerImportRoutes — because the gate only covers layers registered after it, and
  // tests/architecture/routeInventory.test.ts records that interleaving. See composition/aiRateLimit.ts.
  mountAiRateLimit(app);

  // #3644: refuse a Word export that is certainly too large BEFORE the gate below reserves memory for
  // it. MUST stay above mountCaseHeavyReadGate. See composition/docxPreflightGate.ts.
  mountDocxPreflight(app, ctx);

  // Admit the heavy whole-case GETs (/state, swimlane, gaps, exports, ...) a few at a time, and 503
  // a burst past the queue (#1915). Above every route family it covers. See composition/heavyReadGate.ts.
  mountCaseHeavyReadGate(app, ctx);

  registerImportRoutes(app, ctx);
  registerDropHeldRoutes(app, ctx); // hunt-zip files held over the size limits (#2746)
  registerDropReviewRoutes(app, ctx); // a large drop waits for a choice by log type (#4334)
  registerDropEncryptedRoutes(app, ctx); // encrypted offline collections awaiting a password (#3336)
  // The third case gate, and the narrowest: /cases/:id/velociraptor/* additionally requires a case
  // that EXISTS. The two mounted in httpStack.ts do not — caseIdGate validates the SHAPE of :id and
  // caseLockGate lets a case with no meta through — and routes/velociraptor.ts checked caseExists in
  // no handler at all, so run-bundle LAUNCHED A HUNT ON LIVE ENDPOINTS for a case id that was merely
  // sitting in the dashboard's picker. See analysis/caseExistsGate.ts for the full account.
  //
  // Placement, for the same reason as the two gates above: it covers only what follows it, so it sits
  // directly above the routes it guards — and BELOW mountAiRateLimit, whose coverage contract is that
  // the limiter answers first even for a case that does not exist.
  app.use("/cases/:id/velociraptor", createCaseExistsGate(store));
  registerVelociraptorRoutes(app, ctx);
  registerVeloHuntCancelRoutes(app, ctx); // the job card's Cancel (velociraptor.ts is at its size cap)
  registerVeloCollectorRoutes(app, ctx); // offline collector from a bundle (#3336)
  registerAiAgentForensicsRoutes(app, ctx); // AI Agent Forensics panel (#2690)
  registerAiAgentPackRoutes(app, ctx); // its separate rule pack (#2690)
  // #4385: first, so an add or promote from a replaced indicator check is refused before it writes.
  registerIndicatorCheckRoutes(app, ctx); // check a pasted indicator list against every row
  registerThreatIntelRoutes(app, ctx);
  registerEnrichmentTestRoutes(app, ctx);
  registerAnonymizationRoutes(app, ctx);
  registerTimelineRoutes(app, ctx);
  registerAnalysisGraphRoutes(app, ctx);
  registerSourceRecordRoutes(app, ctx); // #2301: an aggregated cloud event's source records
  registerAttackMatrixRoutes(app); // the ATT&CK catalogue for the Matrix view (#1764)
  registerSessionSegmentationRoutes(app, ctx);
  registerEntityAnnotationRoutes(app, ctx); // the comment + tag lists moved out of findings.ts (#1715)
  registerFindingsRoutes(app, ctx);
  registerFalsePositivePreviewRoutes(app, ctx); // #3233 what a false-positive mark would change
  registerCaseMainSourceRoutes(app, ctx); // #2559 the case's main evidence source + override
  registerFindingOutcomeRoutes(app, ctx);
  registerIocAttributionRoutes(app, ctx); // #2543 analyst IOC labels
  registerCloudWeaknessRoutes(app, ctx); // #2560 AWS account weaknesses
  registerSignInLeadRoutes(app, ctx); // #4386 unusual sign-ins for people
  registerFindingSeverityRestoreRoutes(app, ctx); // #1973
  registerRemediationRoutes(app, ctx);
  registerCampaignScopeRoutes(app, ctx);
  registerServedExposureRoutes(app, ctx);
  registerKerberoastChainRoutes(app, ctx);
  registerSensitiveAccessRoutes(app, ctx);
  registerDataLeavingRoutes(app, ctx); // #3235
  registerIntelRetirementRoutes(app, ctx);
  registerTaggerRoutes(app, ctx);
  registerTaggerUpdateRoutes(app, ctx);
  registerRulePackRoutes(app, ctx); // Content tagger → Rule pack: check, review, install, roll back (#2349)
  registerSigmaRulesRoutes(app, ctx); // Settings → Sigma rules: updates, rollback, disabled list (#2204)
  registerSigmaSuzakuRoutes(app, ctx); // Settings → Sigma rules → Suzaku: check, install, roll back (#2508)
  registerSigmaRegradeRoutes(app, ctx); // re-grade an imported case with the current Sigma rules (#2206)
  // Auto-record chain of custody for every artifact the companion stores (#231). Hooked onto the
  // store rather than onto the ~25 saveImport call sites, so no import route — including ones added
  // later — can quietly land evidence without a custody entry. POST /cases/:id/custody remains for
  // evidence the companion never wrote itself (mounted images, external tool output).
  if (options.custodyStore) {
    const custody = options.custodyStore;
    store.onArtifactStored(async (artifact) => {
      await custody.record(artifact.caseId, {
        artifactPath: artifact.path,
        sha256: artifact.sha256,
        sha1: artifact.sha1,
        // Only the capture path knows its collector and origin URL; an import is attributed to the
        // companion itself, with the analyst's action already in the activity log.
        collectedBy: artifact.provenance?.collectedBy ?? "companion",
        collectedAt: new Date().toISOString(),
        source: artifact.provenance?.source ?? "",
        trigger: artifact.provenance?.trigger ?? artifact.kind,
        caseId: artifact.caseId,
      });
    });
  }
  registerCustodyRoutes(app, ctx);
  registerPlaybookHuntsRoutes(app, ctx);
  registerPlaybookMatchRoutes(app, ctx);
  registerAiSynthesisRoutes(app, ctx);
  registerWatsonRoutes(app, ctx); // per-case AI investigation chat
  registerWatsonMirrorRoutes(app, ctx); // #2647: the Telegram mirror list (off only)
  registerAiPreviewRoutes(app, ctx); // #2491: preview what the AI will see
  registerHypothesisEvidenceRoutes(app, ctx);
  registerFindingsDisplayRoutes(app, ctx);
  registerDeepPassRoutes(app, ctx);
  registerJevReviewRoutes(app, ctx);
  registerJevPromoteRoutes(app, ctx);
  registerContainmentCheckRoutes(app, ctx);
  registerCrowdstrikeSiemRoutes(app, ctx); // #2666: Run a CQL hunt on CrowdStrike Next-Gen SIEM
  registerCrowdstrikeSiemTestRoutes(app, ctx); // #2685: Settings → NG-SIEM → Test
  registerSecondLookRoutes(app, ctx);
  // MUST precede registerReportsExportRoutes: that file's `GET /cases/:id/report/:file` matches
  // `/report/interactive` too, and answers unknown names with 400 rather than calling next(), so
  // registering the interactive report after it makes the route permanently unreachable.
  registerInteractiveReportRoutes(app, ctx);
  registerReportsExportRoutes(app, ctx);
  registerReportVersionsRoutes(app, ctx);
  registerAnalysisRunRoutes(app, ctx);
  registerCasePasswordRoutes(app, ctx);
  registerCaseLifecycleRoutes(app, ctx);
  // Same stack position the shell routes held when they lived inside the call above.
  registerAppShellRoutes(app);
  registerJobRoutes(app, ctx);
  registerIncidentTypeRoutes(app, ctx);
  registerHuntCaseRoutes(app, ctx); // #2670
  registerHuntClientRoutes(app, ctx); // #2670
  registerHuntRegradeRoutes(app, ctx); // #2670
  registerClientProfileRoutes(app, ctx); // #2670
  registerCollectionPlanRoutes(app, ctx);
  registerKevEntryPointRoutes(app, ctx);
  registerHostScopeRoutes(app, ctx);
  registerContainmentRoutes(app, ctx); // #3230 analyst-recorded containment per host / account
  registerEvidenceAttestationRoutes(app, ctx);
  registerCollectionGenerationRoutes(app, ctx);
  registerMobileBackupGenerationRoutes(app, ctx);
  registerHuntRequirementRoutes(app, ctx);
  registerAttributionAssertionRoutes(app, ctx);
  registerStaticReportAttestationRoutes(app, ctx);
  registerMobilePermissionChainRoutes(app, ctx);
  registerHostDuplicateRoutes(app, ctx);
  registerProxyHostIdentityRoutes(app, ctx);
  registerResolverEndpointIdentityRoutes(app, ctx);
  registerTlsGraphRoutes(app, ctx);
  registerHandoffRoutes(app, ctx);
  registerAttributionGapLeadsRoutes(app, ctx);
  registerDnsCrossUploadConnRoutes(app, ctx);
  registerDnsEndpointCrossUploadConnRoutes(app, ctx);
  registerAiStateRoutes(app, ctx);
  registerClockSkewRoutes(app, ctx);
  registerCoachRoutes(app, ctx);
  registerCockpitRoutes(app, ctx);
  // Cross-case IOC pivot (#679). Registered after the per-case families because
  // GET /cases/:id/related must sit behind the same case gates they do — the lock gate in
  // httpStack.ts covers it by prefix, and the team policy resolves it to case "read".
  registerCrossCaseRoutes(app, ctx);
  registerComplianceRoutes(app, ctx);
  registerSlashCommandRoutes(app, ctx);
  // Outbound command transports (#235) are opt-in. Started here, after the slash-command routes they
  // serve, but handed back so the caller can park them on app.locals for shutdown.
  if (options.telegramPolling) transports.telegramPoller = startTelegramPolling(ctx);
  if (options.slackSocketMode) transports.slackSocketMode = startSlackSocketMode(ctx);
  const watsonMirror = startAppWatsonMirror(ctx);
  if (watsonMirror) transports.watsonMirror = watsonMirror;
  return transports;
}
