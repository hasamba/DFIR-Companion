import type { ForensicEvent, Severity } from "./stateTypes.js";
import {
  MAX_CONDENSE_ROUNDS,
  OBSERVATION_CAP_PER_BATCH,
  planCondenseRounds,
  renderObservationDigest,
  sanitizeObservations,
  type DeepPassCheckpoint,
  type Observation,
} from "./deepPass.js";
import { PresidioApprovalRequired } from "./presidio.js";
import { rethrowIfAiPreview } from "./ai/aiPreviewScope.js";
import { ProviderError } from "../providers/provider.js";

interface DeepPassExecutionInput {
  batches: readonly ForensicEvent[][];
  floor: Severity;
  selectionHash: string;
  validEventIds: ReadonlySet<string>;
  digestBudget: number;
  resumeFrom?: DeepPassCheckpoint;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number, detail: string) => void;
  onCheckpoint?: (checkpoint: DeepPassCheckpoint) => Promise<void>;
  renderBatch: (batch: readonly ForensicEvent[]) => string;
  observe: (userPrompt: string) => Promise<unknown>;
  onFailure: (message: string) => void;
}

export interface DeepPassExecutionResult {
  observations: Observation[];
  batchesFailed: number;
  aborted: boolean;
}

function validateCheckpoint(input: DeepPassExecutionInput): void {
  const checkpoint = input.resumeFrom;
  if (
    checkpoint &&
    (checkpoint.floor !== input.floor ||
      checkpoint.totalBatches !== input.batches.length ||
      checkpoint.selectionHash !== input.selectionHash ||
      checkpoint.nextBatch < 0 ||
      checkpoint.nextBatch > input.batches.length)
  ) {
    throw new Error("deep-pass checkpoint no longer matches this case selection; start a new run");
  }
}

async function saveCheckpoint(
  input: DeepPassExecutionInput,
  nextBatch: number,
  observations: readonly Observation[],
  batchesFailed: number,
): Promise<void> {
  await input.onCheckpoint?.({
    nextBatch,
    totalBatches: input.batches.length,
    floor: input.floor,
    selectionHash: input.selectionHash,
    observations: [...observations],
    batchesFailed,
  });
}

const refusedAsTooLong = (error: unknown): boolean =>
  error instanceof ProviderError && error.kind === "context";

/**
 * One batch. A model that refuses it as too long gets it as two halves, so no row is dropped (#4417);
 * one split level only. Batches are not re-planned: the checkpoint counts them.
 */
async function readBatch(
  input: DeepPassExecutionInput,
  index: number,
  observations: Observation[],
): Promise<void> {
  const read = async (rows: readonly ForensicEvent[]): Promise<void> => {
    const raw = await input.observe(input.renderBatch(rows));
    observations.push(...sanitizeObservations(raw, input.validEventIds));
  };
  const batch = input.batches[index];
  try {
    await read(batch);
    return;
  } catch (error) {
    if (!refusedAsTooLong(error) || batch.length < 2 || input.signal?.aborted) throw error;
  }
  input.onFailure(
    `batch ${index + 1}/${input.batches.length} was refused as too long — reading it in two halves`,
  );
  const middle = Math.ceil(batch.length / 2);
  let failed: Error | undefined;
  for (const half of [batch.slice(0, middle), batch.slice(middle)]) {
    // Thrown, not returned: a normal return would checkpoint the batch as read, and a resume
    // would skip the half that never was.
    if (input.signal?.aborted) throw new Error("deep pass cancelled");
    try {
      await read(half);
    } catch (error) {
      if (error instanceof PresidioApprovalRequired) throw error;
      rethrowIfAiPreview(error);
      if (input.signal?.aborted) throw error;
      failed = refusedAsTooLong(error)
        ? new Error(
            "half of it was still refused as too long and was not read. Lower " +
              "DFIR_AI_SYNTH_MAX_EVENTS (rows per batch) or choose a model with a larger window",
          )
        : (error as Error); // the other half is still read
    }
  }
  if (failed) throw failed;
}

export async function executeDeepPassBatches(
  input: DeepPassExecutionInput,
): Promise<DeepPassExecutionResult> {
  validateCheckpoint(input);
  let observations = input.resumeFrom ? [...input.resumeFrom.observations] : [];
  let batchesFailed = input.resumeFrom?.batchesFailed ?? 0;
  let aborted = false;
  const firstBatch = input.resumeFrom?.nextBatch ?? 0;

  for (let index = firstBatch; index < input.batches.length; index++) {
    if (input.signal?.aborted) {
      aborted = true;
      break;
    }
    input.onProgress?.(index, input.batches.length, `reading batch ${index + 1} of ${input.batches.length}`);
    try {
      await readBatch(input, index, observations);
    } catch (error) {
      if (error instanceof PresidioApprovalRequired) throw error;
      rethrowIfAiPreview(error); // a preview stops at its first request (#2491)
      if (input.signal?.aborted) {
        aborted = true;
        break;
      }
      batchesFailed++;
      input.onFailure(
        `batch ${index + 1}/${input.batches.length} produced no usable observations — ${(error as Error).message}`,
      );
    }
    await saveCheckpoint(input, index + 1, observations, batchesFailed);
    if (input.signal?.aborted) {
      aborted = true;
      break;
    }
  }

  for (let round = 0; !aborted && round < MAX_CONDENSE_ROUNDS; round++) {
    const plan = planCondenseRounds(observations, input.digestBudget, OBSERVATION_CAP_PER_BATCH * 2);
    if (!plan.length) break;
    input.onProgress?.(
      input.batches.length,
      input.batches.length,
      `condensing ${observations.length} observations (round ${round + 1})`,
    );
    const condensed: Observation[] = [];
    for (const group of plan) {
      if (input.signal?.aborted) {
        aborted = true;
        break;
      }
      try {
        const raw = await input.observe(renderObservationDigest(group));
        condensed.push(...sanitizeObservations(raw, input.validEventIds));
      } catch (error) {
        if (error instanceof PresidioApprovalRequired) throw error;
        rethrowIfAiPreview(error); // a preview stops at its first request (#2491)
        if (input.signal?.aborted) {
          aborted = true;
          break;
        }
        condensed.push(...group);
        batchesFailed++;
        input.onFailure(`a condense group failed, keeping it uncondensed — ${(error as Error).message}`);
      }
    }
    if (!aborted) {
      observations = condensed;
      await saveCheckpoint(input, input.batches.length, observations, batchesFailed);
    }
  }

  return { observations, batchesFailed, aborted };
}
