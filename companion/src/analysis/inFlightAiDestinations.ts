// #3142: where AI work that is already queued or running sends case data.
//
// Watson and Jev are built per request, so Diagnostics reads their SAVED settings. Work already in
// flight keeps the provider it started with: a queued Watson round is sent with the provider captured
// when it was queued, and a Jev review keeps one endpoint across all its batches. Each such job holds
// its destination here until it ends, so the "case data stays on this machine" verdict is withheld
// while it runs. Memory only: a restart ends the work too. Never carries a key.
import type { AiRoleDestination } from "./localAiProvider.js";

/** Releases one hold. Idempotent. */
export type ReleaseInFlight = () => void;

export class InFlightAiDestinations {
  // One entry per hold (not per role), so two holds of the same role release independently.
  private held: readonly { readonly destination: AiRoleDestination }[] = [];

  hold(destination: AiRoleDestination): ReleaseInFlight {
    const entry = { destination };
    this.held = [...this.held, entry];
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.held = this.held.filter((e) => e !== entry);
    };
  }

  /** The destinations of the work currently queued or running, a copy. */
  list(): AiRoleDestination[] {
    return this.held.map((e) => e.destination);
  }
}

/** The one process-wide holder. */
export const inFlightAiDestinations = new InFlightAiDestinations();

/** A Jev job's destination from its captured settings: named fields only, so the key never enters. */
export function jevInFlightDestination(settings: {
  readonly provider: string;
  readonly baseUrl: string | undefined;
  readonly model: string | undefined;
}): AiRoleDestination {
  return { role: "jev", provider: settings.provider, baseUrl: settings.baseUrl, model: settings.model };
}
