// One service fingerprint match (#3168): an Athar rule that matched one service (IP + port) in a
// passive data source's stored record — today Shodan's host record. Nothing here came from a live
// connection to the host. Every string except the rule fields is attacker-controlled (it was read
// from what the service returned), so every display escapes it.
//
// The Detection Rule License 1.1 asks every message based on a rule's match to name the rule's
// author, so `author` travels with the match onto every surface that shows it.

export type FingerprintConfidence = "low" | "medium" | "high" | "certain";

export interface ServiceFingerprint {
  ruleId: string;
  ruleTitle: string;
  /** The rule's `author`; absent when a local rule names none. */
  author?: string;
  /** Path of the rule file inside its rule folder, e.g. `c2/sliver_cert_nov26.yml`. */
  rulePath: string;
  /** Link to the rule at the pinned upstream commit — bundled rules only. */
  ruleUrl?: string;
  /** "Detection Rule License 1.1" for bundled rules; absent for a local rule folder. */
  licence?: string;
  licenceUrl?: string;
  family?: string;
  product?: string;
  vendor?: string;
  category: string;
  confidence: FingerprintConfidence;
  /** Values the rule's `extract` read from the response (brand, version), capped in length. */
  extracted?: Record<string, string>;
  port?: number;
  transport?: string;
  /** When the data source saw that service (Shodan `data[].timestamp`), ISO UTC. */
  seenAt?: string;
}

/** The optional field an enrichment row carries its matches in (IocEnrichment, EnrichmentResult). */
export interface ServiceFingerprintFields {
  /** Athar matches on a passive record's services (#3168), one per rule and service, author kept per match. */
  fingerprints?: ServiceFingerprint[];
}
