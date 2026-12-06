// A built-in bundle whose artifacts live in a third-party repository rather than on the analyst's
// Velociraptor server (the LTH Linux bundle). A run first brings the server's copies up to date, then
// launches the hunt, then builds the repository's notebooks for that hunt. Only a built-in carries an
// upstream: it comes from the shipped definition, never from a saved bundle file.

export type BundleUpstreamId = "lth-linux";

/** What a run did with the upstream, recorded on the hunt job and shown on its card. */
export interface HuntUpstreamRecord {
  repo: string;
  /** The upstream commit the run read. */
  commit: string;
  added: number;
  updated: number;
  unchanged: number;
  /** Artifacts the server refused; the hunt runs the copies it already had, or skips them. */
  failed: string[];
  notebooks: {
    status: "building" | "built" | "failed";
    total: number;
    created: number;
    /** "<notebook>: <reason>" for each one that could not be built. */
    failed: string[];
  };
}
