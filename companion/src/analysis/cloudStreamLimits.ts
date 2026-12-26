// The named limits of the streaming cloud import (#2303). Every number here is disclosed: the import
// note and the Cloud Coverage panel name each budget that was reached, and the manual
// (mkdocs-docs/reference/importing.md → "Large cloud exports") lists them all.
//
// WHY THESE VALUES. Measured against the #2300 baseline (synthetic MES UAL and CloudTrail exports,
// 1.5% of rows graded High/Medium): a realistic 1M-row UAL export carries ~15,000 High/Medium rows,
// a 1.2M-record CloudTrail set ~18,000. The budgets keep all of those individually, and stop a
// pathological export (1M failed sign-ins against 1M distinct accounts) from putting a million rows
// into the forensic timeline the AI reads. Info telemetry goes to the super-timeline, which is a
// per-case store capped by DFIR_SUPERTIMELINE_MAX (100,000 by default).

/** A cloud upload at least this large — or any gzip upload — is imported by streaming from disk. */
export const CLOUD_STREAM_MIN_BYTES = 32 * 1024 * 1024;

/** Records read, deduplicated, graded and written per batch. */
export const CLOUD_STREAM_BATCH_RECORDS = 5_000;

/**
 * Zip-bomb guard: decompressed bytes may be at most this many times the compressed bytes read so
 * far. CloudTrail and UAL JSON usually compress 8–20×, but an export of one event repeated (a burst
 * of the same denied call or failed sign-in) passes 100× and was refused at that limit. A crafted
 * bomb is 1,000× and more; GZIP_MAX_OUTPUT_BYTES bounds the output whatever the ratio.
 */
export const GZIP_MAX_RATIO = 1_000;
/** The ratio is only enforced past this much output, so a tiny, highly compressible file passes. */
export const GZIP_RATIO_SLACK_BYTES = 64 * 1024 * 1024;
/** Absolute ceiling on decompressed bytes from one upload, whatever the ratio. */
export const GZIP_MAX_OUTPUT_BYTES = 20 * 1024 * 1024 * 1024;

/** One JSON record (array element or line) larger than this is skipped and counted, never held. */
export const JSON_RECORD_MAX_CHARS = 16 * 1024 * 1024;
/** One CSV record larger than this is force-split (parseCsvRecordsFromLines' own guard). */
export const CSV_RECORD_MAX_CHARS = 8 * 1024 * 1024;

/**
 * Distinct Medium rows kept in detail per (rule, actor) before that pair's rows are aggregated.
 * Rows sharing the importer's grouping key merge into one detail row and count once (#2502).
 */
export const MEDIUM_INDIVIDUAL_PER_RULE_ACTOR = 25;
/**
 * Distinct failed read-only Medium rows (a denied Get/List/Describe…) kept in detail per actor, across
 * all actions (#2481). Past it, that actor's further failed reads fold into one counted event that
 * lists the actions; each folded call is still sent to the super-timeline while its room lasts. A
 * failed write never counts here and never folds this way.
 */
export const MEDIUM_FAILED_READS_PER_ACTOR = 10;
/** Distinct Medium rows kept in detail per import, across all rules and actors. */
export const MEDIUM_INDIVIDUAL_MAX = 10_000;

/** Distinct aggregated groups (Medium overflow, Low, Info) one import may create at full detail. */
export const AGGREGATE_GROUPS_MAX = 5_000;
/** Coarser groups (by rule, or rule and source address) once the detailed groups are used up. */
export const COARSE_GROUPS_MAX = 1_000;

/**
 * Info and Low rows written to the super-timeline individually per import, further bounded by the
 * room the case's super-timeline has left, so one import never evicts the rows earlier imports put
 * there. Rows past this budget are represented by aggregated rows.
 */
export const SUPER_ROWS_PER_IMPORT_MAX = 50_000;

/**
 * Whole-export summaries (credential lineages, compute lifecycles, privilege paths, mailbox chains,
 * service-account joins) are built over at most this many records — the first ones in the file.
 */
export const SUMMARY_RECORDS_MAX = 25_000;

/**
 * Repeated Entra changes one import remembers, so that its counted rows can merge with the same
 * counted rows of the other Microsoft log (#4180). Past it a counted row stays separate, one per log.
 */
export const COUNTED_CHANGES_MAX = 100_000;

/** IOCs one import keeps (the whole-file importers' own default). */
export const STREAM_IOCS_MAX = 5_000;

/**
 * Producing rows one streamed IOC keeps a link to (#2543). One High/Critical link is all the signal
 * lens and the report need; the cap only bounds memory for a principal acting in thousands of rows.
 */
export const STREAM_IOC_LINKS_MAX = 100;

/**
 * Decoded text a Sigma re-grade reads from one stored import file (#2353). The re-grade parses the
 * file again with the whole-file importer, which needs the text as one string, so this is that
 * path's ceiling — the same 256 MB as DFIR_MAX_BODY_MB's default — not the streamed import's
 * GZIP_MAX_OUTPUT_BYTES. A stored file past it is skipped and counted, never read whole.
 */
export const REGRADE_TEXT_MAX_BYTES = 256 * 1024 * 1024;
