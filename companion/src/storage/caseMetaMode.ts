// File mode for case.json (#3863). It can hold the case password's scrypt hash, so it is written
// owner-only on every write, with or without a password: a case that gets a password later is then
// already protected. Older files tighten on their next meta write (status change, rename, password).
// Ignored by Windows, where POSIX modes are not meaningful.
export const CASE_META_MODE = 0o600;

// Options for the exclusive create of a new case.json: "wx" refuses to overwrite an existing case.
export const CASE_META_CREATE_OPTIONS = { encoding: "utf8", flag: "wx", mode: CASE_META_MODE } as const;
