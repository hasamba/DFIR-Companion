// True when the analyst has opened another case since a request was sent for `caseId`: its answer
// must not be drawn. Callers use `globalThis.DfirCaseGone?.(id)`, so a module loaded on its own works.
globalThis.DfirCaseGone = (caseId) => {
  const el = typeof document === "undefined" ? null : document.getElementById("caseId");
  return !!el && typeof el.value === "string" && el.value.trim() !== String(caseId);
};
// The case on screen now, for code that has no case id of its own to remember.
globalThis.DfirCaseNow = () => {
  const el = typeof document === "undefined" ? null : document.getElementById("caseId");
  return typeof el?.value === "string" ? el.value.trim() : "";
};
