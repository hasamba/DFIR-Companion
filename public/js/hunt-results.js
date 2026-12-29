// Hunt Workbench result helpers: what an executed run was, and how its results leave the
// workbench (the notebook note, the CSV file). Pure functions, no DOM, so they are unit-tested
// directly. Split out of hunt-workbench.js to keep that file under the size limit.

function csvCell(value) {
  let text = value == null ? "" : String(value);
  const formula = /^[=+\-@\t\r]/.test(text);
  if (formula) text = `'${text}`;
  return formula || /[",\r\n]/.test(text)
    ? `"${text.replace(/"/g, '""')}"`
    : text;
}

export function csvFromRows(columns, rows) {
  return [
    columns.map(csvCell).join(","),
    ...rows.map((row) => columns.map((column) => csvCell(row[column])).join(",")),
  ].join("\r\n") + "\r\n";
}

// The run on screen, kept apart from the form fields (#3221): the analyst may edit the box after a
// run, and the notebook note and Next page must still describe and continue the run that is shown.
// A cursor run keeps the previous run's query, dataset and parameters and moves one page on.
export function snapshotRun(previous, request, cursor = null) {
  if (cursor && previous) return { ...previous, page: previous.page + 1 };
  return {
    query: request.query,
    dataset: request.dataset,
    parameters: request.parameters,
    page: 1,
  };
}

function safeFileStem(caseId) {
  const stem = String(caseId ?? "")
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/^[._]+|_+$/g, "");
  return stem || "case";
}

// What an Export CSV of the result on screen covers (#3220). The scope goes in the file name and
// the status line, never as a line inside the CSV, which would break every CSV consumer. No total
// page count is shown: a paged query never learns its total.
export function exportScope(run, result, caseId, rowCount) {
  const base = `${safeFileStem(caseId)}-hunt-results`;
  const page = run?.page || 1;
  if (result?.nextCursor || page > 1) {
    return {
      fileName: `${base}-page${page}.csv`,
      label: result?.nextCursor
        ? `Exported page ${page} (${rowCount} row${rowCount === 1 ? "" : "s"}); more pages exist. Use Next page and export each page.`
        : `Exported page ${page} (${rowCount} row${rowCount === 1 ? "" : "s"}), the last page.`,
    };
  }
  if (result?.truncated) {
    return {
      fileName: `${base}-first${rowCount}.csv`,
      label: `Exported the first ${rowCount} row${rowCount === 1 ? "" : "s"} only; the sorted or grouped result has more. Narrow the query to see the rest.`,
    };
  }
  return { fileName: `${base}.csv`, label: `Exported all ${rowCount} row${rowCount === 1 ? "" : "s"}.` };
}

// A paged result's count is this page only; a sorted or grouped result has no cursor, stays on
// page 1, and its count is the total, so it gets no page wording.
export function notebookTextForRun(run, result) {
  const matched = result?.matched || 0;
  const paged = Boolean(result?.nextCursor) || run.page > 1;
  const count = paged
    ? `page ${run.page}: ${matched} match${matched === 1 ? "" : "es"} on this page, ${result?.nextCursor ? "more pages exist" : "last page"}`
    : `${matched} match${matched === 1 ? "" : "es"}`;
  const parameters = Object.keys(run.parameters || {}).length
    ? ` Parameters: ${JSON.stringify(run.parameters)}`
    : "";
  return `Hunt query (${run.dataset})${paged ? ", " : ": "}${count}: ${run.query}${parameters}`;
}
