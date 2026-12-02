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

// A paged result's count is this page only; a sorted or grouped result has no cursor, stays on
// page 1, and its count is the total, so it gets no page wording.
export function notebookTextForRun(run, result) {
  const matched = result?.matched || 0;
  const paged = Boolean(result?.nextCursor) || run.page > 1;
  const count = paged
    ? `page ${run.page}: ${matched} match(es) on this page, ${result?.nextCursor ? "more pages exist" : "last page"}`
    : `${matched} match(es)`;
  const parameters = Object.keys(run.parameters || {}).length
    ? ` Parameters: ${JSON.stringify(run.parameters)}`
    : "";
  return `Hunt query (${run.dataset})${paged ? ", " : ": "}${count}: ${run.query}${parameters}`;
}
