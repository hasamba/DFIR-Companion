// The Hunt Workbench's own styles, split out of hunt-workbench.js to keep it under the file-size limit.

export function installStyle() {
  const style = document.createElement("style");
  const runtimeStyles = document.getElementById("dfir-runtime-styles");
  if (runtimeStyles?.nonce) style.nonce = runtimeStyles.nonce;
  style.textContent = `
    #sec-hunt-workbench .hq-grid{display:grid;grid-template-columns:minmax(0,2fr) minmax(220px,1fr);gap:12px}
    #sec-hunt-workbench textarea{width:100%;min-height:116px;box-sizing:border-box;background:var(--bg-primary);color:var(--text-bright);border:1px solid var(--border-color);border-radius:6px;padding:9px;font:12px var(--font-code);resize:vertical}
    #sec-hunt-workbench .hq-row{display:flex;gap:7px;align-items:center;flex-wrap:wrap;margin-top:7px}
    #sec-hunt-workbench .hq-row input,#sec-hunt-workbench .hq-row select{min-width:120px}
    #sec-hunt-workbench .hq-help{font-size:11px;color:var(--text-muted);line-height:1.5}
    #sec-hunt-workbench .hq-status{font-size:12px;color:var(--text-muted);white-space:pre-wrap;margin:8px 0}
    #sec-hunt-workbench .hq-error{color:var(--badge-danger-text)}
    #sec-hunt-workbench .hq-suggestions{display:flex;gap:5px;flex-wrap:wrap;margin-top:5px}
    #sec-hunt-workbench .hq-suggestions button{font:11px var(--font-code);padding:2px 6px}
    #sec-hunt-workbench .hq-results{overflow:auto;max-height:520px;border-top:1px solid var(--border-subtle);margin-top:8px;padding-top:8px}
    #sec-hunt-workbench table{border-collapse:collapse;width:100%;font-size:12px}
    #sec-hunt-workbench th,#sec-hunt-workbench td{text-align:left;vertical-align:top;border-bottom:1px solid var(--border-subtle);padding:5px 7px}
    #sec-hunt-workbench th{position:sticky;top:0;background:var(--bg-secondary);z-index:1}
    #sec-hunt-workbench .hq-timeline-row{display:grid;grid-template-columns:28px 190px 72px minmax(220px,1fr);gap:7px;border-bottom:1px solid var(--border-subtle);padding:5px}
    #sec-hunt-workbench .hq-chart-row{display:grid;grid-template-columns:minmax(120px,1fr) 3fr 60px;gap:8px;align-items:center;margin:5px 0;font-size:12px}
    #sec-hunt-workbench .hq-bar{height:12px;background:var(--accent-solid);border-radius:3px;min-width:2px}
    #sec-hunt-workbench .hq-history{margin-top:10px;max-height:260px;overflow:auto}
    #sec-hunt-workbench .hq-history:empty{display:none}
    #sec-hunt-workbench .hq-history table{font-size:11px}
    #sec-hunt-workbench .hq-history th,#sec-hunt-workbench .hq-history td{padding:4px 5px}
    #sec-hunt-workbench .hq-history time{white-space:nowrap}
    #sec-hunt-workbench .hq-history-run td:nth-child(2){overflow-wrap:anywhere}
    #sec-hunt-workbench .hq-history-title{font-size:12px;font-weight:600;margin-bottom:4px}
    #sec-hunt-workbench .hq-history-params td{border-bottom:1px solid var(--border-subtle);padding-top:0}
    #sec-hunt-workbench .hq-history-params summary{font-size:11px;color:var(--text-muted);cursor:pointer}
    #sec-hunt-workbench .hq-history-params ul{margin:4px 0;padding-left:18px}
    #sec-hunt-workbench .hq-history-run td{border-bottom:0}
    #sec-hunt-workbench .hq-run-failed td:nth-child(3),#sec-hunt-workbench .hq-run-cancelled td:nth-child(3){color:var(--badge-danger-text)}
    #sec-hunt-workbench .hq-chain{border:1px solid var(--border-subtle);border-radius:4px;margin-bottom:8px;padding:5px 7px}
    #sec-hunt-workbench .hq-library{max-height:360px;overflow:auto}
    #sec-hunt-workbench .hq-lib-entry{border:1px solid var(--border-subtle);border-radius:4px;margin-top:6px;padding:5px 7px;font-size:12px}
    #sec-hunt-workbench .hq-lib-query,#sec-hunt-workbench .hq-review-query{display:block;white-space:pre-wrap;overflow-wrap:anywhere;font:11px var(--font-code);margin-top:4px}
    #sec-hunt-workbench .hq-review{width:min(900px,92vw);max-height:88vh;overflow:auto;background:var(--bg-secondary);color:var(--text-bright);border:1px solid var(--border-color);border-radius:8px}
    #sec-hunt-workbench .hq-review td{overflow-wrap:anywhere}
    #sec-hunt-workbench .hq-review-field{display:block;font-size:12px;margin-top:7px}
    #sec-hunt-workbench .hq-review-field input,#sec-hunt-workbench .hq-review-field textarea{display:block;width:100%;min-height:0;box-sizing:border-box}
    #sec-hunt-workbench .hq-var{width:110px}
    #sec-hunt-workbench .hq-review-error{white-space:pre-wrap;overflow-wrap:anywhere}
    .hq-pivot{font-size:10px!important;padding:1px 4px!important;margin-left:4px!important;background:transparent!important;color:var(--accent)!important;border:1px solid var(--border-color)!important}
    @media(max-width:800px){#sec-hunt-workbench .hq-grid{grid-template-columns:1fr}#sec-hunt-workbench .hq-timeline-row{grid-template-columns:28px 1fr}}
  `;
  document.head.appendChild(style);
}
