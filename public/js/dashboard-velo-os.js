// One bundle = one operating system (#3336) — the dashboard's half of companion/src/analysis/bundleOs.ts.
//
// PURE, AND HOLDS NOTHING. The run list (js/dashboard-velo-collect.js) shows each bundle's OS and
// replaces the run form's free OS select with a fixed label; the bundle editor
// (js/dashboard-velo-bundles.js) filters its artifact picker to the chosen OS and unticks the other
// OS's artifacts when the OS changes. The naming rule must match the server's exactly: a leading
// `DetectRaptor.` is stripped, then Windows. / Linux. / MacOS. (any case) name the OS, and every
// other prefix (Generic., Custom., Server., …) is neutral and fits any bundle.

const VELO_OS_NAMES = { windows: "Windows", linux: "Linux", macos: "macOS" };

/* exported veloArtifactOs */
function veloArtifactOs(name) {
  const n = String(name || "")
    .trim()
    .toLowerCase()
    .replace(/^detectraptor\./, "");
  if (n.startsWith("windows.")) return "windows";
  if (n.startsWith("linux.")) return "linux";
  if (n.startsWith("macos.")) return "macos";
  return "";
}

/* exported veloArtifactFitsOs */
function veloArtifactFitsOs(name, os) {
  if (!os) return true;
  const own = veloArtifactOs(name);
  return !own || own === os;
}

/* exported veloOsName */
function veloOsName(os) {
  return VELO_OS_NAMES[os] || "";
}

// The card's OS label: the OS, the same with "(guessed — confirm in Settings)" for an old custom
// bundle whose OS was guessed from its artifact names, or "OS not set".
/* exported veloBundleOsLabel */
function veloBundleOsLabel(b) {
  const name = veloOsName(b && b.os);
  if (!name) return "OS not set";
  return b.osConfirmed === false ? `${name} (guessed — confirm in Settings)` : name;
}

// Why an OS-bound action (Create collector) cannot run for this bundle, or "" when it can.
/* exported veloBundleOsBlockedReason */
function veloBundleOsBlockedReason(b) {
  return b && VELO_OS_NAMES[b.os] ? "" : "Set this bundle's OS in Settings → Velociraptor";
}

// What the run form says instead of an OS select, for a bundle with an OS.
/* exported veloHuntOsText */
function veloHuntOsText(b) {
  const name = veloOsName(b && b.os);
  return name ? `Hunts ${name} endpoints` : "";
}

// Changing the editor's OS: the selected artifacts that stay, and those for another OS that go.
/* exported veloSplitForOs */
function veloSplitForOs(selected, os) {
  const keep = [];
  const removed = [];
  for (const a of selected || []) (veloArtifactFitsOs(a, os) ? keep : removed).push(a);
  return { keep, removed };
}

// The editor's note after an OS change took artifacts out ("" when none did).
/* exported veloOsRemovedText */
function veloOsRemovedText(removed, oldOs) {
  if (!removed || !removed.length) return "";
  const from = veloOsName(oldOs) || "another OS";
  return `${removed.length} artifact${removed.length === 1 ? "" : "s"} for ${from} ${removed.length === 1 ? "was" : "were"} removed`;
}

window.veloArtifactOs = veloArtifactOs;
window.veloArtifactFitsOs = veloArtifactFitsOs;
window.veloOsName = veloOsName;
window.veloBundleOsLabel = veloBundleOsLabel;
window.veloBundleOsBlockedReason = veloBundleOsBlockedReason;
window.veloHuntOsText = veloHuntOsText;
window.veloSplitForOs = veloSplitForOs;
window.veloOsRemovedText = veloOsRemovedText;
