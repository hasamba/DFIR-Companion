// The key and base URL an AI model picker sends with its "list models" request (#3132).
//
// A browser copy of the server chain in companion/src/config/aiEnv.ts (resolveAiRoleSetting and
// resolveRoleSetting), so the list the analyst sees is the list the saved role will reach:
//   1. the role's own box;
//   2. watson / synthesis-fallback with a blank provider box send what synthesis sends;
//   3. the provider slot box for the provider the role uses;
//   4. the vision (screenshot) value — always on the same provider; on another provider, never a
//      KEY (a key is only valid for its provider, #1720), and a BASE_URL only when it stays on the
//      operator's machine or network, and never to azure or bedrock.
// Values typed but not yet saved exist only in the form, which is why the browser must pick them
// the same way. Pure functions: callers pass `read(id)` for the form's current values.
(function () {
  // The server's NO_DEFAULT_BASE_URL (azure) and NO_BORROWED_BASE_URL (bedrock, vertex), in aiEnv.ts.
  const NEVER_BORROWS_BASE_URL = new Set(["azure", "bedrock", "vertex"]);
  // Where a role looks when its own field is blank, unless the picker names its own (the setup
  // wizard does: wizProvider / wizKey / wizBaseUrl). "" means "no fallback — this IS vision".
  const VISION_FIELDS = {
    fallbackProviderId: "env-DFIR_VISION_PROVIDER",
    fallbackKeyId: "env-DFIR_VISION_KEY",
    fallbackBaseUrlId: "env-DFIR_VISION_BASE_URL",
  };

  // ---- Copy of isOperatorNetworkHost, companion/src/providers/urlValidation.ts. ----
  // tests/settings/aiModelPickerChain.test.ts runs both on one host list to keep them equal.
  function hostWithoutPort(host) {
    let lower = host.toLowerCase();
    if (lower.startsWith("[")) {
      const close = lower.indexOf("]");
      if (close > 0) lower = lower.slice(1, close);
      return lower;
    }
    const last = lower.lastIndexOf(":");
    if (last > 0 && lower.indexOf(":") === last && /^\d+$/.test(lower.slice(last + 1))) {
      lower = lower.slice(0, last);
    }
    return lower;
  }

  function isLoopbackHost(lower) {
    return (
      lower === "localhost" ||
      /^127\.\d+\.\d+\.\d+$/.test(lower) ||
      lower === "::1" ||
      lower === "0.0.0.0"
    );
  }

  function isPrivateNetworkHost(lower) {
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
    if (v4) {
      const [a, b, c, d] = v4.slice(1).map(Number);
      if ([a, b, c, d].some((n) => n > 255)) return false;
      if (a === 10 || (a === 192 && b === 168) || (a === 169 && b === 254)) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      return a === 100 && b >= 64 && b <= 127; // CGNAT 100.64/10
    }
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // unique-local fc00::/7
    return /^fe[89ab][0-9a-f]?:/i.test(lower); // link-local fe80::/10
  }

  function isOperatorNetworkHost(host) {
    const lower = hostWithoutPort(String(host || ""));
    return isLoopbackHost(lower) || isPrivateNetworkHost(lower);
  }

  function staysOnOperatorNetwork(url) {
    try {
      return isOperatorNetworkHost(new URL(url).hostname);
    } catch {
      return false;
    }
  }
  // ---- end of copy ----

  function norm(provider) {
    return String(provider || "")
      .trim()
      .toLowerCase();
  }

  // The server's sameProvider: case- and space-insensitive, and a blank provider never matches.
  function sameProvider(a, b) {
    return norm(a) !== "" && norm(a) === norm(b);
  }

  function lenderId(picker, field) {
    return picker[field] === undefined ? VISION_FIELDS[field] : picker[field];
  }

  // watson / synthesis-fallback follow synthesis only while their own provider box is blank.
  function inheritsNow(picker, read) {
    return Boolean(picker.inheritsFrom) && !read(picker.providerId);
  }

  // The provider the role runs on: its own box, else (by role) synthesis's, Velociraptor's default,
  // or the vision provider.
  function roleProvider(picker, read) {
    const own = read(picker.providerId);
    if (own) return own;
    if (picker.inheritsFrom) return roleProvider(picker.inheritsFrom, read);
    if (picker.role === "velociraptor") return "openrouter";
    const id = lenderId(picker, "fallbackProviderId");
    return id ? read(id) : "";
  }

  // The KEY or BASE_URL the form decides for the role, or "" when the form decides nothing (then
  // the server's provider-safe saved resolution applies).
  function roleSetting(picker, setting, read) {
    const own = read(setting === "KEY" ? picker.keyId : picker.baseUrlId);
    if (own) return own;
    if (inheritsNow(picker, read)) return roleSetting(picker.inheritsFrom, setting, read);
    const provider = roleProvider(picker, read);
    if (!provider) return "";
    const slot = read(`env-DFIR_AI_${setting}_${provider.toUpperCase()}`);
    if (slot) return slot;
    const id = lenderId(picker, setting === "KEY" ? "fallbackKeyId" : "fallbackBaseUrlId");
    const lent = id ? read(id) : "";
    if (!lent) return "";
    const providerId = lenderId(picker, "fallbackProviderId");
    if (providerId && sameProvider(read(providerId), provider)) return lent;
    if (setting === "KEY" || NEVER_BORROWS_BASE_URL.has(norm(provider))) return "";
    return staysOnOperatorNetwork(lent) ? lent : "";
  }

  // The pickers whose OWN saved base URL the role reads: itself, plus synthesis while it inherits.
  function baseUrlOwners(picker, read) {
    return inheritsNow(picker, read)
      ? [picker, ...baseUrlOwners(picker.inheritsFrom, read)]
      : [picker];
  }

  window.aiPickerOperatorHost = isOperatorNetworkHost;
  window.aiPickerProvider = roleProvider;
  window.aiPickerSetting = roleSetting;
  window.aiPickerBaseUrlOwners = baseUrlOwners;
})();
