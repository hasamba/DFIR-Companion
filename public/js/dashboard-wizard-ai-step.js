// Setup wizard, AI step (#181) — choosing and testing the AI provider during first-run setup
// (#415 tier 3).
//
// ITS WIRING WAS A SELF-CALLING IIFE, the fourth in this PR after wirePushToken, wireVeloTriage and
// wireLifecycleButtons. A `(function(){…})()` at module scope looks deliberate and is the same trap:
// in a <head> script it runs before the wizard's controls exist and binds nothing, silently.
(function () {
  // Moved here from dashboard.html (#415), second pass. These two are read by this module and
  // nothing else, but they sat interleaved with js/dashboard-setup-wizard.js's bindings under one
  // banner, so the two groups had to move separately — a single splice across the interleave is
  // how a neighbour gets taken by mistake.
  //
  // Neither is published: a lookup object and a Set are not callable, and the feature manifest
  // requires published names to be functions (the gate that rejected a bare QA_AUDIT_MARK in
  // extraction 76). Nothing outside needs them, so they stay private rather than growing accessors
  // that no one calls.
  const WIZ_MODEL_HINTS = {
    openai:
      "Try <code>gpt-4o-mini</code> (cheap) or <code>gpt-4o</code> (stronger).",
    openrouter:
      "Try <code>openai/gpt-4o-mini</code> or <code>anthropic/claude-3.5-sonnet</code>.",
    ollama:
      "Try <code>llama3.2-vision</code> or <code>llava</code> (must support vision).",
    litellm:
      "Use your proxy's model name, e.g. <code>gpt-4o-mini</code>. Set the base URL below.",
    gemini:
      "Try <code>gemini-2.0-flash</code> (cheap) or <code>gemini-1.5-pro</code>.",
    anthropic:
      "Try <code>claude-haiku-4-5</code> (cheap) or <code>claude-sonnet-4-6</code>.",
    azure:
      "Type your Azure deployment name. Set the base URL below to https://&lt;resource&gt;.openai.azure.com/openai/v1.",
    bedrock:
      "Try <code>us.anthropic.claude-haiku-4-5-20251001-v1:0</code> (an inference profile ID). No key needed with AWS credentials (environment keys, AWS_PROFILE, SSO, instance or task role); set the region and profile in Settings → AI. The key field is only for a Bedrock API key.",
    vertex:
      "Try <code>gemini-3.5-flash</code> (Gemini only; Claude on Vertex uses Claude Code). No key: the server uses its Google Application Default Credentials. Set the project and region in Settings → AI.",
  };
  const LOCAL_PROVIDERS = new Set(["ollama", "litellm"]);
  // Hosted providers that sign in without an API key (#3166): claude-code uses the locally
  // signed-in CLI, bedrock the standard AWS credential chain, vertex Google ADC (#3155). They still count as external, so
  // they are kept apart from LOCAL_PROVIDERS.
  const KEYLESS_PROVIDERS = new Set(["claude-code", "bedrock", "vertex"]);
  // Providers that show the base URL field (#3111). Azure has no default address, so it needs the
  // field — but it still needs a key, so it is not in LOCAL_PROVIDERS (the keyless exemption).
  const BASE_URL_PROVIDERS = new Set(["ollama", "litellm", "azure"]);
  // Providers whose base URL must be filled in: there is no default to fall back to.
  const BASE_URL_REQUIRED = new Set(["azure"]);
  // The wizard's two model combo boxes, driven by the SAME code as Settings → AI
  // (window.wireAiModelPicker, js/dashboard-env-settings.js). `role` is the server's fixed enum;
  // `elementKey` is the id suffix, so these two do not collide with the Settings pickers of the
  // same role that also live on this page. The synthesis picker falls back to the wizard's own
  // vision fields, never to the Settings ones.
  const WIZ_MODEL_PICKERS = [
    {
      role: "vision",
      elementKey: "wizard-vision",
      providerId: "wizProvider",
      modelId: "wizModel",
      keyId: "wizKey",
      baseUrlId: "wizBaseUrl",
      envBaseUrlKey: "DFIR_VISION_BASE_URL",
      fallbackProviderId: "",
      fallbackKeyId: "",
      fallbackBaseUrlId: "",
    },
    {
      role: "synthesis",
      elementKey: "wizard-synthesis",
      providerId: "wizSynthProvider",
      modelId: "wizSynthModel",
      keyId: "wizSynthKey",
      baseUrlId: "wizSynthBaseUrl",
      envBaseUrlKey: "DFIR_AI_SYNTH_BASE_URL",
      fallbackProviderId: "wizProvider",
      fallbackKeyId: "wizKey",
      fallbackBaseUrlId: "wizBaseUrl",
    },
  ];

  // The provider slots a key and base URL are saved in (#1870) — a browser copy of the server's
  // PROVIDER_ENV_NAMES, pinned equal to it by tests/settings/setupWizardProviderKeys.test.ts. The
  // CLI providers (claude-code, codex) sign in on their own and have no entry.
  const WIZ_PROVIDER_SLOTS = {
    openai: "OPENAI",
    openrouter: "OPENROUTER",
    ollama: "OLLAMA",
    litellm: "LITELLM",
    gemini: "GEMINI",
    anthropic: "ANTHROPIC",
    azure: "AZURE",
    bedrock: "BEDROCK",
  };
  const WIZ_CREDENTIAL_SETTINGS = ["KEY", "BASE_URL"];
  // What the last SUCCESSFUL vision save wrote, so the synthesis save can tell a shared key from a
  // different one. Never the form fields: the wizard opens with them blank, and a typed key whose
  // save failed is not in the file.
  let wizSavedVision = null;

  // Where one model's key and base URL go (#1870). On a provider with a slot the value goes into
  // DFIR_AI_<KEY|BASE_URL>_<PROVIDER>, and the model's own name is unset so an override from an
  // earlier run cannot shadow the provider value. `clearBlank` unsets it for a blank field too.
  // `keepOwn[setting]` keeps that setting a per-model override instead. With no slot the model's
  // own names are written, as before.
  function wizCredentialWrites(provider, values, ownNames, keepOwn, clearBlank) {
    const slot = WIZ_PROVIDER_SLOTS[String(provider || "").trim().toLowerCase()];
    const updates = {};
    const unset = [];
    for (const setting of WIZ_CREDENTIAL_SETTINGS) {
      const value = values[setting];
      if (!slot || keepOwn[setting]) {
        if (value) updates[ownNames[setting]] = value;
      } else {
        if (value) updates["DFIR_AI_" + setting + "_" + slot] = value;
        if (value || clearBlank) unset.push(ownNames[setting]);
      }
    }
    return { updates, unset };
  }

  // The synthesis model's key and base URL. Its provider is its own, else the saved vision one.
  // On the vision provider a value becomes a synthesis-only override unless it equals the saved
  // vision value — writing it to the slot would silently switch the vision model's key. A blank
  // field keeps whatever override is saved: the wizard opens with these fields empty, so blank is
  // "not changed", not "cleared". With no successful vision save this session the old per-model
  // writes stand.
  function wizAiSynthUpdates(provider, key, baseUrl) {
    const saved = wizSavedVision;
    const values = { KEY: key, BASE_URL: baseUrl };
    const ownNames = { KEY: "DFIR_AI_SYNTH_KEY", BASE_URL: "DFIR_AI_SYNTH_BASE_URL" };
    if (!saved) return wizCredentialWrites("", values, ownNames, {}, false);
    const effective = provider || saved.provider;
    const shared = effective === saved.provider;
    const keepOwn = {};
    for (const setting of WIZ_CREDENTIAL_SETTINGS)
      keepOwn[setting] = shared && !!values[setting] && values[setting] !== saved[setting];
    return wizCredentialWrites(effective, values, ownNames, keepOwn, false);
  }

  // ── AI step logic (#181, preserved) ──
  function wizResetAiStep() {
    wizSavedVision = null;
    wizEl("wizProvider").value = "";
    wizEl("wizModel").value = "";
    wizEl("wizKey").value = "";
    wizEl("wizBaseUrl").value = "";
    wizEl("wizResult").textContent = "";
    wizEl("wizModelHint").innerHTML = "";
    wizEl("wizBaseUrlField").style.display = "none";
    wizEl("wizTestSaveBtn").disabled = false;
    wizEl("wizSynthProvider").value = "";
    wizEl("wizSynthModel").value = "";
    wizEl("wizSynthKey").value = "";
    wizEl("wizSynthBaseUrl").value = "";
    wizEl("wizSynthResult").textContent = "";
    wizEl("wizSynthSaveBtn").disabled = false;
    const ccWizCard = wizEl("claude-code-status-wizard");
    if (ccWizCard) ccWizCard.style.display = "none";
    // Clearing the <input> leaves the combo box still listing the previous provider's models, so
    // replay the provider change the listeners below are already wired to.
    wizEl("wizProvider").dispatchEvent(new Event("change"));
    wizEl("wizSynthProvider").dispatchEvent(new Event("change"));
  }
  // Claude Code connection-status card mirrored inside the wizard's own AI step (distinct
  // cc-*-wizard ids so it doesn't collide with the Settings → AI instance). No hard "ready" gate
  // exists anywhere in this wizard — Next/Back/Done are never blocked on step completion (every
  // step, including AI, is explicitly optional/skippable) — so this only surfaces status, it does
  // not gate navigation.
  async function wizSaveAndTestAi() {
    const provider = wizEl("wizProvider").value,
      model = wizEl("wizModel").value.trim();
    const key = wizEl("wizKey").value.trim(),
      baseUrl = wizEl("wizBaseUrl").value.trim();
    // The local providers (ollama/litellm) and the keyless hosted ones (claude-code, bedrock) save
    // without an API key.
    const result = wizEl("wizResult"),
      local = LOCAL_PROVIDERS.has(provider) || KEYLESS_PROVIDERS.has(provider);
    if (!provider) {
      result.style.color = "#ffb05a";
      result.textContent = "Pick a provider first.";
      return;
    }
    if (!model) {
      result.style.color = "#ffb05a";
      result.textContent = "Enter an extraction model.";
      return;
    }
    if (!key && !local) {
      result.style.color = "#ffb05a";
      result.textContent = "Enter an API key (or pick a local provider).";
      return;
    }
    if (!baseUrl && BASE_URL_REQUIRED.has(provider)) {
      result.style.color = "#ffb05a";
      result.textContent = "Enter the base URL (your Azure resource address).";
      return;
    }
    const btn = wizEl("wizTestSaveBtn");
    btn.disabled = true;
    result.style.color = "#9aa4b2";
    result.textContent = "Saving configuration…";
    const writes = wizCredentialWrites(
      provider,
      { KEY: key, BASE_URL: baseUrl },
      { KEY: "DFIR_VISION_KEY", BASE_URL: "DFIR_VISION_BASE_URL" },
      {},
      // The vision step sets the whole vision model, and the base URL field is hidden for a
      // hosted provider: a stale override left behind would send the new key to an old endpoint.
      true,
    );
    const updates = {
      DFIR_VISION_PROVIDER: provider,
      DFIR_VISION_MODEL: model,
      ...writes.updates,
    };
    const unset = writes.unset;
    try {
      const save = await fetch("/settings/env", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ updates, unset }),
      });
      if (!save.ok) {
        const j = await save.json().catch(() => ({}));
        result.style.color = "#ff9f9f";
        result.textContent =
          "Could not save: " +
          (j.error || "HTTP " + save.status) +
          " — restart the companion server if this 404s.";
        btn.disabled = false;
        return;
      }
    } catch (e) {
      result.style.color = "#ff9f9f";
      result.textContent = "Could not reach the server: " + (e.message || "");
      btn.disabled = false;
      return;
    }
    wizSavedVision = { provider, KEY: key, BASE_URL: baseUrl };
    result.textContent = "Applying & testing the connection…";
    await fetch("/settings/ai-reload", { method: "POST" }).catch(() => {});
    try {
      const r = await fetch("/diagnostics/ai-test", { method: "POST" });
      const body = await r.json().catch(() => ({}));
      if (r.status === 501) {
        result.style.color = "#ffb05a";
        result.textContent =
          "Saved, but " +
          (body.error || "the provider isn't configured yet") +
          ".";
      } else if (body.ok) {
        result.style.color = "#5ad17a";
        result.innerHTML =
          "✓ <strong>" +
          esc(body.provider) +
          "</strong> responded in " +
          body.latencyMs +
          " ms. Saved to .env — <strong>restart the companion server</strong> to enable AI analysis.";
      } else {
        result.style.color = "#ff9f9f";
        result.innerHTML =
          "✗ Saved, but the test failed — <strong>" +
          esc(body.kind || "error") +
          "</strong>: " +
          esc(body.error || "unknown") +
          ". Fix the value above and test again.";
      }
    } catch (e) {
      result.style.color = "#ff9f9f";
      result.textContent =
        "Saved, but the test request failed: " + (e.message || "");
    } finally {
      btn.disabled = false;
      await wizRefreshStatus();
    }
  }

  // The statements the inline block ran at module scope, in order.
  function initWizardAiStep() {
    (function () {
      var sel = wizEl("wizProvider");
      var card = wizEl("claude-code-status-wizard");
      if (!sel || !card) return;
      var dot = wizEl("cc-status-dot-wizard");
      var msg = wizEl("cc-status-msg-wizard");
      var connectBtn = wizEl("cc-connect-wizard");
      var hint = wizEl("cc-connect-hint-wizard");
      function paint(s) {
        var colors = {
          connected: "#16a34a",
          not_connected: "#d97706",
          not_installed: "#dc2626",
        };
        dot.style.background = colors[s.state] || "#6b7280";
        msg.textContent = s.message || s.state;
        connectBtn.style.display = s.state === "not_connected" ? "" : "none";
      }
      function refresh() {
        msg.textContent = "Checking Claude Code…";
        fetch("/diagnostics/claude-code-status")
          .then((r) => r.json())
          .then(paint)
          .catch(() => {
            msg.textContent = "Status check failed.";
          });
      }
      function toggleCcWizCard() {
        const on = sel.value === "claude-code";
        card.style.display = on ? "" : "none";
        if (on) refresh();
      }
      sel.addEventListener("change", toggleCcWizCard);
      connectBtn.addEventListener("click", () => {
        hint.style.display = "";
        hint.textContent = "Starting sign-in…";
        fetch("/diagnostics/claude-code-login", { method: "POST" })
          .then((r) => r.json())
          .then((r) => {
            if (r.url)
              hint.innerHTML =
                'Open this URL to finish signing in, then click Re-check:<br><a href="' +
                escAttr(r.url) +
                '" target="_blank" rel="noopener">' +
                esc(r.url) +
                "</a>";
            else if (r.started)
              hint.textContent =
                "Sign-in started on the host. Complete it in the browser that opened, then click Re-check.";
            else
              hint.textContent =
                (r.error || "Could not start sign-in") +
                ". Run `claude auth login` in a terminal on the host, then click Re-check.";
          })
          .catch(() => {
            hint.textContent =
              "Run `claude auth login` in a terminal on the host, then click Re-check.";
          });
      });
      wizEl("cc-recheck-wizard").addEventListener("click", refresh);
    })();
    wizEl("wizProvider").addEventListener("change", (e) => {
      const p = e.target.value,
        hint = wizEl("wizModelHint");
      hint.innerHTML = WIZ_MODEL_HINTS[p] || "";
      hint.querySelectorAll("code").forEach((c) => {
        c.title = "Click to use this model";
        c.onclick = () => {
          wizEl("wizModel").value = c.textContent;
        };
      });
      // A URL typed for one provider (an Azure resource) must not be saved for, or listed against,
      // a provider picked afterwards whose field is hidden (#3111).
      if (!BASE_URL_PROVIDERS.has(p)) wizEl("wizBaseUrl").value = "";
      wizEl("wizBaseUrlField").style.display = BASE_URL_PROVIDERS.has(p)
        ? ""
        : "none";
    });
    wizEl("wizTestSaveBtn").onclick = DfirBusy.hold("wizTestSaveBtn", wizSaveAndTestAi, {
      overlay: "wizOverlay",
      closers: ["wizDismissBtn", "wizDoneBtn"],
    });
    if (typeof wireAiModelPicker === "function")
      WIZ_MODEL_PICKERS.forEach(wireAiModelPicker);
  }

  window.wizResetAiStep = wizResetAiStep;
  window.wizAiSynthUpdates = wizAiSynthUpdates;
  window.initWizardAiStep = initWizardAiStep;
})();
