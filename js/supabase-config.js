/**
 * ScamShield AI — Supabase OAuth & Auth Configuration (supabase-config.js)
 * Safe public anon config only — NEVER put service_role keys or OAuth client secrets here!
 * Values can be injected at CI build time from GitHub Secrets (SUPABASE_URL, SUPABASE_ANON_KEY)
 * or entered in the in-app "Configure OAuth" dialog (saved locally in localStorage).
 */

(() => {
  "use strict";

  const BUILD_DEFAULTS = {
    url: "__SUPABASE_URL__",
    anonKey: "__SUPABASE_ANON_KEY__",
  };

  function cleanPlaceholder(val) {
    if (!val || val.startsWith("__SUPABASE_") || val.includes("YOUR_PROJECT")) return "";
    return val.trim();
  }

  function getConfig() {
    let url = cleanPlaceholder(BUILD_DEFAULTS.url);
    let anonKey = cleanPlaceholder(BUILD_DEFAULTS.anonKey);
    try {
      const saved = JSON.parse(localStorage.getItem("ss_supabase_config") || "{}");
      if (saved.url) url = String(saved.url).trim();
      if (saved.anonKey) anonKey = String(saved.anonKey).trim();
    } catch {}
    return {
      url,
      anonKey,
      configured: Boolean(url && anonKey && /^https:\/\/.+\.supabase\.co$/i.test(url)),
    };
  }

  function saveConfig(url, anonKey) {
    const cleanUrl = String(url || "").trim().replace(/\/$/, "");
    const cleanKey = String(anonKey || "").trim();
    if (!cleanUrl || !cleanKey) {
      localStorage.removeItem("ss_supabase_config");
      return getConfig();
    }
    localStorage.setItem("ss_supabase_config", JSON.stringify({ url: cleanUrl, anonKey: cleanKey }));
    return getConfig();
  }

  window.ScamShieldSupabaseConfig = { getConfig, saveConfig };
})();
