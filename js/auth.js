/**
 * ScamShield AI — Authentication & OAuth Logic (auth.js)
 * Supports:
 * 1. Google, Apple, and GitHub OAuth via Supabase Auth (PKCE redirect flow)
 * 2. Email + Password Sign In & Sign Up (Supabase when configured, local verified offline engine otherwise)
 * 3. Honest in-app OAuth configuration modal when Supabase credentials aren't set yet
 */

(() => {
  "use strict";

  function showError(msg) {
    const banner = document.getElementById("auth-error-banner");
    if (!banner) return;
    banner.textContent = msg;
    banner.hidden = false;
  }

  function clearError() {
    const banner = document.getElementById("auth-error-banner");
    if (banner) {
      banner.textContent = "";
      banner.hidden = true;
    }
  }

  function loadSupabaseSdk() {
    return new Promise((resolve, reject) => {
      if (window.supabase && typeof window.supabase.createClient === "function") {
        return resolve(window.supabase);
      }
      const script = document.createElement("script");
      script.src = "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/dist/umd/supabase.min.js";
      script.crossOrigin = "anonymous";
      script.onload = () =>
        window.supabase ? resolve(window.supabase) : reject(new Error("Supabase Auth SDK failed to initialize."));
      script.onerror = () =>
        reject(new Error("Could not reach Supabase Auth SDK. Check internet connection or use Email/Demo login."));
      document.head.appendChild(script);
    });
  }

  async function getSupabaseClient() {
    const cfg = window.ScamShieldSupabaseConfig?.getConfig?.();
    if (!cfg || !cfg.configured) return null;
    const sdk = await loadSupabaseSdk();
    return sdk.createClient(cfg.url, cfg.anonKey, {
      auth: { flowType: "pkce", persistSession: true, autoRefreshToken: true, detectSessionInUrl: true },
    });
  }

  function isNativePlatform() {
    try {
      return Boolean(window.Capacitor?.isNativePlatform?.());
    } catch {
      return false;
    }
  }

  function safeNextTarget() {
    const params = new URLSearchParams(window.location.search);
    const rawNext = params.get("next") || "";
    return /^([a-z0-9_-]+\.html|pages\/[a-z0-9_-]+\.html)$/i.test(rawNext) ? rawNext : "";
  }

  function syncSupabaseUserToLocal(sbUser, providerLabel) {
    if (!sbUser) return null;
    const email = sbUser.email || `${sbUser.id}@oauth.scamshield.local`;
    const meta = sbUser.user_metadata || {};
    const name = meta.full_name || meta.name || meta.user_name || email.split("@")[0] || "ScamShield User";
    const provider = sbUser.app_metadata?.provider || providerLabel || "oauth";
    try {
      if (window.ScamShieldOffline?.setExternalSession) {
        return window.ScamShieldOffline.setExternalSession({
          id: sbUser.id,
          name,
          email,
          provider,
        });
      }
    } catch {}
    return { name, email, provider };
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const { api, showToast, applyLanguage, rootPrefix } = window.ScamShield;

    // ------------------------------------------------------------------
    // 1. Handle returning Supabase OAuth callback (?code= or #access_token=)
    // ------------------------------------------------------------------
    const hasOAuthCallback =
      window.location.search.includes("code=") ||
      window.location.hash.includes("access_token=");

    if (hasOAuthCallback) {
      try {
        const client = await getSupabaseClient();
        if (client) {
          const { data, error } = await client.auth.getSession();
          if (error) throw error;
          if (data?.session?.user) {
            const u = syncSupabaseUserToLocal(data.session.user);
            showToast(`Signed in as ${u?.name || data.session.user.email}!`, "success");
            window.location.replace(`${rootPrefix()}dashboard.html`);
            return;
          }
        }
      } catch (err) {
        showError(err.message || "OAuth sign-in callback failed.");
      }
    }

    // ------------------------------------------------------------------
    // 2. OAuth Setup Modal (when Supabase URL / Anon Key aren't set yet)
    // ------------------------------------------------------------------
    const setupDialog = document.getElementById("oauth-setup-dialog");
    const openCfgBtn = document.getElementById("open-oauth-config");
    const closeCfgBtn = document.getElementById("close-oauth-dialog");
    const useDemoBtn = document.getElementById("oauth-use-demo");
    const cfgForm = document.getElementById("oauth-config-form");
    const sbUrlInput = document.getElementById("sb-url");
    const sbAnonInput = document.getElementById("sb-anon");
    const providerMsg = document.getElementById("oauth-setup-provider-msg");

    function openOAuthDialog(providerName) {
      if (providerMsg && providerName) {
        providerMsg.textContent = `To enable live "${providerName}" sign-in, connect your Supabase Auth project URL and Anon Key below.`;
      }
      const cfg = window.ScamShieldSupabaseConfig?.getConfig?.();
      if (cfg) {
        if (sbUrlInput) sbUrlInput.value = cfg.url || "";
        if (sbAnonInput) sbAnonInput.value = cfg.anonKey || "";
      }
      setupDialog?.showModal();
    }

    openCfgBtn?.addEventListener("click", () => openOAuthDialog("Google, Apple & GitHub"));
    closeCfgBtn?.addEventListener("click", () => setupDialog?.close());
    useDemoBtn?.addEventListener("click", () => {
      setupDialog?.close();
      const emailField = document.getElementById("login-email") || document.getElementById("signup-email");
      emailField?.focus();
    });

    cfgForm?.addEventListener("submit", (e) => {
      e.preventDefault();
      const url = sbUrlInput?.value.trim() || "";
      const anon = sbAnonInput?.value.trim() || "";
      if (!/^https:\/\/.+\.supabase\.co$/i.test(url) || anon.length < 20) {
        showToast("Enter a valid https://*.supabase.co URL and public Anon Key.", "warning");
        return;
      }
      window.ScamShieldSupabaseConfig.saveConfig(url, anon);
      setupDialog?.close();
      showToast("Supabase OAuth configured! Tap Google, Apple, or GitHub to sign in.", "success");
    });

    // ------------------------------------------------------------------
    // 3. Social OAuth Buttons (Google, Apple, GitHub)
    // ------------------------------------------------------------------
    const providerNames = { google: "Google", apple: "Apple", github: "GitHub" };
    document.querySelectorAll("[data-oauth-provider]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        clearError();
        const provider = btn.getAttribute("data-oauth-provider");
        const label = providerNames[provider] || provider;
        const cfg = window.ScamShieldSupabaseConfig?.getConfig?.();
        if (!cfg?.configured) {
          openOAuthDialog(label);
          return;
        }
        btn.disabled = true;
        try {
          const client = await getSupabaseClient();
          const redirectTo = isNativePlatform()
            ? "com.scamshield.ai://login-callback"
            : `${window.location.origin}${window.location.pathname.includes("/pages/") ? "/pages/" : "/"}login.html`;
          const { error } = await client.auth.signInWithOAuth({
            provider,
            options: { redirectTo },
          });
          if (error) throw error;
          showToast(`Redirecting to ${label} sign-in…`, "info");
        } catch (err) {
          showError(err.message || `${label} sign-in failed.`);
        } finally {
          btn.disabled = false;
        }
      });
    });

    // ------------------------------------------------------------------
    // 4. Email + Password Login Form
    // ------------------------------------------------------------------
    const loginForm = document.getElementById("login-form");
    if (loginForm) {
      document.getElementById("fill-demo-user")?.addEventListener("click", () => {
        document.getElementById("login-email").value = "demo@scamshield.local";
        document.getElementById("login-password").value = "ShieldUser!2026";
        clearError();
      });
      document.getElementById("fill-demo-admin")?.addEventListener("click", () => {
        document.getElementById("login-email").value = "admin@scamshield.local";
        document.getElementById("login-password").value = "ShieldAdmin!2026";
        clearError();
      });

      loginForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearError();
        if (!loginForm.checkValidity()) {
          loginForm.querySelector(":invalid")?.focus();
          return;
        }
        const btn = document.getElementById("login-submit-btn");
        btn.disabled = true;
        try {
          const email = document.getElementById("login-email").value.trim();
          const password = document.getElementById("login-password").value;

          // Use Supabase Email Auth when configured (and not local demo account)
          const cfg = window.ScamShieldSupabaseConfig?.getConfig?.();
          if (cfg?.configured && !email.endsWith("@scamshield.local")) {
            const client = await getSupabaseClient();
            const { data, error } = await client.auth.signInWithPassword({ email, password });
            if (error) throw error;
            const u = syncSupabaseUserToLocal(data.user, "email");
            showToast(`Welcome back, ${u?.name || email}!`, "success");
            setTimeout(() => { window.location.href = `${rootPrefix()}${safeNextTarget() || "dashboard.html"}`; }, 350);
            return;
          }

          const res = await api("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ email, password }),
          });
          if (res.user?.language) applyLanguage(res.user.language);
          showToast(`Welcome back, ${res.user.name}!`, "success");
          const target = safeNextTarget() || (res.user.role === "admin" ? "pages/admin.html" : "dashboard.html");
          setTimeout(() => { window.location.href = `${rootPrefix()}${target}`; }, 350);
        } catch (err) {
          showError(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    }

    // ------------------------------------------------------------------
    // 5. Email + Password Signup Form
    // ------------------------------------------------------------------
    const signupForm = document.getElementById("signup-form");
    if (signupForm) {
      signupForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearError();
        if (!signupForm.checkValidity()) {
          signupForm.querySelector(":invalid")?.focus();
          return;
        }
        const btn = document.getElementById("signup-submit-btn");
        btn.disabled = true;
        try {
          const name = document.getElementById("signup-name").value.trim();
          const email = document.getElementById("signup-email").value.trim();
          const language = document.getElementById("signup-lang").value;
          const password = document.getElementById("signup-password").value;

          const cfg = window.ScamShieldSupabaseConfig?.getConfig?.();
          if (cfg?.configured) {
            const client = await getSupabaseClient();
            const { data, error } = await client.auth.signUp({
              email,
              password,
              options: { data: { full_name: name, language } },
            });
            if (error) throw error;
            if (data?.user) syncSupabaseUserToLocal(data.user, "email");
            applyLanguage(language);
            showToast("Account created! Check your email if verification is enabled.", "success");
            setTimeout(() => { window.location.href = `${rootPrefix()}dashboard.html`; }, 450);
            return;
          }

          await api("/api/auth/signup", {
            method: "POST",
            body: JSON.stringify({ name, email, language, password }),
          });
          applyLanguage(language);
          showToast("Account created! Opening dashboard…", "success");
          setTimeout(() => { window.location.href = `${rootPrefix()}dashboard.html`; }, 400);
        } catch (err) {
          showError(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    }

    // ------------------------------------------------------------------
    // 6. Profile Page Hydration & Sign Out
    // ------------------------------------------------------------------
    const guestView = document.getElementById("profile-guest-view");
    const authView = document.getElementById("profile-auth-view");
    const logoutBtn = document.getElementById("profile-logout-btn");

    if (guestView && authView) {
      const renderProfile = (auth) => {
        if (!auth.authenticated || !auth.user) {
          guestView.hidden = false;
          authView.hidden = true;
          if (logoutBtn) logoutBtn.hidden = true;
          return;
        }
        guestView.hidden = true;
        authView.hidden = false;
        if (logoutBtn) logoutBtn.hidden = false;

        const u = auth.user;
        document.getElementById("prof-avatar").textContent = (u.name || "U").trim().charAt(0).toUpperCase();
        document.getElementById("prof-name").textContent = u.name;
        document.getElementById("prof-email").textContent = u.email;
        document.getElementById("prof-plan").textContent = `${u.plan || "Free"} Plan`;
        document.getElementById("prof-role").textContent = u.provider && u.provider !== "email" ? `${u.provider.toUpperCase()} Login` : u.role === "admin" ? "Admin" : "Member";
        document.getElementById("prof-lang").textContent = (u.language || "en").toUpperCase();

        const adminBtn = document.getElementById("prof-admin-btn");
        if (adminBtn) adminBtn.hidden = u.role !== "admin";

        if (auth.stats) {
          document.getElementById("prof-stat-scans").textContent = String(auth.stats.total_scans);
          document.getElementById("prof-stat-saved").textContent = String(auth.stats.saved_reports);
          document.getElementById("prof-stat-high").textContent = String(auth.stats.high_risk_found);
        }
      };

      window.addEventListener("ss-auth-ready", (e) => renderProfile(e.detail));
      logoutBtn?.addEventListener("click", async () => {
        try {
          const client = await getSupabaseClient().catch(() => null);
          if (client) await client.auth.signOut().catch(() => {});
          await api("/api/auth/logout", { method: "POST", body: "{}" });
          showToast("Signed out cleanly.", "info");
          setTimeout(() => { window.location.href = `${rootPrefix()}login.html`; }, 350);
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }
  });
})();
