/**
 * ScamShield AI — Authentication & Real OAuth Flow (auth.js)
 * Features:
 * 1. Google / Gmail Account Picker (`prompt: 'select_account'`) so users see ALL their Gmail accounts
 *    and choose whichever email they want to sign in with.
 * 2. Standard Sign in with Apple (`scopes: 'name email'`) just like other iOS/Android apps.
 * 3. GitHub OAuth & Email/Password authentication via Supabase Auth PKCE.
 * 4. Native Android/iOS system browser flow (@capacitor/browser + @capacitor/app deep-link listener)
 *    so Google NEVER blocks login with `403 disallowed_useragent` inside WebView.
 * 5. Clear in-app Supabase OAuth configuration dialog when project keys aren't set yet.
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

  async function completeOAuthRedirectUrl(rawUrl, rootPrefix, showToast) {
    const client = await getSupabaseClient();
    if (!client) return false;
    try {
      const parsed = new URL(rawUrl);
      const code = parsed.searchParams.get("code");
      const errDesc = parsed.searchParams.get("error_description") || parsed.searchParams.get("error");
      if (errDesc) throw new Error(decodeURIComponent(errDesc.replace(/\+/g, " ")));
      if (code) {
        const { data, error } = await client.auth.exchangeCodeForSession(code);
        if (error) throw error;
        if (data?.session?.user) {
          const u = syncSupabaseUserToLocal(data.session.user);
          showToast(`Signed in as ${u?.email || data.session.user.email}!`, "success");
          window.location.replace(`${rootPrefix()}dashboard.html`);
          return true;
        }
      }
      const { data, error } = await client.auth.getSession();
      if (error) throw error;
      if (data?.session?.user) {
        const u = syncSupabaseUserToLocal(data.session.user);
        showToast(`Signed in as ${u?.email || data.session.user.email}!`, "success");
        window.location.replace(`${rootPrefix()}dashboard.html`);
        return true;
      }
    } catch (err) {
      showError(err.message || "OAuth sign-in could not be completed.");
    }
    return false;
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const { api, showToast, applyLanguage, rootPrefix } = window.ScamShield;

    // ------------------------------------------------------------------
    // 1. Native Android/iOS Deep-Link Listener (com.scamshield.ai://login-callback)
    // ------------------------------------------------------------------
    if (isNativePlatform()) {
      try {
        const CapApp = window.Capacitor?.Plugins?.App;
        const CapBrowser = window.Capacitor?.Plugins?.Browser;
        if (CapApp?.addListener) {
          CapApp.addListener("appUrlOpen", async (event) => {
            const url = event?.url || "";
            if (!url.startsWith("com.scamshield.ai://login-callback")) return;
            try { await CapBrowser?.close?.(); } catch {}
            await completeOAuthRedirectUrl(url, rootPrefix, showToast);
          });
        }
      } catch {}
    }

    // ------------------------------------------------------------------
    // 2. Web OAuth Callback Handler (?code= or #access_token=)
    // ------------------------------------------------------------------
    if (window.location.search.includes("code=") || window.location.hash.includes("access_token=")) {
      await completeOAuthRedirectUrl(window.location.href, rootPrefix, showToast);
    }

    // ------------------------------------------------------------------
    // 3. OAuth Setup Modal (when Supabase URL / Anon Key aren't configured yet)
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
        if (providerName === "Google") {
          providerMsg.textContent =
            "To show your phone's real Gmail account list and let you pick any Gmail account securely, connect your Supabase Auth project with Google OAuth enabled.";
        } else if (providerName === "Apple") {
          providerMsg.textContent =
            "To show the standard Sign in with Apple screen (just like other apps), connect your Supabase Auth project with Apple Services ID enabled.";
        } else {
          providerMsg.textContent =
            `To enable live "${providerName}" sign-in, connect your Supabase Auth project URL and Anon Key below.`;
        }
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
      showToast("Supabase OAuth saved! Tap Google, Apple, or GitHub to sign in.", "success");
    });

    // ------------------------------------------------------------------
    // 4. Social OAuth Buttons:
    //    - Google: Always opens Gmail account chooser (prompt: 'select_account')
    //    - Apple: Standard Sign in with Apple flow (scopes: 'name email')
    //    - GitHub: Standard GitHub OAuth flow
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
          const native = isNativePlatform();
          const redirectTo = native
            ? "com.scamshield.ai://login-callback"
            : `${window.location.origin}${window.location.pathname.includes("/pages/") ? "/pages/" : "/"}login.html`;

          const oauthOptions = {
            redirectTo,
            skipBrowserRedirect: native,
          };
          if (provider === "google") {
            // Forces Google to list ALL Gmail accounts on the device/browser so user picks one!
            oauthOptions.queryParams = {
              prompt: "select_account",
              access_type: "offline",
            };
          } else if (provider === "apple") {
            // Standard Sign in with Apple experience requesting name & email
            oauthOptions.scopes = "name email";
          } else if (provider === "github") {
            oauthOptions.scopes = "read:user user:email";
          }

          const { data, error } = await client.auth.signInWithOAuth({
            provider,
            options: oauthOptions,
          });
          if (error) throw error;

          if (native && data?.url) {
            const CapBrowser = window.Capacitor?.Plugins?.Browser;
            if (CapBrowser?.open) {
              await CapBrowser.open({ url: data.url, presentationStyle: "popover" });
            } else {
              window.location.href = data.url;
            }
            showToast(
              provider === "google"
                ? "Choose any Gmail account in the browser to sign in."
                : `Opening ${label} Sign-In…`,
              "info"
            );
          } else {
            showToast(`Redirecting to ${label} sign-in…`, "info");
          }
        } catch (err) {
          showError(err.message || `${label} sign-in failed.`);
        } finally {
          btn.disabled = false;
        }
      });
    });

    // ------------------------------------------------------------------
    // 5. Email + Password Login Form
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
    // 6. Email + Password Signup Form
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
    // 7. Profile Page Hydration & Sign Out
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
