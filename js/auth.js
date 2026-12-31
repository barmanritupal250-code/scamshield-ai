/**
 * ScamShield AI — Authentication & Profile Logic (auth.js)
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

  document.addEventListener("DOMContentLoaded", () => {
    const { api, showToast, applyLanguage, rootPrefix } = window.ScamShield;

    // Login Form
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
          const res = await api("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ email, password }),
          });
          if (res.user?.language) applyLanguage(res.user.language);
          showToast(`Welcome back, ${res.user.name}!`, "success");
          const params = new URLSearchParams(window.location.search);
          const rawNext = params.get("next") || "";
          const safeNext = /^([a-z0-9_-]+\.html|pages\/[a-z0-9_-]+\.html)$/i.test(rawNext) ? rawNext : "";
          const target = safeNext || (res.user.role === "admin" ? "pages/admin.html" : "dashboard.html");
          setTimeout(() => { window.location.href = `${rootPrefix()}${target}`; }, 350);
        } catch (err) {
          showError(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    }

    // Signup Form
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
          const res = await api("/api/auth/signup", {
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

    // Profile Page Hydration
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
        document.getElementById("prof-role").textContent = u.role === "admin" ? "Admin" : "Member";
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
