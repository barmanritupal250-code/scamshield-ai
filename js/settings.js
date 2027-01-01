/**
 * ScamShield AI — Settings, Theme, Language & Privacy Controls (settings.js)
 */

(() => {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const { api, showToast, applyTheme, getStoredTheme, applyLanguage, getLanguage, rootPrefix } = window.ScamShield;

    // Tri-state Theme Controls
    const themeBtns = document.querySelectorAll("[data-theme-choice]");
    const systemLabel = document.getElementById("system-theme-label");

    function updateThemeButtons() {
      const stored = getStoredTheme();
      const metaContent = document.querySelector('meta[name="color-scheme"]')?.content || "dark";
      const active =
        stored === "light" || stored === "dark"
          ? stored
          : metaContent === "light dark"
            ? "system"
            : metaContent;
      themeBtns.forEach((b) => {
        b.setAttribute("aria-pressed", b.getAttribute("data-theme-choice") === active ? "true" : "false");
      });
      if (systemLabel) {
        const osLight = window.matchMedia("(prefers-color-scheme: light)").matches;
        systemLabel.textContent = `System (${osLight ? "Light" : "Dark"})`;
      }
    }

    themeBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const choice = btn.getAttribute("data-theme-choice");
        applyTheme(choice);
        updateThemeButtons();
        showToast(`Theme set to ${choice}.`, "info");
      });
    });

    window.addEventListener("ss-theme-change", updateThemeButtons);
    updateThemeButtons();

    // Language Dropdown
    const langSel = document.getElementById("settings-lang");
    if (langSel) {
      langSel.value = getLanguage();
      langSel.addEventListener("change", () => {
        applyLanguage(langSel.value);
        showToast("Language updated.", "success");
      });
    }

    // Hydrate Profile Form when auth resolves
    const nameInput = document.getElementById("settings-name");
    const saveHistChk = document.getElementById("settings-save-history");
    const redactChk = document.getElementById("settings-redact-otp");
    const profileForm = document.getElementById("settings-profile-form");
    const pwForm = document.getElementById("password-change-form");
    const openDeleteBtn = document.getElementById("open-delete-account-btn");
    const deleteDialog = document.getElementById("delete-account-dialog");

    window.addEventListener("ss-auth-ready", (e) => {
      const auth = e.detail;
      if (auth.authenticated && auth.user) {
        if (nameInput) nameInput.value = auth.user.name;
        if (saveHistChk) saveHistChk.checked = auth.user.privacy_save_history !== false;
        if (redactChk) redactChk.checked = auth.user.privacy_redact_otp !== false;
        if (langSel) langSel.value = auth.user.language || getLanguage();
      }
    });

    profileForm?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const storedTheme = getStoredTheme();
      const themeChoice = storedTheme === "light" || storedTheme === "dark" ? storedTheme : "system";
      try {
        const res = await api("/api/user/profile", {
          method: "PATCH",
          body: JSON.stringify({
            name: nameInput.value.trim(),
            language: langSel.value,
            theme: themeChoice,
            privacy_save_history: saveHistChk.checked,
            privacy_redact_otp: redactChk.checked,
          }),
        });
        applyLanguage(langSel.value);
        showToast(res.message || "Preferences saved.", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    pwForm?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const current_password = document.getElementById("pw-current").value;
      const new_password = document.getElementById("pw-new").value;
      try {
        const res = await api("/api/user/password", {
          method: "POST",
          body: JSON.stringify({ current_password, new_password }),
        });
        pwForm.reset();
        showToast(res.message || "Password updated.", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    openDeleteBtn?.addEventListener("click", () => deleteDialog?.showModal());
    document.getElementById("close-delete-dialog")?.addEventListener("click", () => deleteDialog?.close());
    document.getElementById("cancel-delete-account")?.addEventListener("click", () => deleteDialog?.close());

    document.getElementById("confirm-delete-account")?.addEventListener("click", async () => {
      try {
        await api("/api/user/account", { method: "DELETE" });
        deleteDialog?.close();
        showToast("Account deleted permanently.", "info");
        setTimeout(() => { window.location.href = `${rootPrefix()}index.html`; }, 500);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
})();
