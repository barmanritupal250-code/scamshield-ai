/**
 * ScamShield AI — Dashboard Alerts, History & Saved Reports (history.js)
 */

(() => {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const { el, clearEl, api, showToast, formatDate, riskBadgeClass, rootPrefix } = window.ScamShield;

    // ------------------------------------------------------------------
    // Dashboard Hydration
    // ------------------------------------------------------------------
    const dashHistoryEl = document.getElementById("dash-recent-history");
    const dashAlertsEl = document.getElementById("dash-scam-alerts");

    async function loadDashboard() {
      if (!dashAlertsEl && !dashHistoryEl) return;

      // Load Alerts
      if (dashAlertsEl) {
        try {
          const data = await api("/api/alerts");
          clearEl(dashAlertsEl);
          (data.alerts || []).slice(0, 4).forEach((al) => {
            const cls = al.severity === "high" ? "badge-red" : "badge-amber";
            dashAlertsEl.appendChild(
              el("div", { className: "alert-item" }, [
                el("div", { className: "alert-item-top" }, [
                  el("h4", { text: al.title }),
                  el("span", { className: `badge ${cls}`, text: al.category }),
                ]),
                el("p", { text: al.summary }),
              ])
            );
          });
        } catch {
          clearEl(dashAlertsEl);
          dashAlertsEl.appendChild(el("p", { className: "field-hint", text: "Alerts unavailable right now." }));
        }
      }

      // Load Stats (public fallback or account stats when signed in)
      try {
        const pub = await api("/api/public-stats");
        const patEl = document.getElementById("stat-patterns");
        if (patEl) patEl.textContent = String(pub.active_patterns);

        const auth = window.ScamShield.getAuth();
        if (auth.authenticated && auth.stats) {
          document.getElementById("stat-total-checks").textContent = String(auth.stats.total_scans);
          document.getElementById("stat-high-risk").textContent = String(auth.stats.high_risk_found);
          document.getElementById("stat-saved").textContent = String(auth.stats.saved_reports);
          document.getElementById("stat-scope-label").textContent = "Your account checks";
          const greet = document.getElementById("dash-greeting");
          if (greet) greet.textContent = `Welcome back, ${auth.user.name.split(" ")[0]}`;
          const admLink = document.getElementById("dash-admin-link");
          if (admLink) admLink.hidden = auth.user.role !== "admin";
        } else {
          document.getElementById("stat-total-checks").textContent = String(pub.total_scans);
          document.getElementById("stat-high-risk").textContent = String(pub.high_risk_flagged);
          document.getElementById("stat-saved").textContent = "0";
          document.getElementById("stat-scope-label").textContent = "Community checks (sign in for personal history)";
        }
      } catch {}

      // Load Recent History on Dashboard
      if (dashHistoryEl) {
        try {
          const hist = await api("/api/history");
          clearEl(dashHistoryEl);
          if (!hist.authenticated) {
            dashHistoryEl.appendChild(
              el("div", { className: "empty-state" }, [
                el("h3", { text: "Sign in to track your personal scan history" }),
                el("p", { text: "You can still run unlimited checks as a guest, or sign in to save reports and delete history anytime." }),
                el("div", { style: { display: "flex", gap: "0.6rem", justifyContent: "center", flexWrap: "wrap" } }, [
                  el("a", { href: `${rootPrefix()}login.html`, className: "btn btn-primary btn-sm", text: "Sign In" }),
                  el("a", { href: `${rootPrefix()}pages/message-checker.html`, className: "btn btn-secondary btn-sm", text: "Scan Now" }),
                ]),
              ])
            );
            return;
          }
          const items = (hist.items || []).slice(0, 6);
          if (!items.length) {
            dashHistoryEl.appendChild(
              el("div", { className: "empty-state" }, [
                el("h3", { text: "No scans yet" }),
                el("p", { text: "Run a message, link, or job offer check to see results here." }),
                el("a", { href: `${rootPrefix()}pages/message-checker.html`, className: "btn btn-primary btn-sm", text: "Check a Message" }),
              ])
            );
            return;
          }
          items.forEach((it) => {
            dashHistoryEl.appendChild(
              el("div", { className: "list-row" }, [
                el("div", { className: "list-row-main" }, [
                  el("div", { className: "list-row-title", text: it.input_preview }),
                  el("div", { className: "list-row-meta" }, [
                    el("span", { text: it.scan_type.toUpperCase() }),
                    el("span", { text: formatDate(it.created_at) }),
                    it.is_saved ? el("span", { text: "★ Saved" }) : null,
                  ]),
                ]),
                el("div", { className: "list-row-actions" }, [
                  el("span", { className: `badge ${riskBadgeClass(it.risk_level)}`, text: `${it.risk_score}/95` }),
                ]),
              ])
            );
          });
        } catch {
          clearEl(dashHistoryEl);
          dashHistoryEl.appendChild(el("p", { className: "field-hint", text: "Could not load scan history." }));
        }
      }
    }

    if (dashAlertsEl || dashHistoryEl) {
      window.addEventListener("ss-auth-ready", loadDashboard);
    }

    // ------------------------------------------------------------------
    // Dedicated History Page
    // ------------------------------------------------------------------
    const historyListEl = document.getElementById("history-list");
    if (!historyListEl) return;

    const searchInput = document.getElementById("history-search");
    const typeSelect = document.getElementById("history-type");
    const savedCheckbox = document.getElementById("history-saved-only");
    const clearAllBtn = document.getElementById("clear-history-btn");
    const dialog = document.getElementById("report-detail-dialog");
    const dialogBody = document.getElementById("report-dialog-body");
    const closeDialogBtn = document.getElementById("close-report-dialog");
    const doneDialogBtn = document.getElementById("report-dialog-done");
    const downloadJsonBtn = document.getElementById("download-report-json");

    let activeReport = null;

    // Pre-apply ?saved=1 query param
    const params = new URLSearchParams(window.location.search);
    if (params.get("saved") === "1" && savedCheckbox) savedCheckbox.checked = true;

    closeDialogBtn?.addEventListener("click", () => dialog?.close());
    doneDialogBtn?.addEventListener("click", () => dialog?.close());
    downloadJsonBtn?.addEventListener("click", () => {
      if (!activeReport) return;
      const blob = new Blob([JSON.stringify(activeReport, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `scamshield-report-${activeReport.scan_type || "scan"}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast("Report downloaded as JSON.", "success");
    });

    async function fetchHistory() {
      const q = encodeURIComponent(searchInput?.value.trim() || "");
      const t = encodeURIComponent(typeSelect?.value || "");
      const saved = savedCheckbox?.checked ? "1" : "0";
      try {
        const res = await api(`/api/history?type=${t}&saved=${saved}&q=${q}`);
        clearEl(historyListEl);
        if (!res.authenticated) {
          if (clearAllBtn) clearAllBtn.hidden = true;
          historyListEl.appendChild(
            el("div", { className: "empty-state" }, [
              el("h3", { text: "Sign in to view your history" }),
              el("p", { text: "Guest scans are private and never tied to an account. Sign in to keep and manage reports." }),
              el("a", { href: `${rootPrefix()}login.html`, className: "btn btn-primary", text: "Sign In" }),
            ])
          );
          return;
        }
        const items = res.items || [];
        if (clearAllBtn) clearAllBtn.hidden = items.length === 0;
        if (!items.length) {
          historyListEl.appendChild(
            el("div", { className: "empty-state" }, [
              el("h3", { text: "No matching scan records" }),
              el("p", { text: "Try clearing your filters or run a new check." }),
              el("a", { href: "message-checker.html", className: "btn btn-primary btn-sm", text: "Open Scanner" }),
            ])
          );
          return;
        }

        items.forEach((it) => {
          const saveBtn = el("button", {
            type: "button",
            className: "btn btn-secondary btn-sm",
            text: it.is_saved ? "Saved ★" : "Save",
            onClick: async () => {
              try {
                await api(`/api/history/${it.id}/save`, {
                  method: "PATCH",
                  body: JSON.stringify({ is_saved: !it.is_saved }),
                });
                showToast(it.is_saved ? "Removed from saved reports." : "Report saved.", "info");
                fetchHistory();
              } catch (err) {
                showToast(err.message, "error");
              }
            },
          });

          const viewBtn = el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "View",
            onClick: () => {
              activeReport = it.report;
              if (window.ScamShield.renderRiskReport && dialogBody) {
                window.ScamShield.renderRiskReport(dialogBody, it.report, { hideActions: true });
              }
              dialog?.showModal();
            },
          });

          const delBtn = el("button", {
            type: "button",
            className: "btn btn-danger btn-sm",
            text: "Delete",
            onClick: async () => {
              try {
                await api(`/api/history/${it.id}`, { method: "DELETE" });
                showToast("Scan deleted.", "info");
                fetchHistory();
              } catch (err) {
                showToast(err.message, "error");
              }
            },
          });

          historyListEl.appendChild(
            el("div", { className: "list-row" }, [
              el("div", { className: "list-row-main" }, [
                el("div", { className: "list-row-title", text: it.input_preview }),
                el("div", { className: "list-row-meta" }, [
                  el("span", { text: it.scan_type.toUpperCase() }),
                  el("span", { text: `Lang: ${(it.language || "en").toUpperCase()}` }),
                  el("span", { text: formatDate(it.created_at) }),
                ]),
              ]),
              el("div", { className: "list-row-actions" }, [
                el("span", { className: `badge ${riskBadgeClass(it.risk_level)}`, text: `${it.risk_score}/95` }),
                saveBtn,
                viewBtn,
                delBtn,
              ]),
            ])
          );
        });
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    searchInput?.addEventListener("input", () => {
      clearTimeout(searchInput._deb);
      searchInput._deb = setTimeout(fetchHistory, 180);
    });
    typeSelect?.addEventListener("change", fetchHistory);
    savedCheckbox?.addEventListener("change", fetchHistory);
    clearAllBtn?.addEventListener("click", async () => {
      try {
        await api("/api/history", { method: "DELETE" });
        showToast("All scan history cleared.", "success");
        fetchHistory();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    fetchHistory();
  });
})();
