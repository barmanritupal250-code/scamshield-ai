/**
 * ScamShield AI — Admin Console (admin.js)
 * Enforces server-side RBAC, displays usage stats, scam pattern CRUD,
 * user reports triage, feedback review, and service status.
 */

(() => {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const { el, clearEl, api, showToast, formatDate } = window.ScamShield;

    const gateCard = document.getElementById("admin-gate-card");
    const content = document.getElementById("admin-content");
    if (!gateCard || !content) return;

    async function loadAdminDashboard() {
      try {
        const overview = await api("/api/admin/overview");
        gateCard.hidden = true;
        content.hidden = false;

        document.getElementById("adm-users").textContent = String(overview.total_users);
        document.getElementById("adm-scans").textContent = String(overview.total_scans);
        document.getElementById("adm-reports").textContent = String(overview.open_reports);
        document.getElementById("adm-patterns").textContent = String(overview.active_patterns);

        // Usage breakdown bars
        const chart = document.getElementById("adm-usage-chart");
        clearEl(chart);
        const br = overview.breakdown || { message: 0, link: 0, job: 0 };
        const maxVal = Math.max(1, br.message, br.link, br.job);
        [
          ["Messages", br.message],
          ["Links", br.link],
          ["Job Offers", br.job],
        ].forEach(([label, count]) => {
          const pct = Math.round((count / maxVal) * 100);
          chart.appendChild(
            el("div", { className: "bar-row" }, [
              el("span", { text: label }),
              el("div", { className: "bar-track" }, [
                el("div", { className: "bar-fill", style: { inlineSize: `${pct}%` } }),
              ]),
              el("strong", { className: "mono", style: { textAlign: "end" }, text: String(count) }),
            ])
          );
        });

        // Service status
        const srv = document.getElementById("adm-services");
        clearEl(srv);
        (overview.services || []).forEach((s) => {
          const isWarn = s.status === "standby_local";
          srv.appendChild(
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: s.name }),
              el("div", { className: "kv-value", style: { display: "flex", alignItems: "center", gap: "0.45rem" } }, [
                el("span", { className: isWarn ? "status-dot warn" : "status-dot" }),
                el("span", { text: isWarn ? "Local Mode" : s.status === "configured" ? "Active (LLM)" : "Operational" }),
              ]),
            ])
          );
        });

        await Promise.all([loadPatterns(), loadReports(), loadFeedback()]);
      } catch (err) {
        gateCard.hidden = false;
        content.hidden = true;
      }
    }

    async function loadPatterns() {
      const body = document.getElementById("adm-patterns-body");
      const data = await api("/api/admin/patterns");
      clearEl(body);
      (data.patterns || []).forEach((p) => {
        const sevCls = p.severity === "high" ? "badge-red" : p.severity === "medium" ? "badge-amber" : "badge-green";
        const toggleBtn = el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: p.is_active ? "Disable" : "Enable",
          onClick: async () => {
            await api(`/api/admin/patterns/${p.id}`, {
              method: "PATCH",
              body: JSON.stringify({ is_active: !p.is_active }),
            });
            showToast("Pattern updated.", "info");
            loadPatterns();
          },
        });
        const delBtn = el("button", {
          type: "button",
          className: "btn btn-danger btn-sm",
          text: "Delete",
          onClick: async () => {
            await api(`/api/admin/patterns/${p.id}`, { method: "DELETE" });
            showToast("Pattern removed.", "info");
            loadPatterns();
          },
        });
        body.appendChild(
          el("tr", {}, [
            el("td", { className: "mono", text: p.pattern }),
            el("td", { text: p.category }),
            el("td", {}, [el("span", { className: `badge ${sevCls}`, text: p.severity })]),
            el("td", { text: (p.language || "all").toUpperCase() }),
            el("td", {}, [el("span", { className: p.is_active ? "badge badge-green" : "badge badge-neutral", text: p.is_active ? "Active" : "Paused" })]),
            el("td", {}, [el("div", { style: { display: "flex", gap: "0.4rem" } }, [toggleBtn, delBtn])]),
          ])
        );
      });
    }

    async function loadReports() {
      const box = document.getElementById("adm-reports-list");
      const data = await api("/api/admin/reports");
      clearEl(box);
      const rows = data.reports || [];
      if (!rows.length) {
        box.appendChild(el("p", { className: "field-hint", text: "No user reports submitted yet." }));
        return;
      }
      rows.forEach((r) => {
        const cls = r.status === "resolved" ? "badge-green" : r.status === "reviewing" ? "badge-amber" : "badge-red";
        const resolveBtn = r.status !== "resolved"
          ? el("button", {
              type: "button",
              className: "btn btn-secondary btn-sm",
              text: "Mark Resolved",
              onClick: async () => {
                await api(`/api/admin/reports/${r.id}`, {
                  method: "PATCH",
                  body: JSON.stringify({ status: "resolved" }),
                });
                showToast("Report resolved.", "success");
                loadReports();
              },
            })
          : null;
        box.appendChild(
          el("div", { className: "alert-item" }, [
            el("div", { className: "alert-item-top" }, [
              el("strong", { text: `${r.report_type.toUpperCase()} Report #${r.id}` }),
              el("span", { className: `badge ${cls}`, text: r.status }),
            ]),
            el("p", { text: r.target_excerpt }),
            el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", marginBlockStart: "0.35rem" } }, [
              el("span", { className: "field-hint", text: formatDate(r.created_at) }),
              resolveBtn,
            ]),
          ])
        );
      });
    }

    async function loadFeedback() {
      const box = document.getElementById("adm-feedback-list");
      const data = await api("/api/admin/feedback");
      clearEl(box);
      const rows = data.feedback || [];
      if (!rows.length) {
        box.appendChild(el("p", { className: "field-hint", text: "No feedback received yet." }));
        return;
      }
      rows.forEach((f) => {
        const revBtn = f.status !== "reviewed"
          ? el("button", {
              type: "button",
              className: "btn btn-secondary btn-sm",
              text: "Mark Reviewed",
              onClick: async () => {
                await api(`/api/admin/feedback/${f.id}`, {
                  method: "PATCH",
                  body: JSON.stringify({ status: "reviewed" }),
                });
                loadFeedback();
              },
            })
          : el("span", { className: "badge badge-green", text: "Reviewed" });
        box.appendChild(
          el("div", { className: "alert-item" }, [
            el("div", { className: "alert-item-top" }, [
              el("strong", { text: `Rating: ${"★".repeat(f.rating)}${"☆".repeat(5 - f.rating)}` }),
              revBtn,
            ]),
            el("p", { text: f.comment }),
            el("span", { className: "field-hint", text: formatDate(f.created_at) }),
          ])
        );
      });
    }

    document.getElementById("adm-pattern-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/admin/patterns", {
          method: "POST",
          body: JSON.stringify({
            pattern: document.getElementById("pat-text").value.trim(),
            category: document.getElementById("pat-cat").value.trim(),
            severity: document.getElementById("pat-sev").value,
            language: document.getElementById("pat-lang").value,
            description: document.getElementById("pat-desc").value.trim(),
          }),
        });
        e.target.reset();
        showToast("New scam pattern added and activated.", "success");
        loadAdminDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    window.addEventListener("ss-auth-ready", loadAdminDashboard);
  });
})();
