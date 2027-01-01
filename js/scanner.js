/**
 * ScamShield AI — Scanners & Evidence-Based Risk Report Renderer (scanner.js)
 * Safely renders highlighted suspicious words using text nodes only (no XSS).
 */

(() => {
  "use strict";

  const { el, clearEl, api, showToast, getLanguage, riskBadgeClass, riskColorVar } = window.ScamShield;

  /**
   * Build safe highlighted DOM nodes for untrusted message text.
   * Wraps matched terms in <mark class="flag-mark"> without touching innerHTML.
   */
  function buildHighlightedText(text, terms, highRisk) {
    const box = el("div", { className: "highlight-box" });
    if (!text) return box;
    const cleanTerms = [...new Set((terms || []).map((t) => String(t).trim()).filter((t) => t.length >= 2))];
    if (!cleanTerms.length) {
      box.textContent = text;
      return box;
    }

    // Sort longest first to avoid nested partial highlights
    cleanTerms.sort((a, b) => b.length - a.length);
    const escaped = cleanTerms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const regex = new RegExp(`(${escaped.join("|")})`, "gi");

    let lastIndex = 0;
    let match;
    while ((match = regex.exec(text)) !== null) {
      if (match.index > lastIndex) {
        box.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      box.appendChild(
        el("mark", {
          className: highRisk ? "flag-mark flag-mark-high" : "flag-mark",
          text: match[0],
        })
      );
      lastIndex = regex.lastIndex;
    }
    if (lastIndex < text.length) {
      box.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
    return box;
  }

  /** Build complete evidence-based Risk Report card inside container. */
  function renderRiskReport(container, report, options = {}) {
    if (!container || !report) return;
    clearEl(container);

    const score = Number(report.score || 0);
    const level = report.risk_level || "low";
    const color = riskColorVar(level);
    const badgeCls = riskBadgeClass(level);

    const card = el("div", { className: "report-card" });

    // 1. Score gauge & headline
    card.appendChild(
      el("div", { className: "risk-header" }, [
        el(
          "div",
          {
            className: "risk-gauge",
            style: { "--gauge-color": color, "--gauge-pct": String(score) },
            role: "img",
            "aria-label": `Risk signal score ${score} out of 95`,
          },
          [
            el("div", { className: "risk-gauge-val" }, [
              String(score),
              el("small", { text: "/ 95" }),
            ]),
          ]
        ),
        el("div", { className: "risk-summary" }, [
          el("div", { style: { display: "flex", gap: "0.45rem", flexWrap: "wrap", alignItems: "center" } }, [
            el("span", { className: `badge ${badgeCls}`, text: report.risk_label || (level === "unknown" ? "UNKNOWN" : "Assessment") }),
            report.report_language_name || report.report_language
              ? el("span", { className: "badge badge-cyan", text: report.report_language_name || String(report.report_language).toUpperCase() })
              : null,
          ]),
          el("h3", {
            text:
              level === "unknown"
                ? "Not Enough Information"
                : score >= 70
                  ? "High Risk — Do Not Proceed"
                  : score >= 45
                    ? "Medium Risk — Verify First"
                    : score >= 20
                      ? "Caution — Some Signs Found"
                      : "Low Risk Signals",
          }),
          el("p", { text: report.summary || "" }),
        ]),
      ])
    );

    // 2. Non-certainty & non-probability disclaimer (core trust principle)
    card.appendChild(
      el("div", { className: "callout callout-info" }, [
        el("span", {
          text:
            report.disclaimer ||
            "This score (0–95) reflects detected warning signals — it is NOT a calibrated scam probability and cannot guarantee any message or link is 100% safe.",
        }),
      ])
    );

    // 2b. Quick Share / Print PDF / Save actions
    card.appendChild(
      el("div", { className: "report-action-row no-print" }, [
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Share Report",
          onClick: async () => {
            const summaryText = `ScamShield AI Report\nRisk: ${report.risk_label || level.toUpperCase()} (Signal score: ${score}/95)\nSummary: ${report.summary || ""}\n\nNote: Signal indicator only — always verify independently.`;
            try {
              if (navigator.share) {
                await navigator.share({ title: "ScamShield AI Security Report", text: summaryText });
              } else {
                await navigator.clipboard.writeText(summaryText);
                showToast("Report summary copied to clipboard!", "success");
              }
            } catch {}
          },
        }),
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Save / Print PDF",
          onClick: () => window.print(),
        }),
        report.scan_id
          ? el("button", {
              type: "button",
              className: "btn btn-primary btn-sm",
              text: "Save Report",
              onClick: async (ev) => {
                try {
                  await api(`/api/history/${report.scan_id}/save`, { method: "PATCH", body: JSON.stringify({ is_saved: true }) });
                  ev.currentTarget.textContent = "✓ Saved";
                  ev.currentTarget.disabled = true;
                  showToast("Report saved to History!", "success");
                } catch (err) {
                  showToast(err.message, "error");
                }
              },
            })
          : null,
      ])
    );

    // 3. Privacy guard alert if OTP/password literals were masked
    if (report.sensitive_redacted && report.sensitive_redacted.length > 0) {
      card.appendChild(
        el("div", { className: "callout callout-danger" }, [
          el("span", {}, [
            el("strong", { text: "Sensitive data masked: " }),
            `We detected and redacted ${report.sensitive_redacted.join(", ")}. Never share OTPs, PINs, or passwords with anyone.`,
          ]),
        ])
      );
    }

    // 4. URL-specific metadata cards
    if (report.url_details) {
      const d = report.url_details;
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Link Inspection Details" }),
          el("div", { className: "kv-grid" }, [
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Domain" }),
              el("div", { className: "kv-value mono", text: d.domain || "N/A" }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "HTTPS Status" }),
              el("div", { className: "kv-value", text: d.https ? "HTTPS (Encrypted — not proof of safety)" : "No HTTPS detected" }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Shortened Link" }),
              el("div", { className: "kv-value", text: d.is_shortened ? "Yes — Destination Hidden" : "No" }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Malicious DB Match" }),
              el("div", { className: "kv-value", text: d.malicious_db_match ? "Match Found!" : "No Local Match" }),
            ]),
          ]),
        ])
      );
    }

    // 5. Job-specific metadata cards
    if (report.job_details) {
      const jd = report.job_details;
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Job Offer Details" }),
          el("div", { className: "kv-grid" }, [
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Company" }),
              el("div", { className: "kv-value", text: jd.company_name }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Salary Claim" }),
              el("div", { className: "kv-value", text: jd.salary_claim }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Fee Warning" }),
              el("div", { className: "kv-value", text: jd.fee_warning ? "Yes — Payment/Fee Mentioned" : "None Detected" }),
            ]),
            el("div", { className: "kv-item" }, [
              el("div", { className: "kv-label", text: "Website Domain" }),
              el("div", { className: "kv-value mono", text: jd.website?.domain || "Not provided" }),
            ]),
          ]),
        ])
      );
    }

    // 6. Highlighted untrusted excerpt
    if (report.untrusted_excerpt) {
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Analyzed Content (Flagged Terms Highlighted)" }),
          buildHighlightedText(report.untrusted_excerpt, report.flagged_terms, score >= 70),
        ])
      );
    }

    // 7. Evidence Signals List
    const signals = report.signals || [];
    if (signals.length) {
      const sigList = el("div", { className: "signal-list" });
      for (const s of signals) {
        const sBadge = s.severity === "high" ? "badge-red" : s.severity === "medium" ? "badge-amber" : "badge-green";
        sigList.appendChild(
          el("div", { className: "signal-item" }, [
            el("div", {}, [
              el("div", { className: "signal-item-title", text: s.title }),
              el("div", { className: "signal-item-desc", text: s.description }),
            ]),
            el("span", { className: `badge ${sBadge}`, text: s.points > 0 ? `+${s.points}` : "Info" }),
          ])
        );
      }
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Detected Risk Signals" }),
          sigList,
        ])
      );
    }

    // 8. Embedded links inside message/job
    if (report.embedded_links && report.embedded_links.length > 0) {
      const linksBox = el("div", { className: "signal-list" });
      for (const ln of report.embedded_links) {
        linksBox.appendChild(
          el("div", { className: "signal-item" }, [
            el("div", {}, [
              el("div", { className: "signal-item-title mono", text: ln.domain }),
              el("div", { className: "signal-item-desc", text: `${ln.https ? "HTTPS (not guaranteed safe)" : "No HTTPS"} · ${ln.is_shortened ? "Shortened link" : "Direct domain"}` }),
            ]),
            el("span", { className: `badge ${ln.risk_color === "red" ? "badge-red" : ln.risk_color === "amber" ? "badge-amber" : "badge-green"}`, text: `${ln.score}/95` }),
          ])
        );
      }
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Embedded Links Checked" }),
          linksBox,
        ])
      );
    }

    // 9. Verification Checklist
    if (report.verification_checks && report.verification_checks.length) {
      const ul = el("ul", { className: "steps-list" });
      report.verification_checks.forEach((chk) => {
        ul.appendChild(
          el("li", {}, [
            el("span", { className: "step-num", text: "•" }),
            el("span", { text: chk }),
          ])
        );
      });
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "What Could Be Verified" }),
          ul,
        ])
      );
    }

    // 10. Actionable Safety Recommendations
    if (report.recommendations && report.recommendations.length) {
      const steps = el("ol", { className: "steps-list" });
      report.recommendations.forEach((rec, i) => {
        steps.appendChild(
          el("li", {}, [
            el("span", { className: "step-num", text: String(i + 1) }),
            el("span", { text: rec }),
          ])
        );
      });
      card.appendChild(
        el("div", {}, [
          el("div", { className: "risk-section-title", text: "Recommended Safety Steps" }),
          steps,
        ])
      );
    }

    // 11. Report actions (Save to account / Report scam to admin)
    if (!options.hideActions) {
      const actions = el("div", { className: "report-actions" });

      if (report.scan_id && report.saved_to_account) {
        const saveBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm", text: "Save Report" });
        let saved = false;
        saveBtn.addEventListener("click", async () => {
          try {
            saved = !saved;
            await api(`/api/history/${report.scan_id}/save`, {
              method: "PATCH",
              body: JSON.stringify({ is_saved: saved }),
            });
            saveBtn.textContent = saved ? "Saved ✓" : "Save Report";
            showToast(saved ? "Report saved to your profile." : "Removed from saved reports.", "success");
          } catch (err) {
            showToast(err.message, "error");
          }
        });
        actions.appendChild(saveBtn);
      }

      const flagBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm", text: "Report to ScamShield Admin" });
      flagBtn.addEventListener("click", async () => {
        try {
          await api("/api/reports", {
            method: "POST",
            body: JSON.stringify({
              report_type: report.scan_type || "message",
              target_excerpt: report.input_preview || "",
              description: `Flagged from scanner (risk score ${score}/95).`,
            }),
          });
          flagBtn.disabled = true;
          flagBtn.textContent = "Reported ✓";
          showToast("Submitted for safety review.", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      actions.appendChild(flagBtn);

      if (report.analysis_engine) {
        actions.appendChild(
          el("span", { className: "field-hint", style: { marginInlineStart: "auto", alignSelf: "center" }, text: report.analysis_engine })
        );
      }

      card.appendChild(actions);
    }

    container.appendChild(card);
  }

  /** Expose renderer for History modal */
  window.ScamShield.renderRiskReport = renderRiskReport;

  /** Bind sample chip buttons */
  function initSampleChips() {
    document.querySelectorAll(".chip-btn[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-target") || "home-message-input";
        const input = document.getElementById(targetId);
        if (input) {
          input.value = btn.getAttribute("data-sample") || "";
          input.dispatchEvent(new Event("input", { bubbles: true }));
          input.focus();
        }
      });
    });
  }

  /** Bind Message Checkers (Home quick check + Dedicated page) */
  function initMessageCheckers() {
    // Landing page quick check
    const homeForm = document.getElementById("home-quick-form");
    if (homeForm) {
      homeForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const input = document.getElementById("home-message-input");
        const container = document.getElementById("home-report-container");
        const btn = document.getElementById("home-check-btn");
        if (!input.value.trim()) {
          input.focus();
          showToast("Please paste a message first.", "warning");
          return;
        }
        btn.disabled = true;
        btn.textContent = "Analyzing…";
        try {
          const report = await api("/api/scan/message", {
            method: "POST",
            body: JSON.stringify({
              message: input.value,
              language: getLanguage(),
              channel: "Quick Check",
            }),
          });
          renderRiskReport(container, report);
          showToast("Evidence-based risk report ready.", "success");
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "Check Risk Signals";
        }
      });
    }

    // Dedicated AI Message Checker page
    const msgForm = document.getElementById("message-checker-form");
    if (msgForm) {
      const textArea = document.getElementById("msg-text");
      const counter = document.getElementById("msg-char-count");
      textArea?.addEventListener("input", () => {
        if (counter) counter.textContent = `${textArea.value.length} / 10000`;
      });

      // Consent-gated Screenshot OCR Scam Scanner (Tesseract.js, zero permanent storage)
      const consent = document.getElementById("screenshot-consent");
      const fileInput = document.getElementById("screenshot-input");
      const ocrBtn = document.getElementById("ocr-scan-btn");
      const rescanBtn = document.getElementById("ocr-rescan-btn");
      const progressWrap = document.getElementById("ocr-progress-wrap");
      const statusText = document.getElementById("ocr-status-text");
      const pctText = document.getElementById("ocr-pct-text");
      const progressBar = document.getElementById("ocr-progress-bar");
      const previewWrap = document.getElementById("screenshot-preview-wrap");
      const previewImg = document.getElementById("screenshot-preview");
      const removeBtn = document.getElementById("remove-screenshot-btn");
      const uploadZone = document.getElementById("screenshot-zone");
      let activeObjectUrl = null;
      let activeFile = null;
      let attachedName = "";

      const loadTesseract = () =>
        new Promise((resolve, reject) => {
          if (window.Tesseract && typeof window.Tesseract.recognize === "function") {
            return resolve(window.Tesseract);
          }
          const script = document.createElement("script");
          script.src = "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js";
          script.crossOrigin = "anonymous";
          script.onload = () =>
            window.Tesseract ? resolve(window.Tesseract) : reject(new Error("OCR library did not initialize."));
          script.onerror = () =>
            reject(new Error("OCR engine could not load right now (check internet connection) — you can paste the text manually."));
          document.head.appendChild(script);
        });

      const runMessageScan = async () => {
        if (!textArea.value.trim()) {
          textArea.focus();
          showToast("Please paste a message or scan a screenshot first.", "warning");
          return;
        }
        const btn = document.getElementById("msg-submit-btn");
        const container = document.getElementById("message-report-container");
        btn.disabled = true;
        btn.textContent = "Checking…";
        try {
          const report = await api("/api/scan/message", {
            method: "POST",
            body: JSON.stringify({
              message: textArea.value,
              language: document.getElementById("msg-lang").value,
              channel: attachedName ? `${document.getElementById("msg-channel").value} (Screenshot OCR)` : document.getElementById("msg-channel").value,
              has_screenshot: Boolean(attachedName),
              screenshot_name: attachedName,
              skip_history: document.getElementById("msg-skip-history").checked,
            }),
          });
          renderRiskReport(container, report);
          showToast("Risk report ready.", "success");
          container.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "Check Message";
        }
      };

      const clearScreenshot = () => {
        if (activeObjectUrl) {
          URL.revokeObjectURL(activeObjectUrl);
          activeObjectUrl = null;
        }
        activeFile = null;
        attachedName = "";
        if (fileInput) fileInput.value = "";
        if (previewWrap) previewWrap.hidden = true;
        if (progressWrap) progressWrap.hidden = true;
        if (previewImg) previewImg.removeAttribute("src");
        if (ocrBtn) ocrBtn.disabled = true;
      };

      const setProgress = (label, pct) => {
        if (!progressWrap) return;
        progressWrap.hidden = false;
        const p = Math.max(0, Math.min(100, Math.round(pct)));
        if (statusText) statusText.textContent = label;
        if (pctText) pctText.textContent = `${p}%`;
        if (progressBar) progressBar.style.inlineSize = `${p}%`;
      };

      const runScreenshotOcr = async () => {
        if (!consent?.checked) {
          showToast("Please check the consent box first.", "warning");
          consent?.focus();
          return;
        }
        if (!activeFile) {
          showToast("Choose a screenshot image first.", "warning");
          return;
        }
        if (ocrBtn) ocrBtn.disabled = true;
        if (rescanBtn) rescanBtn.disabled = true;
        try {
          setProgress("Loading OCR reader…", 10);
          const Tesseract = await loadTesseract();
          const selectedLang = document.getElementById("msg-lang")?.value || "en";
          const ocrLang = window.ScamShieldLanguages?.getOcrLang
            ? window.ScamShieldLanguages.getOcrLang(selectedLang)
            : (selectedLang === "hi" ? "hin+eng" : (selectedLang === "as" || selectedLang === "bn") ? "ben+eng" : "eng");
          setProgress("Reading text from screenshot…", 25);
          const result = await Tesseract.recognize(activeFile, ocrLang, {
            logger: (m) => {
              if (m && typeof m.progress === "number" && m.status) {
                const label = m.status.includes("recogniz")
                  ? "Extracting words from screenshot…"
                  : m.status.includes("load")
                    ? "Loading language pack…"
                    : "Processing image…";
                setProgress(label, 20 + m.progress * 75);
              }
            },
          });
          const extracted = (result?.data?.text || "").trim();
          if (!extracted || extracted.length < 3) {
            setProgress("No readable text detected", 100);
            showToast("Could not read clear text from this screenshot. Try a sharper crop or paste text below.", "warning");
            return;
          }
          setProgress("Text extracted — analyzing scam signals…", 100);
          textArea.value = extracted.slice(0, 10000);
          textArea.dispatchEvent(new Event("input", { bubbles: true }));
          showToast(`Read ${extracted.length} characters from screenshot!`, "success");
          await runMessageScan();
        } catch (err) {
          showToast(err.message || "Screenshot OCR failed.", "error");
          if (progressWrap) progressWrap.hidden = true;
        } finally {
          if (ocrBtn) ocrBtn.disabled = !activeFile;
          if (rescanBtn) rescanBtn.disabled = false;
        }
      };

      const acceptFile = (file) => {
        if (!file) {
          clearScreenshot();
          return;
        }
        if (!file.type.startsWith("image/")) {
          showToast("Please select a PNG, JPEG, or WebP screenshot.", "warning");
          clearScreenshot();
          return;
        }
        if (activeObjectUrl) URL.revokeObjectURL(activeObjectUrl);
        activeObjectUrl = URL.createObjectURL(file);
        activeFile = file;
        attachedName = file.name;
        previewImg.src = activeObjectUrl;
        previewWrap.hidden = false;
        if (ocrBtn) ocrBtn.disabled = false;
        showToast("Screenshot loaded — tap 'Scan Screenshot' to read & analyze.", "info");
      };

      consent?.addEventListener("change", () => {
        fileInput.disabled = !consent.checked;
        if (!consent.checked) clearScreenshot();
        else if (activeFile && ocrBtn) ocrBtn.disabled = false;
      });

      fileInput?.addEventListener("change", () => acceptFile(fileInput.files?.[0]));
      ocrBtn?.addEventListener("click", runScreenshotOcr);
      rescanBtn?.addEventListener("click", runScreenshotOcr);
      removeBtn?.addEventListener("click", clearScreenshot);

      // Drag & drop support
      uploadZone?.addEventListener("dragover", (e) => {
        e.preventDefault();
        uploadZone.classList.add("is-dragover");
      });
      uploadZone?.addEventListener("dragleave", () => uploadZone.classList.remove("is-dragover"));
      uploadZone?.addEventListener("drop", (e) => {
        e.preventDefault();
        uploadZone.classList.remove("is-dragover");
        if (!consent?.checked) {
          showToast("Please check the consent box first before dropping a screenshot.", "warning");
          return;
        }
        acceptFile(e.dataTransfer?.files?.[0]);
      });

      // Override submit handler below to reuse runMessageScan
      msgForm._runMessageScan = runMessageScan;

      msgForm.addEventListener("reset", () => {
        setTimeout(() => {
          if (counter) counter.textContent = "0 / 10000";
          clearScreenshot();
        });
      });

      msgForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        await runMessageScan();
      });
    }
  }

  /** Bind Link Checker */
  function initLinkChecker() {
    const form = document.getElementById("link-checker-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("link-url");
      if (!input.value.trim()) {
        input.focus();
        showToast("Please enter a URL to inspect.", "warning");
        return;
      }
      const btn = document.getElementById("link-submit-btn");
      const container = document.getElementById("link-report-container");
      btn.disabled = true;
      btn.textContent = "Inspecting…";
      try {
        const report = await api("/api/scan/link", {
          method: "POST",
          body: JSON.stringify({
            url: input.value.trim(),
            language: document.getElementById("link-lang").value,
            skip_history: document.getElementById("link-skip-history").checked,
          }),
        });
        renderRiskReport(container, report);
        showToast("URL inspection complete.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Inspect Link";
      }
    });
  }

  /** Bind Job Checker */
  function initJobChecker() {
    const form = document.getElementById("job-checker-form");
    if (!form) return;

    document.getElementById("job-sample-scam")?.addEventListener("click", () => {
      document.getElementById("job-company").value = "Global Task Rewards";
      document.getElementById("job-salary").value = "₹5,000 / day";
      document.getElementById("job-website").value = "https://global-task-fast.xyz";
      document.getElementById("job-description").value =
        "Urgent work from home hiring! No interview, direct joining today. Like YouTube videos and rate products to earn ₹5,000 daily. Contact HR on Telegram only or hr.global@gmail.com. Pay ₹999 refundable registration fee via UPI to activate your ID.";
    });

    document.getElementById("job-sample-spoof")?.addEventListener("click", () => {
      document.getElementById("job-company").value = "TCS";
      document.getElementById("job-salary").value = "₹85,000 / month";
      document.getElementById("job-website").value = "https://tcs-careers-apply.top/joining";
      document.getElementById("job-description").value =
        "Congratulations! You are shortlisted for TCS direct joining with no experience needed. Please pay a ₹1,500 refundable laptop deposit to confirm your seat today.";
    });

    document.getElementById("job-sample-normal")?.addEventListener("click", () => {
      document.getElementById("job-company").value = "Infosys";
      document.getElementById("job-salary").value = "As per industry standards";
      document.getElementById("job-website").value = "https://www.infosys.com/careers/";
      document.getElementById("job-description").value =
        "We are hiring a Junior Software Engineer with 1-2 years of Python and SQL experience. Selection involves a technical assessment and two panel interviews. Apply only via our official careers portal.";
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const desc = document.getElementById("job-description");
      if (desc.value.trim().length < 10) {
        desc.focus();
        showToast("Please paste at least 10 characters of the job offer.", "warning");
        return;
      }
      const btn = document.getElementById("job-submit-btn");
      const container = document.getElementById("job-report-container");
      btn.disabled = true;
      btn.textContent = "Checking…";
      try {
        const report = await api("/api/scan/job", {
          method: "POST",
          body: JSON.stringify({
            company_name: document.getElementById("job-company").value.trim(),
            salary_claim: document.getElementById("job-salary").value.trim(),
            website: document.getElementById("job-website").value.trim(),
            description: desc.value,
            language: getLanguage(),
            skip_history: document.getElementById("job-skip-history").checked,
          }),
        });
        renderRiskReport(container, report);
        showToast("Job offer risk analysis complete.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Check Job Offer";
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initSampleChips();
    initMessageCheckers();
    initLinkChecker();
    initJobChecker();
  });
})();
