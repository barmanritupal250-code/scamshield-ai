/**
 * ScamShield AI — Shared Application Bootstrap (app.js)
 * - Safe DOM builder (zero innerHTML with untrusted data)
 * - Responsive popover navbar measurement (ResizeObserver-based)
 * - Dark/Light/System theme manager synced via <meta name="color-scheme">
 * - English / Hindi / Assamese UI translations (i18n)
 * - Accessible :user-invalid -> aria-invalid live-region sync
 * - Session state & header auth slot
 * - Toast notifications & dialog light-dismiss fallback
 */

(() => {
  "use strict";

  const I18N = {
    en: {
      nav_home: "Home",
      nav_dashboard: "Dashboard",
      nav_msg: "Message Check",
      nav_link: "Link Check",
      nav_job: "Job Check",
      nav_history: "History",
      nav_awareness: "Awareness",
      nav_login: "Sign In",
      bnav_home: "Home",
      bnav_scanner: "Scanner",
      bnav_history: "History",
      bnav_profile: "Profile",
      hero_eyebrow: "Evidence-Based Scam Protection",
      hero_title: "Check Before You Trust.",
      hero_lead: "Paste a suspicious WhatsApp message, SMS, link, or job offer. ScamShield AI highlights risk signals, explains why they matter, and gives practical safety steps — in English, Hindi, and Assamese.",
      hero_cta_primary: "Check a Message",
      hero_cta_secondary: "Open Dashboard",
      trust_no_otp: "Never scans or stores OTPs",
      trust_evidence: "Evidence-based, never 100% blind claims",
      trust_langs: "EN · हिन्दी · অসমীয়া",
      quick_title: "Try a Quick Message Check",
      quick_subtitle: "Paste any suspicious message or pick an example below to see an instant evidence-based risk report.",
      lbl_paste_msg: "Suspicious message text",
      lbl_try_sample: "Try sample:",
      privacy_note: "Message text is treated strictly as untrusted data. Please avoid pasting OTPs or passwords.",
      btn_check_now: "Check Risk Signals",
      btn_check_link: "Check a Link",
      btn_check_job: "Check a Job Offer",
      report_empty_title: "Your risk report will appear here",
      report_empty_desc: "ScamShield AI highlights suspicious words, urgency pressure, embedded links, and practical safety steps.",
      dash_subtitle: "Monitor your checks, inspect suspicious messages or links, and stay ahead of active scam alerts.",
      stat_total_checks: "Total Checks",
      stat_high_risk: "High-Risk Signals",
      stat_saved: "Saved Reports",
      stat_patterns: "Threat Patterns",
      dash_stay_safe: "Stay Safe Online",
      dash_hero_desc: "Check suspicious messages, links and job offers before you trust.",
      dash_start_scan: "Start Security Scan",
      dash_what_check: "What do you want to check?",
      dash_recent: "Recent Activity",
      dash_view_history: "View history →",
    },
    hi: {
      nav_home: "होम",
      nav_dashboard: "डैशबोर्ड",
      nav_msg: "मैसेज जांच",
      nav_link: "लिंक जांच",
      nav_job: "नौकरी जांच",
      nav_img: "इमेज जांच",
      nav_history: "इतिहास",
      nav_awareness: "जागरूकता",
      nav_support: "सहायता",
      nav_login: "साइन इन",
      bnav_home: "होम",
      bnav_scanner: "स्कैन",
      bnav_history: "इतिहास",
      bnav_profile: "प्रोफ़ाइल",
      hero_eyebrow: "साक्ष्य-आधारित ठगी सुरक्षा",
      hero_title: "भरोसा करने से पहले जांचें।",
      hero_lead: "संदिग्ध WhatsApp मैसेज, SMS, लिंक या नौकरी के ऑफर को पेस्ट करें। ScamShield AI जोखिम के संकेत, कारण और ज़रूरी सुरक्षा कदम बताता है — हिन्दी, अंग्रेज़ी, असमिया और बांग्ला में।",
      hero_cta_primary: "मैसेज जांचें",
      hero_cta_secondary: "डैशबोर्ड खोलें",
      trust_no_otp: "OTP कभी स्कैन या स्टोर नहीं करता",
      trust_evidence: "साक्ष्य-आधारित आकलन, 100% अंधा दावा नहीं",
      trust_langs: "EN · हिन्दी · অসমীয়া · বাংলা",
      quick_title: "तुरंत मैसेज जांच आज़माएं",
      quick_subtitle: "कोई भी संदिग्ध मैसेज पेस्ट करें या नीचे दिया गया उदाहरण चुनें।",
      lbl_paste_msg: "संदिग्ध मैसेज टेक्स्ट",
      lbl_try_sample: "उदाहरण आज़माएं:",
      privacy_note: "मैसेज टेक्स्ट को केवल अविश्वसनीय डेटा माना जाता है। कृपया OTP या पासवर्ड पेस्ट न करें।",
      btn_check_now: "जोखिम संकेत जांचें",
      btn_check_link: "लिंक जांचें",
      btn_check_job: "नौकरी ऑफर जांचें",
      report_empty_title: "आपकी जोखिम रिपोर्ट यहां दिखेगी",
      report_empty_desc: "ScamShield AI संदिग्ध शब्द, जल्दबाज़ी का दबाव, लिंक और सुरक्षा कदम दिखाता है।",
      dash_subtitle: "अपनी जांच देखें, संदिग्ध लिंक/मैसेज परखें और ताज़ा स्कैम अलर्ट जानें।",
      stat_total_checks: "कुल जांच",
      stat_high_risk: "उच्च जोखिम संकेत",
      stat_saved: "सहेजी रिपोर्ट",
      stat_patterns: "थ्रेट पैटर्न",
      dash_stay_safe: "ऑनलाइन सुरक्षित रहें",
      dash_hero_desc: "भरोसा करने से पहले संदिग्ध मैसेज, लिंक और नौकरी के ऑफर जांचें।",
      dash_start_scan: "सुरक्षा स्कैन शुरू करें",
      dash_what_check: "आप क्या जांचना चाहते हैं?",
      dash_recent: "हाल की गतिविधि",
      dash_view_history: "इतिहास देखें →",
    },
    as: {
      nav_home: "হ'ম",
      nav_dashboard: "ডেছব'ৰ্ড",
      nav_msg: "বাৰ্তা পৰীক্ষা",
      nav_link: "লিংক পৰীক্ষা",
      nav_job: "চাকৰি পৰীক্ষা",
      nav_img: "ছবি পৰীক্ষা",
      nav_history: "ইতিহাস",
      nav_awareness: "সজাগতা",
      nav_support: "সহায়",
      nav_login: "ছাইন ইন",
      bnav_home: "হ'ম",
      bnav_scanner: "স্কেন",
      bnav_history: "ইতিহাস",
      bnav_profile: "প্ৰ'ফাইল",
      hero_eyebrow: "প্ৰমাণ-ভিত্তিক প্ৰতাৰণা সুৰক্ষা",
      hero_title: "বিশ্বাস কৰাৰ আগতে পৰীক্ষা কৰক।",
      hero_lead: "সন্দেহজনক WhatsApp বাৰ্তা, SMS, লিংক বা চাকৰিৰ প্ৰস্তাৱ পেষ্ট কৰক। ScamShield AI-এ আশংকাৰ সংকেত আৰু সুৰক্ষাৰ উপায় জনায়।",
      hero_cta_primary: "বাৰ্তা পৰীক্ষা কৰক",
      hero_cta_secondary: "ডেছব'ৰ্ড খোলক",
      trust_no_otp: "OTP কেতিয়াও স্কেন বা সংৰক্ষণ নকৰে",
      trust_evidence: "প্ৰমাণ-ভিত্তিক মূল্যায়ন, ১০০% অন্ধ দাবী নহয়",
      trust_langs: "EN · हिन्दी · অসমীয়া · বাংলা",
      quick_title: "দ্ৰুত বাৰ্তা পৰীক্ষা কৰক",
      quick_subtitle: "যিকোনো সন্দেহজনক বাৰ্তা পেষ্ট কৰক বা তলৰ উদাহৰণ বাছনি কৰক।",
      lbl_paste_msg: "সন্দেহজনক বাৰ্তা",
      lbl_try_sample: "উদাহৰণ:",
      privacy_note: "বাৰ্তাটোক কেৱল অবিশ্বাস্য তথ্য হিচাপে পৰীক্ষা কৰা হয়। OTP বা পাছৱৰ্ড নিদিব।",
      btn_check_now: "আশংকা পৰীক্ষা কৰক",
      btn_check_link: "লিংক পৰীক্ষা",
      btn_check_job: "চাকৰি পৰীক্ষা",
      report_empty_title: "আপোনাৰ ৰিপ'ৰ্ট ইয়াত দেখা যাব",
      report_empty_desc: "ScamShield AI-এ সন্দেহজনক শব্দ, জৰুৰী চাপ, লিংক আৰু সুৰক্ষাৰ উপায় দেখুৱায়।",
      dash_subtitle: "আপোনাৰ পৰীক্ষাসমূহ চাওক আৰু শেহতীয়া প্ৰতাৰণাৰ সতৰ্কবাণী জানক।",
      stat_total_checks: "মুঠ পৰীক্ষা",
      stat_high_risk: "উচ্চ আশংকা",
      stat_saved: "সংৰক্ষিত ৰিপ'ৰ্ট",
      stat_patterns: "প্ৰতাৰণাৰ আৰ্হি",
      dash_stay_safe: "অনলাইনত সুৰক্ষিত থাকক",
      dash_hero_desc: "সন্দেহজনক বাৰ্তা, লিংক আৰু চাকৰিৰ প্ৰস্তাৱ পৰীক্ষা কৰক।",
      dash_start_scan: "সুৰক্ষা স্কেন আৰম্ভ কৰক",
      dash_what_check: "আপুনি কি পৰীক্ষা কৰিব বিচাৰে?",
      dash_recent: "শেহতীয়া কাৰ্যকলাপ",
      dash_view_history: "ইতিহাস চাওক →",
    },
    bn: {
      nav_home: "হোম",
      nav_dashboard: "ড্যাশবোর্ড",
      nav_msg: "মেসেজ স্ক্যান",
      nav_link: "লিংক স্ক্যান",
      nav_job: "চাকরি যাচাই",
      nav_img: "ইমেজ স্ক্যান",
      nav_history: "ইতিহাস",
      nav_awareness: "সচেতনতা",
      nav_support: "সহায়তা",
      nav_login: "সাইন ইন",
      bnav_home: "হোম",
      bnav_scanner: "স্ক্যান",
      bnav_history: "ইতিহাস",
      bnav_profile: "প্রোফাইল",
      hero_eyebrow: "প্রমাণ-ভিত্তিক প্রতারণা সুরক্ষা",
      hero_title: "বিশ্বাস করার আগে যাচাই করুন।",
      hero_lead: "সন্দেহজনক WhatsApp মেসেজ, SMS, লিংক বা চাকরির অফার পেস্ট করুন। ScamShield AI ঝুঁকির লক্ষণ ও সুরক্ষার উপায় দেখায়।",
      hero_cta_primary: "মেসেজ যাচাই করুন",
      hero_cta_secondary: "ড্যাশবোর্ড খুলুন",
      trust_no_otp: "OTP কখনো স্ক্যান বা সংরক্ষণ করে না",
      trust_evidence: "প্রমাণ-ভিত্তিক মূল্যায়ন, ১০০% অন্ধ দাবি নয়",
      trust_langs: "EN · हिन्दी · অসমীয়া · বাংলা",
      quick_title: "দ্রুত মেসেজ যাচাই",
      quick_subtitle: "সন্দেহজনক মেসেজ পেস্ট করুন বা উদাহরণ বেছে নিন।",
      lbl_paste_msg: "সন্দেহজনক মেসেজ",
      lbl_try_sample: "উদাহরণ:",
      privacy_note: "মেসেজ শুধুমাত্র অবিশ্বস্ত ডেটা হিসেবে পরীক্ষা করা হয়। OTP বা পাসওয়ার্ড দেবেন না।",
      btn_check_now: "ঝুঁকি যাচাই করুন",
      btn_check_link: "লিংক যাচাই",
      btn_check_job: "চাকরি যাচাই",
      report_empty_title: "আপনার রিপোর্ট এখানে দেখাবে",
      report_empty_desc: "ScamShield AI সন্দেহজনক শব্দ, তাড়াহুড়োর চাপ, লিংক ও সুরক্ষার পদক্ষেপ দেখায়।",
      dash_subtitle: "আপনার স্ক্যান দেখুন এবং নতুন স্ক্যাম সতর্কতা জানুন।",
      stat_total_checks: "মোট স্ক্যান",
      stat_high_risk: "উচ্চ ঝুঁকি",
      stat_saved: "সংরক্ষিত রিপোর্ট",
      stat_patterns: "থ্রেট প্যাটার্ন",
      dash_stay_safe: "অনলাইনে নিরাপদ থাকুন",
      dash_hero_desc: "সন্দেহজনক মেসেজ, লিংক ও চাকরির অফার যাচাই করুন।",
      dash_start_scan: "সুরক্ষা স্ক্যান শুরু করুন",
      dash_what_check: "আপনি কী যাচাই করতে চান?",
      dash_recent: "সাম্প্রতিক কার্যক্রম",
      dash_view_history: "ইতিহাস দেখুন →",
    },
  };

  /** Determine relative path prefix back to project root (works in / and /pages/). */
  function rootPrefix() {
    return window.location.pathname.includes("/pages/") ? "../" : "";
  }

  /** Safe DOM creation helper — avoids innerHTML XSS sinks entirely. */
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        if (val === undefined || val === null || val === false) continue;
        if (key === "className") {
          node.className = val;
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "style" && typeof val === "object") {
          Object.assign(node.style, val);
        } else if (key.startsWith("on") && typeof val === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), val);
        } else if (val === true) {
          node.setAttribute(key, "");
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clearEl(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  /** Toast notifications */
  function showToast(message, type = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = el("div", { id: "toast-container", className: "toast-container", "aria-live": "polite" });
      document.body.appendChild(container);
    }
    const toast = el("div", { className: `toast toast-${type}` }, [String(message)]);
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 200ms ease";
      setTimeout(() => toast.remove(), 220);
    }, 3400);
  }

  /** Detect Capacitor Android / iOS native WebView */
  function isNativeApp() {
    try {
      return Boolean(window.Capacitor && typeof window.Capacitor.isNativePlatform === "function" && window.Capacitor.isNativePlatform());
    } catch {
      return false;
    }
  }

  /** Fetch wrapper with seamless on-device offline engine fallback for Android APK */
  async function api(path, options = {}) {
    if (isNativeApp() && window.ScamShieldOffline) {
      return Promise.resolve().then(() => window.ScamShieldOffline.handle(path, options));
    }
    const opts = {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    };
    let resp;
    try {
      resp = await fetch(path, opts);
    } catch (networkErr) {
      if (window.ScamShieldOffline) {
        return window.ScamShieldOffline.handle(path, options);
      }
      throw networkErr;
    }
    let data = {};
    const ctype = resp.headers.get("content-type") || "";
    if (!ctype.includes("application/json") && window.ScamShieldOffline) {
      return window.ScamShieldOffline.handle(path, options);
    }
    try {
      data = await resp.json();
    } catch {
      data = {};
    }
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  /** Theme Manager (mirrors <meta name="color-scheme">) */
  function getThemeMeta() {
    return document.querySelector('meta[name="color-scheme"]');
  }

  function getStoredTheme() {
    try {
      return localStorage.getItem("color-scheme");
    } catch {
      return null;
    }
  }

  function resolvedScheme() {
    const meta = getThemeMeta();
    const content = meta ? meta.content : "dark";
    if (content === "light" || content === "dark") return content;
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }

  function applyTheme(choice) {
    const meta = getThemeMeta();
    if (!meta) return;
    if (choice === "system" || choice === "light dark") {
      try { localStorage.removeItem("color-scheme"); } catch {}
      meta.content = "light dark";
    } else if (choice === "light" || choice === "dark") {
      try { localStorage.setItem("color-scheme", choice); } catch {}
      meta.content = choice;
    }
    window.dispatchEvent(new CustomEvent("ss-theme-change", { detail: { content: meta.content } }));
  }

  function initThemeToggle() {
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = resolvedScheme() === "dark" ? "light" : "dark";
        applyTheme(next);
        showToast(next === "light" ? "Light theme enabled" : "Dark navy theme enabled", "info");
      });
    }
    window.addEventListener("storage", (e) => {
      if (e.key === "color-scheme") {
        const meta = getThemeMeta();
        if (meta) meta.content = e.newValue || "dark";
      }
    });
  }

  /** Language / i18n Manager (accepts all 42 report languages!) */
  function getLanguage() {
    try {
      const saved = localStorage.getItem("ss-lang");
      if (saved && (I18N[saved] || window.ScamShieldLanguages?.hasLanguage?.(saved))) return saved;
    } catch {}
    return "en";
  }

  function applyLanguage(lang) {
    const valid = Boolean(lang && (I18N[lang] || window.ScamShieldLanguages?.hasLanguage?.(lang)));
    const code = valid ? lang : "en";
    try { localStorage.setItem("ss-lang", code); } catch {}
    document.documentElement.lang = code === "hinglish" ? "hi-Latn" : code;
    const dict = I18N[code] || I18N.en;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (dict[key]) node.textContent = dict[key];
    });
    ["lang-switcher", "msg-lang", "link-lang", "job-lang", "img-lang", "settings-lang", "signup-lang"].forEach((id) => {
      const sel = document.getElementById(id);
      if (sel && sel.value !== code) {
        if ([...sel.options].some((o) => o.value === code)) sel.value = code;
      }
    });
  }

  function initLanguageSwitcher() {
    // Auto-populate all language dropdowns with all 42 Indian + Global languages
    if (window.ScamShieldLanguages?.populateSelect) {
      populateAllLangSelects();
    }
    const initial = getLanguage();
    applyLanguage(initial);
    const switcher = document.getElementById("lang-switcher");
    if (switcher) {
      switcher.addEventListener("change", (e) => {
        applyLanguage(e.target.value);
      });
    }
  }

  function populateAllLangSelects() {
    const pop = window.ScamShieldLanguages.populateSelect;
    const compactIds = ["lang-switcher"];
    const fullIds = ["msg-lang", "link-lang", "job-lang", "img-lang", "settings-lang", "signup-lang"];
    compactIds.forEach((id) => {
      const sel = document.getElementById(id);
      if (sel) pop(sel, { compact: true });
    });
    fullIds.forEach((id) => {
      const sel = document.getElementById(id);
      if (sel) pop(sel, { includeAuto: id === "msg-lang" || id === "img-lang" });
    });
  }

  /** Responsive Header Navigation (Popover on narrow, Inline on wide) */
  function initResponsiveNav() {
    const header = document.getElementById("site-header");
    if (!header) return;
    const inner = header.querySelector(".header-inner");
    const menu = header.querySelector(".site-menu");
    if (!inner || !menu) return;

    let lastWide = null;
    let lastWidth = 0;

    function measure(force = false) {
      const width = header.getBoundingClientRect().width;
      if (!force && lastWide === false && width <= lastWidth) {
        lastWidth = width;
        return;
      }
      lastWidth = width;
      const wasOpen = menu.matches?.(":popover-open") || false;
      header.classList.add("is-measuring", "is-wide");
      menu.removeAttribute("popover");
      const fits = inner.scrollWidth <= inner.clientWidth + 1;
      if (!fits) {
        header.classList.remove("is-wide");
        menu.setAttribute("popover", "auto");
        if (wasOpen && typeof menu.showPopover === "function") {
          try { menu.showPopover(); } catch {}
        }
      }
      lastWide = fits;
      requestAnimationFrame(() => header.classList.remove("is-measuring"));
    }

    const ro = new ResizeObserver(() => measure(false));
    ro.observe(header);
    ro.observe(menu);
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => measure(true));
    }
    measure(true);
  }

  /** Accessible :user-invalid <-> aria-invalid sync + polite live region */
  function initAccessibleValidation() {
    const announcer = el("div", { className: "visually-hidden", "aria-live": "polite" });
    document.body.appendChild(announcer);
    const flagged = new WeakSet();
    const announced = new WeakSet();
    let timer = null;

    const linkError = (field, shown) => {
      const errId = field.dataset?.error;
      if (!errId) return;
      const ids = (field.getAttribute("aria-describedby") || "")
        .split(/\s+/)
        .filter((id) => id && id !== errId);
      if (shown) ids.push(errId);
      if (ids.length) field.setAttribute("aria-describedby", ids.join(" "));
      else field.removeAttribute("aria-describedby");
    };

    const syncAria = (field, shouldAnnounce = false) => {
      if (!field?.matches?.("input, select, textarea")) return;
      let isUserInvalid = false;
      try {
        isUserInvalid = field.matches(":user-invalid");
      } catch {
        return;
      }
      if (isUserInvalid) {
        if (shouldAnnounce && !announced.has(field)) {
          const errEl = document.getElementById(field.dataset.error || "");
          if (errEl) {
            clearTimeout(timer);
            announcer.textContent = "";
            timer = setTimeout(() => { announcer.textContent = errEl.textContent.trim(); }, 450);
            announced.add(field);
          }
        }
        field.setAttribute("aria-invalid", "true");
        linkError(field, true);
        flagged.add(field);
      } else if (flagged.has(field) || field.getAttribute("aria-invalid") !== "true") {
        field.setAttribute("aria-invalid", "false");
        linkError(field, false);
        flagged.delete(field);
        announced.delete(field);
      }
    };

    document.querySelectorAll("input, select, textarea").forEach((f) => syncAria(f));
    document.addEventListener("blur", (e) => syncAria(e.target, true), true);
    document.addEventListener("input", (e) => {
      if (e.target.hasAttribute?.("aria-invalid")) syncAria(e.target);
    });
    document.addEventListener("change", (e) => syncAria(e.target, true), true);
    document.addEventListener("invalid", (e) => {
      announced.add(e.target);
      syncAria(e.target);
    }, true);
    document.addEventListener("reset", (e) => {
      setTimeout(() => [...(e.target.elements || [])].forEach((f) => syncAria(f)));
    }, true);
  }

  /** Light-dismiss fallback for <dialog> on browsers without closedBy */
  function initDialogFallback(dialog) {
    if (!dialog || ("closedBy" in HTMLDialogElement.prototype)) return;
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }

  /** Toggle password visibility buttons */
  function initPasswordToggles() {
    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.getAttribute("data-toggle-password"));
        if (!target) return;
        const show = target.type === "password";
        target.type = show ? "text" : "password";
        btn.textContent = show ? "Hide" : "Show";
        btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      });
    });
  }

  /** Auth Session Hydration */
  let currentAuth = { authenticated: false, user: null, stats: null };

  async function refreshSession() {
    try {
      currentAuth = await api("/api/auth/me");
    } catch {
      currentAuth = { authenticated: false, user: null, stats: null };
    }
    const slot = document.getElementById("auth-header-slot");
    const prefix = rootPrefix();
    if (slot) {
      clearEl(slot);
      if (currentAuth.authenticated && currentAuth.user) {
        slot.appendChild(
          el("a", { href: `${prefix}pages/profile.html`, className: "btn btn-secondary btn-sm", title: currentAuth.user.email }, [
            el("span", { className: "btn-auth-label", text: currentAuth.user.name.split(" ")[0] }),
          ])
        );
      } else {
        slot.appendChild(
          el("a", { href: `${prefix}login.html`, className: "btn btn-secondary btn-sm" }, [
            el("span", { className: "btn-auth-label", "data-i18n": "nav_login", text: I18N[getLanguage()].nav_login }),
          ])
        );
      }
    }

    // Guest Mode enabled: no forced login wall!
    const pageType = document.body?.dataset?.page || "";
    const isAuthPage = pageType === "login" || pageType === "signup";
    if (currentAuth.authenticated && isAuthPage) {
      const params = new URLSearchParams(window.location.search);
      const rawNext = params.get("next") || "dashboard.html";
      const safeNext = /^([a-z0-9_-]+\.html|pages\/[a-z0-9_-]+\.html)$/i.test(rawNext) ? rawNext : "dashboard.html";
      window.location.replace(`${prefix}${safeNext}`);
      return currentAuth;
    }

    document.body.style.visibility = "visible";
    document.body.style.opacity = "1";
    window.dispatchEvent(new CustomEvent("ss-auth-ready", { detail: currentAuth }));
    return currentAuth;
  }

  /** Text scale preference */
  function getTextScale() {
    try {
      const v = localStorage.getItem("ss-text-scale");
      if (v === "sm" || v === "md" || v === "lg") return v;
    } catch {}
    return "md";
  }

  function applyTextScale(scale) {
    const clean = scale === "sm" || scale === "lg" ? scale : "md";
    document.documentElement.dataset.textScale = clean;
    try { localStorage.setItem("ss-text-scale", clean); } catch {}
  }

  /** Global Scan Picker Dialog (for Start Security Scan & Bottom Nav Scan) */
  function ensureScanPickerDialog() {
    let dlg = document.getElementById("global-scan-picker");
    if (dlg) return dlg;
    const prefix = rootPrefix();
    const mkItem = (href, bg, color, svgPath, title, sub) => {
      const iconWrap = el("span", { className: "scan-action-icon", style: { background: bg, color, inlineSize: "40px", blockSize: "40px", flexShrink: "0" } });
      iconWrap.innerHTML = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${svgPath}</svg>`;
      return el("a", { href, className: "picker-item" }, [
        iconWrap,
        el("div", {}, [el("strong", { text: title }), el("span", { text: sub })]),
      ]);
    };
    dlg = el("dialog", { id: "global-scan-picker", className: "ss-dialog", closedby: "any", "aria-labelledby": "scan-picker-title" }, [
      el("div", { className: "dialog-header" }, [
        el("h2", { id: "scan-picker-title", className: "card-title", text: "What do you want to check?" }),
        el("button", { type: "button", className: "icon-btn", "aria-label": "Close scan picker", text: "✕", onClick: () => dlg.close() }),
      ]),
      el("div", { className: "dialog-body picker-grid" }, [
        mkItem(`${prefix}pages/message-checker.html`, "var(--primary-soft)", "var(--primary-text)", `<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>`, "Message Scan", "Check suspicious SMS, WhatsApp or email texts"),
        mkItem(`${prefix}pages/link-checker.html`, "var(--cyan-soft)", "var(--cyan-text)", `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`, "Link Scan", "Inspect website URLs without opening them"),
        mkItem(`${prefix}pages/job-checker.html`, "var(--amber-soft)", "var(--amber-text)", `<rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2"/>`, "Job Check", "Verify job offers, salaries and fee demands"),
        mkItem(`${prefix}pages/image-scanner.html`, "var(--green-soft)", "var(--green-text)", `<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>`, "Image Scan", "Extract & analyse suspicious screenshots"),
      ]),
    ]);
    document.body.appendChild(dlg);
    initDialogFallback(dlg);
    return dlg;
  }

  function openScanPicker() {
    ensureScanPickerDialog().showModal();
  }

  /** Global Notifications Sheet (for header bell icon) */
  async function openNotifications() {
    let dlg = document.getElementById("global-notif-dialog");
    if (!dlg) {
      dlg = el("dialog", { id: "global-notif-dialog", className: "ss-dialog", closedby: "any", "aria-labelledby": "notif-title" }, [
        el("div", { className: "dialog-header" }, [
          el("h2", { id: "notif-title", className: "card-title", text: "Security Alerts" }),
          el("button", { type: "button", className: "icon-btn", "aria-label": "Close alerts", text: "✕", onClick: () => dlg.close() }),
        ]),
        el("div", { className: "dialog-body", id: "global-notif-body", style: { display: "grid", gap: "0.7rem" } }),
      ]);
      document.body.appendChild(dlg);
      initDialogFallback(dlg);
    }
    const body = document.getElementById("global-notif-body");
    clearEl(body);
    try {
      const data = await api("/api/alerts");
      const alerts = data.alerts || [];
      if (!alerts.length) {
        body.appendChild(el("p", { className: "field-hint", text: "You are all caught up. No new security alerts." }));
      } else {
        alerts.slice(0, 6).forEach((a) => {
          body.appendChild(
            el("div", { className: "alert-item", style: { padding: "0.85rem", borderRadius: "12px", background: "var(--surface-raised)", border: "1px solid var(--border)" } }, [
              el("div", { style: { display: "flex", justifyContent: "space-between", gap: "0.5rem", marginBlockEnd: "0.25rem" } }, [
                el("strong", { text: a.title || "Security Notice", style: { fontSize: "0.92rem" } }),
                el("span", { className: a.severity === "high" ? "badge badge-red" : "badge badge-amber", text: (a.severity || "info").toUpperCase() }),
              ]),
              el("p", { text: a.summary || a.description || "", style: { fontSize: "0.84rem" } }),
            ])
          );
        });
      }
    } catch {
      body.appendChild(el("p", { className: "field-hint", text: "Alerts are currently unavailable offline. Stay vigilant against OTP and KYC requests." }));
    }
    document.querySelectorAll(".bell-dot").forEach((d) => { d.hidden = true; });
    dlg.showModal();
  }

  /** Offline Indicator */
  function initOfflineIndicator() {
    const sync = () => {
      let bar = document.getElementById("ss-offline-bar");
      if (!navigator.onLine) {
        if (!bar) {
          bar = el("div", { id: "ss-offline-bar", className: "offline-banner", role: "status" }, [
            el("span", { text: "Offline Mode — On-device scam checks and saved safety guides remain available." }),
          ]);
          const main = document.querySelector("main .container");
          if (main) main.prepend(bar);
        }
      } else if (bar) {
        bar.remove();
      }
    };
    window.addEventListener("online", sync);
    window.addEventListener("offline", sync);
    sync();
  }

  /** Public Stats on Landing Page */
  async function loadPublicStats() {
    const totalEl = document.getElementById("pub-total-scans");
    if (!totalEl) return;
    try {
      const stats = await api("/api/public-stats");
      totalEl.textContent = String(stats.total_scans);
      const hr = document.getElementById("pub-high-risk");
      const pat = document.getElementById("pub-patterns");
      if (hr) hr.textContent = String(stats.high_risk_flagged);
      if (pat) pat.textContent = String(stats.active_patterns);
    } catch {}
  }

  /** Awareness / Support Feedback Form */
  function initFeedbackForm() {
    const form = document.getElementById("feedback-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const rating = Number(document.getElementById("fb-rating")?.value || 5);
      const comment = (document.getElementById("fb-comment")?.value || "").trim();
      if (!comment) return;
      try {
        const res = await api("/api/feedback", {
          method: "POST",
          body: JSON.stringify({ rating, comment }),
        });
        showToast(res.message || "Feedback submitted!", "success");
        form.reset();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  /** Public namespace */
  window.ScamShield = {
    el,
    clearEl,
    api,
    showToast,
    getLanguage,
    applyLanguage,
    applyTheme,
    getStoredTheme,
    resolvedScheme,
    getTextScale,
    applyTextScale,
    openScanPicker,
    openNotifications,
    rootPrefix,
    initDialogFallback,
    getAuth: () => currentAuth,
    refreshSession,
    formatDate(iso) {
      if (!iso) return "";
      try {
        return new Date(iso).toLocaleString(undefined, {
          day: "numeric",
          month: "short",
          hour: "2-digit",
          minute: "2-digit",
        });
      } catch {
        return iso;
      }
    },
    riskBadgeClass(level) {
      const l = String(level || "").toLowerCase();
      if (l === "high") return "badge-red";
      if (l === "elevated" || l === "moderate" || l === "medium") return "badge-amber";
      if (l === "unknown") return "badge-unknown";
      return "badge-green";
    },
    riskColorVar(level) {
      const l = String(level || "").toLowerCase();
      if (l === "high") return "var(--red)";
      if (l === "elevated" || l === "moderate" || l === "medium") return "var(--amber)";
      if (l === "unknown") return "#64748b";
      return "var(--green)";
    },
  };

  function syncNativeStatusBar() {
    if (!isNativeApp()) return;
    document.documentElement.classList.add("is-native-app");
    try {
      const sb = window.Capacitor?.Plugins?.StatusBar;
      if (sb) {
        const isLight = resolvedScheme() === "light";
        sb.setOverlaysWebView?.({ overlay: false });
        sb.setBackgroundColor?.({ color: isLight ? "#FFFFFF" : "#091426" });
        sb.setStyle?.({ style: isLight ? "LIGHT" : "DARK" });
      }
    } catch {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    applyTextScale(getTextScale());
    syncNativeStatusBar();
    window.addEventListener("ss-theme-change", syncNativeStatusBar);
    initThemeToggle();
    initLanguageSwitcher();
    initResponsiveNav();
    initAccessibleValidation();
    initPasswordToggles();
    initFeedbackForm();
    initOfflineIndicator();

    // Wire global triggers across all pages
    document.querySelectorAll("[data-open-scan-picker]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        openScanPicker();
      });
    });
    document.querySelectorAll("[data-open-notifications]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        openNotifications();
      });
    });

    document.querySelectorAll("dialog").forEach(initDialogFallback);
    refreshSession();
    loadPublicStats();
  });
})();
