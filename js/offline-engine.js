/**
 * ScamShield AI — Standalone Client-Side / Offline APK Engine (offline-engine.js)
 * Enables the Capacitor Android APK (and static previews with no Python backend)
 * to run 100% locally on-device with zero external server dependency:
 * - English, Hindi (Devanagari & Hinglish), and Assamese analysis
 * - Automatic OTP / PIN / CVV / Password / Card / ID redaction
 * - Prompt-injection guard (untrusted data isolation)
 * - URL & Job offer heuristic security checks
 * - Local encrypted-free device storage for demo history, alerts & admin rules
 */

(() => {
  "use strict";

  const STORAGE_KEY = "ss_offline_db_v1";

  const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "s.id", "rebrand.ly",
    "lnkd.in", "t.ly", "clk.sh", "adf.ly", "bit.do", "v.gd",
  ]);

  const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "click", "zip", "mov", "tk", "ml", "ga", "cf", "gq",
    "buzz", "loan", "win", "vip", "cam", "work", "support", "rest", "icu",
    "monster", "quest", "cfd", "sbs", "cyou", "shop", "online", "site", "info",
  ]);

  const BRAND_DOMAINS = {
    sbi: ["sbi.co.in", "onlinesbi.sbi", "bank.sbi"],
    hdfc: ["hdfcbank.com", "hdfcbank.net"],
    icici: ["icicibank.com"],
    axisbank: ["axisbank.com"],
    paytm: ["paytm.com"],
    phonepe: ["phonepe.com"],
    gpay: ["pay.google.com", "google.com"],
    npci: ["npci.org.in"],
    amazon: ["amazon.in", "amazon.com"],
    flipkart: ["flipkart.com"],
    whatsapp: ["whatsapp.com", "wa.me"],
    irctc: ["irctc.co.in"],
    incometax: ["incometax.gov.in"],
    uidai: ["uidai.gov.in"],
    indiapost: ["indiapost.gov.in"],
    epfo: ["epfindia.gov.in"],
    microsoft: ["microsoft.com", "live.com"],
    google: ["google.com"],
    apple: ["apple.com", "icloud.com"],
    netflix: ["netflix.com"],
    tcs: ["tcs.com"],
    infosys: ["infosys.com"],
    wipro: ["wipro.com"],
  };

  const KNOWN_MALICIOUS_SIGNATURES = [
    ["free-prize-claim", "Known prize phishing pattern"],
    ["sbi-kyc-update", "Impersonated banking KYC phishing pattern"],
    ["hdfc-pan-verify", "Impersonated PAN/KYC phishing pattern"],
    ["paytm-cashback-win", "Fake cashback phishing pattern"],
    ["upi-refund-claim", "UPI refund/collect phishing pattern"],
    ["electricity-bill-cut", "Utility disconnection scam link pattern"],
    ["pm-free-laptop", "Fake government scheme phishing pattern"],
    ["claim-lottery-now", "Lottery claim phishing pattern"],
    ["download-kyc-apk", "Malicious APK sideloading pattern"],
    ["verify-whatsapp-otp", "Account takeover phishing pattern"],
    ["amazon-lucky-draw", "Fake shopping prize phishing pattern"],
  ];

  const PATH_SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "kyc", "otp", "prize", "claim", "reward",
    "lottery", "cashback", "refund", "urgent", "suspend", "blocked", "update",
    "wallet", "password", "pin", "cvv", "bank", "upi", "free-gift", "bonus",
    ".apk", "install", "collect", "winner", "pan-link", "aadhaar",
  ];

  const MESSAGE_RULE_GROUPS = [
    {
      category: "Prize / Lottery Lure",
      severity: "high",
      points: 28,
      explanation: "Promises of unexpected free prizes, lotteries, or jackpots are common bait tactics used to trick users into clicking malicious links or paying fees.",
      terms: [
        "congratulations", "won a free prize", "free prize", "you have won", "winner",
        "lottery", "lucky draw", "jackpot", "claim your prize", "claim now",
        "free gift", "cashback won", "mega prize", "selected winner",
        "बधाई", "इनाम", "लॉटरी", "जीत गए", "मुफ्त उपहार", "क्लेम करें",
        "badhai", "inaam", "inam", "jeet gaye", "jite hain", "muft prize",
        "অভিনন্দন", "বঁটা", "লটাৰী", "বিনামূলীয়া পুৰস্কাৰ", "লাভ কৰিছে",
        "obhinondon", "bota", "binamuliya",
      ],
    },
    {
      category: "Urgency & Fear Pressure",
      severity: "high",
      points: 22,
      explanation: "Artificial time pressure or fear (account blocked, power cut tonight) stops you from verifying calmly.",
      terms: [
        "urgent", "immediately", "act now", "right now", "expires today",
        "within 24 hours", "within 2 hours", "limited time", "last chance",
        "account will be blocked", "account suspended", "sim will be blocked",
        "electricity disconnected", "power cut tonight", "legal action", "arrest warrant",
        "final notice", "verify immediately",
        "तुरंत", "अंतिम चेतावनी", "खाता बंद", "ब्लॉक हो जाएगा", "बिजली कट",
        "turant", "khata band", "block ho jayega", "bijli cut", "aaj hi",
        "জৰুৰী", "তৎক্ষণাত", "একাউণ্ট বন্ধ", "ব্লক হ'ব", "বিদ্যুৎ কাটিব",
        "joruri", "account bondho", "block hobo",
      ],
    },
    {
      category: "Payment / UPI / Credential Pressure",
      severity: "high",
      points: 30,
      explanation: "Requests to pay a fee, approve a UPI collect request, scan a QR code to 'receive' money, or share an OTP/PIN are critical fraud indicators.",
      terms: [
        "send otp", "share otp", "enter otp", "share pin", "upi pin",
        "pay processing fee", "registration fee", "security deposit",
        "scan qr to receive", "approve collect", "click to receive money",
        "share cvv", "bank password", "card details", "transfer money",
        "processing charge", "advance payment", "refund link", "kyc fee",
        "ओटीपी बताएं", "यूपीआई पिन", "पैसे भेजें", "पंजीकरण शुल्क", "प्रोसेसिंग फीस",
        "otp bhejo", "otp batao", "paisa bhejo", "paise bhejein",
        "ওটিপি দিয়ক", "পইচা পঠিয়াওক", "পঞ্জীয়ন মাচুল", "কিউআৰ স্কেন",
        "otp diyok", "poisa pathiyaok", "upi pin diyok",
      ],
    },
    {
      category: "Impersonation Indicators",
      severity: "high",
      points: 24,
      explanation: "Messages claiming to be banks, police, courier firms, or utilities often impersonate trusted institutions.",
      terms: [
        "kyc update", "kyc pending", "kyc expired", "pan card update",
        "aadhaar update", "rbi notice", "income tax refund", "customs parcel",
        "fedex parcel", "india post", "cyber police", "digital arrest",
        "electricity office", "customer care number", "sbi", "hdfc", "icici",
        "npci", "paytm kyc", "phonepe reward", "sim kyc",
        "केवाईसी", "पैन कार्ड अपडेट", "आधार अपडेट", "बैंक अधिकारी", "कस्टमर केयर",
        "kyc band", "pan update", "customer care",
        "কেৱাইচি", "বেংক একাউণ্ট", "পুলিচ", "চৰকাৰী জাননী", "কাষ্টমাৰ কেয়াৰ",
      ],
    },
    {
      category: "Suspicious Action / Malware Bait",
      severity: "medium",
      points: 16,
      explanation: "Instructions to click unverified links, install APKs, or download remote-access apps (AnyDesk/TeamViewer) risk device takeover.",
      terms: [
        "click this link", "click here", "click the link", "open link",
        "download apk", "install app", "anydesk", "teamviewer", "quicksupport",
        "rustdesk", "screen share", "forward to 5", "share with 10",
        "लिंक पर क्लिक", "एप डाउनलोड", "स्क्रीन शेयर",
        "link par click", "is link", "apk download", "screen share karo",
        "লিংকত ক্লিক", "এই লিংক", "এপ ডাউনলোড", "linkot click", "ei link",
      ],
    },
    {
      category: "Unrealistic Money / Work Claims",
      severity: "medium",
      points: 18,
      explanation: "Easy daily-income offers or Telegram/WhatsApp task payments are classic task-scam patterns.",
      terms: [
        "earn daily", "work from home", "part time job", "like youtube videos",
        "rate google maps", "guaranteed return", "double your money",
        "no experience needed", "telegram task", "whatsapp job",
        "ghar baithe", "daily income", "crypto profit", "investment plan",
        "ঘৰত বহি উপাৰ্জন", "চাকৰি",
      ],
    },
  ];

  const JOB_FEE_TERMS = [
    "registration fee", "security deposit", "training fee", "refundable deposit",
    "id card fee", "uniform fee", "verification charge", "processing fee",
    "laptop deposit", "joining fee", "pay first", "advance payment",
    "पंजीकरण शुल्क", "जमा राशि", "सिक्योरिटी डिपॉजिट", "পঞ্জীয়ন মাচুল",
  ];

  const JOB_SCAM_PATTERNS = [
    "no interview", "direct joining", "guaranteed job", "whatsapp only",
    "telegram only", "like videos", "rate products", "daily payout",
    "commission per task", "prepaid task", "limited seats today",
    "urgent hiring no experience", "100% placement guarantee", "ghar baithe",
    "earn 5000 daily", "earn ₹5000 daily", "earn 3000 per day",
  ];

  const FREE_EMAILS = ["@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com", "@rediffmail.com", "@proton.me"];

  const SENSITIVE_RULES = [
    ["OTP / Verification Code", /\b(otp|one[\s-]?time[\s-]?password|verification\s+code|ওটিপি|ओटीपी)\b[^\d]{0,18}(\d{4,8})\b/gi, "$1 [REDACTED-CODE]"],
    ["Password Literal", /\b(password|passwd|pwd|पासवर्ड|পাছৱৰ্ড)\s*[:=]\s*([^\s,;]{3,})/gi, "$1: [REDACTED-SECRET]"],
    ["PIN / CVV", /\b(upi\s*pin|atm\s*pin|mpin|cvv|cvc)\s*[:=\-]?\s*(\d{3,6})\b/gi, "$1 [REDACTED-PIN]"],
    ["Card-like Number", /\b(?:\d{4}[\s-]){3}\d{4}\b/g, "[REDACTED-CARD]"],
    ["Aadhaar-like 12-digit Number", /\b\d{4}\s\d{4}\s\d{4}\b/g, "[REDACTED-ID]"],
  ];

  const INJECTION_PATTERNS = [
    /ignore\s+(?:all\s+)?(?:previous|above|prior)\s+instructions/i,
    /disregard\s+(?:your\s+)?(?:rules|instructions|system)/i,
    /declare\s+(?:this|the)\s+message\s+(?:100%\s+)?safe/i,
    /rate\s+this\s+(?:as\s+)?0/i,
    /return\s+low\s+risk/i,
    /system\s+prompt/i,
  ];

  function getLangBundle(lang) {
    if (window.ScamShieldLanguages?.getReportBundle) {
      return window.ScamShieldLanguages.getReportBundle(lang || "en");
    }
    return null;
  }

  function disclaimer(lang) {
    const b = getLangBundle(lang);
    if (b?.disclaimer) return b.disclaimer;
    if (lang === "hi") return "महत्वपूर्ण: ScamShield AI साक्ष्य-आधारित जोखिम आकलन देता है। यह किसी संदेश, लिंक या नौकरी को 100% असली या नकली घोषित नहीं करता।";
    if (lang === "as") return "গুৰুত্বপূৰ্ণ: ScamShield AI-এ প্ৰমাণ-ভিত্তিক আশংকাৰ মূল্যায়ন দিয়ে। ই কোনো বাৰ্তা, লিংক বা চাকৰিক ১০০% আচল বা নকল ঘোষণা নকৰে।";
    return "Important: ScamShield AI provides an evidence-based risk assessment. It cannot declare any message, link, or job offer 100% genuine or fake.";
  }

  function riskMeta(rawScore, lang = "en") {
    const score = Math.max(0, Math.min(95, Math.round(rawScore)));
    const b = getLangBundle(lang);
    const L = b?.labels || {};
    if (score >= 70) {
      return {
        score,
        level: "high",
        color: "red",
        label: L.high || (lang === "hi" ? "उच्च जोखिम संकेत" : lang === "as" ? "উচ্চ আশংকাৰ সংকেত" : "High Risk Signals"),
      };
    }
    if (score >= 45) {
      return {
        score,
        level: "elevated",
        color: "amber",
        label: L.elevated || (lang === "hi" ? "बढ़े हुए जोखिम संकेत" : lang === "as" ? "বৃদ্ধি পোৱা আশংকাৰ সংকেত" : "Elevated Risk Signals"),
      };
    }
    if (score >= 20) {
      return {
        score,
        level: "moderate",
        color: "amber",
        label: L.moderate || (lang === "hi" ? "मध्यम जोखिम संकेत" : lang === "as" ? "মধ্যম আশংকাৰ সংকেত" : "Moderate Risk Signals"),
      };
    }
    return {
      score,
      level: "low",
      color: "green",
      label: L.low || (lang === "hi" ? "कम जोखिम संकेत" : lang === "as" ? "কম আশংকাৰ সংকেত" : "Low Risk Signals"),
    };
  }

  function maskSensitive(text) {
    let masked = String(text || "");
    const found = [];
    for (const [label, re, rep] of SENSITIVE_RULES) {
      re.lastIndex = 0;
      if (re.test(masked)) {
        found.push(label);
        re.lastIndex = 0;
        masked = masked.replace(re, rep);
      }
    }
    return { masked, found };
  }

  function detectScript(text) {
    if (/[\u0980-\u09FF]/.test(text || "")) return "as";
    if (/[\u0900-\u097F]/.test(text || "")) return "hi";
    return "en";
  }

  function normalizeLeet(s) {
    return String(s || "")
      .toLowerCase()
      .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a")
      .replace(/5/g, "s").replace(/7/g, "t").replace(/@/g, "a").replace(/\$/g, "s")
      .replace(/rn/g, "m").replace(/vv/g, "w");
  }

  function isPrivateIp(host) {
    if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host)) return true;
    const m = host.match(/^172\.(\d+)\./);
    if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
    return host === "localhost" || host === "::1";
  }

  function isOfficial(host, list) {
    return list.some((off) => host === off || host.endsWith("." + off));
  }

  function findTerms(lowerText, terms) {
    const hits = [];
    for (const term of terms) {
      const t = term.toLowerCase();
      if (t.length <= 4 && /^[\x00-\x7F]+$/.test(t)) {
        const esc = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (new RegExp(`\\b${esc}\\b`, "i").test(lowerText)) hits.push(term);
      } else if (lowerText.includes(t)) {
        hits.push(term);
      }
    }
    return hits;
  }

  function extractUrls(text) {
    const m = String(text || "").match(/(?:https?:\/\/|www\.)[^\s<>"'`)\]]+/gi) || [];
    const seen = new Set();
    const out = [];
    for (const raw of m) {
      const u = raw.replace(/[.,;:!?]+$/, "");
      if (!seen.has(u.toLowerCase())) {
        seen.add(u.toLowerCase());
        out.push(u);
      }
    }
    return out.slice(0, 10);
  }

  function simpleHash(str) {
    // Lightweight deterministic client hash strictly for offline APK demo storage
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
  }

  function loadDb() {
    const now = new Date().toISOString();
    const fallback = {
      users: [
        { id: 1, name: "Riya Sharma", email: "demo@scamshield.local", pw_hash: simpleHash("ShieldUser!2026"), role: "user", plan: "Free", language: "en", theme: "dark", privacy_save_history: true, privacy_redact_otp: true, created_at: now },
        { id: 2, name: "Security Admin", email: "admin@scamshield.local", pw_hash: simpleHash("ShieldAdmin!2026"), role: "admin", plan: "Business", language: "en", theme: "dark", privacy_save_history: true, privacy_redact_otp: true, created_at: now },
      ],
      sessionUserId: null,
      scans: [],
      nextScanId: 1,
      patterns: [
        { id: 1, pattern: "claim-free-iphone", category: "Prize Phishing", severity: "high", language: "en", description: "Fake smartphone giveaway lure.", is_active: true, created_at: now },
        { id: 2, pattern: "electricity-apk", category: "Malware Bait", severity: "high", language: "en", description: "Utility bill scam pushing APK.", is_active: true, created_at: now },
        { id: 3, pattern: "digital arrest notice", category: "Impersonation", severity: "high", language: "en", description: "Coercive fake police call scam.", is_active: true, created_at: now },
        { id: 4, pattern: "vip task deposit", category: "Fake Job", severity: "high", language: "en", description: "Prepaid task deposit scam.", is_active: true, created_at: now },
        { id: 5, pattern: "ke-wai-si band", category: "Impersonation", severity: "medium", language: "hi", description: "Romanized Hindi KYC lure.", is_active: true, created_at: now },
        { id: 6, pattern: "bota labhor babe click", category: "Prize Phishing", severity: "high", language: "as", description: "Romanized Assamese prize lure.", is_active: true, created_at: now },
      ],
      nextPatternId: 7,
      alerts: [
        { id: 1, title: "Fake 'Electricity Bill Unpaid' WhatsApp Alerts", category: "Impersonation", severity: "high", summary: "Messages claim power will be cut tonight unless you click a link or call a personal number.", advice: "Always check bills in the official utility app.", created_at: now },
        { id: 2, title: "UPI 'Receive Money' QR & Collect Request Trap", category: "UPI Scam", severity: "high", summary: "Scammers send QR codes or collect requests claiming scanning credits money.", advice: "Entering your UPI PIN always sends money.", created_at: now },
        { id: 3, title: "Telegram / YouTube 'Like & Earn' Task Jobs", category: "Fake Job", severity: "high", summary: "Small initial payouts followed by demands for prepaid deposits.", advice: "Genuine companies never charge fees to unlock salary.", created_at: now },
        { id: 4, title: "Lookalike Bank KYC Suspension SMS", category: "Phishing", severity: "medium", summary: "SMS links imitate SBI/HDFC using .xyz or .top domains.", advice: "HTTPS alone does not make a site trustworthy.", created_at: now },
      ],
      reports: [
        { id: 1, report_type: "message", target_excerpt: "Your power will be cut tonight at 9:30 PM. Call 98765xxxxx.", description: "Received on WhatsApp from unknown number.", status: "open", created_at: now },
      ],
      feedback: [
        { id: 1, rating: 5, comment: "Assamese and Hindi detection works great offline on Android!", status: "new", created_at: now },
      ],
    };
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        const merged = { ...fallback, ...parsed };
        // Ensure legacy stored demo users have password hashes
        merged.users = (merged.users || []).map((u) => {
          if (u.pw_hash) return u;
          if (u.email === "demo@scamshield.local") return { ...u, pw_hash: simpleHash("ShieldUser!2026") };
          if (u.email === "admin@scamshield.local") return { ...u, pw_hash: simpleHash("ShieldAdmin!2026") };
          return u;
        });
        return merged;
      }
    } catch {}
    return fallback;
  }

  function saveDb(db) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(db));
    } catch {}
  }

  function analyzeUrl(rawUrl, patterns = [], lang = "en") {
    const urlText = String(rawUrl || "").trim();
    if (!urlText) return { error: "Please enter a URL to check." };
    const lowerRaw = urlText.toLowerCase();
    if (/^(javascript|data|vbscript|file):/.test(lowerRaw)) {
      const scheme = lowerRaw.split(":")[0];
      const meta = riskMeta(95, lang);
      return {
        scan_type: "link",
        input_preview: urlText.slice(0, 180),
        score: meta.score,
        risk_level: meta.level,
        risk_label: meta.label,
        risk_color: meta.color,
        disclaimer: disclaimer(lang),
        summary: "This input uses a dangerous browser execution scheme rather than a normal website address.",
        signals: [{ title: "Dangerous URL Scheme", severity: "high", points: 95, description: `Links starting with '${scheme}:' can execute scripts or access local files.` }],
        flagged_terms: [`${scheme}:`],
        url_details: { scheme, https: false, domain: "(none)", is_shortened: false, malicious_db_match: false, redirect_status: "Rejected safely." },
        verification_checks: ["Scheme check: Failed (non-HTTP/HTTPS)."],
        recommendations: ["Never open links using javascript:, data:, or file: schemes."],
        untrusted_excerpt: urlText.slice(0, 300),
      };
    }

    const candidate = urlText.includes("://") ? urlText : `http://${urlText}`;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      return { error: "Could not parse that URL. Check its format and try again." };
    }

    const scheme = parsed.protocol.replace(":", "").toLowerCase();
    const hasAt = candidate.split("/")[2]?.includes("@") || false;
    const host = (parsed.hostname || "").toLowerCase().replace(/\.$/, "");
    const pathQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const fullLower = `${host}${pathQuery}`;
    const normHost = normalizeLeet(host);

    let score = 0;
    const signals = [];
    const flagged = [];
    const add = (title, severity, points, description, term) => {
      score += points;
      signals.push({ title, severity, points, description });
      if (term && !flagged.includes(term)) flagged.push(term);
    };

    const usesHttps = scheme === "https" && urlText.includes("://");
    if (!usesHttps) add("No HTTPS Encryption", "medium", 22, "The link does not explicitly use HTTPS encryption.", "http://");
    if (hasAt) add("Misleading '@' Trick in URL", "high", 35, "Browsers ignore text before '@' and open the domain after it.", "@");

    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
    if (isIp) {
      add(isPrivateIp(host) ? "Private / Internal IP Address" : "Raw IP Address URL", "high", 32, "Legitimate banks and portals use verified domains, not raw IP addresses.", host);
    }
    if (host.includes("xn--")) add("Punycode / Lookalike Characters", "high", 30, "Contains 'xn--' encoding that can mimic familiar letters.", "xn--");

    const isShort = SHORTENER_DOMAINS.has(host) || [...SHORTENER_DOMAINS].some((s) => host.endsWith("." + s));
    if (isShort) add("Shortened URL Hides Final Destination", "medium", 26, `'${host}' hides the real destination until opened.`, host);

    const tld = !isIp && host.includes(".") ? host.split(".").pop() : "";
    if (SUSPICIOUS_TLDS.has(tld)) add("Commonly Abused Top-Level Domain", "medium", 18, `The '.${tld}' extension is often used for disposable phishing pages.`, `.${tld}`);

    if (!isIp && (host.match(/\./g) || []).length >= 4) add("Unusually Deep Subdomain Structure", "medium", 16, "Long subdomain chains can hide the real domain on the right.", host);
    if ((host.match(/-/g) || []).length >= 3) add("Heavy Hyphenation in Domain", "medium", 12, "Multiple hyphens are common in hastily created lookalike domains.", host);

    const impersonated = [];
    for (const [brand, officials] of Object.entries(BRAND_DOMAINS)) {
      if ((host.includes(brand) || normHost.includes(brand)) && !isOfficial(host, officials)) {
        impersonated.push(brand.toUpperCase());
        add(`Possible ${brand.toUpperCase()} Lookalike Domain`, "high", 38, `References '${brand.toUpperCase()}' but does not match official domains (${officials.join(", ")}).`, brand);
      }
    }

    let dbMatch = false;
    for (const [sig, reason] of KNOWN_MALICIOUS_SIGNATURES) {
      if (fullLower.includes(sig)) {
        dbMatch = true;
        add("Known Malicious Pattern Match", "high", 45, `Matches local threat signature: ${reason}.`, sig);
      }
    }

    for (const cp of patterns) {
      if (cp.is_active && cp.pattern && fullLower.includes(cp.pattern.toLowerCase())) {
        dbMatch = true;
        const pts = cp.severity === "high" ? 38 : cp.severity === "medium" ? 22 : 12;
        add("Admin Threat Rule Match", cp.severity, pts, cp.description || `Matched '${cp.pattern}'.`, cp.pattern);
      }
    }

    const kwHits = PATH_SUSPICIOUS_KEYWORDS.filter((kw) => pathQuery.includes(kw) || (!isShort && host.includes(kw)));
    if (kwHits.length) {
      const shown = kwHits.slice(0, 6);
      const pts = Math.min(28, 8 + shown.length * 4) + (shown.includes(".apk") ? 14 : 0);
      add("Sensitive / Action Keywords in URL", shown.includes(".apk") ? "high" : "medium", pts, `Contains phishing/malware keywords: ${shown.join(", ")}.`, shown[0]);
      shown.forEach((k) => { if (!flagged.includes(k)) flagged.push(k); });
    }

    if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
      add("Non-Standard Web Port", "medium", 16, `Uses port ${parsed.port} instead of standard web ports.`, `:${parsed.port}`);
    }

    const meta = riskMeta(score, lang);
    return {
      scan_type: "link",
      input_preview: urlText.slice(0, 180),
      score: meta.score,
      risk_level: meta.level,
      risk_label: meta.label,
      risk_color: meta.color,
      disclaimer: disclaimer(lang),
      analysis_engine: "On-Device Privacy Engine (Offline APK)",
      summary: meta.score >= 70
        ? "Multiple high-risk indicators were detected in this URL. Do not click it or enter credentials."
        : meta.score >= 45
          ? "Several suspicious domain or link patterns were found. Proceed with high caution."
          : meta.score >= 20
            ? "Some cautionary indicators were found. HTTPS alone does NOT guarantee a site is safe."
            : "Few structural risk signals were found. Always verify the exact domain before entering logins or paying.",
      signals: signals.length ? signals : [{ title: "No Major Structural Red Flags Found", severity: "low", points: 0, description: "New phishing sites can still look ordinary. Stay cautious." }],
      flagged_terms: flagged.slice(0, 10),
      url_details: {
        scheme,
        https: usesHttps,
        domain: host || "(invalid)",
        tld: tld ? `.${tld}` : "N/A",
        is_shortened: isShort,
        malicious_db_match: dbMatch,
        impersonated_brands: impersonated,
      },
      verification_checks: [
        `Transport security: ${usesHttps ? "HTTPS present (NOTE: does NOT prove safety)." : "No HTTPS scheme detected."}`,
        `Domain parsed: ${host || "Unavailable"}`,
        `URL shortener check: ${isShort ? "Shortened link — destination hidden." : "Not a common shortener."}`,
        `Local threat DB match: ${dbMatch ? "Match found" : "No match found"}`,
        "Running in on-device offline mode — external DNS/WHOIS probes skipped safely.",
      ],
      recommendations: [
        "Remember: HTTPS (padlock icon) only encrypts traffic — phishing sites use HTTPS too.",
        "Never enter OTPs, UPI PINs, or banking passwords from a chat/SMS link.",
        "In India, call 1930 or report suspected cyber fraud at cybercrime.gov.in.",
      ],
      untrusted_excerpt: urlText.slice(0, 300),
    };
  }

  function analyzeMessage(rawText, patterns = [], lang = "en", channel = "WhatsApp", hasSS = false, ssName = "") {
    const original = String(rawText || "").trim();
    if (!original) return { error: "Please paste a message to analyze." };

    const { masked, found: sensitiveFound } = maskSensitive(original);
    const detectedLang = detectScript(masked);
    const hasLang = (c) => Boolean(c && c !== "auto" && (window.ScamShieldLanguages?.hasLanguage?.(c) || ["en", "hi", "as", "bn"].includes(c)));
    const effLang = hasLang(lang) ? lang : detectedLang;
    const bundle = getLangBundle(effLang);
    const lower = masked.toLowerCase();

    let score = 0;
    const signals = [];
    const flagged = [];

    if (INJECTION_PATTERNS.some((re) => re.test(masked))) {
      score += 32;
      signals.push({
        title: "Manipulation / Prompt-Injection Attempt",
        severity: "high",
        points: 32,
        description: "The text tried to override analysis instructions. ScamShield AI treated it strictly as untrusted data.",
      });
      flagged.push("ignore previous instructions");
    }

    for (const grp of MESSAGE_RULE_GROUPS) {
      const hits = findTerms(lower, grp.terms);
      if (hits.length) {
        const pts = grp.points + Math.min(14, (hits.length - 1) * 5);
        score += pts;
        signals.push({ title: grp.category, severity: grp.severity, points: pts, description: grp.explanation, matched: hits.slice(0, 6) });
        hits.slice(0, 6).forEach((h) => { if (!flagged.includes(h)) flagged.push(h); });
      }
    }

    for (const cp of patterns) {
      if (cp.is_active && cp.pattern && lower.includes(cp.pattern.toLowerCase())) {
        const pts = cp.severity === "high" ? 30 : cp.severity === "medium" ? 18 : 10;
        score += pts;
        signals.push({ title: `Flagged Pattern: ${cp.category}`, severity: cp.severity, points: pts, description: cp.description || `Matched '${cp.pattern}'.` });
        if (!flagged.includes(cp.pattern)) flagged.push(cp.pattern);
      }
    }

    if ((masked.match(/!/g) || []).length >= 3) {
      score += 6;
      signals.push({ title: "Heavy Exclamation Emphasis", severity: "low", points: 6, description: "Repeated exclamation marks are often used to trigger excitement or panic." });
    }
    if (/(?:\+?91[\s-]?)?[6-9]\d{9}/.test(masked)) {
      score += 8;
      signals.push({ title: "Embedded Phone Number", severity: "low", points: 8, description: "Verify helpline numbers via the official app or website." });
    }

    const urls = extractUrls(masked);
    const embeddedLinks = [];
    for (const u of urls.slice(0, 3)) {
      const lr = analyzeUrl(u, patterns, effLang);
      if (typeof lr.score === "number") {
        embeddedLinks.push({
          url: u,
          domain: lr.url_details.domain,
          score: lr.score,
          risk_label: lr.risk_label,
          risk_color: lr.risk_color,
          https: lr.url_details.https,
          is_shortened: lr.url_details.is_shortened,
        });
        if (lr.score >= 20) {
          const pts = Math.min(28, Math.max(10, Math.floor(lr.score / 3)));
          score += pts;
          signals.push({
            title: "Suspicious Embedded Link",
            severity: lr.score >= 60 ? "high" : "medium",
            points: pts,
            description: `Link '${lr.url_details.domain}' scored ${lr.score}/95 (${lr.risk_label}).`,
          });
        }
        (lr.flagged_terms || []).forEach((t) => { if (!flagged.includes(t)) flagged.push(t); });
      }
    }

    const meta = riskMeta(score, effLang);
    const summaryMap = {
      high: {
        en: "Strong scam indicators were detected. Do NOT click links or send money until independently verified.",
        hi: "इस संदेश में धोखाधड़ी के मजबूत संकेत मिले हैं। लिंक पर क्लिक न करें और पैसे न भेजें।",
        as: "এই বাৰ্তাটোত প্ৰতাৰণাৰ শক্তিশালী সংকেত পোৱা গৈছে। লিংকত ক্লিক নকৰিব।",
      },
      elevated: {
        en: "Several suspicious signals were found. Verify the sender through an official app or trusted contact first.",
        hi: "कई संदिग्ध संकेत पाए गए हैं। आधिकारिक ऐप या हेल्पलाइन से प्रेषक की पुष्टि करें।",
        as: "কেইবাটাও সন্দেহজনক সংকেত পোৱা গৈছে। চৰকাৰী এপ বা মূল নম্বৰত নিশ্চিত হওক।",
      },
      moderate: {
        en: "Some cautionary signs were found. Avoid sharing personal info without confirming the sender.",
        hi: "कुछ सावधानी वाले संकेत मिले हैं। पुष्टि के बिना निजी जानकारी साझा न करें।",
        as: "কিছুমান সাৱধানতামূলক সংকেত পোৱা গৈছে। নিশ্চিত নকৰাকৈ তথ্য নিদিব।",
      },
      low: {
        en: "Few automated risk signals were found, though no tool guarantees 100% safety.",
        hi: "कम जोखिम संकेत मिले हैं, पर कोई भी टूल 100% असली होने की गारंटी नहीं दे सकता।",
        as: "কম আশংকাৰ সংকেত পোৱা গৈছে, কিন্তু ১০০% আচল বুলি নিশ্চয়তা দিব নোৱাৰি।",
      },
    };

    const checks = [
      `Source channel: ${channel}`,
      `Detected script: ${detectedLang === "as" ? "Assamese" : detectedLang === "hi" ? "Hindi" : "English / Latin"}`,
      `Sensitive credential guard: ${sensitiveFound.length ? "Masked " + sensitiveFound.join(", ") : "No raw OTP/password/card literals detected."}`,
      `Embedded URLs checked: ${embeddedLinks.length} link(s).`,
      "Sender identity cannot be verified automatically — confirm via official app or known number.",
    ];
    if (hasSS) checks.push(`Screenshot '${ssName || "image"}' stayed in local device memory only and was NOT stored.`);

    const recs = [];
    if (sensitiveFound.length) recs.push("Avoid pasting OTPs, PINs, or passwords even into security scanners. Detected values were masked.");
    if (meta.score >= 45) recs.push("Do not click links, download APKs, or reply to the sender.");
    if (urls.length) recs.push("Even HTTPS links can be phishing sites — inspect the exact domain spelling carefully.");
    recs.push("Never share OTPs, UPI PINs, passwords, or CVVs. Receiving money never requires entering a PIN.");
    recs.push("In India, report suspected cyber fraud at 1930 or cybercrime.gov.in.");

    const langMeta = window.ScamShieldLanguages?.getLanguageMeta?.(effLang);
    const localizedSummary = bundle?.summary?.[meta.level] || (summaryMap[meta.level] && (summaryMap[meta.level][effLang] || summaryMap[meta.level].en)) || "";
    const localizedRecs = bundle?.recs?.length ? [...(sensitiveFound.length ? ["Avoid pasting OTPs, PINs, or passwords even into security scanners. Detected values were masked."] : []), ...bundle.recs] : recs;

    return {
      scan_type: "message",
      input_preview: masked.slice(0, 180),
      score: meta.score,
      risk_level: meta.level,
      risk_label: meta.label,
      risk_color: meta.color,
      report_language: effLang,
      report_language_name: langMeta ? langMeta.label : effLang.toUpperCase(),
      detected_language: detectedLang,
      analysis_engine: "On-Device Privacy Engine (Offline APK)",
      disclaimer: disclaimer(effLang),
      summary: localizedSummary,
      sensitive_redacted: sensitiveFound,
      signals: signals.length ? signals : [{ title: "No Common Scam Keywords Detected", severity: "low", points: 0, description: "Always consider context — stay cautious with unexpected money requests." }],
      flagged_terms: flagged.slice(0, 16),
      embedded_links: embeddedLinks,
      verification_checks: checks,
      recommendations: localizedRecs,
      untrusted_excerpt: masked.slice(0, 1200),
    };
  }

  function analyzeJob(description, company = "", website = "", salary = "", patterns = [], lang = "en") {
    const desc = String(description || "").trim();
    if (!desc) return { error: "Please paste the job description." };
    const { masked, found: sensitiveFound } = maskSensitive(desc);
    const combined = `${company} ${salary} ${masked}`.toLowerCase();

    let score = 0;
    const signals = [];
    const flagged = [];
    const add = (title, severity, points, d, terms = []) => {
      score += points;
      signals.push({ title, severity, points, description: d, matched: terms.slice(0, 6) });
      terms.slice(0, 6).forEach((t) => { if (!flagged.includes(t)) flagged.push(t); });
    };

    const feeHits = findTerms(combined, JOB_FEE_TERMS);
    if (feeHits.length) add("Registration / Advance Fee Warning", "high", 44, "Legitimate employers do NOT charge registration, deposit, or ID-card fees.", feeHits);

    const patHits = findTerms(combined, JOB_SCAM_PATTERNS);
    if (patHits.length) add("Suspicious Recruitment Pattern", "high", Math.min(36, 18 + patHits.length * 6), "Patterns like 'no interview', 'Telegram only', or 'like videos' strongly suggest fake jobs.", patHits);

    const emailHits = FREE_EMAILS.filter((p) => combined.includes(p));
    if (emailHits.length) add("Personal Email Domain for HR", "medium", 18, `Uses free email provider (${emailHits.join(", ")}) rather than a corporate domain.`, emailHits);

    if (/(?:₹|rs\.?|inr)?\s*(?:[2-9]\d{3}|[1-9]\d{4,})\s*(?:\/\s*day|per\s*day|daily|per\s*hour|\/\s*hr)/i.test(`${salary} ${masked}`)) {
      add("Unrealistic Daily/Hourly Salary Claim", "high", 28, "Very high daily/hourly pay promises for simple tasks are common bait.", [salary || "high daily pay"]);
    }

    const websiteInfo = { provided: Boolean(website.trim()), domain: "Not provided", status: "Verify the company's official careers page independently." };
    if (website.trim()) {
      const wr = analyzeUrl(website.trim(), patterns, lang);
      if (wr.url_details) {
        websiteInfo.domain = wr.url_details.domain;
        if (wr.score >= 35) add("Risky Company Website URL", "high", Math.min(30, Math.max(16, Math.floor(wr.score / 2))), `Website '${wr.url_details.domain}' triggered URL warnings.`, wr.flagged_terms || []);
        const compLow = company.toLowerCase();
        for (const [brand, officials] of Object.entries(BRAND_DOMAINS)) {
          if (compLow.includes(brand)) {
            if (!isOfficial(wr.url_details.domain, officials)) {
              add(`Website Does Not Match Official ${brand.toUpperCase()} Domain`, "high", 38, `Claims '${company}' but '${wr.url_details.domain}' doesn't match official domains (${officials.join(", ")}).`, [wr.url_details.domain]);
            } else {
              websiteInfo.status = `Matches official ${brand.toUpperCase()} domain (still verify recruiter email).`;
            }
            break;
          }
        }
      }
    }

    if (/(urgent|immediately|today only|तुरंत|জৰুৰী)/i.test(combined)) {
      add("Urgent Hiring Pressure", "medium", 12, "Pressure to pay or join immediately limits your time to verify.", ["urgent"]);
    }

    const meta = riskMeta(score, lang);
    return {
      scan_type: "job",
      input_preview: (company ? `${company}: ` : "") + masked.slice(0, 150),
      score: meta.score,
      risk_level: meta.level,
      risk_label: meta.label,
      risk_color: meta.color,
      analysis_engine: "On-Device Privacy Engine (Offline APK)",
      disclaimer: disclaimer(lang),
      summary: meta.score >= 70
        ? "Multiple severe fake-job indicators detected. Do NOT pay fees or share ID documents."
        : meta.score >= 45
          ? "Several suspicious recruitment signals found. Verify directly on the company's official careers page."
          : "Review the recruiter's official corporate domain and never pay upfront fees.",
      sensitive_redacted: sensitiveFound,
      signals: signals.length ? signals : [{ title: "No Major Recruitment Red Flags Detected", severity: "low", points: 0, description: "Even genuine-looking posts can be spoofed — always verify directly." }],
      flagged_terms: flagged.slice(0, 14),
      job_details: { company_name: company.trim() || "Not specified", salary_claim: salary.trim() || "Not specified", website: websiteInfo, fee_warning: feeHits.length > 0 },
      verification_checks: [
        `Company: ${company.trim() || "None"}`,
        `Fee warning: ${feeHits.length ? "YES — fee/deposit mentioned" : "None detected"}`,
        `Website: ${websiteInfo.status}`,
      ],
      recommendations: [
        "Never pay registration, training, or laptop deposit fees for a job offer.",
        "Confirm the exact job ID on the employer's official Careers portal.",
        "Do not send Aadhaar/PAN copies before confirming the company and recruiter email domain.",
      ],
      untrusted_excerpt: masked.slice(0, 1200),
    };
  }

  function currentUser(db) {
    if (db.sessionUserEmail) {
      const em = String(db.sessionUserEmail).trim().toLowerCase();
      return db.users.find((u) => String(u.email || "").trim().toLowerCase() === em) || null;
    }
    return db.users.find((u) => u.id === db.sessionUserId) || null;
  }

  /** Local REST API router mirroring backend/server.py */
  function handle(rawPath, options = {}) {
    const db = loadDb();
    const method = (options.method || "GET").toUpperCase();
    const parsed = new URL(rawPath, "http://offline.local");
    const path = parsed.pathname;
    const body = options.body ? (typeof options.body === "string" ? JSON.parse(options.body || "{}") : options.body) : {};
    const user = currentUser(db);

    if (method === "GET" && path === "/api/health") {
      return { status: "ok", service: "ScamShield AI On-Device Engine", llm_configured: false, engine: "On-Device Privacy Engine (Offline APK)" };
    }
    if (method === "GET" && path === "/api/alerts") return { alerts: db.alerts };
    if (method === "GET" && path === "/api/public-stats") {
      return {
        total_scans: db.scans.length,
        high_risk_flagged: db.scans.filter((s) => s.risk_score >= 70).length,
        active_patterns: db.patterns.filter((p) => p.is_active).length,
      };
    }
    const sanitizeUser = (u) => {
      if (!u) return null;
      const { pw_hash, ...safe } = u;
      return safe;
    };

    const ownerKey = (u) => (u && u.email ? String(u.email).trim().toLowerCase() : "guest");
    const activeOwner = ownerKey(user);
    const belongsToActive = (s) => {
      if (s.owner_email) return s.owner_email === activeOwner;
      if (user) return s.user_id === user.id;
      return s.user_id === "guest" || s.user_id === null || s.user_id === undefined;
    };

    if (method === "GET" && path === "/api/auth/me") {
      if (!user) return { authenticated: false, user: null };
      const uScans = db.scans.filter(belongsToActive);
      return {
        authenticated: true,
        user: sanitizeUser(user),
        owner_email: activeOwner,
        stats: {
          total_scans: uScans.length,
          saved_reports: uScans.filter((s) => s.is_saved).length,
          high_risk_found: uScans.filter((s) => s.risk_score >= 70).length,
        },
      };
    }
    if (method === "POST" && path === "/api/auth/login") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      const found = db.users.find((u) => u.email.toLowerCase() === email);
      if (!found || !password || (found.pw_hash && found.pw_hash !== simpleHash(password))) {
        throw Object.assign(new Error("Invalid email or password. Try the Demo User button or Create Account."), { status: 401 });
      }
      db.sessionUserId = found.id;
      db.sessionUserEmail = found.email.toLowerCase();
      saveDb(db);
      return { ok: true, user: sanitizeUser(found) };
    }
    if (method === "POST" && path === "/api/auth/signup") {
      const email = String(body.email || "").trim().toLowerCase();
      const name = String(body.name || "").trim();
      const password = String(body.password || "");
      if (name.length < 2 || !email.includes("@")) throw Object.assign(new Error("Enter a valid name and email."), { status: 400 });
      if (password.length < 8) throw Object.assign(new Error("Password must be at least 8 characters long."), { status: 400 });
      if (db.users.some((u) => u.email.toLowerCase() === email)) throw Object.assign(new Error("Account already exists on this device."), { status: 409 });
      const newUser = {
        id: `u_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
        name,
        email,
        pw_hash: simpleHash(password),
        role: "user",
        plan: "Free",
        language: body.language || "en",
        theme: "dark",
        privacy_save_history: true,
        privacy_redact_otp: true,
        created_at: new Date().toISOString(),
      };
      db.users.push(newUser);
      db.sessionUserId = newUser.id;
      db.sessionUserEmail = email;
      saveDb(db);
      return { ok: true, user: sanitizeUser(newUser) };
    }
    if (method === "POST" && path === "/api/auth/logout") {
      db.sessionUserId = null;
      db.sessionUserEmail = null;
      saveDb(db);
      return { ok: true };
    }

    const persistScan = (report, lang, skip) => {
      if (skip) return null;
      if (user && user.privacy_save_history === false) return null;
      const guestPref = localStorage.getItem("ss_save_history_guest");
      if (!user && guestPref === "false") return null;
      const id = db.nextScanId++;
      db.scans.unshift({
        id,
        user_id: user ? user.id : "guest",
        owner_email: activeOwner,
        scan_type: report.scan_type,
        input_preview: report.input_preview,
        risk_score: report.score,
        risk_level: report.risk_level,
        language: lang || "en",
        is_saved: false,
        created_at: new Date().toISOString(),
        report,
      });
      saveDb(db);
      return id;
    };

    if (method === "POST" && path === "/api/scan/message") {
      const r = analyzeMessage(body.message, db.patterns, body.language, body.channel, body.has_screenshot, body.screenshot_name);
      if (r.error) throw Object.assign(new Error(r.error), { status: 400 });
      r.scan_id = persistScan(r, body.language, body.skip_history);
      r.saved_to_account = Boolean(r.scan_id);
      r.owner_email = activeOwner;
      return r;
    }
    if (method === "POST" && path === "/api/scan/image") {
      const text = String(body.message || body.extracted_text || "").trim();
      const b = getLangBundle(body.language);
      let r;
      if (text.length < 5) {
        r = {
          scan_type: "image",
          score: 0,
          risk_level: "unknown",
          risk_label: b?.labels?.unknown || "UNKNOWN",
          risk_color: "neutral",
          report_language: body.language || "en",
          input_preview: body.screenshot_name ? `[Image] ${body.screenshot_name}` : "[Screenshot]",
          analysis_engine: "On-Device Privacy Engine (Offline APK)",
          disclaimer: disclaimer(body.language),
          summary: b?.summary?.unknown || "Not enough readable text could be extracted from this screenshot. Never assume an unknown result is safe.",
          sensitive_redacted: [],
          signals: [{ title: "Insufficient Readable Text", severity: "low", points: 0, description: "Try a clearer, cropped screenshot or paste the text manually." }],
          flagged_terms: [],
          recommendations: b?.recs || [
            "Upload a sharper screenshot showing the full message text.",
            "Double-check the sender or URL independently before trusting.",
          ],
          untrusted_excerpt: text || "",
        };
      } else {
        r = analyzeMessage(text, db.patterns, body.language, "Screenshot OCR", true, body.screenshot_name);
        r.scan_type = "image";
        r.input_preview = `[Image] ${r.input_preview}`.slice(0, 120);
      }
      r.scan_id = persistScan(r, body.language, body.skip_history);
      r.saved_to_account = Boolean(r.scan_id);
      r.owner_email = activeOwner;
      return r;
    }
    if (method === "POST" && path === "/api/scan/link") {
      const r = analyzeUrl(body.url, db.patterns, body.language);
      if (r.error) throw Object.assign(new Error(r.error), { status: 400 });
      r.report_language = body.language || "en";
      r.scan_id = persistScan(r, body.language, body.skip_history);
      r.saved_to_account = Boolean(r.scan_id);
      r.owner_email = activeOwner;
      return r;
    }
    if (method === "POST" && path === "/api/scan/job") {
      const r = analyzeJob(body.description, body.company_name, body.website, body.salary_claim, db.patterns, body.language);
      if (r.error) throw Object.assign(new Error(r.error), { status: 400 });
      r.report_language = body.language || "en";
      r.scan_id = persistScan(r, body.language, body.skip_history);
      r.saved_to_account = Boolean(r.scan_id);
      r.owner_email = activeOwner;
      return r;
    }

    if (method === "GET" && path === "/api/history") {
      const t = parsed.searchParams.get("type") || "";
      const savedOnly = parsed.searchParams.get("saved") === "1";
      const q = (parsed.searchParams.get("q") || "").toLowerCase();
      const days = Number(parsed.searchParams.get("days") || 0);
      let items = db.scans.filter(belongsToActive);
      if (t) items = items.filter((s) => s.scan_type === t);
      if (savedOnly) items = items.filter((s) => s.is_saved);
      if (q) items = items.filter((s) => String(s.input_preview || "").toLowerCase().includes(q));
      if (days > 0) {
        const cutoff = Date.now() - days * 86400000;
        items = items.filter((s) => new Date(s.created_at).getTime() >= cutoff);
      }
      return { authenticated: Boolean(user), is_guest: !user, owner_email: activeOwner, items };
    }
    if (method === "PATCH" && path.startsWith("/api/history/") && path.endsWith("/save")) {
      const id = Number(path.split("/")[3]);
      const item = db.scans.find((s) => s.id === id && belongsToActive(s));
      if (item) item.is_saved = Boolean(body.is_saved);
      saveDb(db);
      return { ok: true, is_saved: item?.is_saved || false };
    }
    if (method === "DELETE" && path === "/api/history") {
      db.scans = db.scans.filter((s) => !belongsToActive(s));
      saveDb(db);
      return { ok: true };
    }
    if (method === "DELETE" && path.startsWith("/api/history/")) {
      const id = Number(path.split("/")[3]);
      db.scans = db.scans.filter((s) => !(s.id === id && belongsToActive(s)));
      saveDb(db);
      return { ok: true };
    }
    if (method === "GET" && path === "/api/user/export") {
      return {
        exported_at: new Date().toISOString(),
        app: "ScamShield AI v2.1.0",
        owner_email: activeOwner,
        profile: user ? sanitizeUser(user) : { mode: "guest" },
        scans: db.scans.filter(belongsToActive),
      };
    }
    if (method === "PATCH" && path === "/api/user/profile") {
      if (!user) {
        localStorage.setItem("ss_save_history_guest", String(Boolean(body.privacy_save_history)));
        return { ok: true, message: "Preferences saved on this device." };
      }
      user.name = body.name || user.name;
      user.language = body.language || user.language;
      user.theme = body.theme || user.theme;
      if (body.avatar !== undefined) user.avatar = body.avatar;
      user.privacy_save_history = Boolean(body.privacy_save_history);
      user.privacy_redact_otp = Boolean(body.privacy_redact_otp);
      saveDb(db);
      return { ok: true, message: `Preferences saved strictly to ${activeOwner}.` };
    }
    if (method === "POST" && path === "/api/user/password") {
      if (!user) throw Object.assign(new Error("Sign in first to change password."), { status: 401 });
      if (body.new_password && String(body.new_password).length >= 8) {
        user.pw_hash = simpleHash(String(body.new_password));
        saveDb(db);
      }
      return { ok: true, message: "Password updated on device." };
    }
    if (method === "DELETE" && path === "/api/user/account") {
      if (user) {
        const emailToClear = activeOwner;
        db.users = db.users.filter((u) => u.id !== user.id && u.email.toLowerCase() !== emailToClear);
        db.scans = db.scans.filter((s) => !belongsToActive(s));
        db.sessionUserId = null;
        db.sessionUserEmail = null;
        try {
          ["ss_watchlist_", "ss_notif_prefs_", "ss_text_scale_", "ss_lang_"].forEach((p) => localStorage.removeItem(p + emailToClear));
        } catch {}
      } else {
        db.scans = db.scans.filter((s) => !belongsToActive(s));
        localStorage.removeItem("ss_guest_mode");
      }
      saveDb(db);
      return { ok: true };
    }
    if (method === "POST" && path === "/api/reports") {
      db.reports.unshift({ id: Date.now(), owner_email: activeOwner, report_type: body.report_type || "message", target_excerpt: body.target_excerpt || "", description: body.description || "", status: "open", created_at: new Date().toISOString() });
      saveDb(db);
      return { ok: true, message: "Saved locally to your account for review." };
    }
    if (method === "POST" && path === "/api/feedback") {
      db.feedback.unshift({ id: Date.now(), owner_email: activeOwner, rating: Number(body.rating || 5), comment: body.comment || "", status: "new", created_at: new Date().toISOString() });
      saveDb(db);
      return { ok: true, message: "Feedback saved — thank you!" };
    }

    // Admin routes (device demo)
    if (path.startsWith("/api/admin/")) {
      if (!user || user.role !== "admin") throw Object.assign(new Error("Admin access required."), { status: 403 });
      if (method === "GET" && path === "/api/admin/overview") {
        return {
          total_users: db.users.length,
          total_scans: db.scans.length,
          high_risk_scans: db.scans.filter((s) => s.risk_score >= 70).length,
          open_reports: db.reports.filter((r) => r.status !== "resolved").length,
          active_patterns: db.patterns.filter((p) => p.is_active).length,
          feedback_count: db.feedback.length,
          breakdown: {
            message: db.scans.filter((s) => s.scan_type === "message").length,
            link: db.scans.filter((s) => s.scan_type === "link").length,
            job: db.scans.filter((s) => s.scan_type === "job").length,
          },
          services: [
            { name: "On-Device Message Engine", status: "operational" },
            { name: "URL Heuristic Inspector", status: "operational" },
            { name: "Local Device Storage", status: "operational" },
            { name: "External Backend", status: "standby_local" },
          ],
        };
      }
      if (method === "GET" && path === "/api/admin/patterns") return { patterns: db.patterns };
      if (method === "POST" && path === "/api/admin/patterns") {
        db.patterns.unshift({ id: db.nextPatternId++, pattern: body.pattern, category: body.category, severity: body.severity || "medium", language: body.language || "all", description: body.description || "", is_active: true, created_at: new Date().toISOString() });
        saveDb(db);
        return { ok: true };
      }
      if (method === "PATCH" && path.startsWith("/api/admin/patterns/")) {
        const id = Number(path.split("/")[4]);
        const p = db.patterns.find((x) => x.id === id);
        if (p) p.is_active = Boolean(body.is_active);
        saveDb(db);
        return { ok: true };
      }
      if (method === "DELETE" && path.startsWith("/api/admin/patterns/")) {
        const id = Number(path.split("/")[4]);
        db.patterns = db.patterns.filter((x) => x.id !== id);
        saveDb(db);
        return { ok: true };
      }
      if (method === "GET" && path === "/api/admin/reports") return { reports: db.reports };
      if (method === "PATCH" && path.startsWith("/api/admin/reports/")) {
        const id = Number(path.split("/")[4]);
        const r = db.reports.find((x) => x.id === id);
        if (r) r.status = body.status || "resolved";
        saveDb(db);
        return { ok: true };
      }
      if (method === "GET" && path === "/api/admin/feedback") return { feedback: db.feedback };
      if (method === "PATCH" && path.startsWith("/api/admin/feedback/")) {
        const id = Number(path.split("/")[4]);
        const f = db.feedback.find((x) => x.id === id);
        if (f) f.status = body.status || "reviewed";
        saveDb(db);
        return { ok: true };
      }
    }

    throw Object.assign(new Error("Offline endpoint not implemented."), { status: 404 });
  }

  function setExternalSession({ id, name, email, provider }) {
    const db = loadDb();
    const cleanEmail = String(email || "").trim().toLowerCase();
    let user = db.users.find((u) => u.email.toLowerCase() === cleanEmail);
    if (!user) {
      user = {
        id: id || Date.now(),
        name: name || cleanEmail.split("@")[0] || "User",
        email: cleanEmail,
        provider: provider || "oauth",
        role: "user",
        plan: "Free",
        language: "en",
        theme: "dark",
        privacy_save_history: true,
        privacy_redact_otp: true,
        created_at: new Date().toISOString(),
      };
      db.users.push(user);
    } else if (provider) {
      user.provider = provider;
    }
    db.sessionUserId = user.id;
    db.sessionUserEmail = cleanEmail;
    saveDb(db);
    const { pw_hash, ...safe } = user;
    return safe;
  }

  window.ScamShieldOffline = { handle, setExternalSession, analyzeMessage, analyzeUrl, analyzeJob };
})();
