/**
 * ScamShield AI v2.1 — Complete Multilingual Catalog & Report Localization (languages.js)
 * Single source of truth for all 24 Indian languages + 18 Global languages (42 total).
 * Used by: language selectors, offline-engine.js reports, image OCR, and UI badges.
 */

(() => {
  "use strict";

  const INDIAN_LANGUAGES = [
    { code: "en", label: "English", short: "EN", ocr: "eng" },
    { code: "hi", label: "हिन्दी (Hindi)", short: "हिन्दी", ocr: "hin+eng" },
    { code: "hinglish", label: "Hinglish (Hindi in English)", short: "Hinglish", ocr: "eng" },
    { code: "as", label: "অসমীয়া (Assamese)", short: "অসমীয়া", ocr: "ben+eng" },
    { code: "bn", label: "বাংলা (Bengali)", short: "বাংলা", ocr: "ben+eng" },
    { code: "mr", label: "मराठी (Marathi)", short: "मराठी", ocr: "mar+eng" },
    { code: "gu", label: "ગુજરાતી (Gujarati)", short: "ગુજરાતી", ocr: "guj+eng" },
    { code: "ta", label: "தமிழ் (Tamil)", short: "தமிழ்", ocr: "tam+eng" },
    { code: "te", label: "తెలుగు (Telugu)", short: "తెలుగు", ocr: "tel+eng" },
    { code: "kn", label: "ಕನ್ನಡ (Kannada)", short: "ಕನ್ನಡ", ocr: "kan+eng" },
    { code: "ml", label: "മലയാളം (Malayalam)", short: "മലയാളം", ocr: "mal+eng" },
    { code: "pa", label: "ਪੰਜਾਬੀ (Punjabi)", short: "ਪੰਜਾਬੀ", ocr: "pan+eng" },
    { code: "or", label: "ଓଡ଼ିଆ (Odia)", short: "ଓଡ଼ିଆ", ocr: "ori+eng" },
    { code: "ur", label: "اردو (Urdu)", short: "اردو", ocr: "urd+eng", rtl: true },
    { code: "ne", label: "नेपाली (Nepali)", short: "नेपाली", ocr: "nep+eng" },
    { code: "sa", label: "संस्कृतम् (Sanskrit)", short: "संस्कृतम्", ocr: "san+eng" },
    { code: "kok", label: "कोंकणी (Konkani)", short: "कोंकणी", ocr: "hin+eng" },
    { code: "mai", label: "मैथिली (Maithili)", short: "मैथिली", ocr: "hin+eng" },
    { code: "doi", label: "डोगरी (Dogri)", short: "डोगरी", ocr: "hin+eng" },
    { code: "brx", label: "बड़ो (Bodo)", short: "बड़ो", ocr: "hin+eng" },
    { code: "mni", label: "ꯃꯩꯇꯩꯂꯣꯟ (Manipuri)", short: "Manipuri", ocr: "ben+eng" },
    { code: "sat", label: "ᱥᱟᱱᱛᱟᱲᱤ (Santali)", short: "Santali", ocr: "eng" },
    { code: "sd", label: "سنڌي (Sindhi)", short: "سنڌي", ocr: "snd+eng", rtl: true },
    { code: "ks", label: "کٲشُر / कॉशुर (Kashmiri)", short: "Kashmiri", ocr: "urd+eng", rtl: true },
  ];

  const GLOBAL_LANGUAGES = [
    { code: "ar", label: "العربية (Arabic)", short: "العربية", ocr: "ara+eng", rtl: true },
    { code: "zh", label: "中文 (Chinese)", short: "中文", ocr: "chi_sim+eng" },
    { code: "es", label: "Español (Spanish)", short: "Español", ocr: "spa+eng" },
    { code: "fr", label: "Français (French)", short: "Français", ocr: "fra+eng" },
    { code: "de", label: "Deutsch (German)", short: "Deutsch", ocr: "deu+eng" },
    { code: "pt", label: "Português (Portuguese)", short: "Português", ocr: "por+eng" },
    { code: "ru", label: "Русский (Russian)", short: "Русский", ocr: "rus+eng" },
    { code: "ja", label: "日本語 (Japanese)", short: "日本語", ocr: "jpn+eng" },
    { code: "ko", label: "한국어 (Korean)", short: "한국어", ocr: "kor+eng" },
    { code: "id", label: "Bahasa Indonesia (Indonesian)", short: "Indonesia", ocr: "ind+eng" },
    { code: "tr", label: "Türkçe (Turkish)", short: "Türkçe", ocr: "tur+eng" },
    { code: "vi", label: "Tiếng Việt (Vietnamese)", short: "Tiếng Việt", ocr: "vie+eng" },
    { code: "th", label: "ไทย (Thai)", short: "ไทย", ocr: "tha+eng" },
    { code: "it", label: "Italiano (Italian)", short: "Italiano", ocr: "ita+eng" },
    { code: "nl", label: "Nederlands (Dutch)", short: "Nederlands", ocr: "nld+eng" },
    { code: "pl", label: "Polski (Polish)", short: "Polski", ocr: "pol+eng" },
    { code: "fa", label: "فارسی (Persian)", short: "فارسی", ocr: "fas+eng", rtl: true },
    { code: "sw", label: "Kiswahili (Swahili)", short: "Swahili", ocr: "swa+eng" },
  ];

  const ALL_LANGUAGES = [...INDIAN_LANGUAGES, ...GLOBAL_LANGUAGES];
  const BY_CODE = new Map(ALL_LANGUAGES.map((l) => [l.code, l]));

  // Localized Report Strings across major Indian & Global languages
  const REPORT_STRINGS = {
    en: {
      disclaimer: "Important: ScamShield AI provides an evidence-based risk indicator — NOT a calibrated probability — and cannot declare any message, link, image, or job offer 100% genuine or fake.",
      labels: { high: "High Risk Signals", elevated: "Elevated Risk Signals", moderate: "Moderate Risk Signals", low: "Low Risk Signals", unknown: "UNKNOWN" },
      summary: {
        high: "Strong scam indicators were detected. Do NOT click links, share OTPs, or send money until independently verified.",
        elevated: "Several suspicious signs were found. Verify through an official app, website, or trusted contact first.",
        moderate: "Some cautionary signs were found. Avoid sharing personal details without independent confirmation.",
        low: "No strong automated warning signal was found. This does NOT guarantee it is 100% safe — stay alert.",
        unknown: "Not enough information to assess safely. Never assume an unknown result is safe.",
      },
      recs: [
        "Never share OTPs, UPI PINs, passwords, or CVVs. Receiving money never requires entering a PIN.",
        "Always verify unexpected payment, KYC, prize, or job requests on official apps or websites.",
        "In India, call Helpline 1930 or report cyber fraud at cybercrime.gov.in.",
      ],
    },
    hi: {
      disclaimer: "महत्वपूर्ण: ScamShield AI साक्ष्य-आधारित जोखिम संकेत देता है (यह 100% प्रतिशत गारंटी नहीं है)। किसी भी संदेश, लिंक या नौकरी को 100% असली या नकली न मानें।",
      labels: { high: "उच्च जोखिम संकेत", elevated: "बढ़े हुए जोखिम संकेत", moderate: "मध्यम जोखिम संकेत", low: "कम जोखिम संकेत", unknown: "अज्ञात (UNKNOWN)" },
      summary: {
        high: "इस सामग्री में धोखाधड़ी के मजबूत संकेत मिले हैं। लिंक पर क्लिक न करें, OTP न बताएं और पैसे न भेजें।",
        elevated: "कई संदिग्ध संकेत पाए गए हैं। आधिकारिक ऐप या वेबसाइट से पहले पुष्टि करें।",
        moderate: "कुछ सावधानी वाले संकेत मिले हैं। पुष्टि के बिना निजी जानकारी साझा न करें।",
        low: "कोई मजबूत स्वचालित चेतावनी संकेत नहीं मिला। इसका मतलब 100% सुरक्षित होना नहीं है।",
        unknown: "पर्याप्त जानकारी नहीं मिली। अज्ञात परिणाम को सुरक्षित न मानें।",
      },
      recs: [
        "OTP, UPI PIN, पासवर्ड या CVV कभी साझा न करें। पैसे लेने के लिए कभी पिन दर्ज नहीं करना पड़ता।",
        "बैंक, KYC, इनाम या नौकरी के ऑफर की आधिकारिक ऐप/वेबसाइट पर स्वतंत्र रूप से जांच करें।",
        "भारत में साइबर धोखाधड़ी होने पर 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।",
      ],
    },
    hinglish: {
      disclaimer: "Important: ScamShield AI evidence-based risk indicator deta hai (ye 100% scam percentage nahi hai). Kisi bhi message, link ya job offer ko 100% safe ya fake na maanein.",
      labels: { high: "High Risk — Proceed Na Karein", elevated: "Medium-High Risk — Verify Karein", moderate: "Caution — Dhyan Rakhein", low: "Low Risk Signals", unknown: "UNKNOWN — Info Kam Hai" },
      summary: {
        high: "Strong scam warning signals mile hain! Link par click na karein, OTP/PIN share na karein aur paise bilkul na bhejein.",
        elevated: "Kai suspicious signs mile hain. Official app ya helpline se pehle independent verify karein.",
        moderate: "Kuch caution wale signs mile hain. Bina confirm kiye personal details ya payment na dein.",
        low: "Koi strong warning signal nahi mila. Iska matlab ye 100% safe nahi hai — hamesha alert rahein.",
        unknown: "Analysis ke liye enough information nahi mili. Unknown result ko safe na maanein.",
      },
      recs: [
        "OTP, UPI PIN, password ya CVV kabhi share na karein. Paise lene ke liye PIN kabhi nahi lagta.",
        "Bank, KYC, prize ya job fee requests ko official app ya website par check karein.",
        "India mein fraud hone par turant Helpline 1930 par call karein ya cybercrime.gov.in par report karein.",
      ],
    },
    as: {
      disclaimer: "গুৰুত্বপূৰ্ণ: ScamShield AI-এ প্ৰমাণ-ভিত্তিক আশংকাৰ সংকেত দিয়ে। ই কোনো বাৰ্তা, লিংক বা চাকৰিক ১০০% আচল বা নকল বুলি ঘোষণা নকৰে।",
      labels: { high: "উচ্চ আশংকাৰ সংকেত", elevated: "বৃদ্ধি পোৱা আশংকা", moderate: "মধ্যম আশংকা", low: "কম আশংকা", unknown: "অজ্ঞাত" },
      summary: {
        high: "প্ৰতাৰণাৰ শক্তিশালী সংকেত পোৱা গৈছে। লিংকত ক্লিক নকৰিব, OTP নিদিব আৰু পইচা নপঠিয়াব।",
        elevated: "কেইবাটাও সন্দেহজনক সংকেত পোৱা গৈছে। চৰকাৰী এপ বা মূল নম্বৰত নিশ্চিত হওক।",
        moderate: "কিছুমান সাৱধানতামূলক সংকেত পোৱা গৈছে। নিশ্চিত নকৰাকৈ ব্যক্তিগত তথ্য নিদিব।",
        low: "কোনো শক্তিশালী সতৰ্ক সংকেত পোৱা নাই। ইয়াৰ অৰ্থ ১০০% সুৰক্ষিত নহয়।",
        unknown: "পৰ্যাপ্ত তথ্য পোৱা নগ'ল। অজ্ঞাত ফলাফলক সুৰক্ষিত বুলি নাভাবিব।",
      },
      recs: [
        "OTP, UPI PIN, পাছৱৰ্ড বা CVV কেতিয়াও শ্বেয়াৰ নকৰিব।",
        "অফিচিয়েল এপ বা ৱেবছাইটৰ জৰিয়তে স্বতন্ত্ৰভাৱে যাচাই কৰক।",
        "ভাৰতত চাইবাৰ প্ৰতাৰণা হ'লে ১৯৩০ নম্বৰত কল কৰক বা cybercrime.gov.in ত অভিযোগ দিয়ক।",
      ],
    },
    bn: {
      disclaimer: "গুরুত্বপূর্ণ: ScamShield AI প্রমাণ-ভিত্তিক ঝুঁকির সংকেত দেয়। এটি কোনো মেসেজ, লিংক বা চাকরিকে ১০০% আসল বা নকল ঘোষণা করে না।",
      labels: { high: "উচ্চ ঝুঁকির সংকেত", elevated: "মাঝারি-উচ্চ ঝুঁকি", moderate: "সতর্কতা সংকেত", low: "কম ঝুঁকি", unknown: "অজানা (UNKNOWN)" },
      summary: {
        high: "প্রতারণার শক্তিশালী লক্ষণ পাওয়া গেছে। লিংকে ক্লিক করবেন না, OTP দেবেন না এবং টাকা পাঠাবেন না।",
        elevated: "একাধিক সন্দেহজনক সংকেত পাওয়া গেছে। অফিসিয়াল অ্যাপ বা ওয়েবসাইটে যাচাই করুন।",
        moderate: "কিছু সতর্কতামূলক লক্ষণ পাওয়া গেছে। নিশ্চিত না হয়ে ব্যক্তিগত তথ্য দেবেন না।",
        low: "কোনো বড় সতর্ক সংকেত পাওয়া যায়নি। এর মানে ১০০% নিরাপদ নয়।",
        unknown: "পর্যাপ্ত তথ্য পাওয়া যায়নি। অজানা ফলাফলকে নিরাপদ মনে করবেন না।",
      },
      recs: [
        "OTP, UPI PIN, পাসওয়ার্ড বা CVV কখনো কাউকে দেবেন না।",
        "ব্যাংক, KYC বা চাকরির অনুরোধ অফিসিয়াল মাধ্যমে যাচাই করুন।",
        "ভারতে সাইবার প্রতারণা হলে 1930-এ কল করুন বা cybercrime.gov.in-এ অভিযোগ জানান।",
      ],
    },
    mr: {
      disclaimer: "महत्त्वाचे: ScamShield AI पुराव्यावर आधारित जोखीम संकेत देते. कोणताही संदेश किंवा लिंक 100% सुरक्षित किंवा बनावट असल्याचा दावा करत नाही.",
      labels: { high: "उच्च जोखीम संकेत", elevated: "वाढीव जोखीम", moderate: "मध्यम जोखीम", low: "कमी जोखीम", unknown: "अज्ञात" },
      summary: {
        high: "फसवणुकीचे मजबूत संकेत आढळले. लिंकवर क्लिक करू नका, OTP देऊ नका आणि पैसे पाठवू नका.",
        elevated: "अनेक संशयास्पद संकेत आढळले. अधिकृत अ‍ॅप किंवा वेबसाइटवर खात्री करा.",
        moderate: "काही सावधगिरीचे संकेत आढळले. खात्रीशिवाय वैयक्तिक माहिती देऊ नका.",
        low: "कोणतेही मजबूत धोक्याचे संकेत आढळले नाहीत. याचा अर्थ 100% सुरक्षित असा होत नाही.",
        unknown: "पुरेशी माहिती उपलब्ध नाही. अज्ञात निकाल सुरक्षित मानू नका.",
      },
      recs: [
        "OTP, UPI PIN किंवा पासवर्ड कधीही शेअर करू नका.",
        "अधिकृत अ‍ॅप/वेबसाइटवर स्वतंत्रपणे तपासणी करा.",
        "भारतात सायबर फसवणुकीसाठी 1930 वर कॉल करा किंवा cybercrime.gov.in वर तक्रार नोंदवा.",
      ],
    },
    gu: {
      disclaimer: "મહત્વનું: ScamShield AI પુરાવા-આધારિત જોખમ સંકેત આપે છે. તે 100% સાચું કે ખોટું હોવાનો દાવો કરતું નથી.",
      labels: { high: "ઉચ્ચ જોખમ સંકેત", elevated: "વધુ જોખમ", moderate: "મધ્યમ જોખમ", low: "ઓછું જોખમ", unknown: "અજ્ઞાત" },
      summary: {
        high: "છેતરપિંડીના મજબૂત સંકેતો મળ્યા છે. લિંક ખોલશો નહીં, OTP આપશો નહીં અને પૈસા મોકલશો નહીં.",
        elevated: "કેટલાક શંકાસ્પદ સંકેતો મળ્યા છે. સત્તાવાર એપ/વેબસાઇટ પરથી ચકાસણી કરો.",
        moderate: "થોડા સાવચેતીના સંકેતો મળ્યા છે. ચકાસણી વગર માહિતી આપશો નહીં.",
        low: "કોઈ મોટા જોખમ સંકેત મળ્યા નથી. આનો અર્થ 100% સુરક્ષિત નથી.",
        unknown: "પૂરતી માહિતી મળી નથી. અજ્ઞાત પરિણામને સુરક્ષિત ન માનો.",
      },
      recs: [
        "OTP, UPI PIN અથવા પાસવર્ડ ક્યારેય શેર કરશો નહીં.",
        "સત્તાવાર સ્ત્રોત પરથી સ્વતંત્ર રીતે ખરાઈ કરો.",
        "ભારતમાં સાયબર ફ્રોડ માટે 1930 પર કૉલ કરો અથવા cybercrime.gov.in પર રિપોર્ટ કરો.",
      ],
    },
    ta: {
      disclaimer: "முக்கியம்: ScamShield AI ஆதார அடிப்படையிலான ஆபத்து அறிகுறியை மட்டுமே வழங்குகிறது. இது 100% உத்தரவாதம் அல்ல.",
      labels: { high: "அதிக ஆபத்து அறிகுறி", elevated: "மிதமான-அதிக ஆபத்து", moderate: "எச்சரிக்கை", low: "குறைந்த ஆபத்து", unknown: "தெரியாது" },
      summary: {
        high: "மோசடிக்கான வலுவான அறிகுறிகள் கண்டறியப்பட்டன. இணைப்பைத் திறக்காதீர்கள், OTP பகிராதீர்கள்.",
        elevated: "சந்தேகத்திற்குரிய அறிகுறிகள் உள்ளன. அதிகாரப்பூர்வ செயலி மூலம் உறுதிப்படுத்தவும்.",
        moderate: "சில எச்சரிக்கை அறிகுறிகள் உள்ளன. தனிப்பட்ட தகவலை பகிர்வதற்கு முன் சரிபார்க்கவும்.",
        low: "பெரிய எச்சரிக்கை அறிகுறி இல்லை. இது 100% பாதுகாப்பானது என்று அர்த்தமல்ல.",
        unknown: "போதுமான தகவல் இல்லை. தெரியாத முடிவை பாதுகாப்பானதாக கருத வேண்டாம்.",
      },
      recs: [
        "OTP, UPI PIN, கடவுச்சொல் ஆகியவற்றை ஒருபோதும் பகிர வேண்டாம்.",
        "அதிகாரப்பூர்வ செயலி அல்லது இணையதளத்தில் சரிபார்க்கவும்.",
        "இந்தியாவில் சைபர் மோசடிக்கு 1930-ஐ அழைக்கவும் அல்லது cybercrime.gov.in-ல் புகார் செய்யவும்.",
      ],
    },
    te: {
      disclaimer: "ముఖ్య గమనిక: ScamShield AI ఆధార ఆధారిత ప్రమాద సూచికను మాత్రమే ఇస్తుంది. ఇది 100% హామీ కాదు.",
      labels: { high: "అధిక ప్రమాద సంకేతాలు", elevated: "మధ్యస్థ-అధిక ప్రమాదం", moderate: "జాగ్రత్త అవసరం", low: "తక్కువ ప్రమాదం", unknown: "తెలియదు" },
      summary: {
        high: "మోసం సూచనలు బలంగా ఉన్నాయి. లింక్ క్లిక్ చేయకండి, OTP చెప్పకండి, డబ్బు పంపకండి.",
        elevated: "అనుమానాస్పద సంకేతాలు కనిపించాయి. అధికారిక యాప్ లేదా వెబ్‌సైట్‌లో ధృవీకరించండి.",
        moderate: "కొన్ని జాగ్రత్త సంకేతాలు ఉన్నాయి. వ్యక్తిగత వివరాలు ఇచ్చే ముందు తనిఖీ చేయండి.",
        low: "బలమైన ప్రమాద సంకేతం కనిపించలేదు. ఇది 100% సురక్షితం అని కాదు.",
        unknown: "సరిపడా సమాచారం లేదు. తెలియని ఫలితాన్ని సురక్షితం అని అనుకోకండి.",
      },
      recs: [
        "OTP, UPI PIN, పాస్‌వర్డ్ ఎప్పుడూ షేర్ చేయకండి.",
        "అధికారిక వెబ్‌సైట్ లేదా యాప్ ద్వారా నిర్ధారించుకోండి.",
        "భారతదేశంలో సైబర్ మోసం జరిగితే 1930కు కాల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి.",
      ],
    },
    kn: {
      disclaimer: "ಮುಖ್ಯ ಸೂಚನೆ: ScamShield AI ಸಾಕ್ಷ್ಯ ಆಧಾರಿತ ಅಪಾಯದ ಸೂಚನೆಯನ್ನು ಮಾತ್ರ ನೀಡುತ್ತದೆ. ಇದು 100% ಖಚಿತತೆಯಲ್ಲ.",
      labels: { high: "ಹೆಚ್ಚಿನ ಅಪಾಯ", elevated: "ಮಧ್ಯಮ-ಹೆಚ್ಚಿನ ಅಪಾಯ", moderate: "ಎಚ್ಚರಿಕೆ", low: "ಕಡಿಮೆ ಅಪಾಯ", unknown: "ತಿಳಿದಿಲ್ಲ" },
      summary: {
        high: "ವಂಚನೆಯ ಬಲವಾದ ಲಕ್ಷಣಗಳು ಪತ್ತೆಯಾಗಿವೆ. ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, OTP ನೀಡಬೇಡಿ.",
        elevated: "ಅನುಮಾನಾಸ್ಪದ ಚಿಹ್ನೆಗಳು ಕಂಡುಬಂದಿವೆ. ಅಧಿಕೃತ ಆಪ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
        moderate: "ಕೆಲವು ಎಚ್ಚರಿಕೆಯ ಚಿಹ್ನೆಗಳಿವೆ. ಖಚಿತಪಡಿಸದೆ ಮಾಹಿತಿ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        low: "ಯಾವುದೇ ಬಲವಾದ ಎಚ್ಚರಿಕೆ ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೆ 100% ಸುರಕ್ಷಿತ ಎಂದು ಅರ್ಥವಲ್ಲ.",
        unknown: "ಸಾಕಷ್ಟು ಮಾಹಿತಿ ಇಲ್ಲ. ತಿಳಿದಿಲ್ಲದ ಫಲಿತಾಂಶವನ್ನು ಸುರಕ್ಷಿತವೆಂದು ಭಾವಿಸಬೇಡಿ.",
      },
      recs: [
        "OTP, UPI PIN, ಪಾಸ್‌ವರ್ಡ್ ಎಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        "ಅಧಿಕೃತ ಮೂಲದಿಂದ ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
        "ಭಾರತದಲ್ಲಿ ಸೈಬರ್ ವಂಚನೆಗೆ 1930ಕ್ಕೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
      ],
    },
    ml: {
      disclaimer: "പ്രധാനം: ScamShield AI തെളിവുകളെ അടിസ്ഥാനമാക്കിയുള്ള അപകട സൂചനയാണ് നൽകുന്നത്. ഇത് 100% ഉറപ്പല്ല.",
      labels: { high: "ഉയർന്ന അപകടസാധ്യത", elevated: "മധ്യത്തേക്കാൾ ഉയർന്ന അപകടം", moderate: "ജാഗ്രത ആവശ്യമാണ്", low: "കുറഞ്ഞ അപകടസാധ്യത", unknown: "അജ്ഞാതം" },
      summary: {
        high: "തട്ടിപ്പിന്റെ ശക്തമായ സൂചനകൾ കണ്ടെത്തി. ലിങ്കിൽ ക്ലിക്ക് ചെയ്യരുത്, OTP നൽകരുത്.",
        elevated: "സംശയാസ്പദമായ സൂചനകളുണ്ട്. ഔദ്യോഗിക ആപ്പിലൂടെ പരിശോധിക്കുക.",
        moderate: "ചില മുന്നറിയിപ്പ് സൂചനകളുണ്ട്. സ്ഥിരീകരിക്കാതെ വിവരങ്ങൾ പങ്കിടരുത്.",
        low: "ശക്തമായ അപകട സൂചനകളില്ല. പക്ഷേ ഇത് 100% സുരക്ഷിതമാണെന്ന് അർത്ഥമില്ല.",
        unknown: "ആവശ്യത്തിന് വിവരങ്ങൾ ലഭിച്ചില്ല. സുരക്ഷിതമാണെന്ന് കരുതരുത്.",
      },
      recs: [
        "OTP, UPI PIN, പാസ്‌വേഡ് എന്നിവ ഒരിക്കലും പങ്കിടരുത്.",
        "ഔദ്യോഗിക ആപ്പിലോ വെബ്‌സൈറ്റിലോ നേരിട്ട് പരിശോധിക്കുക.",
        "ഇന്ത്യയിൽ സൈബർ തട്ടിപ്പിന് 1930 വിളിക്കുക അല്ലെങ്കിൽ cybercrime.gov.in-ൽ പരാതി നൽകുക.",
      ],
    },
    pa: {
      disclaimer: "ਮਹੱਤਵਪੂਰਨ: ScamShield AI ਸਬੂਤਾਂ 'ਤੇ ਆਧਾਰਿਤ ਜੋਖ਼ਮ ਸੰਕੇਤ ਦਿੰਦਾ ਹੈ। ਇਹ 100% ਗਾਰੰਟੀ ਨਹੀਂ ਹੈ।",
      labels: { high: "ਉੱਚ ਜੋਖ਼ਮ", elevated: "ਵੱਧਿਆ ਜੋਖ਼ਮ", moderate: "ਸਾਵਧਾਨੀ", low: "ਘੱਟ ਜੋਖ਼ਮ", unknown: "ਅਣਜਾਣ" },
      summary: {
        high: "ਠੱਗੀ ਦੇ ਮਜ਼ਬੂਤ ਸੰਕੇਤ ਮਿਲੇ ਹਨ। ਲਿੰਕ ਨਾ ਖੋਲ੍ਹੋ, OTP ਨਾ ਦਿਓ ਅਤੇ ਪੈਸੇ ਨਾ ਭੇਜੋ।",
        elevated: "ਕਈ ਸ਼ੱਕੀ ਸੰਕੇਤ ਮਿਲੇ ਹਨ। ਅਧਿਕਾਰਤ ਐਪ ਰਾਹੀਂ ਜਾਂਚ ਕਰੋ।",
        moderate: "ਕੁਝ ਸਾਵਧਾਨੀ ਵਾਲੇ ਸੰਕੇਤ ਹਨ। ਬਿਨਾਂ ਪੁਸ਼ਟੀ ਨਿੱਜੀ ਜਾਣਕਾਰੀ ਨਾ ਦਿਓ।",
        low: "ਕੋਈ ਵੱਡਾ ਖ਼ਤਰੇ ਦਾ ਸੰਕੇਤ ਨਹੀਂ ਮਿਲਿਆ। ਇਸਦਾ ਮਤਲਬ 100% ਸੁਰੱਖਿਅਤ ਨਹੀਂ।",
        unknown: "ਪੂਰੀ ਜਾਣਕਾਰੀ ਨਹੀਂ ਮਿਲੀ। ਅਣਜਾਣ ਨਤੀਜੇ ਨੂੰ ਸੁਰੱਖਿਅਤ ਨਾ ਮੰਨੋ।",
      },
      recs: [
        "OTP, UPI PIN ਜਾਂ ਪਾਸਵਰਡ ਕਦੇ ਸਾਂਝਾ ਨਾ ਕਰੋ।",
        "ਅਧਿਕਾਰਤ ਐਪ ਜਾਂ ਵੈੱਬਸਾਈਟ ਰਾਹੀਂ ਪੁਸ਼ਟੀ ਕਰੋ।",
        "ਭਾਰਤ ਵਿੱਚ ਸਾਈਬਰ ਠੱਗੀ ਲਈ 1930 'ਤੇ ਕਾਲ ਕਰੋ ਜਾਂ cybercrime.gov.in 'ਤੇ ਰਿਪੋਰਟ ਕਰੋ।",
      ],
    },
    or: {
      disclaimer: "ଗୁରୁତ୍ୱପୂର୍ଣ୍ଣ: ScamShield AI ପ୍ରମାଣ-ଭିତ୍ତିକ ବିପଦ ସଂକେତ ଦିଏ। ଏହା ୧୦୦% ନିଶ୍ଚିତତା ନୁହେଁ।",
      labels: { high: "ଉଚ୍ଚ ବିପଦ ସଂକେତ", elevated: "ମଧ୍ୟମ-ଉଚ୍ଚ ବିପଦ", moderate: "ସତର୍କତା", low: "କମ୍ ବିପଦ", unknown: "ଅଜ୍ଞାତ" },
      summary: {
        high: "ଠକାମିର ଶକ୍ତିଶାଳୀ ଲକ୍ଷଣ ମିଳିଛି। ଲିଙ୍କରେ କ୍ଲିକ୍ କରନ୍ତୁ ନାହିଁ ଓ OTP ଦିଅନ୍ତୁ ନାହିଁ।",
        elevated: "ସନ୍ଦେହଜନକ ସଂକେତ ମିଳିଛି। ସରକାରୀ ଆପ୍/ୱେବସାଇଟରେ ଯାଞ୍ଚ କରନ୍ତୁ।",
        moderate: "କିଛି ସତର୍କତା ସଂକେତ ଅଛି। ଯାଞ୍ଚ ନକରି ତଥ୍ୟ ଦିଅନ୍ତୁ ନାହିଁ।",
        low: "କୌଣସି ବଡ଼ ବିପଦ ସଂକେତ ମିଳିନାହିଁ। ଏହା ୧୦୦% ସୁରକ୍ଷିତ ବୋଲି ଅର୍ଥ ନୁହେଁ।",
        unknown: "ଯଥେଷ୍ଟ ତଥ୍ୟ ମିଳିନାହିଁ। ଅଜ୍ଞାତ ଫଳାଫଳକୁ ସୁରକ୍ଷିତ ଭାବନ୍ତୁ ନାହିଁ।",
      },
      recs: [
        "OTP, UPI PIN କିମ୍ବା ପାସୱାର୍ଡ କେବେ ବି ଦିଅନ୍ତୁ ନାହିଁ।",
        "ସରକାରୀ ମାଧ୍ୟମରେ ସ୍ୱାଧୀନ ଭାବେ ଯାଞ୍ଚ କରନ୍ତୁ।",
        "ଭାରତରେ ସାଇବର ଠକାମି ପାଇଁ 1930 କଲ୍ କରନ୍ତୁ କିମ୍ବା cybercrime.gov.in ରେ ଅଭିଯୋଗ କରନ୍ତୁ।",
      ],
    },
    ur: {
      disclaimer: "اہم اطلاع: ScamShield AI ثبوت پر مبنی خطرے کا اشارہ دیتا ہے، یہ 100% ضمانت نہیں ہے۔",
      labels: { high: "زیادہ خطرہ", elevated: "بڑھا ہوا خطرہ", moderate: "احتیاط", low: "کم خطرہ", unknown: "نامعلوم" },
      summary: {
        high: "دھوکہ دہی کے مضبوط اشارے ملے ہیں۔ لنک پر کلک نہ کریں اور OTP شیئر نہ کریں۔",
        elevated: "مشکوک علامات پائی گئی ہیں۔ سرکاری ایپ یا ویب سائٹ سے تصدیق کریں۔",
        moderate: "کچھ احتیاطی علامات ملی ہیں۔ تصدیق کے بغیر معلومات نہ دیں۔",
        low: "کوئی بڑا خطرے کا اشارہ نہیں ملا، لیکن یہ 100% محفوظ ہونے کی ضمانت نہیں۔",
        unknown: "کافی معلومات موجود نہیں ہیں۔ نامعلوم نتیجے کو محفوظ نہ سمجھیں۔",
      },
      recs: [
        "OTP، UPI PIN یا پاس ورڈ کبھی شیئر نہ کریں۔",
        "سرکاری ایپ یا ویب سائٹ کے ذریعے خود تصدیق کریں۔",
        "بھارت میں سائبر فراڈ کے لیے 1930 پر کال کریں یا cybercrime.gov.in پر رپورٹ کریں۔",
      ],
    },
    ne: {
      disclaimer: "महत्वपूर्ण: ScamShield AI प्रमाण-आधारित जोखिम संकेत दिन्छ। यो 100% ग्यारेन्टी होइन।",
      labels: { high: "उच्च जोखिम", elevated: "मध्यम-उच्च जोखिम", moderate: "सावधानी", low: "कम जोखिम", unknown: "अज्ञात" },
      summary: {
        high: "ठगीका बलियो संकेत भेटिएका छन्। लिङ्क नखोल्नुहोस् र OTP नदिनुहोस्।",
        elevated: "केही शंकास्पद संकेत देखिए। आधिकारिक माध्यमबाट पुष्टि गर्नुहोस्।",
        moderate: "केही सावधानीका संकेत छन्। पुष्टि नगरी विवरण नदिनुहोस्।",
        low: "कुनै बलियो चेतावनी भेटिएन, तर यो 100% सुरक्षित हो भन्ने होइन।",
        unknown: "पर्याप्त जानकारी छैन। अज्ञात नतिजालाई सुरक्षित नमान्नुहोस्।",
      },
      recs: [
        "OTP, PIN वा पासवर्ड कहिल्यै साझा नगर्नुहोस्।",
        "आधिकारिक एप वा वेबसाइटबाट स्वतन्त्र रूपमा जाँच गर्नुहोस्।",
      ],
    },
    ar: {
      disclaimer: "مهم: يقدم ScamShield AI مؤشر خطر مبنيًا على الأدلة وليس ضمانًا بنسبة 100%.",
      labels: { high: "خطر مرتفع", elevated: "خطر متزايد", moderate: "حذر", low: "خطر منخفض", unknown: "غير معروف" },
      summary: {
        high: "تم رصد مؤشرات احتيال قوية. لا تنقر على الروابط ولا تشارك رمز التحقق OTP.",
        elevated: "توجد علامات مريبة. تحقق عبر التطبيق أو الموقع الرسمي أولاً.",
        moderate: "توجد بعض علامات الحذر. لا تشارك معلوماتك دون تحقق.",
        low: "لم يتم رصد مؤشرات خطر قوية، لكن هذا لا يعني الأمان بنسبة 100%.",
        unknown: "المعلومات غير كافية. لا تفترض أن النتيجة غير المعروفة آمنة.",
      },
      recs: [
        "لا تشارك رموز OTP أو كلمات المرور أو أرقام PIN أبدًا.",
        "تحقق من الطلبات عبر القنوات الرسمية فقط.",
      ],
    },
    es: {
      disclaimer: "Importante: ScamShield AI ofrece un indicador de riesgo basado en señales y no garantiza al 100% si es seguro o falso.",
      labels: { high: "Riesgo Alto", elevated: "Riesgo Elevado", moderate: "Precaución", low: "Riesgo Bajo", unknown: "DESCONOCIDO" },
      summary: {
        high: "Se detectaron fuertes señales de estafa. NO pulses enlaces ni envíes dinero u OTP.",
        elevated: "Se encontraron señales sospechosas. Verifica en la app o web oficial.",
        moderate: "Hay señales de precaución. No compartas datos sin confirmar.",
        low: "No se detectaron alertas fuertes, pero no garantiza seguridad al 100%.",
        unknown: "Información insuficiente. No asumas que un resultado desconocido es seguro.",
      },
      recs: [
        "Nunca compartas códigos OTP, PIN ni contraseñas.",
        "Verifica siempre mediante canales oficiales.",
      ],
    },
    fr: {
      disclaimer: "Important : ScamShield AI fournit un indicateur de risque fondé sur des indices et ne garantit pas une certitude à 100 %.",
      labels: { high: "Risque Élevé", elevated: "Risque Accru", moderate: "Prudence", low: "Risque Faible", unknown: "INCONNU" },
      summary: {
        high: "De forts signes d'arnaque ont été détectés. Ne cliquez pas sur les liens et ne partagez aucun OTP.",
        elevated: "Plusieurs signaux suspects trouvés. Vérifiez via le site ou l'application officielle.",
        moderate: "Quelques signes de prudence détectés. Ne partagez pas vos données sans vérifier.",
        low: "Aucun signal fort détecté, mais cela ne garantit pas la sécurité à 100 %.",
        unknown: "Informations insuffisantes. Ne considérez pas un résultat inconnu comme sûr.",
      },
      recs: [
        "Ne partagez jamais de code OTP, PIN ou mot de passe.",
        "Vérifiez toujours directement auprès du service officiel.",
      ],
    },
    de: {
      disclaimer: "Wichtig: ScamShield AI liefert einen evidenzbasierten Risikoindikator und garantiert keine 100%ige Sicherheit.",
      labels: { high: "Hohes Risiko", elevated: "Erhöhtes Risiko", moderate: "Vorsicht", low: "Geringes Risiko", unknown: "UNBEKANNT" },
      summary: {
        high: "Starke Betrugsmerkmale erkannt. Keine Links anklicken und kein OTP oder Geld senden.",
        elevated: "Mehrere verdächtige Zeichen gefunden. Bitte über offizielle Kanäle prüfen.",
        moderate: "Einige Warnhinweise gefunden. Keine Daten ungeprüft teilen.",
        low: "Keine starken Warnsignale gefunden — dennoch nicht 100% garantiert sicher.",
        unknown: "Nicht genügend Informationen. Ein unbekanntes Ergebnis ist nicht automatisch sicher.",
      },
      recs: [
        "Teilen Sie niemals OTPs, PINs oder Passwörter.",
        "Prüfen Sie Anfragen immer direkt in der offiziellen App oder Website.",
      ],
    },
    zh: {
      disclaimer: "重要提示：ScamShield AI 仅提供基于证据的风险指标，不代表 100% 的真伪保证。",
      labels: { high: "高风险信号", elevated: "中高风险", moderate: "谨慎注意", low: "低风险信号", unknown: "未知" },
      summary: {
        high: "检测到强烈的诈骗特征。请勿点击链接、泄露验证码 (OTP) 或转账。",
        elevated: "发现多个可疑迹象，请先通过官方渠道核实。",
        moderate: "存在部分风险提示，未经核实请勿提供个人信息。",
        low: "未检测到明显风险信号，但这并不代表 100% 安全。",
        unknown: "信息不足，切勿将未知结果视为安全。",
      },
      recs: [
        "切勿向任何人透露 OTP、PIN 或密码。",
        "请务必通过官方 App 或网站独立核实。",
      ],
    },
  };

  function getLanguageMeta(code) {
    return BY_CODE.get(code) || BY_CODE.get("en");
  }

  function getReportBundle(code) {
    const meta = getLanguageMeta(code);
    if (REPORT_STRINGS[code]) return REPORT_STRINGS[code];
    // For additional languages without a hand-written full pack, return English body clearly tagged with selected language
    const base = REPORT_STRINGS.en;
    return {
      disclaimer: `[${meta.label}] ${base.disclaimer}`,
      labels: { ...base.labels },
      summary: { ...base.summary },
      recs: [...base.recs],
    };
  }

  function getOcrLang(code) {
    return getLanguageMeta(code).ocr || "eng";
  }

  /** Populate any <select> element with all 42 Indian + Global languages. */
  function populateSelect(selectEl, options = {}) {
    if (!selectEl) return;
    const { includeAuto = false, compact = false } = options;
    const prev = selectEl.value;
    while (selectEl.firstChild) selectEl.removeChild(selectEl.firstChild);

    if (includeAuto) {
      const autoOpt = document.createElement("option");
      autoOpt.value = "auto";
      autoOpt.textContent = "Auto-detect language";
      selectEl.appendChild(autoOpt);
    }

    const addGroup = (label, list) => {
      const g = document.createElement("optgroup");
      g.label = label;
      for (const l of list) {
        const opt = document.createElement("option");
        opt.value = l.code;
        opt.textContent = compact ? l.short : l.label;
        g.appendChild(opt);
      }
      selectEl.appendChild(g);
    };

    addGroup("Indian Languages (24)", INDIAN_LANGUAGES);
    addGroup("Global Languages (18)", GLOBAL_LANGUAGES);

    if (prev && (prev === "auto" || BY_CODE.has(prev))) {
      selectEl.value = prev;
    } else {
      selectEl.value = "en";
    }
  }

  window.ScamShieldLanguages = {
    INDIAN_LANGUAGES,
    GLOBAL_LANGUAGES,
    ALL_LANGUAGES,
    getLanguageMeta,
    getReportBundle,
    getOcrLang,
    populateSelect,
    hasLanguage: (code) => BY_CODE.has(code),
  };
})();
