# ScamShield AI — "Check Before You Trust."

Evidence-based scam risk assessment platform supporting English, Hindi (Devanagari & Hinglish), and Assamese. Never declares any message, link, or job offer 100% genuine or fake.

## Technology Plan

| Layer | Technology | Implementation |
| --- | --- | --- |
| **Frontend** | HTML + CSS + JavaScript | `index.html`, `dashboard.html`, `pages/*`, `css/*`, `js/*` (safe-area & responsive mobile bottom nav) |
| **Mobile conversion** | Capacitor 7 | `capacitor.config.json`, `scripts/prepare-www.mjs`, custom shield launcher icons (`assets/android-icons/`) |
| **Backend** | Python + FastAPI | `backend/fastapi_app.py` + `backend/requirements.txt` (OpenAPI `/docs`; zero-dependency `backend/server.py` also included) |
| **Database** | Supabase (PostgreSQL + RLS) | `supabase/schema.sql` (7 tables with strict Row-Level Security & admin guard) |
| **AI** | Server-side AI API | `backend/ai_analyzer.py` (`GEMINI_API_KEY` / `OPENAI_API_KEY` env vars, prompt-injection isolated, offline JS fallback on mobile) |
| **Android distribution** | APK + AAB | `.github/workflows/build-android-apk.yml` (publishes both `ScamShieldAI-v*.apk` & `ScamShieldAI-v*.aab`) |
| **iPhone distribution** | iOS build + App Store | `.github/workflows/build-ios.yml` (`macos-latest` Capacitor Xcode build ready for Apple Developer signing / TestFlight / App Store Connect) |

## Run Locally

### Option A — FastAPI + Supabase (Production Stack)
```bash
pip install -r backend/requirements.txt
cp backend/.env.example backend/.env   # set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, GEMINI_API_KEY / OPENAI_API_KEY
uvicorn backend.fastapi_app:app --host 0.0.0.0 --port 8080
```
Open `http://localhost:8080` (API docs at `http://localhost:8080/docs`).

### Option B — Zero-Dependency Local Preview (SQLite)
```bash
python3 backend/server.py
```

## Demo Accounts (Local SQLite / Offline APK)
- **Standard User:** `demo@scamshield.local` / `ShieldUser!2026`
- **Admin Console:** `admin@scamshield.local` / `ShieldAdmin!2026`

## Mobile Builds (GitHub Actions)
- **Android APK + AAB:** Pushing a `v*` tag triggers `Build Android APK & AAB` and publishes both `ScamShieldAI-v*.apk` (direct install) and `ScamShieldAI-v*.aab` (sign with your upload keystore for Google Play Console).
- **iPhone / iOS:** Pushing a `v*` tag triggers `Build iOS (Capacitor / Xcode)` on `macos-latest` to verify the Capacitor Xcode build. To publish on the App Store, open `ios/App/App.xcworkspace` in Xcode on a Mac with an Apple Developer account, configure signing, archive, and upload to App Store Connect / TestFlight.

## Google, Apple, GitHub & Email Sign-In Setup
ScamShield AI uses **Supabase Auth (PKCE)** for real OAuth login across Web, Android, and iOS:
1. Run `supabase/schema.sql` in **Supabase Dashboard → SQL Editor**.
2. Go to **Authentication → Providers** and enable **Google**, **Apple**, **GitHub**, and **Email**.
3. Go to **Authentication → URL Configuration → Redirect URLs** and add:
   - `com.scamshield.ai://login-callback` *(for Android APK & iOS app)*
   - Your web origin (e.g. `http://localhost:8080/login.html` or your deployed domain)
4. Add `SUPABASE_URL` and `SUPABASE_ANON_KEY` (public anon key only — never `service_role`) as **GitHub Repository Secrets**, OR paste them directly inside the app's **Configure OAuth** dialog on the Sign In screen.

## Security & Privacy Controls
- Never scans or stores raw OTPs, PINs, CVVs, passwords, or card/Aadhaar-like numbers (auto-redacted).
- Treats suspicious message text strictly as **untrusted data** (prompt-injection defense).
- Screenshots require explicit consent and are previewed locally only — never permanently stored.
- URL checks enforce SSRF guards and explicitly remind users that HTTPS alone does not mean a site is safe.
- API keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`) live strictly in backend env vars — never in frontend JS.
