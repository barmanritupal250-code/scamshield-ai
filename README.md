# ScamShield AI — "Check Before You Trust."

Evidence-based scam risk assessment platform built with HTML, CSS, vanilla JavaScript, and a zero-dependency Python 3.12 backend (SQLite + `scrypt` auth + HttpOnly sessions).

## Run Locally

```bash
python3 backend/server.py
```

Open `http://localhost:8080` in your browser.

### Optional Server-Side Gemini API Enhancement
Set `GEMINI_API_KEY` as a backend environment variable (never in frontend JS) to enable hybrid AI explanations. Without it, ScamShield AI runs entirely in **Local Privacy Mode** with zero external data sharing.

## Demo Accounts (Local SQLite)
- **Standard User:** `demo@scamshield.local` / `ShieldUser!2026`
- **Admin Console:** `admin@scamshield.local` / `ShieldAdmin!2026`

## Key Security & Privacy Controls
- Never declares a message/link/job 100% genuine or fake — always provides evidence-based risk signals (capped at `95/95`).
- Automatically masks OTPs, PINs, CVVs, passwords, card-like numbers, and 12-digit ID numbers before analysis.
- Treats suspicious message text strictly as **untrusted data** (prompt-injection safe).
- Screenshots require explicit consent and are previewed locally in memory only — never permanently uploaded or stored.
- URL checks include SSRF guards blocking private/loopback/reserved IP probing and explicitly remind users that HTTPS does NOT guarantee safety.
- Strict server-side RBAC on `/api/admin/*` endpoints.
- Zero unsafe `innerHTML` rendering in client JS; all dynamic text uses safe DOM text nodes.
- Security headers enforced (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`).
