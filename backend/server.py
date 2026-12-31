#!/usr/bin/env python3
"""
ScamShield AI — Secure Backend Server & Static File Host
Runs with Python 3.12 standard library only (zero external installs required).
Features:
- SQLite database for users, sessions, scan history, scam patterns, alerts, reports & feedback
- scrypt password hashing + HttpOnly SameSite=Lax opaque session cookies
- Role-based access control (user vs admin)
- Security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy)
- Safe static file serving (blocks /backend/ and path traversal)
- Optional GEMINI_API_KEY env var support on server side only
"""

from __future__ import annotations

import hashlib
import hmac
import http.cookies
import json
import mimetypes
import os
import secrets
import sqlite3
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Ensure local backend imports work from any working directory
BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ai_analyzer import analyze_job_offer, analyze_message
from security_checker import analyze_url

DB_PATH = BACKEND_DIR / "scamshield.db"
SESSION_COOKIE = "ss_session"
SESSION_DAYS = 7
MAX_BODY_BYTES = 128 * 1024  # 128 KB JSON limit


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, dk_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    conn = get_db()
    with conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                plan TEXT NOT NULL DEFAULT 'Free',
                language TEXT NOT NULL DEFAULT 'en',
                theme TEXT NOT NULL DEFAULT 'dark',
                privacy_save_history INTEGER NOT NULL DEFAULT 1,
                privacy_redact_otp INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                scan_type TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT 'en',
                report_json TEXT NOT NULL,
                is_saved INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scam_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                language TEXT NOT NULL DEFAULT 'all',
                description TEXT NOT NULL DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                report_type TEXT NOT NULL,
                target_excerpt TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                rating INTEGER NOT NULL DEFAULT 5,
                comment TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS scam_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                advice TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        # Seed demo accounts (salted scrypt hashes; clearly labeled for local testing)
        now = utc_now_iso()
        if not conn.execute("SELECT 1 FROM users WHERE email = ?", ("admin@scamshield.local",)).fetchone():
            conn.execute(
                "INSERT INTO users (name, email, password_hash, role, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                ("Security Admin", "admin@scamshield.local", hash_password("ShieldAdmin!2026"), "admin", "Business", now),
            )
        if not conn.execute("SELECT 1 FROM users WHERE email = ?", ("demo@scamshield.local",)).fetchone():
            conn.execute(
                "INSERT INTO users (name, email, password_hash, role, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                ("Riya Sharma", "demo@scamshield.local", hash_password("ShieldUser!2026"), "user", "Free", now),
            )

        # Seed scam alerts
        if conn.execute("SELECT COUNT(*) FROM scam_alerts").fetchone()[0] == 0:
            alerts = [
                (
                    "Fake 'Electricity Bill Unpaid' WhatsApp Alerts",
                    "Impersonation",
                    "high",
                    "Messages claim power will be disconnected at 9:30 PM tonight unless you click a link or call a personal number.",
                    "Always check your bill directly in the official utility app or portal. Never install APK files sent over WhatsApp.",
                    now,
                ),
                (
                    "UPI 'Receive Money' QR & Collect Request Trap",
                    "UPI Scam",
                    "high",
                    "Scammers posing as online buyers send a QR code or collect request claiming scanning it will credit money to your bank account.",
                    "Remember: entering your UPI PIN ALWAYS deducts money. Receiving money never needs a PIN or QR scan.",
                    now,
                ),
                (
                    "Telegram / YouTube 'Like & Earn' Task Jobs",
                    "Fake Job",
                    "high",
                    "Initial small payouts build trust, followed by demands for 'prepaid tasks' or 'VIP upgrades' that trap larger sums.",
                    "Legitimate companies never ask employees to deposit money to unlock salary or task payouts.",
                    now,
                ),
                (
                    "Lookalike Bank KYC Suspension SMS",
                    "Phishing",
                    "medium",
                    "SMS links use domains with hyphens or '.xyz'/'.top' endings imitating SBI, HDFC, or ICICI KYC portals.",
                    "Check the exact domain spelling. Even HTTPS padlock sites can be phishing pages.",
                    now,
                ),
                (
                    "Fake Customer Care Numbers in Search Ads",
                    "Customer Care",
                    "medium",
                    "Fraudsters list fake helpline numbers that instruct callers to install remote-access tools like AnyDesk or QuickSupport.",
                    "Only copy helpline numbers from the official app, back of your card, or verified .gov.in/.com website.",
                    now,
                ),
            ]
            conn.executemany(
                "INSERT INTO scam_alerts (title, category, severity, summary, advice, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                alerts,
            )

        # Seed starter custom scam patterns
        if conn.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0] == 0:
            patterns = [
                ("claim-free-iphone", "Prize Phishing", "high", "en", "Fake smartphone giveaway lure URL/message.", 1, now),
                ("electricity-apk", "Malware Bait", "high", "en", "Utility bill scam pushing malicious APK download.", 1, now),
                ("digital arrest notice", "Impersonation", "high", "en", "Coercive fake law-enforcement video-call scam phrase.", 1, now),
                ("vip task deposit", "Fake Job", "high", "en", "Prepaid task scam phrase requesting deposit.", 1, now),
                ("ke-wai-si band", "Impersonation", "medium", "hi", "Romanized Hindi KYC suspension lure.", 1, now),
                ("bota labhor babe click", "Prize Phishing", "high", "as", "Romanized Assamese prize click lure.", 1, now),
            ]
            conn.executemany(
                "INSERT INTO scam_patterns (pattern, category, severity, language, description, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                patterns,
            )

        # Seed a few illustrative scans for the demo user
        demo_user = conn.execute("SELECT id FROM users WHERE email = ?", ("demo@scamshield.local",)).fetchone()
        if demo_user and conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0:
            sample_msg = "Congratulations! You have won a free prize. Click this link and claim now: http://free-prize-claim.xyz/reward"
            r1 = analyze_message(sample_msg, lang="en")
            conn.execute(
                "INSERT INTO scans (user_id, scan_type, input_preview, risk_score, risk_level, language, report_json, is_saved, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (demo_user["id"], "message", r1["input_preview"], r1["score"], r1["risk_level"], "en", json.dumps(r1), 1, now),
            )
            sample_url = "https://sbi-kyc-update.top/login?verify=pan"
            r2 = analyze_url(sample_url, lang="en")
            conn.execute(
                "INSERT INTO scans (user_id, scan_type, input_preview, risk_score, risk_level, language, report_json, is_saved, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (demo_user["id"], "link", r2["input_preview"], r2["score"], r2["risk_level"], "en", json.dumps(r2), 0, now),
            )
            sample_job = analyze_job_offer(
                "Urgent work from home hiring! No interview, direct joining. Like YouTube videos and earn ₹5000 daily. Pay ₹999 refundable registration fee via UPI.",
                company_name="Global Task Solutions",
                website="https://global-task-fast.xyz",
                salary_claim="₹5,000/day",
                lang="en",
            )
            conn.execute(
                "INSERT INTO scans (user_id, scan_type, input_preview, risk_score, risk_level, language, report_json, is_saved, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (demo_user["id"], "job", sample_job["input_preview"], sample_job["score"], sample_job["risk_level"], "en", json.dumps(sample_job), 1, now),
            )

        # Seed sample admin report & feedback
        if conn.execute("SELECT COUNT(*) FROM user_reports").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO user_reports (user_id, report_type, target_excerpt, description, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (demo_user["id"] if demo_user else None, "message", "Your power will be cut tonight at 9:30 PM. Call 98765xxxxx.", "Received on WhatsApp from unknown number.", "open", now),
            )
        if conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO feedback (user_id, rating, comment, status, created_at) VALUES (?, ?, ?, ?, ?)",
                (demo_user["id"] if demo_user else None, 5, "Assamese and Hindi message detection is really helpful for my parents!", "new", now),
            )
    conn.close()


class ScamShieldHandler(BaseHTTPRequestHandler):
    server_version = "ScamShieldServer/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise log without leaking sensitive bodies
        sys.stderr.write(f"[{self.log_date_time_string()}] {self.command} {self.path.split('?')[0]} -> {args[1] if len(args) > 1 else ''}\n")

    # ------------------------------------------------------------------
    # Security Headers & JSON Helpers
    # ------------------------------------------------------------------
    def _set_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://cdn.jsdelivr.net; "
            "worker-src 'self' blob:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' https://cdn.jsdelivr.net https://tessdata.projectnaptha.com https://*.supabase.co blob:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';",
        )

    def _send_json(self, payload: Any, status: int = 200, extra_headers: list[tuple[str, str]] | None = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._set_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            return None
        try:
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _get_session_token(self) -> str | None:
        cookie_hdr = self.headers.get("Cookie", "")
        if not cookie_hdr:
            return None
        c = http.cookies.SimpleCookie()
        try:
            c.load(cookie_hdr)
        except http.cookies.CookieError:
            return None
        morsel = c.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _current_user(self) -> dict[str, Any] | None:
        token = self._get_session_token()
        if not token:
            return None
        th = hash_token(token)
        conn = get_db()
        row = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.plan, u.language, u.theme,
                   u.privacy_save_history, u.privacy_redact_otp, u.created_at, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (th,),
        ).fetchone()
        conn.close()
        if not row:
            return None
        try:
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                return None
        except Exception:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "role": row["role"],
            "plan": row["plan"],
            "language": row["language"],
            "theme": row["theme"],
            "privacy_save_history": bool(row["privacy_save_history"]),
            "privacy_redact_otp": bool(row["privacy_redact_otp"]),
            "created_at": row["created_at"],
        }

    def _session_cookie_header(self, token: str, max_age: int) -> tuple[str, str]:
        secure_flag = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return (
            "Set-Cookie",
            f"{SESSION_COOKIE}={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure_flag}",
        )

    def _create_session(self, user_id: int) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).replace(microsecond=0).isoformat()
        conn = get_db()
        with conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (hash_token(token), user_id, expires, utc_now_iso()),
            )
        conn.close()
        return self._session_cookie_header(token, SESSION_DAYS * 86400)

    def _active_patterns(self) -> list[dict[str, Any]]:
        conn = get_db()
        rows = conn.execute(
            "SELECT id, pattern, category, severity, language, description, is_active FROM scam_patterns WHERE is_active = 1"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def _save_scan(self, user: dict[str, Any] | None, report: dict[str, Any], lang: str, force_skip: bool = False) -> int | None:
        if force_skip:
            return None
        if user and not user.get("privacy_save_history", True):
            return None
        # Store guest scans with user_id=NULL so aggregate telemetry works without PII
        uid = user["id"] if user else None
        conn = get_db()
        with conn:
            cur = conn.execute(
                """
                INSERT INTO scans (user_id, scan_type, input_preview, risk_score, risk_level, language, report_json, is_saved, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    uid,
                    report["scan_type"],
                    report["input_preview"],
                    int(report["score"]),
                    report["risk_level"],
                    lang,
                    json.dumps(report, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            scan_id = cur.lastrowid
        conn.close()
        return scan_id

    # ------------------------------------------------------------------
    # HTTP Method Dispatch
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/"):
            self._handle_api_get(path, query)
        else:
            self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            self._send_json({"error": "Not found"}, 404)
            return
        body = self._read_json()
        if body is None:
            self._send_json({"error": "Invalid JSON body or payload too large."}, 400)
            return
        self._handle_api_post(parsed.path, body)

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            self._send_json({"error": "Not found"}, 404)
            return
        body = self._read_json()
        if body is None:
            self._send_json({"error": "Invalid JSON body."}, 400)
            return
        self._handle_api_patch(parsed.path, body)

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            self._send_json({"error": "Not found"}, 404)
            return
        self._handle_api_delete(parsed.path)

    # ------------------------------------------------------------------
    # API GET Routes
    # ------------------------------------------------------------------
    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/health":
            self._send_json({
                "status": "ok",
                "service": "ScamShield AI Backend",
                "llm_configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
                "engine": "Hybrid (Local + Gemini)" if os.environ.get("GEMINI_API_KEY", "").strip() else "Local Privacy Engine",
                "timestamp": utc_now_iso(),
            })
            return

        if path == "/api/alerts":
            conn = get_db()
            rows = conn.execute("SELECT id, title, category, severity, summary, advice, created_at FROM scam_alerts ORDER BY id DESC LIMIT 12").fetchall()
            conn.close()
            self._send_json({"alerts": [dict(r) for r in rows]})
            return

        if path == "/api/public-stats":
            conn = get_db()
            total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            high_risk = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 70").fetchone()[0]
            patterns = conn.execute("SELECT COUNT(*) FROM scam_patterns WHERE is_active = 1").fetchone()[0]
            conn.close()
            self._send_json({
                "total_scans": total_scans,
                "high_risk_flagged": high_risk,
                "active_patterns": patterns,
            })
            return

        if path == "/api/auth/me":
            user = self._current_user()
            if not user:
                self._send_json({"authenticated": False, "user": None})
                return
            conn = get_db()
            u_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user["id"],)).fetchone()[0]
            u_saved = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND is_saved = 1", (user["id"],)).fetchone()[0]
            u_high = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND risk_score >= 70", (user["id"],)).fetchone()[0]
            conn.close()
            self._send_json({
                "authenticated": True,
                "user": user,
                "stats": {
                    "total_scans": u_scans,
                    "saved_reports": u_saved,
                    "high_risk_found": u_high,
                },
            })
            return

        if path == "/api/history":
            user = self._current_user()
            scan_type = (query.get("type", [""])[0] or "").strip().lower()
            saved_only = query.get("saved", [""])[0] == "1"
            search = (query.get("q", [""])[0] or "").strip().lower()

            conn = get_db()
            sql = "SELECT id, scan_type, input_preview, risk_score, risk_level, language, report_json, is_saved, created_at FROM scans WHERE "
            params: list[Any] = []
            if user:
                sql += "user_id = ?"
                params.append(user["id"])
            else:
                # Guests see only anonymous guest session? For privacy, return empty unless signed in.
                conn.close()
                self._send_json({"authenticated": False, "items": []})
                return

            if scan_type in ("message", "link", "job"):
                sql += " AND scan_type = ?"
                params.append(scan_type)
            if saved_only:
                sql += " AND is_saved = 1"
            sql += " ORDER BY id DESC LIMIT 100"
            rows = conn.execute(sql, params).fetchall()
            conn.close()

            items = []
            for r in rows:
                if search and search not in r["input_preview"].lower():
                    continue
                items.append({
                    "id": r["id"],
                    "scan_type": r["scan_type"],
                    "input_preview": r["input_preview"],
                    "risk_score": r["risk_score"],
                    "risk_level": r["risk_level"],
                    "language": r["language"],
                    "is_saved": bool(r["is_saved"]),
                    "created_at": r["created_at"],
                    "report": json.loads(r["report_json"]),
                })
            self._send_json({"authenticated": True, "items": items})
            return

        # Admin Routes (strict server-side role enforcement)
        if path.startswith("/api/admin/"):
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            if user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return

            conn = get_db()
            if path == "/api/admin/overview":
                total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
                msg_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'message'").fetchone()[0]
                link_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'link'").fetchone()[0]
                job_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'job'").fetchone()[0]
                open_reports = conn.execute("SELECT COUNT(*) FROM user_reports WHERE status != 'resolved'").fetchone()[0]
                active_patterns = conn.execute("SELECT COUNT(*) FROM scam_patterns WHERE is_active = 1").fetchone()[0]
                feedback_count = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
                high_risk = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 70").fetchone()[0]
                conn.close()
                self._send_json({
                    "total_users": total_users,
                    "total_scans": total_scans,
                    "high_risk_scans": high_risk,
                    "open_reports": open_reports,
                    "active_patterns": active_patterns,
                    "feedback_count": feedback_count,
                    "breakdown": {
                        "message": msg_scans,
                        "link": link_scans,
                        "job": job_scans,
                    },
                    "services": [
                        {"name": "Message Analyzer Engine", "status": "operational"},
                        {"name": "URL Security Inspector", "status": "operational"},
                        {"name": "SQLite Data Store", "status": "operational"},
                        {"name": "Optional External LLM", "status": "configured" if os.environ.get("GEMINI_API_KEY") else "standby_local"},
                    ],
                })
                return

            if path == "/api/admin/patterns":
                rows = conn.execute("SELECT * FROM scam_patterns ORDER BY id DESC").fetchall()
                conn.close()
                self._send_json({"patterns": [dict(r) for r in rows]})
                return

            if path == "/api/admin/reports":
                rows = conn.execute("SELECT * FROM user_reports ORDER BY id DESC LIMIT 100").fetchall()
                conn.close()
                self._send_json({"reports": [dict(r) for r in rows]})
                return

            if path == "/api/admin/feedback":
                rows = conn.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT 100").fetchall()
                conn.close()
                self._send_json({"feedback": [dict(r) for r in rows]})
                return

            conn.close()

        self._send_json({"error": "API endpoint not found."}, 404)

    # ------------------------------------------------------------------
    # API POST Routes
    # ------------------------------------------------------------------
    def _handle_api_post(self, path: str, body: dict[str, Any]) -> None:
        if path == "/api/auth/signup":
            name = str(body.get("name", "")).strip()
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            language = str(body.get("language", "en")).strip()
            if language not in ("en", "hi", "as"):
                language = "en"

            if len(name) < 2 or len(name) > 80:
                self._send_json({"error": "Please enter your name (2–80 characters)."}, 400)
                return
            if "@" not in email or "." not in email.split("@")[-1] or len(email) > 120:
                self._send_json({"error": "Please enter a valid email address."}, 400)
                return
            if len(password) < 8:
                self._send_json({"error": "Password must be at least 8 characters long."}, 400)
                return

            conn = get_db()
            try:
                with conn:
                    cur = conn.execute(
                        "INSERT INTO users (name, email, password_hash, role, plan, language, created_at) VALUES (?, ?, ?, 'user', 'Free', ?, ?)",
                        (name, email, hash_password(password), language, utc_now_iso()),
                    )
                    user_id = cur.lastrowid
            except sqlite3.IntegrityError:
                conn.close()
                self._send_json({"error": "An account with that email already exists."}, 409)
                return
            conn.close()

            cookie_hdr = self._create_session(user_id)
            self._send_json(
                {
                    "ok": True,
                    "user": {"id": user_id, "name": name, "email": email, "role": "user", "plan": "Free", "language": language, "theme": "dark"},
                },
                status=201,
                extra_headers=[cookie_hdr],
            )
            return

        if path == "/api/auth/login":
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            conn = get_db()
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            conn.close()
            if not row or not verify_password(password, row["password_hash"]):
                self._send_json({"error": "Invalid email or password."}, 401)
                return
            cookie_hdr = self._create_session(row["id"])
            self._send_json(
                {
                    "ok": True,
                    "user": {
                        "id": row["id"],
                        "name": row["name"],
                        "email": row["email"],
                        "role": row["role"],
                        "plan": row["plan"],
                        "language": row["language"],
                        "theme": row["theme"],
                    },
                },
                extra_headers=[cookie_hdr],
            )
            return

        if path == "/api/auth/logout":
            token = self._get_session_token()
            if token:
                conn = get_db()
                with conn:
                    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))
                conn.close()
            clear_cookie = self._session_cookie_header("", 0)
            self._send_json({"ok": True}, extra_headers=[clear_cookie])
            return

        if path == "/api/user/password":
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            old_pw = str(body.get("current_password", ""))
            new_pw = str(body.get("new_password", ""))
            if len(new_pw) < 8:
                self._send_json({"error": "New password must be at least 8 characters."}, 400)
                return
            conn = get_db()
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
            if not row or not verify_password(old_pw, row["password_hash"]):
                conn.close()
                self._send_json({"error": "Current password is incorrect."}, 400)
                return
            with conn:
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), user["id"]))
            conn.close()
            self._send_json({"ok": True, "message": "Password updated successfully."})
            return

        # Scanners (available to guests & signed-in users)
        if path == "/api/scan/message":
            text = str(body.get("message", ""))
            lang = str(body.get("language", "en"))
            channel = str(body.get("channel", "WhatsApp / SMS"))[:60]
            has_ss = bool(body.get("has_screenshot", False))
            ss_name = str(body.get("screenshot_name", ""))[:80] if has_ss else ""
            skip_save = bool(body.get("skip_history", False))

            if len(text.strip()) < 3:
                self._send_json({"error": "Please enter at least a short message to check."}, 400)
                return
            if len(text) > 10000:
                self._send_json({"error": "Message exceeds the 10,000 character safety limit."}, 400)
                return

            user = self._current_user()
            report = analyze_message(
                text,
                custom_patterns=self._active_patterns(),
                lang=lang,
                channel=channel,
                has_screenshot=has_ss,
                screenshot_name=ss_name,
            )
            scan_id = self._save_scan(user, report, lang, force_skip=skip_save)
            report["scan_id"] = scan_id
            report["saved_to_account"] = bool(user and scan_id)
            self._send_json(report)
            return

        if path == "/api/scan/link":
            url = str(body.get("url", ""))
            lang = str(body.get("language", "en"))
            skip_save = bool(body.get("skip_history", False))
            if len(url.strip()) < 3:
                self._send_json({"error": "Please enter a URL to check."}, 400)
                return
            user = self._current_user()
            report = analyze_url(url, custom_patterns=self._active_patterns(), lang=lang)
            if "error" in report:
                self._send_json(report, 400)
                return
            scan_id = self._save_scan(user, report, lang, force_skip=skip_save)
            report["scan_id"] = scan_id
            report["saved_to_account"] = bool(user and scan_id)
            self._send_json(report)
            return

        if path == "/api/scan/job":
            desc = str(body.get("description", ""))
            company = str(body.get("company_name", ""))[:120]
            website = str(body.get("website", ""))[:300]
            salary = str(body.get("salary_claim", ""))[:120]
            lang = str(body.get("language", "en"))
            skip_save = bool(body.get("skip_history", False))
            if len(desc.strip()) < 10:
                self._send_json({"error": "Please paste at least a short job description (10+ characters)."}, 400)
                return
            user = self._current_user()
            report = analyze_job_offer(
                desc,
                company_name=company,
                website=website,
                salary_claim=salary,
                custom_patterns=self._active_patterns(),
                lang=lang,
            )
            scan_id = self._save_scan(user, report, lang, force_skip=skip_save)
            report["scan_id"] = scan_id
            report["saved_to_account"] = bool(user and scan_id)
            self._send_json(report)
            return

        if path == "/api/reports":
            user = self._current_user()
            report_type = str(body.get("report_type", "message"))[:30]
            excerpt = str(body.get("target_excerpt", "")).strip()[:400]
            desc = str(body.get("description", "")).strip()[:600]
            if not excerpt:
                self._send_json({"error": "Missing target excerpt to report."}, 400)
                return
            conn = get_db()
            with conn:
                conn.execute(
                    "INSERT INTO user_reports (user_id, report_type, target_excerpt, description, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)",
                    (user["id"] if user else None, report_type, excerpt, desc, utc_now_iso()),
                )
            conn.close()
            self._send_json({"ok": True, "message": "Thank you! Your report has been submitted for safety review."}, 201)
            return

        if path == "/api/feedback":
            user = self._current_user()
            try:
                rating = max(1, min(5, int(body.get("rating", 5))))
            except (TypeError, ValueError):
                rating = 5
            comment = str(body.get("comment", "")).strip()[:800]
            if not comment:
                self._send_json({"error": "Please enter a brief feedback message."}, 400)
                return
            conn = get_db()
            with conn:
                conn.execute(
                    "INSERT INTO feedback (user_id, rating, comment, status, created_at) VALUES (?, ?, ?, 'new', ?)",
                    (user["id"] if user else None, rating, comment, utc_now_iso()),
                )
            conn.close()
            self._send_json({"ok": True, "message": "Feedback received — thank you for helping improve ScamShield AI."}, 201)
            return

        if path == "/api/admin/patterns":
            user = self._current_user()
            if not user or user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return
            pattern = str(body.get("pattern", "")).strip()[:120]
            category = str(body.get("category", "Custom Rule")).strip()[:60]
            severity = str(body.get("severity", "medium")).strip().lower()
            language = str(body.get("language", "all")).strip().lower()
            desc = str(body.get("description", "")).strip()[:300]
            if len(pattern) < 3:
                self._send_json({"error": "Pattern must be at least 3 characters."}, 400)
                return
            if severity not in ("low", "medium", "high"):
                severity = "medium"
            if language not in ("all", "en", "hi", "as"):
                language = "all"
            conn = get_db()
            with conn:
                cur = conn.execute(
                    "INSERT INTO scam_patterns (pattern, category, severity, language, description, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (pattern, category, severity, language, desc, utc_now_iso()),
                )
                pid = cur.lastrowid
            conn.close()
            self._send_json({"ok": True, "id": pid}, 201)
            return

        self._send_json({"error": "API endpoint not found."}, 404)

    # ------------------------------------------------------------------
    # API PATCH Routes
    # ------------------------------------------------------------------
    def _handle_api_patch(self, path: str, body: dict[str, Any]) -> None:
        if path == "/api/user/profile":
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            name = str(body.get("name", user["name"])).strip()
            language = str(body.get("language", user["language"])).strip()
            theme = str(body.get("theme", user["theme"])).strip()
            save_hist = 1 if body.get("privacy_save_history", user["privacy_save_history"]) else 0
            redact_otp = 1 if body.get("privacy_redact_otp", user["privacy_redact_otp"]) else 0
            if len(name) < 2 or len(name) > 80:
                self._send_json({"error": "Name must be 2–80 characters."}, 400)
                return
            if language not in ("en", "hi", "as"):
                language = "en"
            if theme not in ("dark", "light", "system"):
                theme = "dark"
            conn = get_db()
            with conn:
                conn.execute(
                    "UPDATE users SET name=?, language=?, theme=?, privacy_save_history=?, privacy_redact_otp=? WHERE id=?",
                    (name, language, theme, save_hist, redact_otp, user["id"]),
                )
            conn.close()
            self._send_json({"ok": True, "message": "Preferences saved."})
            return

        if path.startswith("/api/history/") and path.endswith("/save"):
            user = self._current_user()
            if not user:
                self._send_json({"error": "Sign in to save reports."}, 401)
                return
            try:
                scan_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid scan ID."}, 400)
                return
            is_saved = 1 if body.get("is_saved", True) else 0
            conn = get_db()
            with conn:
                cur = conn.execute("UPDATE scans SET is_saved = ? WHERE id = ? AND user_id = ?", (is_saved, scan_id, user["id"]))
            conn.close()
            if cur.rowcount == 0:
                self._send_json({"error": "Scan record not found."}, 404)
                return
            self._send_json({"ok": True, "is_saved": bool(is_saved)})
            return

        if path.startswith("/api/admin/patterns/"):
            user = self._current_user()
            if not user or user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return
            try:
                pid = int(path.split("/")[4])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid pattern ID."}, 400)
                return
            active = 1 if body.get("is_active", True) else 0
            conn = get_db()
            with conn:
                conn.execute("UPDATE scam_patterns SET is_active = ? WHERE id = ?", (active, pid))
            conn.close()
            self._send_json({"ok": True})
            return

        if path.startswith("/api/admin/reports/"):
            user = self._current_user()
            if not user or user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return
            try:
                rid = int(path.split("/")[4])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid report ID."}, 400)
                return
            status = str(body.get("status", "reviewing"))
            if status not in ("open", "reviewing", "resolved"):
                status = "reviewing"
            conn = get_db()
            with conn:
                conn.execute("UPDATE user_reports SET status = ? WHERE id = ?", (status, rid))
            conn.close()
            self._send_json({"ok": True})
            return

        if path.startswith("/api/admin/feedback/"):
            user = self._current_user()
            if not user or user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return
            try:
                fid = int(path.split("/")[4])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid feedback ID."}, 400)
                return
            status = str(body.get("status", "reviewed"))
            if status not in ("new", "reviewed"):
                status = "reviewed"
            conn = get_db()
            with conn:
                conn.execute("UPDATE feedback SET status = ? WHERE id = ?", (status, fid))
            conn.close()
            self._send_json({"ok": True})
            return

        self._send_json({"error": "API endpoint not found."}, 404)

    # ------------------------------------------------------------------
    # API DELETE Routes
    # ------------------------------------------------------------------
    def _handle_api_delete(self, path: str) -> None:
        if path == "/api/history":
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            conn = get_db()
            with conn:
                conn.execute("DELETE FROM scans WHERE user_id = ?", (user["id"],))
            conn.close()
            self._send_json({"ok": True, "message": "Scan history cleared."})
            return

        if path.startswith("/api/history/"):
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            try:
                scan_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid scan ID."}, 400)
                return
            conn = get_db()
            with conn:
                conn.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]))
            conn.close()
            self._send_json({"ok": True})
            return

        if path == "/api/user/account":
            user = self._current_user()
            if not user:
                self._send_json({"error": "Authentication required."}, 401)
                return
            conn = get_db()
            with conn:
                conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
            conn.close()
            clear_cookie = self._session_cookie_header("", 0)
            self._send_json({"ok": True, "message": "Account permanently deleted."}, extra_headers=[clear_cookie])
            return

        if path.startswith("/api/admin/patterns/"):
            user = self._current_user()
            if not user or user["role"] != "admin":
                self._send_json({"error": "Admin access required."}, 403)
                return
            try:
                pid = int(path.split("/")[4])
            except (IndexError, ValueError):
                self._send_json({"error": "Invalid pattern ID."}, 400)
                return
            conn = get_db()
            with conn:
                conn.execute("DELETE FROM scam_patterns WHERE id = ?", (pid,))
            conn.close()
            self._send_json({"ok": True})
            return

        self._send_json({"error": "API endpoint not found."}, 404)

    # ------------------------------------------------------------------
    # Static File Serving (Path Traversal Protected)
    # ------------------------------------------------------------------
    def _serve_static(self, raw_path: str) -> None:
        clean_path = urllib.parse.unquote(raw_path)
        if clean_path == "/":
            clean_path = "/index.html"

        # Block backend code, DB files, and hidden files
        lower_clean = clean_path.lower()
        if "/backend" in lower_clean or lower_clean.endswith((".db", ".py", ".pyc", ".env")):
            self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
            return

        rel = clean_path.lstrip("/")
        candidate = (PROJECT_ROOT / rel).resolve()
        try:
            candidate.relative_to(PROJECT_ROOT.resolve())
        except ValueError:
            self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
            return

        if not candidate.is_file():
            self._send_json({"error": "File not found"}, HTTPStatus.NOT_FOUND)
            return

        ctype, _ = mimetypes.guess_type(str(candidate))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "image/svg+xml"):
            ctype += "; charset=utf-8"

        try:
            data = candidate.read_bytes()
        except OSError:
            self._send_json({"error": "Unable to read file"}, 500)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache" if candidate.suffix in (".html", ".js", ".css") else "public, max-age=3600")
        self._set_security_headers()
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    init_db()
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    server = ThreadingHTTPServer((host, port), ScamShieldHandler)
    print(f"ScamShield AI server listening on http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ScamShield AI server.")
        server.server_close()


if __name__ == "__main__":
    main()
