"""Secure, no-login-required comments + optional OAuth for Quick Tools.

Designed to be registered on the existing Flask app mounted at /api.
No third-party packages are required. Comments render as text in the browser,
not HTML. Public comments require anti-bot verification + rate limiting +
CSRF + same-origin checks. Comments that pass verification are published
immediately so other visitors can read and reply to them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from datetime import timedelta
from typing import Any, Optional

from flask import Blueprint, jsonify, redirect, request, session

bp = Blueprint("secure_comments", __name__, url_prefix=None)

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("COMMENTS_DB", os.path.join(APP_DIR, "comments.db"))
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "https://gamersonline.web.id").rstrip("/")
ALLOWED_HOSTNAMES = {
    h.strip().lower()
    for h in os.environ.get("TURNSTILE_HOSTNAMES", "gamersonline.web.id").split(",")
    if h.strip()
}
RATE_WINDOW_SECONDS = int(os.environ.get("COMMENTS_RATE_WINDOW", "60"))
RATE_MAX_PER_WINDOW = int(os.environ.get("COMMENTS_RATE_MAX", "5"))
COMMENTS_PER_PAGE = int(os.environ.get("COMMENTS_PER_PAGE", "50"))
MAX_COMMENT_LENGTH = int(os.environ.get("COMMENTS_MAX_LENGTH", "3000"))
MIN_COMMENT_LENGTH = int(os.environ.get("COMMENTS_MIN_LENGTH", "3"))
MAX_NAME_LENGTH = int(os.environ.get("COMMENTS_MAX_NAME", "60"))
REQUIRE_CAPTCHA = os.environ.get("COMMENTS_REQUIRE_CAPTCHA", "1").strip().lower() not in {"0", "false", "no"}
AUTO_APPROVE = os.environ.get("COMMENTS_AUTO_APPROVE", "1").strip().lower() in {"1", "true", "yes"}
COMMENTS_ENABLED = os.environ.get("COMMENTS_ENABLED", "1").strip().lower() not in {"0", "false", "no"}
BLOCKLIST = {x.strip().lower() for x in os.environ.get("COMMENTS_BLOCKLIST", "").split(",") if x.strip()}
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.I)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9_]{16,})\b")
RATE_LIMITS: dict[str, list[float]] = {}
RATE_LOCK = threading.Lock()
DB_LOCK = threading.Lock()

# OAuth 2.0 providers. Values are read at runtime; no secrets are hard-coded.
OAUTH_PROVIDERS: dict[str, dict[str, str]] = {
    "google": {
        "label": "Gmail / Google",
        "client_id_env": "GOOGLE_OAUTH_CLIENT_ID",
        "client_secret_env": "GOOGLE_OAUTH_CLIENT_SECRET",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "user_url": "https://openidconnect.googleapis.com/v1/userinfo",
        "scope": "openid profile",
    },
    "github": {
        "label": "GitHub",
        "client_id_env": "GITHUB_OAUTH_CLIENT_ID",
        "client_secret_env": "GITHUB_OAUTH_CLIENT_SECRET",
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "user_url": "https://api.github.com/user",
        "scope": "read:user",
    },
    "discord": {
        "label": "Discord",
        "client_id_env": "DISCORD_OAUTH_CLIENT_ID",
        "client_secret_env": "DISCORD_OAUTH_CLIENT_SECRET",
        "authorize_url": "https://discord.com/oauth2/authorize",
        "token_url": "https://discord.com/api/oauth2/token",
        "user_url": "https://discord.com/api/users/@me",
        "scope": "identify",
    },
    "facebook": {
        "label": "Facebook",
        "client_id_env": "FACEBOOK_OAUTH_CLIENT_ID",
        "client_secret_env": "FACEBOOK_OAUTH_CLIENT_SECRET",
        "authorize_url": "https://www.facebook.com/v22.0/dialog/oauth",
        "token_url": "https://graph.facebook.com/v22.0/oauth/access_token",
        "user_url": "https://graph.facebook.com/me?fields=id,name,picture",
        "scope": "public_profile",
    },
}


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _session_ready() -> bool:
    from flask import current_app

    return bool(current_app.secret_key)


def _captcha_ready() -> bool:
    return bool(_env("TURNSTILE_SITE_KEY") and _env("TURNSTILE_SECRET_KEY"))


def _comments_ready() -> bool:
    return bool(COMMENTS_ENABLED and _session_ready() and (not REQUIRE_CAPTCHA or _captcha_ready()))


def _clean_text(value: Any, max_length: int, field: str) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    text = CONTROL_CHARS.sub("", text)
    if len(text) > max_length:
        raise ValueError(f"{field} terlalu panjang (maks {max_length} karakter).")
    return text


def _clean_name(value: Any) -> str:
    name = _clean_text(value, MAX_NAME_LENGTH, "Nama")
    name = re.sub(r"\s+", " ", name)
    if not name:
        name = "Anonymous"
    return name


def _normalize_page(value: Any) -> str:
    page = _clean_text(value, 180, "Halaman")
    if page in {"/tech", "/tech/"}:
        return "/tech/"
    if page.startswith("/tech/") and page.endswith(".html"):
        # Keep only known-safe local page references; no query/fragment tricks.
        if "?" in page or "#" in page or ".." in page or "//" in page:
            return "/tech/"
        return page
    return "/tech/"


def _clean_parent_id(value: Any) -> Optional[int]:
    """Return a positive integer reply target, or None for a top-level comment."""
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        raise ValueError("Komentar induk tidak valid.")
    try:
        parent_id = int(str(value).strip())
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Komentar induk tidak valid.") from exc
    if parent_id < 1:
        raise ValueError("Komentar induk tidak valid.")
    return parent_id


def _validate_comment(raw: Any) -> tuple[str, str, str]:
    if not isinstance(raw, dict):
        raise ValueError("Invalid request body.")
    honeypot = _clean_text(raw.get("hp", ""), 200, "Verification")
    if honeypot:
        raise ValueError("Bot verification failed.")
    name = _clean_name(raw.get("name"))
    body = _clean_text(raw.get("body"), MAX_COMMENT_LENGTH + 1, "Komentar").strip()
    if len(body) < MIN_COMMENT_LENGTH:
        raise ValueError(f"Komentar minimal {MIN_COMMENT_LENGTH} karakter.")
    if len(body) > MAX_COMMENT_LENGTH:
        raise ValueError(f"Komentar maksimal {MAX_COMMENT_LENGTH} karakter.")
    lowered = body.lower()
    if PRIVATE_KEY_RE.search(body) or AWS_KEY_RE.search(body) or TOKEN_RE.search(body):
        raise ValueError("Jangan paste password, API key, token, atau private key.")
    if any(word and word in lowered for word in BLOCKLIST):
        raise ValueError("Komentar ditolak filter kata.")
    links = len(re.findall(r"https?://|www\.", lowered))
    if links > 3:
        raise ValueError("Terlalu banyak link di komentar.")
    if re.search(r"(.)\1{14,}", body):
        raise ValueError("Komentar terdeteksi spam.")
    page = _normalize_page(raw.get("page", "/tech/"))
    return name, body, page


def _remote_ip() -> str:
    forwarded = request.headers.get("CF-Connecting-IP", "").strip()
    if forwarded:
        return forwarded
    xff = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return xff or (request.remote_addr or "")


def _ip_hash(ip: str) -> str:
    from flask import current_app

    salt = _env("COMMENTS_IP_SALT") or str(current_app.secret_key or "comments")
    return hashlib.sha256((salt + "|" + ip).encode("utf-8")).hexdigest()


def _check_origin() -> bool:
    origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
    if not origin:
        return True
    try:
        parsed = urllib.parse.urlparse(origin)
    except Exception:
        return False
    if not parsed.hostname:
        return False
    host = request.host.split(":")[0].lower()
    source = parsed.hostname.lower()
    return source == host or source == "gamersonline.web.id" or source.endswith(".gamersonline.web.id")


def _check_csrf() -> bool:
    expected = session.get("comments_csrf") or ""
    supplied = request.headers.get("X-CSRF-Token") or ""
    return bool(expected and hmac.compare_digest(str(expected), str(supplied)))


def _check_rate_limit(ip_hash: str, page: str) -> bool:
    now = time.time()
    key = ip_hash + ":" + page
    with RATE_LOCK:
        recent = [t for t in RATE_LIMITS.get(key, []) if now - t < RATE_WINDOW_SECONDS]
        if len(recent) >= RATE_MAX_PER_WINDOW:
            RATE_LIMITS[key] = recent
            return False
        recent.append(now)
        RATE_LIMITS[key] = recent
        # Opportunistic cleanup; no unbounded memory growth.
        if len(RATE_LIMITS) > 5000:
            for old_key, values in list(RATE_LIMITS.items()):
                fresh = [t for t in values if now - t < RATE_WINDOW_SECONDS]
                if fresh:
                    RATE_LIMITS[old_key] = fresh
                else:
                    RATE_LIMITS.pop(old_key, None)
        return True


def verify_captcha(token: str, remote_ip: str = "") -> tuple[bool, str]:
    """Verify Cloudflare Turnstile server-side. Fail closed on any error."""
    secret = _env("TURNSTILE_SECRET_KEY")
    sitekey = _env("TURNSTILE_SITE_KEY")
    if not REQUIRE_CAPTCHA:
        return True, "disabled"
    if not secret or not sitekey:
        return False, "captcha_not_configured"
    if not token or len(token) > 2048:
        return False, "captcha_required"
    data = {"secret": secret, "response": token}
    if remote_ip:
        data["remoteip"] = remote_ip
    # Retry only safe token validation once; Turnstile supports idempotency.
    data["idempotency_key"] = secrets.token_hex(16)
    try:
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=urllib.parse.urlencode(data).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        if result.get("success") is not True:
            return False, "captcha_failed"
        action = result.get("action")
        if action and action != "comment":
            return False, "captcha_action_mismatch"
        hostname = (result.get("hostname") or "").lower()
        if hostname and ALLOWED_HOSTNAMES and hostname not in ALLOWED_HOSTNAMES:
            return False, "captcha_hostname_mismatch"
        return True, "ok"
    except Exception:
        return False, "captcha_error"


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH) or APP_DIR, exist_ok=True)
    with DB_LOCK:
        with _db() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT (datetime('now')),
                    page_path TEXT NOT NULL,
                    name TEXT NOT NULL,
                    body TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    provider TEXT NOT NULL DEFAULT 'anonymous',
                    provider_user_id TEXT,
                    avatar_url TEXT,
                    ip_hash TEXT,
                    reviewed_at TEXT,
                    parent_id INTEGER
                )
                """
            )
            # Additive migration for existing SQLite databases; no comments are rewritten.
            existing_columns = {row["name"] for row in conn.execute("PRAGMA table_info(comments)").fetchall()}
            if "parent_id" not in existing_columns:
                conn.execute("ALTER TABLE comments ADD COLUMN parent_id INTEGER")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_comments_page_status ON comments(page_path, status, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_comments_status_created ON comments(status, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_comments_parent ON comments(parent_id, status, created_at ASC)")


def _session_user() -> dict[str, str]:
    user = session.get("comments_user") or {}
    if not isinstance(user, dict):
        return {}
    return {k: str(user.get(k, ""))[:300] for k in ("provider", "provider_user_id", "name", "avatar_url") if user.get(k)}


def _safe_avatar(url: str) -> str:
    if not url:
        return ""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return ""
    return url[:500]


def _provider_configured(name: str) -> bool:
    provider = OAUTH_PROVIDERS.get(name)
    if not provider:
        return False
    return bool(_env(provider["client_id_env"]) and _env(provider["client_secret_env"]) and _session_ready())


def _safe_next(raw: Any) -> str:
    target = str(raw or "/tech/#comments").strip()
    if target.startswith("http://") or target.startswith("https://"):
        try:
            parsed = urllib.parse.urlparse(target)
            if parsed.hostname in {"gamersonline.web.id", request.host.split(":")[0]}:
                target = (parsed.path or "/tech/") + (("#" + parsed.fragment) if parsed.fragment else "")
            else:
                return "/tech/#comments"
        except Exception:
            return "/tech/#comments"
    if not target.startswith("/") or target.startswith("//"):
        return "/tech/#comments"
    if not target.startswith("/tech"):
        return "/tech/#comments"
    if ".." in target or "\\" in target:
        return "/tech/#comments"
    return target[:300]


def _redirect_uri(provider: str) -> str:
    return PUBLIC_BASE_URL + "/api/auth/" + provider + "/callback"


def _post_form(url: str, data: dict[str, str], headers: dict[str, str] | None = None) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode("utf-8"), headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": "QuickTools-Comments"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_user(provider: str, data: dict[str, Any]) -> dict[str, str]:
    if provider == "google":
        return {
            "provider_user_id": str(data.get("sub") or "")[:200],
            "name": str(data.get("name") or data.get("given_name") or "Google user")[:120],
            "avatar_url": _safe_avatar(str(data.get("picture") or "")),
        }
    if provider == "github":
        return {
            "provider_user_id": str(data.get("id") or "")[:200],
            "name": str(data.get("name") or data.get("login") or "GitHub user")[:120],
            "avatar_url": _safe_avatar(str(data.get("avatar_url") or "")),
        }
    if provider == "discord":
        avatar = ""
        if data.get("id") and data.get("avatar"):
            avatar = "https://cdn.discordapp.com/avatars/" + str(data["id"]) + "/" + str(data["avatar"]) + ".png"
        return {
            "provider_user_id": str(data.get("id") or "")[:200],
            "name": str(data.get("global_name") or data.get("username") or "Discord user")[:120],
            "avatar_url": _safe_avatar(avatar),
        }
    if provider == "facebook":
        picture = ""
        if isinstance(data.get("picture"), dict):
            picture = str(((data.get("picture") or {}).get("data") or {}).get("url") or "")
        return {
            "provider_user_id": str(data.get("id") or "")[:200],
            "name": str(data.get("name") or "Facebook user")[:120],
            "avatar_url": _safe_avatar(picture),
        }
    return {}


@bp.route("/comments/config", methods=["GET"])
def comments_config():
    providers = [
        {"name": name, "label": p["label"], "configured": _provider_configured(name)}
        for name, p in OAUTH_PROVIDERS.items()
    ]
    return jsonify(
        {
            "enabled": _comments_ready(),
            "requiresCaptcha": REQUIRE_CAPTCHA,
            "captchaProvider": "turnstile" if _captcha_ready() else "",
            "turnstileSiteKey": _env("TURNSTILE_SITE_KEY"),
            "maxLength": MAX_COMMENT_LENGTH,
            "moderation": not AUTO_APPROVE,
            "providers": providers,
            "providersNote": "Optional login. Anonymous comments remain available when verification is configured. Other OAuth providers can be added server-side.",
            "user": _session_user(),
        }
    )


@bp.route("/comments/csrf", methods=["GET"])
def comments_csrf():
    if not _session_ready():
        return jsonify({"error": "comments_not_configured"}), 503
    token = session.get("comments_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["comments_csrf"] = token
    resp = jsonify({"csrfToken": token})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.route("/comments", methods=["GET"])
def list_comments():
    page = _normalize_page(request.args.get("page", "/tech/"))
    limit = max(1, min(COMMENTS_PER_PAGE, int(request.args.get("limit", "50") or "50")))
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, name, body, provider, avatar_url, parent_id
            FROM comments
            WHERE page_path = ? AND status = 'approved'
            ORDER BY created_at DESC, id DESC LIMIT ?
            """,
            (page, limit),
        ).fetchall()
    return jsonify({"page": page, "comments": [dict(row) for row in rows]})


@bp.route("/comments", methods=["POST"])
def create_comment():
    if not COMMENTS_ENABLED:
        return jsonify({"error": "comments_disabled"}), 503
    if not _session_ready():
        return jsonify({"error": "comments_not_configured", "message": "CSRF secret + server config required."}), 503
    if not _check_origin():
        return jsonify({"error": "origin_rejected"}), 403
    if not _check_csrf():
        return jsonify({"error": "csrf_failed", "message": "Refresh halaman + coba lagi."}), 403
    raw = request.get_json(silent=True) or {}
    try:
        name, body, page = _validate_comment(raw)
        parent_id = _clean_parent_id(raw.get("parent_id") if isinstance(raw, dict) else None)
    except ValueError as exc:
        return jsonify({"error": "invalid_comment", "message": str(exc)}), 400

    ip_hash = _ip_hash(_remote_ip())
    if not _check_rate_limit(ip_hash, page):
        return jsonify({"error": "rate_limited", "message": "Terlalu banyak komentar. Coba lagi sebentar."}), 429

    captcha_token = _clean_text(raw.get("captcha", ""), 2048, "Captcha")
    ok, reason = verify_captcha(captcha_token, _remote_ip())
    if not ok:
        return jsonify({"error": "captcha_failed", "reason": reason, "message": "Verification gagal. Coba lagi."}), 400

    user = _session_user()
    provider = user.get("provider", "anonymous") or "anonymous"
    provider_user_id = user.get("provider_user_id", "") or None
    if user.get("name"):
        name = _clean_name(user.get("name"))
    status = "approved" if AUTO_APPROVE else "pending"
    avatar_url = _safe_avatar(user.get("avatar_url", "")) or None

    with DB_LOCK:
        with _db() as conn:
            if parent_id is not None:
                parent = conn.execute(
                    """
                    SELECT id FROM comments
                    WHERE id = ? AND page_path = ? AND status = 'approved'
                    """,
                    (parent_id, page),
                ).fetchone()
                if parent is None:
                    return jsonify(
                        {"error": "invalid_comment", "message": "Komentar induk tidak ditemukan atau belum disetujui."}
                    ), 400
            cur = conn.execute(
                """
                INSERT INTO comments
                    (page_path, name, body, status, provider, provider_user_id, avatar_url, ip_hash, parent_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (page, name, body, status, provider, provider_user_id, avatar_url, ip_hash, parent_id),
            )
            comment_id = cur.lastrowid
    return jsonify({"ok": True, "id": comment_id, "status": status, "message": "Komentar menunggu moderasi." if status == "pending" else "Komentar terkirim."}), 201


@bp.route("/comments/pending", methods=["GET"])
def pending_comments():
    token = _env("COMMENTS_ADMIN_TOKEN")
    supplied = request.headers.get("X-Admin-Token") or ""
    if not token or not hmac.compare_digest(token, supplied):
        return jsonify({"error": "forbidden"}), 403
    with _db() as conn:
        rows = conn.execute("SELECT * FROM comments WHERE status = 'pending' ORDER BY created_at ASC LIMIT 100").fetchall()
    return jsonify({"comments": [dict(row) for row in rows]})


@bp.route("/comments/<int:comment_id>/moderate", methods=["POST"])
def moderate_comment(comment_id: int):
    token = _env("COMMENTS_ADMIN_TOKEN")
    supplied = request.headers.get("X-Admin-Token") or ""
    if not token or not hmac.compare_digest(token, supplied):
        return jsonify({"error": "forbidden"}), 403
    raw = request.get_json(silent=True) or {}
    action = raw.get("action")
    if action == "approve":
        status = "approved"
    elif action == "reject":
        status = "rejected"
    elif action == "delete":
        status = "deleted"
    else:
        return jsonify({"error": "invalid_action"}), 400
    with DB_LOCK:
        with _db() as conn:
            conn.execute("UPDATE comments SET status = ?, reviewed_at = datetime('now') WHERE id = ?", (status, comment_id))
    return jsonify({"ok": True, "id": comment_id, "status": status})


@bp.route("/comments/<int:comment_id>", methods=["DELETE"])
def delete_comment(comment_id: int):
    token = _env("COMMENTS_ADMIN_TOKEN")
    supplied = request.headers.get("X-Admin-Token") or ""
    if not token or not hmac.compare_digest(token, supplied):
        return jsonify({"error": "forbidden"}), 403
    with DB_LOCK:
        with _db() as conn:
            conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    return jsonify({"ok": True, "id": comment_id})


@bp.route("/auth/providers", methods=["GET"])
def auth_providers():
    return jsonify({"providers": [{"name": n, "label": p["label"], "configured": _provider_configured(n)} for n, p in OAUTH_PROVIDERS.items()]})


@bp.route("/auth/<provider>/login", methods=["GET"])
def oauth_login(provider: str):
    if provider not in OAUTH_PROVIDERS:
        return jsonify({"error": "unknown_provider"}), 404
    if not _provider_configured(provider):
        return jsonify({"error": "provider_not_configured"}), 503
    if not _session_ready():
        return jsonify({"error": "comments_not_configured"}), 503
    p = OAUTH_PROVIDERS[provider]
    client_id = _env(p["client_id_env"])
    state = secrets.token_urlsafe(32)
    session["comments_oauth_state"] = state
    session["comments_oauth_provider"] = provider
    session["comments_oauth_next"] = _safe_next(request.args.get("next", "/tech/#comments"))
    params = {
        "client_id": client_id,
        "redirect_uri": _redirect_uri(provider),
        "response_type": "code",
        "scope": p["scope"],
        "state": state,
    }
    if provider == "google":
        params["prompt"] = "select_account"
    if provider == "facebook":
        params["auth_type"] = "rerequest"
    url = p["authorize_url"] + "?" + urllib.parse.urlencode(params)
    return redirect(url)


@bp.route("/auth/<provider>/callback", methods=["GET"])
def oauth_callback(provider: str):
    if provider not in OAUTH_PROVIDERS:
        return jsonify({"error": "unknown_provider"}), 404
    if not _provider_configured(provider):
        return jsonify({"error": "provider_not_configured"}), 503
    if request.args.get("error"):
        return redirect(session.pop("comments_oauth_next", "/tech/#comments") + "?comment_auth_error=1")
    supplied_state = request.args.get("state", "")
    expected_state = session.pop("comments_oauth_state", "")
    session_pop_provider = session.pop("comments_oauth_provider", "")
    next_url = _safe_next(session.pop("comments_oauth_next", "/tech/#comments"))
    if not expected_state or session_pop_provider != provider or not hmac.compare_digest(expected_state, supplied_state):
        return jsonify({"error": "oauth_state_mismatch"}), 403
    code = request.args.get("code", "")
    if not code or len(code) > 4096:
        return jsonify({"error": "oauth_code_missing"}), 400
    p = OAUTH_PROVIDERS[provider]
    client_id = _env(p["client_id_env"])
    client_secret = _env(p["client_secret_env"])
    token_data = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "redirect_uri": _redirect_uri(provider),
        "grant_type": "authorization_code",
    }
    try:
        token = _post_form(p["token_url"], token_data)
        access_token = str(token.get("access_token") or "")
        if not access_token:
            raise ValueError("No access token")
        user_data = _get_json(p["user_url"], {"Authorization": "Bearer " + access_token})
        extracted = _extract_user(provider, user_data)
        if not extracted.get("provider_user_id"):
            raise ValueError("No user id")
        session["comments_user"] = {
            "provider": provider,
            "provider_user_id": extracted.get("provider_user_id", ""),
            "name": extracted.get("name", ""),
            "avatar_url": extracted.get("avatar_url", ""),
        }
    except Exception:
        return redirect(next_url + ("&" if "?" in next_url else "?") + "comment_auth_error=1")
    return redirect(next_url)


@bp.route("/auth/logout", methods=["POST"])
def auth_logout():
    if not _check_csrf():
        return jsonify({"error": "csrf_failed"}), 403
    session.pop("comments_user", None)
    return jsonify({"ok": True})


def register_comments(app: Any) -> None:
    """Register comments on an existing Flask app; fail-closed without secrets/captcha at request time."""
    app.secret_key = app.secret_key or _env("COMMENTS_SECRET_KEY") or _env("SECRET_KEY")
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env("SESSION_COOKIE_SECURE", "1").lower() not in {"0", "false", "no"},
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
        MAX_CONTENT_LENGTH=app.config.get("MAX_CONTENT_LENGTH") or 64 * 1024,
    )
    _init_db()
    app.register_blueprint(bp, name="secure_comments_api", url_prefix="/api")
    app.register_blueprint(bp, name="secure_comments_stripped", url_prefix=None)
