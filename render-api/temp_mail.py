"""Temporary Mail relay blueprint.

The mailbox lives at the external provider (mail.tm). This blueprint is a thin,
stateless relay so the browser never needs a CORS grant from the provider.

Guarantees:
- Nothing is stored: no database, no files, no cookies, no server-side session.
- The inbox token travels only in the X-TempMail-Token request header, so it is
  absent from URLs, access logs and Referer headers.
- Every route is same-origin checked, rate limited per hashed IP, and answered
  with Cache-Control: no-store.
- Mail bodies are returned as plain text; the page renders them with textContent.
"""

import hashlib
import threading
import time
import urllib.parse

from flask import Blueprint, current_app, jsonify, request

import temp_mail_client as client

bp = Blueprint("temp_mail", __name__, url_prefix=None)

RATE_LOCK = threading.Lock()
RATE_LIMITS = {}
RATE_RULES = {
    "create": (3600, 5),
    "list": (60, 90),
    "read": (60, 60),
    "delete": (3600, 10),
}


def _client_ip():
    forwarded = request.headers.get("CF-Connecting-IP") or ""
    if forwarded:
        return forwarded.strip()
    return request.remote_addr or "0.0.0.0"


def _ip_key():
    secret = str(current_app.secret_key or "temp-mail")
    raw = secret + "|" + _client_ip()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _allowed(action):
    window, limit = RATE_RULES[action]
    now = time.time()
    key = action + ":" + _ip_key()
    with RATE_LOCK:
        recent = [t for t in RATE_LIMITS.get(key, []) if now - t < window]
        if len(recent) >= limit:
            RATE_LIMITS[key] = recent
            return False, int(window - (now - recent[0])) + 1
        recent.append(now)
        RATE_LIMITS[key] = recent
        if len(RATE_LIMITS) > 4000:
            for old_key, stamps in list(RATE_LIMITS.items()):
                if any(now - t < 3600 for t in stamps):
                    RATE_LIMITS[old_key] = [t for t in stamps if now - t < 3600]
                else:
                    RATE_LIMITS.pop(old_key, None)
    return True, 0


def _same_origin():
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


def _token():
    value = request.headers.get("X-TempMail-Token") or ""
    value = value.strip()
    if not value or len(value) > 2048:
        return ""
    if not all(ch.isalnum() or ch in "-._~+/=" for ch in value):
        return ""
    return value


def _fail(message, status):
    response = jsonify({"error": message})
    response.status_code = status
    response.headers["Cache-Control"] = "no-store"
    return response


def _ok(payload):
    response = jsonify(payload)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _guard(action):
    if not _same_origin():
        return _fail("origin_rejected", 403)
    allowed, retry_after = _allowed(action)
    if not allowed:
        response = _fail("rate_limited", 429)
        response.headers["Retry-After"] = str(retry_after)
        return response
    return None


def _provider_error(exc):
    status = exc.status if 400 <= getattr(exc, "status", 502) <= 599 else 502
    return _fail(exc.message, status)


@bp.route("/tempmail/inbox", methods=["POST"])
def create_inbox():
    blocked = _guard("create")
    if blocked:
        return blocked
    try:
        box = client.create_inbox()
    except client.TempMailError as exc:
        return _provider_error(exc)
    except Exception:
        return _fail("Provider temp mail gagal membuat inbox.", 502)
    # The password is returned once so the client can create a fresh session if
    # it reloads the page during the same visit; nothing is stored server-side.
    return _ok(
        {
            "address": box["address"],
            "password": box["password"],
            "token": box["token"],
            "accountId": box["accountId"],
            "provider": "mail.tm",
        }
    )


@bp.route("/tempmail/messages", methods=["GET"])
def messages():
    blocked = _guard("list")
    if blocked:
        return blocked
    token = _token()
    if not token:
        return _fail("missing_token", 401)
    try:
        page = int(request.args.get("page", "1") or "1")
    except ValueError:
        page = 1
    try:
        data = client.list_messages(token, page)
    except client.TempMailError as exc:
        return _provider_error(exc)
    except Exception:
        return _fail("Gagal membaca inbox.", 502)
    return _ok(data)


@bp.route("/tempmail/message/<message_id>", methods=["GET"])
def message(message_id):
    blocked = _guard("read")
    if blocked:
        return blocked
    token = _token()
    if not token:
        return _fail("missing_token", 401)
    try:
        data = client.get_message(token, message_id)
    except client.TempMailError as exc:
        return _provider_error(exc)
    except Exception:
        return _fail("Gagal membaca pesan.", 502)
    return _ok(data)


@bp.route("/tempmail/inbox/<account_id>", methods=["DELETE"])
def delete_inbox(account_id):
    blocked = _guard("delete")
    if blocked:
        return blocked
    token = _token()
    if not token:
        return _fail("missing_token", 401)
    try:
        data = client.delete_account(token, account_id)
    except client.TempMailError as exc:
        return _provider_error(exc)
    except Exception:
        return _fail("Gagal menghapus inbox.", 502)
    return _ok(data)


def register_temp_mail(app):
    if "temp_mail" in app.blueprints:
        return
    app.register_blueprint(bp)
