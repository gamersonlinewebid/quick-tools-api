"""Minimal, dependency-free client for the public mail.tm API.

Design rules:
- Standard library only (urllib) so the cPanel app needs no new package.
- Stateless: credentials and tokens live in the caller's memory only.
- No logging of addresses, passwords or tokens anywhere in this module.
- Hard limits on time, response size and accepted JSON shape.

The provider keeps the mailbox. This module only relays requests.
"""

import json
import secrets
import string
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://api.mail.tm"
USER_AGENT = "QuickTools-TempMail/1.0 (+https://gamersonline.web.id/temp-mail.html)"
TIMEOUT = 15
MAX_BYTES = 512 * 1024
LOCAL_ALPHABET = string.ascii_lowercase + string.digits


class TempMailError(Exception):
    """Provider or network failure with a safe, user-facing message."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.message = message
        self.status = status


def _request(method, path, token=None, payload=None, timeout=TIMEOUT):
    url = BASE_URL + path
    data = None
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BYTES + 1)
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(MAX_BYTES + 1)
        except Exception:
            pass
        status = exc.code
    except urllib.error.URLError:
        raise TempMailError("Provider temp mail tidak bisa dihubungi. Coba lagi.", 502)
    except TimeoutError:
        raise TempMailError("Provider temp mail timeout. Coba lagi.", 504)
    except OSError:
        raise TempMailError("Koneksi ke provider temp mail gagal.", 502)

    if len(raw) > MAX_BYTES:
        raise TempMailError("Respons provider terlalu besar.", 502)

    if status == 401:
        raise TempMailError("Sesi inbox sudah tidak valid. Buat alamat baru.", 401)
    if status == 429:
        raise TempMailError("Terlalu banyak permintaan ke provider. Tunggu sebentar.", 429)
    if status >= 500:
        raise TempMailError("Provider temp mail sedang gangguan. Coba lagi.", 502)
    if status >= 400:
        raise TempMailError("Permintaan ditolak provider.", 400)

    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise TempMailError("Respons provider tidak valid.", 502)


def _random_local_part(length=12):
    return "gt" + "".join(secrets.choice(LOCAL_ALPHABET) for _ in range(length))


def _members(data):
    """The API returns either a bare JSON array or a hydra collection."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        members = data.get("hydra:member")
        if isinstance(members, list):
            return members
    return None


def _public_domain():
    data = _request("GET", "/domains?page=1")
    members = _members(data)
    if members is None:
        raise TempMailError("Daftar domain provider tidak tersedia.", 502)
    for item in members:
        if not isinstance(item, dict):
            continue
        domain = item.get("domain")
        if item.get("isActive") and not item.get("isPrivate") and isinstance(domain, str) and domain:
            return domain
    raise TempMailError("Provider tidak punya domain aktif.", 502)


def create_inbox():
    """Create a throwaway mailbox. Returns address, password, token, account_id."""
    domain = _public_domain()
    address = _random_local_part() + "@" + domain
    password = secrets.token_urlsafe(24)
    account = _request("POST", "/accounts", payload={"address": address, "password": password})
    account_id = account.get("id") if isinstance(account, dict) else None
    if not isinstance(account_id, str) or not account_id:
        raise TempMailError("Gagal membuat inbox.", 502)
    token_data = _request("POST", "/token", payload={"address": address, "password": password})
    token = token_data.get("token") if isinstance(token_data, dict) else None
    if not isinstance(token, str) or len(token) < 20:
        raise TempMailError("Gagal membuat sesi inbox.", 502)
    return {
        "address": address,
        "password": password,
        "token": token,
        "accountId": account_id,
    }


def list_messages(token, page=1):
    page = max(1, min(int(page or 1), 20))
    data = _request("GET", "/messages?page=%d" % page, token=token)
    members = _members(data)
    if members is None:
        raise TempMailError("Respons inbox tidak valid.", 502)
    messages = []
    for item in members:
        if not isinstance(item, dict):
            continue
        sender = item.get("from")
        messages.append(
            {
                "id": str(item.get("id") or ""),
                "from": _safe_text(sender.get("address") if isinstance(sender, dict) else ""),
                "subject": _safe_text(item.get("subject")),
                "intro": _safe_text(item.get("intro")),
                "createdAt": _safe_text(item.get("createdAt")),
                "seen": bool(item.get("seen")),
            }
        )
    total = data.get("hydra:totalItems") if isinstance(data, dict) else None
    return {
        "messages": messages,
        "total": total if isinstance(total, int) else len(messages),
    }


def get_message(token, message_id):
    if not isinstance(message_id, str) or not message_id.isalnum() or len(message_id) > 64:
        raise TempMailError("ID pesan tidak valid.", 400)
    data = _request("GET", "/messages/" + urllib.parse.quote(message_id, safe=""), token=token)
    if not isinstance(data, dict):
        raise TempMailError("Pesan tidak bisa dibaca.", 502)
    sender = data.get("from")
    sender_addr = ""
    if isinstance(sender, dict):
        sender_addr = _safe_text(sender.get("address"))
    return {
        "id": _safe_text(data.get("id")),
        "from": sender_addr,
        "subject": _safe_text(data.get("subject")),
        "createdAt": _safe_text(data.get("createdAt")),
        "text": _safe_text(data.get("text"))[:20000],
        "htmlAvailable": bool(data.get("html")),
    }


def delete_account(token, account_id):
    if not isinstance(account_id, str) or not account_id.isalnum() or len(account_id) > 64:
        raise TempMailError("ID akun tidak valid.", 400)
    _request("DELETE", "/accounts/" + urllib.parse.quote(account_id, safe=""), token=token)
    return {"deleted": True}


def _safe_text(value, limit=400):
    if not isinstance(value, str):
        return ""
    # Strip control characters; the browser renders this with textContent only.
    cleaned = "".join(ch for ch in value if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    return cleaned[:limit]
