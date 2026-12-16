"""WSGI entry for the Render web service.

Runs the YouTube downloader and the temporary-mail relay (both need a real
server). The static site stays on GitHub Pages and the pwned-range proxy lives
on a Cloudflare Worker.

CORS is limited to the Quick Tools origins because the frontend is served
from gamersonline.web.id while this API runs on onrender.com.
"""

from flask import request

from app import app as flask_app
from temp_mail import register_temp_mail

register_temp_mail(flask_app)

ALLOWED_ORIGINS = {
    "https://gamersonline.web.id",
    "https://www.gamersonline.web.id",
}


def _origin_allowed(origin):
    if not origin:
        return False
    if origin in ALLOWED_ORIGINS:
        return True
    if origin.startswith("https://") and origin[8:].endswith(".gamersonline.web.id"):
        return True
    if origin.startswith("http://localhost") or origin.startswith("http://127.0.0.1"):
        return True
    return False


@flask_app.before_request
def _cors_preflight():
    if request.method == "OPTIONS":
        return flask_app.make_response(("", 204))
    return None


@flask_app.after_request
def _cors_headers(response):
    origin = request.headers.get("Origin", "")
    if _origin_allowed(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Accept, Content-Type, X-TempMail-Token"
        response.headers["Access-Control-Max-Age"] = "86400"
    return response


# gunicorn render_app:app
app = flask_app
