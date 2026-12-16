"""Quick Tools downloader API (Flask + yt-dlp + ffmpeg).

Runs as a cPanel Python (Passenger) application mounted at /api.
Routes are registered both with and without the /api prefix so the app works
whether Passenger strips the mount point or not.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid

import yt_dlp
from flask import Flask, Response, jsonify, request, send_file

try:
    import imageio_ffmpeg

    FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
except Exception:  # pragma: no cover - ffmpeg optional
    FFMPEG = None

app = Flask(__name__)
application = app

VIDEO_ID = re.compile(r"^[A-Za-z0-9_-]{11}$")
ALLOWED_HEIGHTS = {144, 240, 360, 480, 720, 1080, 1440, 2160}
ALLOWED_BITRATES = {64, 128, 192, 320}

APP_DIR = os.path.dirname(os.path.abspath(__file__))
TMP_ROOT = os.path.join(APP_DIR, "tmp_downloads")
os.makedirs(TMP_ROOT, exist_ok=True)

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
RANGE_CHUNK = 1024 * 1024
JOB_TTL = 1800
INFO_CACHE = {}
JOB_META = "job.json"
CLIENT = "android_vr"
INFO_TTL = 300
PWNED_PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")
PWNED_CACHE = {}


def valid_id(value):
    return bool(value) and bool(VIDEO_ID.match(value))


def get_proxy():
    proxy = (os.environ.get("YTDL_PROXY") or "").strip()
    if not proxy:
        pfile = os.path.join(APP_DIR, "proxy.txt")
        if os.path.isfile(pfile):
            try:
                with open(pfile, "r", encoding="utf-8") as fh:
                    proxy = fh.read().strip()
            except OSError:
                proxy = ""
    return proxy or None


def base_opts(extra=None):
    opts = {
        "quiet": True,
        "no_warnings": True,
        "noplaylist": True,
        "socket_timeout": 30,
        "retries": 2,
        "nocheckcertificate": True,
        "extractor_args": {"youtube": {"player_client": [CLIENT]}},
    }
    cookie_file = os.path.join(APP_DIR, "cookies.txt")
    if os.path.isfile(cookie_file):
        opts["cookiefile"] = cookie_file
    proxy = get_proxy()
    if proxy:
        opts["proxy"] = proxy
    if FFMPEG:
        opts["ffmpeg_location"] = FFMPEG
    if extra:
        opts.update(extra)
    return opts


def fmt_height(fmt):
    try:
        return int(fmt.get("height") or 0)
    except (TypeError, ValueError):
        return 0


def pick_streams(formats, want_height=None):
    """Return (video, audio) format dicts for a muxed mp4 download."""
    video = [f for f in formats if (f.get("vcodec") or "none") != "none"]
    audio = [f for f in formats if (f.get("acodec") or "none") != "none"]

    video_only = [f for f in video if (f.get("acodec") or "none") == "none"]
    audio_only = [f for f in audio if (f.get("vcodec") or "none") == "none"]

    chosen_video = None
    if video_only:
        pool = video_only
        if want_height:
            capped = [f for f in pool if fmt_height(f) and fmt_height(f) <= want_height]
            if capped:
                pool = capped
        avc = [f for f in pool if (f.get("vcodec") or "").startswith("avc1")]
        pool = avc or pool
        chosen_video = max(pool, key=fmt_height)
    else:
        muxed = [f for f in video if (f.get("acodec") or "none") != "none"]
        if want_height:
            capped = [f for f in muxed if fmt_height(f) and fmt_height(f) <= want_height]
            if capped:
                muxed = capped
        chosen_video = max(muxed, key=fmt_height) if muxed else None

    chosen_audio = None
    if audio_only:
        m4a = [f for f in audio_only if (f.get("ext") or "") in ("m4a", "mp4")]
        chosen_audio = max(m4a or audio_only, key=lambda f: f.get("abr") or 0)

    return chosen_video, chosen_audio


DEBUG_LOG = os.path.join(os.path.dirname(APP_DIR), "public_html", "dbg_fetch.log")


def log_fetch(workdir, message):
    for path in (os.path.join(workdir, "fetch.log"), DEBUG_LOG):
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write("%.0f %s\n" % (time.time(), message))
        except OSError:
            pass


def _urlopen(req, timeout=45):
    proxy = get_proxy()
    if proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def fetch_ranged(url, dest, expected=None, on_progress=None, retries=4):
    """Download a URL using HTTP Range chunks (plain requests get 403 on YouTube)."""
    pos = 0
    total = expected
    attempt = 0
    with open(dest, "wb") as fh:
        while True:
            if total is not None and pos >= total:
                break
            end = pos + RANGE_CHUNK - 1
            headers = {"User-Agent": UA, "Range": "bytes=%d-%d" % (pos, end)}
            req = urllib.request.Request(url, headers=headers)
            try:
                with _urlopen(req, timeout=45) as resp:
                    status = resp.status
                    log_fetch(os.path.dirname(dest), "range %d-%d -> %s" % (pos, end, status))
                    ctype = resp.headers.get("Content-Type") or ""
                    if status == 200:
                        while True:
                            block = resp.read(1 << 16)
                            if not block:
                                break
                            fh.write(block)
                            pos += len(block)
                            if on_progress and total:
                                on_progress(min(pos / total, 1.0))
                        total = pos
                        break
                    if "text/html" in ctype:
                        raise RuntimeError("received HTML instead of media")
                    while True:
                        block = resp.read(1 << 16)
                        if not block:
                            break
                        fh.write(block)
                        pos += len(block)
                        if on_progress and total:
                            on_progress(min(pos / total, 1.0))
                    crange = resp.headers.get("Content-Range") or ""
                    if "/" in crange:
                        tail = crange.rsplit("/", 1)[-1].strip()
                        if tail.isdigit():
                            total = int(tail)
            except Exception as exc:
                attempt += 1
                log_fetch(os.path.dirname(dest), "range %d-%d attempt %d FAIL %s | %s" % (
                    pos, end, attempt, str(exc)[:80], url[:160]))
                if attempt >= retries:
                    raise RuntimeError(str(exc)[:200])
                time.sleep(1.5 * attempt)
                continue
            attempt = 0
            if total is None:
                break
    if total is not None and pos < total:
        raise RuntimeError("incomplete download (%d/%d bytes)" % (pos, total))
    return pos


def run_ffmpeg(args, timeout=600):
    if not FFMPEG:
        raise RuntimeError("ffmpeg is not available on the server")
    cmd = [FFMPEG, "-y", "-hide_banner", "-loglevel", "error"] + args
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or b"").decode("utf-8", "ignore")[-300:] or "ffmpeg failed")


def safe_name(title, ext):
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", title or "download").strip(" .")
    return (name[:90] or "download") + "." + ext


def extract(vid, fresh=False):
    cached = None if fresh else INFO_CACHE.get(vid)
    if cached and time.time() - cached[0] < INFO_TTL:
        return cached[1]

    url = "https://www.youtube.com/watch?v=" + vid
    last = None
    for client in ("android_vr", "android"):
        try:
            with yt_dlp.YoutubeDL(base_opts({
                "skip_download": True,
                "extractor_args": {"youtube": {"player_client": [client]}},
            })) as ydl:
                meta = ydl.extract_info(url, download=False)
            INFO_CACHE[vid] = (time.time(), meta)
            return meta
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise last


def cleanup_old(max_age=JOB_TTL):
    now = time.time()
    try:
        entries = os.listdir(TMP_ROOT)
    except OSError:
        return
    for name in entries:
        path = os.path.join(TMP_ROOT, name)
        try:
            if now - os.path.getmtime(path) > max_age:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass


def job_dir(job_id):
    return os.path.join(TMP_ROOT, job_id)


def write_job(job):
    path = os.path.join(job["workdir"], JOB_META)
    tmp = path + ".tmp"
    data = {k: v for k, v in job.items() if k != "workdir"}
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def read_job(job_id):
    if not re.match(r"^[a-f0-9]{32}$", job_id or ""):
        return None
    path = os.path.join(job_dir(job_id), JOB_META)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            job = json.load(fh)
    except (OSError, ValueError):
        return None
    job["workdir"] = job_dir(job_id)
    return job


def job_public(job):
    return {
        "id": job["id"],
        "state": job["state"],
        "progress": round(job.get("progress", 0), 3),
        "error": job.get("error"),
        "filename": job.get("filename"),
        "size": job.get("size", 0),
        "title": job.get("title", ""),
        "blocked": bool(job.get("blocked")),
    }


def run_job(job_id):
    job = read_job(job_id)
    if not job:
        return
    workdir = job["workdir"]
    last = {"t": 0.0}

    def save(force=False):
        now = time.time()
        if force or now - last["t"] > 1.0:
            last["t"] = now
            try:
                write_job(job)
            except OSError:
                pass

    def progress(value):
        job["progress"] = value
        save()
    try:
        job["state"] = "fetching"
        save(True)
        meta = extract(job["vid"])
        formats = meta.get("formats") or []
        title = meta.get("title") or "YouTube video"
        job["title"] = title

        if job["kind"] == "mp3":
            _, audio = pick_streams(formats)
            if not audio:
                raise RuntimeError("No audio stream available for this video")
            audio_path = os.path.join(workdir, "audio." + (audio.get("ext") or "m4a"))
            fetch_ranged(audio["url"], audio_path, expected=audio.get("filesize") or audio.get("filesize_approx"),
                         on_progress=lambda p: progress(p * 0.9))
            job["state"] = "converting"
            job["progress"] = 0.92
            save(True)
            out = os.path.join(workdir, "out.mp3")
            run_ffmpeg(["-i", audio_path, "-vn", "-c:a", "libmp3lame", "-b:a", "%dk" % job["bitrate"], out])
            job["size"] = os.path.getsize(out)
            job["file"] = out
            job["filename"] = safe_name(title, "mp3")
        else:
            video, audio = pick_streams(formats, job["height"])
            if not video:
                raise RuntimeError("No video stream available for this video")
            vpath = os.path.join(workdir, "video." + (video.get("ext") or "mp4"))
            fetch_ranged(video["url"], vpath, expected=video.get("filesize") or video.get("filesize_approx"),
                         on_progress=lambda p: progress(p * 0.7))
            has_audio = (video.get("acodec") or "none") != "none"
            if audio and not has_audio:
                apath = os.path.join(workdir, "audio." + (audio.get("ext") or "m4a"))
                fetch_ranged(audio["url"], apath, expected=audio.get("filesize") or audio.get("filesize_approx"),
                             on_progress=lambda p: progress(0.7 + p * 0.2))
                job["state"] = "converting"
                job["progress"] = 0.92
                save(True)
                out = os.path.join(workdir, "out.mp4")
                run_ffmpeg(["-i", vpath, "-i", apath, "-c", "copy", "-movflags", "+faststart", out])
            else:
                out = os.path.join(workdir, "out.mp4")
                run_ffmpeg(["-i", vpath, "-c", "copy", "-movflags", "+faststart", out])
            job["size"] = os.path.getsize(out)
            job["file"] = out
            job["filename"] = safe_name(title, "mp4")

        job["state"] = "ready"
        job["progress"] = 1.0
        job["finished"] = time.time()
        save(True)
        for name in os.listdir(workdir):
            if name.startswith(("video.", "audio.")):
                try:
                    os.remove(os.path.join(workdir, name))
                except OSError:
                    pass
    except Exception as exc:  # noqa: BLE001
        message = str(exc)
        job["state"] = "error"
        if "403" in message:
            job["error"] = ("YouTube blocked this download from the server (403). "
                            "Use the yt-dlp command on your own device instead.")
            job["blocked"] = True
        else:
            job["error"] = message[:300] or "Download failed"
        job["progress"] = 0.0
        save(True)


@app.route("/health")
@app.route("/api/health")
def health():
    return jsonify({
        "ok": True,
        "ffmpeg": bool(FFMPEG),
        "yt_dlp": getattr(yt_dlp.version, "__version__", "unknown"),
        "jobs": len([n for n in os.listdir(TMP_ROOT) if len(n) == 32]) if os.path.isdir(TMP_ROOT) else 0,
    })


@app.route("/pwned-range/<prefix>")
@app.route("/api/pwned-range/<prefix>")
def pwned_range(prefix):
    # Same-origin fallback for browsers/networks that block the HIBP domain.
    # Only the 5-char SHA-1 prefix ever arrives here (k-anonymity); the
    # password and the remaining suffix never leave the visitor's browser.
    prefix = (prefix or "").strip().upper()
    if not PWNED_PREFIX_RE.match(prefix):
        return jsonify({"error": "prefix tidak valid"}), 400
    cached = PWNED_CACHE.get(prefix)
    if cached:
        return Response(cached, mimetype="text/plain; charset=utf-8")
    try:
        req = urllib.request.Request(
            "https://api.pwnedpasswords.com/range/" + prefix,
            headers={"User-Agent": UA, "Accept": "text/plain"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8", "ignore")
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": "upstream gagal: %s" % str(exc)[:120]}), 502
    if len(PWNED_CACHE) >= 256:
        PWNED_CACHE.clear()
    PWNED_CACHE[prefix] = body
    return Response(body, mimetype="text/plain; charset=utf-8")


def _shorten_remote(target):
    errors = []

    # spoo.me
    try:
        body = urllib.parse.urlencode({"url": target}).encode("utf-8")
        req = urllib.request.Request(
            "https://spoo.me/",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": UA,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        short = (data.get("short_url") or "").strip()
        if short.startswith("http://"):
            short = "https://" + short[7:]
        if short.startswith("https://"):
            return short
        errors.append("spoo.me: unexpected response")
    except Exception as exc:  # noqa: BLE001
        errors.append("spoo.me: %s" % str(exc)[:80])

    # da.gd
    try:
        req = urllib.request.Request(
            "https://da.gd/shorten?url=" + urllib.parse.quote(target, safe=""),
            headers={"User-Agent": UA},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            short = resp.read().decode("utf-8", "ignore").strip()
        if re.match(r"^https://[^\s]+$", short):
            return short
        errors.append("da.gd: unexpected response")
    except Exception as exc:  # noqa: BLE001
        errors.append("da.gd: %s" % str(exc)[:80])

    # is.gd
    try:
        req = urllib.request.Request(
            "https://is.gd/create.php?format=simple&url=" + urllib.parse.quote(target, safe=""),
            headers={"User-Agent": UA},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            short = resp.read().decode("utf-8", "ignore").strip()
        if re.match(r"^https://[^\s]+$", short):
            return short
        errors.append("is.gd: %s" % short[:80])
    except Exception as exc:  # noqa: BLE001
        errors.append("is.gd: %s" % str(exc)[:80])

    raise RuntimeError("; ".join(errors)[:240] or "all providers failed")


@app.route("/shorten", methods=["GET", "POST"])
@app.route("/api/shorten", methods=["GET", "POST"])
def shorten():
    target = (request.args.get("url") or "").strip()
    if not target and request.is_json:
        target = ((request.get_json(silent=True) or {}).get("url") or "").strip()
    if not target:
        target = (request.form.get("url") or "").strip()
    if not target:
        return jsonify({"error": "Missing url"}), 400
    if not re.match(r"^https?://", target, re.I):
        target = "https://" + target
    try:
        parsed = urllib.parse.urlparse(target)
    except Exception:
        return jsonify({"error": "Invalid URL"}), 400
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return jsonify({"error": "Invalid URL"}), 400
    try:
        short = _shorten_remote(target)
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": "Could not shorten: %s" % str(exc)[:200]}), 502
    return jsonify({"short_url": short, "original_url": target})


@app.route("/info")
@app.route("/api/info")
def info():
    vid = (request.args.get("v") or "").strip()
    if not valid_id(vid):
        return jsonify({"error": "Invalid video id"}), 400
    try:
        meta = extract(vid)
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": "Could not read that video: " + str(exc)[:200]}), 502

    formats = meta.get("formats") or []
    heights = set()
    for fmt in formats:
        h = fmt_height(fmt)
        if h and (fmt.get("vcodec") or "none") != "none" and h in ALLOWED_HEIGHTS:
            heights.add(h)

    payload = {
        "id": vid,
        "title": meta.get("title") or "YouTube video",
        "duration": meta.get("duration") or 0,
        "uploader": meta.get("uploader") or "",
        "thumbnail": meta.get("thumbnail") or ("https://i.ytimg.com/vi/%s/hqdefault.jpg" % vid),
        "heights": sorted(heights),
        "mp3_bitrates": sorted(ALLOWED_BITRATES),
    }
    return jsonify(payload)


@app.route("/job", methods=["POST"])
@app.route("/api/job", methods=["POST"])
def create_job():
    data = request.get_json(silent=True) or request.form or {}
    vid = (data.get("v") or "").strip()
    kind = (data.get("type") or "mp4").strip().lower()
    if not valid_id(vid):
        return jsonify({"error": "Invalid video id"}), 400
    if kind not in ("mp3", "mp4"):
        return jsonify({"error": "Invalid format"}), 400

    try:
        height = int(data.get("q") or 0)
    except (TypeError, ValueError):
        height = 0
    try:
        bitrate = int(data.get("q") or 0)
    except (TypeError, ValueError):
        bitrate = 0
    if kind == "mp4" and height not in ALLOWED_HEIGHTS:
        height = 720
    if kind == "mp3" and bitrate not in ALLOWED_BITRATES:
        bitrate = 192

    cleanup_old()
    job_id = uuid.uuid4().hex
    workdir = os.path.join(TMP_ROOT, job_id)
    os.makedirs(workdir, exist_ok=True)
    job = {
        "id": job_id,
        "vid": vid,
        "kind": kind,
        "height": height,
        "bitrate": bitrate,
        "state": "queued",
        "progress": 0.0,
        "workdir": workdir,
        "created": time.time(),
    }
    write_job(job)
    worker = os.path.join(APP_DIR, "worker.py")
    try:
        subprocess.Popen(
            [sys.executable, worker, job_id],
            cwd=APP_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except Exception as exc:  # noqa: BLE001
        job["state"] = "error"
        job["error"] = "Could not start worker: %s" % exc
        write_job(job)
    return jsonify(job_public(job)), 202


@app.route("/job/<job_id>")
@app.route("/api/job/<job_id>")
def job_status(job_id):
    job = read_job(job_id)
    if not job:
        return jsonify({"error": "Unknown job"}), 404
    return jsonify(job_public(job))


@app.route("/file/<job_id>")
@app.route("/api/file/<job_id>")
def job_file(job_id):
    job = read_job(job_id)
    if not job or job.get("state") != "ready" or not os.path.isfile(job.get("file", "")):
        return jsonify({"error": "File not ready"}), 404

    path = job["file"]
    filename = job["filename"]
    mimetype = "audio/mpeg" if job["kind"] == "mp3" else "video/mp4"

    return send_file(path, as_attachment=True, download_name=filename, mimetype=mimetype)


# Secure comments + optional OAuth login (no login required + anti-bot + moderation).
from comments import register_comments

register_comments(app)


@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(405)
def not_allowed(_):
    return jsonify({"error": "Method not allowed"}), 405
