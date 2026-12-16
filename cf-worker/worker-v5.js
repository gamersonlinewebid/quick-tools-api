/**
 * Quick Tools API Worker.
 *
 * Replaces the small cPanel endpoints that GitHub Pages cannot serve:
 *  - /api/tempmail/*   relay to mail.tm (provider keeps the mailbox)
 *  - /api/pwned-range/* proxy to the Have I Been Pwned range API
 *
 * The YouTube downloader stays on a separate Python service (Render),
 * because it needs yt-dlp and ffmpeg.
 */

const MAIL_BASE = "https://api.mail.tm";
const MAIL_UA = "QuickTools-TempMail/1.0 (+https://gamersonline.web.id/temp-mail.html)";
const MAX_BYTES = 512 * 1024;
const TIMEOUT_MS = 15000;

const ALLOWED_ORIGINS = new Set([
  "https://gamersonline.web.id",
  "https://www.gamersonline.web.id",
]);

function originAllowed(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  try {
    const url = new URL(origin);
    if (url.protocol === "https:" && url.hostname.endsWith(".gamersonline.web.id")) return true;
    if (url.hostname === "localhost" || url.hostname === "127.0.0.1") return true;
  } catch (_) {
    return false;
  }
  return false;
}

function cors(origin) {
  const headers = {};
  if (originAllowed(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
    headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS";
    headers["Access-Control-Allow-Headers"] = "Accept, Content-Type, X-TempMail-Token";
    headers["Access-Control-Max-Age"] = "86400";
  }
  return headers;
}

function json(payload, status = 200, origin = "") {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      ...cors(origin),
    },
  });
}

function fail(message, status, origin) {
  return json({ error: message }, status, origin);
}

function safeText(value, limit = 400) {
  if (typeof value !== "string") return "";
  let out = "";
  for (const ch of value) {
    const code = ch.codePointAt(0);
    if (ch === "\n" || ch === "\t" || code >= 32) out += ch;
  }
  return out.slice(0, limit);
}

function members(data) {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object" && Array.isArray(data["hydra:member"])) {
    return data["hydra:member"];
  }
  return null;
}

class ProviderError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.status = status;
  }
}

async function mailRequest(method, path, { token = "", payload = null } = {}) {
  const headers = { Accept: "application/json", "User-Agent": MAIL_UA };
  const init = { method, headers, signal: AbortSignal.timeout(TIMEOUT_MS) };
  if (payload !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(payload);
  }
  if (token) headers.Authorization = "Bearer " + token;

  let res;
  try {
    res = await fetch(MAIL_BASE + path, init);
  } catch (err) {
    if (err && err.name === "TimeoutError") {
      throw new ProviderError("Provider temp mail timeout. Coba lagi.", 504);
    }
    throw new ProviderError("Provider temp mail tidak bisa dihubungi. Coba lagi.", 502);
  }

  const raw = await res.text();
  if (raw.length > MAX_BYTES) throw new ProviderError("Respons provider terlalu besar.", 502);

  if (res.status === 401) throw new ProviderError("Sesi inbox sudah tidak valid. Buat alamat baru.", 401);
  if (res.status === 429) throw new ProviderError("Terlalu banyak permintaan ke provider. Tunggu sebentar.", 429);
  if (res.status >= 500) throw new ProviderError("Provider temp mail sedang gangguan. Coba lagi.", 502);
  if (res.status >= 400) {
    throw new ProviderError("Permintaan ditolak provider (" + res.status + "): " + raw.slice(0, 160), 400);
  }

  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch (_) {
    throw new ProviderError("Respons provider tidak valid.", 502);
  }
}

const LOCAL_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";

function randomLocalPart(length = 12) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = "gt";
  for (let i = 0; i < length; i++) out += LOCAL_ALPHABET[bytes[i] % LOCAL_ALPHABET.length];
  return out;
}

async function publicDomain() {
  const data = await mailRequest("GET", "/domains?page=1");
  const list = members(data);
  if (list === null) throw new ProviderError("Daftar domain provider tidak tersedia.", 502);
  for (const item of list) {
    if (item && item.isActive && !item.isPrivate && typeof item.domain === "string" && item.domain) {
      return item.domain;
    }
  }
  throw new ProviderError("Provider tidak punya domain aktif.", 502);
}

function validToken(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 2048 && /^[A-Za-z0-9._~+/=-]+$/.test(value);
}

async function handleTempMail(request, url, origin, segments) {
  const action = segments[1] || "";
  const rest = segments.slice(2);

  if (request.method === "POST" && action === "inbox" && rest.length === 0) {
    const domain = await publicDomain();
    const address = randomLocalPart() + "@" + domain;
    const password = crypto.randomUUID().replace(/-/g, "") + crypto.randomUUID().replace(/-/g, "");
    const account = await mailRequest("POST", "/accounts", { payload: { address, password } });
    const accountId = account && account.id;
    if (typeof accountId !== "string" || !accountId) throw new ProviderError("Gagal membuat inbox.", 502);
    const tokenData = await mailRequest("POST", "/token", { payload: { address, password } });
    const token = tokenData && tokenData.token;
    if (typeof token !== "string" || token.length < 20) throw new ProviderError("Gagal membuat sesi inbox.", 502);
    return json(
      { address, password, token, accountId, provider: "mail.tm" },
      200,
      origin,
    );
  }

  const token = (request.headers.get("X-TempMail-Token") || "").trim();
  if (!validToken(token)) return fail("missing_token", 401, origin);

  if (request.method === "GET" && action === "messages" && rest.length === 0) {
    const page = Math.min(Math.max(parseInt(url.searchParams.get("page") || "1", 10) || 1, 1), 20);
    const data = await mailRequest("GET", "/messages?page=" + page, { token });
    const list = members(data);
    if (list === null) throw new ProviderError("Respons inbox tidak valid.", 502);
    const messages = [];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const sender = item.from;
      messages.push({
        id: String(item.id || ""),
        from: safeText(sender && sender.address),
        subject: safeText(item.subject),
        intro: safeText(item.intro),
        createdAt: safeText(item.createdAt),
        seen: Boolean(item.seen),
      });
    }
    const total = data && typeof data === "object" ? data["hydra:totalItems"] : null;
    return json({ messages, total: Number.isInteger(total) ? total : messages.length }, 200, origin);
  }

  if (request.method === "GET" && action === "message" && rest.length === 1) {
    const id = rest[0];
    if (!/^[A-Za-z0-9]{1,64}$/.test(id)) return fail("ID pesan tidak valid.", 400, origin);
    const data = await mailRequest("GET", "/messages/" + encodeURIComponent(id), { token });
    if (!data || typeof data !== "object") throw new ProviderError("Pesan tidak bisa dibaca.", 502);
    const sender = data.from;
    return json(
      {
        id: safeText(data.id),
        from: safeText(sender && sender.address),
        subject: safeText(data.subject),
        createdAt: safeText(data.createdAt),
        text: safeText(data.text, 20000),
        htmlAvailable: Boolean(data.html),
      },
      200,
      origin,
    );
  }

  if (request.method === "DELETE" && action === "inbox" && rest.length === 1) {
    const id = rest[0];
    if (!/^[A-Za-z0-9]{1,64}$/.test(id)) return fail("ID akun tidak valid.", 400, origin);
    await mailRequest("DELETE", "/accounts/" + encodeURIComponent(id), { token });
    return json({ deleted: true }, 200, origin);
  }

  return fail("Not found", 404, origin);
}

async function handlePwned(segments, origin) {
  const prefix = segments[2] || "";
  if (!/^[A-Fa-f0-9]{5}$/.test(prefix)) return fail("Prefix tidak valid.", 400, origin);
  const res = await fetch("https://api.pwnedpasswords.com/range/" + prefix.toUpperCase(), {
    headers: { "User-Agent": "QuickTools/1.0", "Add-Padding": "true" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) return fail("Layanan cek password gagal.", 502, origin);
  return new Response(await res.text(), {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...cors(origin) },
  });
}

async function handleAi(request, env, origin, kind) {
  if (!env || !env.AI) return fail("Layanan AI belum aktif.", 503, origin);
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    body = {};
  }
  const text = String(body.text || "").slice(0, 6000);
  if (text.trim().length < 20) return fail("Teks terlalu pendek.", 400, origin);

  let system;
  let maxTokens;
  if (kind === "humanize") {
    const style = ["natural", "formal", "santai"].indexOf(body.style) >= 0 ? body.style : "natural";
    const strength = Math.min(Math.max(Number(body.strength) || 2, 1), 3);
    system =
      "Kamu editor bahasa Indonesia. Tulis ulang teks agar terasa alami seperti tulisan manusia: " +
      "variasi panjang kalimat, hindari frasa klise AI, jangan menambah fakta baru, pertahankan makna. " +
      "Gaya: " + style + ", agresivitas " + strength + "/3. Balas hanya teks hasilnya.";
    maxTokens = 1200;
  } else {
    const want = Math.min(Math.max(Number(body.sentences) || 5, 2), 12);
    system =
      "Ringkas teks berikut dalam bahasa Indonesia maksimal " + want + " kalimat. " +
      "Ambil inti terpenting, jangan menambah fakta, balas hanya ringkasannya.";
    maxTokens = 700;
  }

  try {
    const models = [
      "@cf/meta/llama-4-scout-17b-16e-instruct",
      "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
      "@cf/meta/llama-3.2-11b-vision-instruct",
    ];
    let out = null;
    let lastErr = null;
    for (const model of models) {
      try {
        out = await env.AI.run(model, {
          messages: [
            { role: "system", content: system },
            { role: "user", content: text },
          ],
          max_tokens: maxTokens,
        });
        if (out && (out.response || out.result)) break;
      } catch (err) {
        lastErr = err;
        out = null;
      }
    }
    const result = out && (out.response || out.result);
    if (!result) {
      return fail("AI gagal memproses: " + String((lastErr && lastErr.message) || "model tidak tersedia").slice(0, 120), 502, origin);
    }
    return json({ text: String(result).trim() }, 200, origin);
  } catch (err) {
    return fail("AI gagal memproses: " + String((err && err.message) || err).slice(0, 120), 502, origin);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors(origin) });
    }

    const segments = url.pathname.split("/").filter(Boolean);
    if (segments[0] !== "api") return fail("Not found", 404, origin);

    try {
      if (segments[1] === "tempmail") return await handleTempMail(request, url, origin, segments.slice(1));
      if (segments[1] === "pwned-range") return await handlePwned(segments, origin);
      if (segments[1] === "humanize" && request.method === "POST") return await handleAi(request, env, origin, "humanize");
      if (segments[1] === "summarize" && request.method === "POST") return await handleAi(request, env, origin, "summarize");
      return fail("Not found", 404, origin);
    } catch (err) {
      if (err instanceof ProviderError) return fail(err.message, err.status, origin);
      return fail("Terjadi kesalahan di layanan.", 502, origin);
    }
  },
};
