// Shared stream storage for Tupea Sports Live.
// Needs a D1 database bound as DB and a secret named PIN (4 digits).
const WINDOW_MS = 15 * 60 * 1000; // per-device lockout window
const PER_IP = 5;                 // wrong codes per device per window
const PER_DAY = 50;               // wrong codes from everyone per day

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
  });

async function setup(db) {
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS store (id INTEGER PRIMARY KEY, data TEXT NOT NULL, version INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, t INTEGER NOT NULL)")
  ]);
}

async function read(db) {
  const row = await db.prepare("SELECT data, version FROM store WHERE id = 1").first();
  return row ? { streams: JSON.parse(row.data), version: row.version } : { streams: null, version: 0 };
}

// Returns null if the code is right, otherwise an error response.
async function checkPin(request, env) {
  if (!/^\d{4}$/.test(env.PIN || "")) return json({ error: "PIN is not set up in Cloudflare." }, 500);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const now = Date.now();
  await env.DB.prepare("DELETE FROM attempts WHERE t < ?").bind(now - 86400000).run();

  // Reserve an attempt in one statement, so parallel guesses can't slip past the limit.
  const slot = await env.DB.prepare(
    "INSERT INTO attempts (ip, t) SELECT ?1, ?2 " +
    "WHERE (SELECT COUNT(*) FROM attempts WHERE ip = ?1 AND t > ?3) < ?4 " +
    "AND (SELECT COUNT(*) FROM attempts) < ?5"
  ).bind(ip, now, now - WINDOW_MS, PER_IP, PER_DAY).run();

  if (!slot.meta.changes) return json({ error: "Too many wrong codes. Try again later." }, 429);
  if (request.headers.get("X-Pin") !== env.PIN) return json({ error: "Wrong code." }, 401);

  await env.DB.prepare("DELETE FROM attempts WHERE id = ?").bind(slot.meta.last_row_id).run();
  return null;
}

const isWebUrl = (u) => typeof u === "string" && (u === "" || /^https?:\/\//i.test(u));

export async function onRequest({ request, env }) {
  if (!env.DB) return json({ error: "Database is not connected in Cloudflare." }, 500);
  await setup(env.DB);

  if (request.method === "GET") return json(await read(env.DB));
  if (request.method !== "POST" && request.method !== "PUT") return json({ error: "Method not allowed." }, 405);

  const denied = await checkPin(request, env);
  if (denied) return denied;
  if (request.method === "POST") return json({ ok: true }); // unlock check

  let body;
  try { body = await request.json(); } catch { return json({ error: "Bad request." }, 400); }
  const { streams, version } = body || {};
  if (!Array.isArray(streams) || streams.length > 100 || JSON.stringify(streams).length > 100000 ||
      !streams.every(s => s && typeof s.id === "string" && typeof s.title === "string" &&
                          typeof s.sport === "string" && isWebUrl(s.embedUrl))) {
    return json({ error: "That stream list isn't valid." }, 400);
  }

  // Only save if nobody else has saved since this device last loaded.
  const data = JSON.stringify(streams);
  const result = version === 0
    ? await env.DB.prepare("INSERT OR IGNORE INTO store (id, data, version) VALUES (1, ?, 1)").bind(data).run()
    : await env.DB.prepare("UPDATE store SET data = ?, version = version + 1 WHERE id = 1 AND version = ?").bind(data, version).run();

  if (!result.meta.changes) {
    return json({ error: "Another device saved first. The list was refreshed, so try again.", ...(await read(env.DB)) }, 409);
  }
  return json(await read(env.DB));
}
