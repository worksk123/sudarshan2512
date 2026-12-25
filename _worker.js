// Telegram join request -> Meta Conversions API
// Secrets: BOT_TOKEN, META_TOKEN, ADMIN_KEY   Var: PIXEL_ID   D1 binding: DB
const GRAPH = "v24.0", EVENT = "Subscribe";
const now = () => Date.now();
const json = (o, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const sha = async s => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, "0")).join("");
// comparing fixed-length hashes avoids leaking the secret through timing
const same = async (a, b) => !!a && !!b && (await sha(a)) === (await sha(b));
const log = (msg, x = {}) => console.log(JSON.stringify({ msg, ...x }));

const getS = async (env, k) => (await env.DB.prepare("SELECT v FROM settings WHERE k=?").bind(k).first())?.v ?? null;
const setS = (env, k, v) => env.DB.prepare("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(k, v).run();

async function tg(env, method, body) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const d = await r.json();
  if (!d.ok) throw new Error(`Telegram ${method}: ${d.description}`);
  return d.result;
}
const newLink = async (env, chat, name) => (await tg(env, "createChatInviteLink", { chat_id: chat, name, creates_join_request: true })).invite_link;

async function apiLink(req, env) {
  if (req.headers.get("origin") !== new URL(req.url).origin) return json({ error: "origin" }, 403);
  const b = await req.json().catch(() => ({}));
  const s = (v, n) => typeof v === "string" && v ? v.slice(0, n) : null;
  const old = s(b.vid, 40) && await env.DB.prepare("SELECT vid,link FROM visitors WHERE vid=?").bind(s(b.vid, 40)).first();
  const t = now(), fbclid = s(b.fbclid, 500);
  const fbc = fbclid ? (s(b.fbc, 600)?.endsWith("." + fbclid) ? s(b.fbc, 600) : `fb.1.${t}.${fbclid}`) : s(b.fbc, 600);
  const ip = req.headers.get("cf-connecting-ip"), ua = s(req.headers.get("user-agent"), 500);
  if (old) {
    await env.DB.prepare("UPDATE visitors SET fbc=COALESCE(?,fbc),fbp=COALESCE(?,fbp),ip=?,ua=? WHERE vid=?").bind(fbc, s(b.fbp, 200), ip, ua, old.vid).run();
    return json(old);
  }
  const chat = await getS(env, "chat_id"), fallback = await getS(env, "fallback");
  if (!chat) return json({ error: "setup" }, 503);
  const n = await env.DB.prepare("SELECT COUNT(*) n FROM visitors WHERE ip=? AND created>?").bind(ip, t - 600000).first();
  try {
    if (n.n >= 20) throw new Error("ip limit");
    const vid = crypto.randomUUID(), link = await newLink(env, chat, vid.slice(0, 32));
    await env.DB.prepare("INSERT INTO visitors VALUES(?,?,?,?,?,?,?,?)").bind(vid, link, fbc, s(b.fbp, 200), ip, ua, new URL(req.url).origin + "/", t).run();
    return json({ vid, link });
  } catch (e) {
    log("link_failed", { error: String(e) });
    return fallback ? json({ link: fallback }) : json({ error: "link" }, 503);
  }
}

async function sendMeta(env, chat, user) {
  const r = await env.DB.prepare("SELECT r.*,v.fbc,v.fbp,v.ip,v.ua,v.url FROM requests r JOIN visitors v ON v.vid=r.vid WHERE r.chat_id=? AND r.user_id=?").bind(chat, user).first();
  if (!r) return;
  try {
    const user_data = { external_id: [await sha(r.vid)] };
    for (const [k, v] of [["fbc", r.fbc], ["fbp", r.fbp], ["client_ip_address", r.ip], ["client_user_agent", r.ua]]) if (v) user_data[k] = v;
    const body = { data: [{ event_name: EVENT, event_time: Math.floor(r.created / 1000), event_id: r.event_id, action_source: "website", event_source_url: r.url, user_data }] };
    const test = await getS(env, "test_code");
    if (test) body.test_event_code = test;
    const res = await fetch(`https://graph.facebook.com/${GRAPH}/${env.PIXEL_ID}/events`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${env.META_TOKEN}` }, body: JSON.stringify(body) });
    const d = await res.json();
    if (!res.ok || d.events_received !== 1) throw new Error(d.error?.message || `HTTP ${res.status}`);
    await env.DB.prepare("UPDATE requests SET status='sent',error=NULL,attempts=attempts+1 WHERE chat_id=? AND user_id=?").bind(chat, user).run();
  } catch (e) {
    log("meta_failed", { error: String(e) });
    await env.DB.prepare("UPDATE requests SET error=?,attempts=attempts+1 WHERE chat_id=? AND user_id=?").bind(String(e).slice(0, 300), chat, user).run();
  }
}

// Pages has no cron, so failed events are retried when the next update or admin visit arrives
async function retry(env) {
  const { results } = await env.DB.prepare("SELECT chat_id,user_id FROM requests WHERE status='pending' AND attempts<50 AND created<? AND created>? LIMIT 20").bind(now() - 120000, now() - 6 * 864e5).all();
  for (const r of results) await sendMeta(env, r.chat_id, r.user_id);
}

async function webhook(req, env, ctx) {
  if (!env.BOT_TOKEN || !await same(req.headers.get("x-telegram-bot-api-secret-token"), await sha("wh:" + env.BOT_TOKEN))) return json({}, 403);
  const u = await req.json(), chat = await getS(env, "chat_id");
  const m = u.my_chat_member;
  if (m && !chat && m.chat.type === "channel" && m.new_chat_member.status === "administrator" && m.new_chat_member.can_invite_users) {
    const fallback = await newLink(env, m.chat.id, "fallback");
    await setS(env, "fallback", fallback);
    await setS(env, "chat_title", m.chat.title);
    await setS(env, "chat_id", String(m.chat.id));
  }
  const j = u.chat_join_request;
  if (j && String(j.chat.id) === chat) {
    const v = j.invite_link && await env.DB.prepare("SELECT vid FROM visitors WHERE link=?").bind(j.invite_link.invite_link).first();
    const uid = String(j.from.id);
    const ins = await env.DB.prepare("INSERT OR IGNORE INTO requests(chat_id,user_id,vid,event_id,status,created) VALUES(?,?,?,?,?,?)")
      .bind(chat, uid, v?.vid ?? null, await sha(`${chat}:${uid}`), v ? "pending" : "untracked", j.date * 1000).run();
    if (ins.meta.changes && v) ctx.waitUntil(sendMeta(env, chat, uid));
  }
  ctx.waitUntil(retry(env));
  return json({ ok: true });
}

async function admin(req, env) {
  const H = { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex", "x-frame-options": "DENY" };
  const wrap = h => new Response(`<!doctype html><meta name=viewport content="width=device-width"><title>Tracking</title><style>body{font:16px system-ui;max-width:560px;margin:32px auto;padding:0 16px}input,button{font:inherit;padding:10px;margin:4px 0;width:100%;box-sizing:border-box}td{padding:8px;border-bottom:1px solid #ddd}table{width:100%}</style>${h}`, { headers: H });
  if (req.method !== "POST") return wrap(`<h1>Login</h1><form method=post><input type=password name=key placeholder="ADMIN_KEY" required><button>Open</button></form>`);
  const f = await req.formData(), key = f.get("key");
  if (!await same(key, env.ADMIN_KEY)) return wrap("<p>Galat key.</p>");
  await retry(env);
  let note = "";
  try {
    if (f.get("do") === "setup") {
      await env.DB.prepare("DELETE FROM settings WHERE k IN ('chat_id','chat_title','fallback')").run();
      await tg(env, "setWebhook", { url: new URL(req.url).origin + "/tg", secret_token: await sha("wh:" + env.BOT_TOKEN), allowed_updates: ["chat_join_request", "my_chat_member"] });
      note = "Bot connect ho gaya. Ab bot ko channel se hata kar dobara admin banao (Invite Users on), phir Refresh.";
    }
    if (f.get("do") === "test") { await setS(env, "test_code", String(f.get("code") || "").trim()); note = "Test code save ho gaya."; }
  } catch (e) { note = String(e.message); }
  const q = async s => (await env.DB.prepare(s).first()).n;
  const rows = [["Channel", await getS(env, "chat_title") || "connect nahi"], ["Button clicks (alag log)", await q("SELECT COUNT(*) n FROM visitors")], ["Total requests", await q("SELECT COUNT(*) n FROM requests")], ["Page se aayi requests", await q("SELECT COUNT(*) n FROM requests WHERE vid IS NOT NULL")], ["Meta ko bheji", await q("SELECT COUNT(*) n FROM requests WHERE status='sent'")], ["Pending", await q("SELECT COUNT(*) n FROM requests WHERE status='pending'")]];
  const err = await env.DB.prepare("SELECT error FROM requests WHERE status='pending' AND error IS NOT NULL ORDER BY created DESC LIMIT 1").first();
  const k = `<input type=hidden name=key value="${esc(key)}">`;
  return wrap(`<h1>Tracking</h1><p><b>${esc(note)}</b></p><table>${rows.map(r => `<tr><td>${r[0]}<td><b>${esc(r[1])}</b>`).join("")}</table>${err ? `<p>Error: ${esc(err.error)}</p>` : ""}<form method=post>${k}<button>Refresh</button></form><form method=post>${k}<input type=hidden name=do value=setup><button>Bot connect karo</button></form><form method=post>${k}<input type=hidden name=do value=test><input name=code value="${esc(await getS(env, "test_code"))}" placeholder="Test event code (live par khaali)"><button>Save test code</button></form>`);
}

export default {
  async fetch(req, env, ctx) {
    const p = new URL(req.url).pathname;
    try {
      if (p === "/api/link" && req.method === "POST") return await apiLink(req, env);
      if (p === "/tg" && req.method === "POST") return await webhook(req, env, ctx);
      if (p === "/admin") return await admin(req, env);
      return env.ASSETS.fetch(req);
    } catch (e) { log("error", { path: p, error: String(e) }); return json({ error: "server" }, 500); }
  }
};
