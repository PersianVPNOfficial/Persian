// persian accounts and subscriptions (Cloudflare Worker + D1 bound as DB).
// Secrets: ADMIN_KEY (at least 12 characters), PAY_INFO (payment instructions shown to users).
const PLANS = { d7: [7, 30000], d30: [30, 70000], d60: [60, 120000], m6: [180, 300000], y1: [365, 500000] };
const DAY = 86400000, REAUTH = 14 * DAY;
let ready = false;

async function setup(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, recovery TEXT NOT NULL, sub_until INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, auth_at INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS codes (code TEXT PRIMARY KEY, percent INTEGER NOT NULL, uses INTEGER NOT NULL)'),
    db.prepare("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, plan TEXT NOT NULL, price INTEGER NOT NULL, code TEXT, status TEXT NOT NULL DEFAULT 'pending', created INTEGER NOT NULL)"),
    db.prepare('CREATE TABLE IF NOT EXISTS limits (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS trials (device TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, created INTEGER NOT NULL)')
  ]);
  for (const column of ['orders ADD COLUMN ref TEXT', 'orders ADD COLUMN card TEXT', 'users ADD COLUMN ref_by INTEGER', 'users ADD COLUMN rewarded INTEGER NOT NULL DEFAULT 0']) {
    try { await db.prepare('ALTER TABLE ' + column).run(); } catch (e) { if (!String(e).includes('duplicate')) throw e; }
  }
  // An order without a receipt is only a draft; the admin never sees it.
  await db.prepare("UPDATE orders SET status = 'draft' WHERE status = 'pending' AND ref IS NULL").run();
  ready = true;
}

const hex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');
const random = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
async function derive(secret, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), 'PBKDF2', false, ['deriveBits']);
  // Kept low on purpose: the free plan allows very little CPU time per request.
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 15000 }, key, 256));
}
const seal = async secret => { const salt = random(16); return salt + ':' + await derive(secret, salt); };
const check = async (secret, stored) => { const [salt, h] = stored.split(':'); return await derive(secret, salt) === h; };

class Fail extends Error { constructor(code, status = 400) { super(code); this.status = status; } }

async function limit(db, k, max) {
  const now = Date.now();
  const row = await db.prepare('INSERT INTO limits (k, n, reset) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN reset < ?3 THEN 1 ELSE n + 1 END, reset = CASE WHEN reset < ?3 THEN ?2 ELSE reset END RETURNING n')
    .bind(k, now + 15 * 60000, now).first();
  if (row.n > max) throw new Fail('slow', 429);
}
async function session(db, userId) {
  const token = random(32);
  await db.prepare('INSERT INTO sessions (token, user_id, auth_at) VALUES (?, ?, ?)').bind(await sha(token), userId, Date.now()).run();
  return token;
}
async function user(db, request) {
  const token = (request.headers.get('Authorization') || '').replace('Bearer ', '');
  const row = token && await db.prepare('SELECT u.*, s.auth_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?').bind(await sha(token)).first();
  if (!row || Date.now() - row.auth_at > REAUTH) throw new Fail('auth', 401);
  return row;
}
const info = u => ({ username: u.username, subUntil: u.sub_until, authUntil: u.auth_at + REAUTH, now: Date.now() });
const cleanName = v => String(v || '').trim().toLowerCase();
const cleanCode = v => String(v || '').trim().toUpperCase();
function password(v) { v = String(v || ''); if (v.length < 8 || v.length > 100) throw new Fail('password'); return v; }
const digits = v => String(v || '').replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\s/g, '');
async function discount(db, code) {
  const c = await db.prepare('SELECT * FROM codes WHERE code = ? AND uses > 0').bind(code).first();
  if (!c) throw new Fail('code');
  return c.percent;
}
const extendAll = (db, days) => db.prepare('UPDATE users SET sub_until = MAX(sub_until, ?) + ?').bind(Date.now(), days * DAY).run();
const newRecovery = () => random(8).toUpperCase().match(/.{4}/g).join('-');

async function handle(path, body, request, env) {
  const db = env.DB, ip = request.headers.get('CF-Connecting-IP') || 'x';
  await setup(db);

  if (path === '/register') {
    await limit(db, 'reg:' + ip, 10);
    const name = cleanName(body.username), pass = password(body.password), recovery = newRecovery();
    if (!/^[a-z0-9_]{4,24}$/.test(name)) throw new Fail('username');
    const invite = cleanName(body.ref);
    const host = invite ? await db.prepare('SELECT id FROM users WHERE username = ?').bind(invite).first() : null;
    if (invite && !host) throw new Fail('invite');
    let row;
    try {
      row = await db.prepare('INSERT INTO users (username, pass, recovery, created, ref_by) VALUES (?, ?, ?, ?, ?) RETURNING id').bind(name, await seal(pass), await sha(recovery), Date.now(), host ? host.id : null).first();
    } catch (e) { if (String(e).includes('UNIQUE')) throw new Fail('taken'); throw e; }
    return { token: await session(db, row.id), recovery, username: name, subUntil: 0, authUntil: Date.now() + REAUTH, now: Date.now() };
  }
  if (path === '/login' || path === '/recover') {
    const name = cleanName(body.username);
    await limit(db, 'in:' + ip, 20);
    await limit(db, 'name:' + name, 10);
    const u = await db.prepare('SELECT * FROM users WHERE username = ?').bind(name).first();
    let recovery;
    if (path === '/login') {
      if (!u || !await check(String(body.password || ''), u.pass)) throw new Fail('wrong', 401);
    } else {
      if (!u || await sha(cleanCode(body.recovery)) !== u.recovery) throw new Fail('wrong', 401);
      recovery = newRecovery();
      await db.batch([
        db.prepare('UPDATE users SET pass = ?, recovery = ? WHERE id = ?').bind(await seal(password(body.password)), await sha(recovery), u.id),
        db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id)
      ]);
    }
    return { token: await session(db, u.id), recovery, ...info({ ...u, auth_at: Date.now() }) };
  }
  if (path === '/me') {
    const u = await user(db, request);
    const last = await db.prepare('SELECT id, plan, price, status FROM orders WHERE user_id = ? ORDER BY id DESC').bind(u.id).first();
    const open = last && (last.status === 'draft' || last.status === 'pending');
    const friends = await db.prepare('SELECT COUNT(*) AS n FROM users WHERE ref_by = ? AND rewarded = 1').bind(u.id).first();
    return { ...info(u), invites: friends.n, order: open ? last : null, lastStatus: last ? last.status : '', pay: open ? env.PAY_INFO || '' : '' };
  }
  if (path === '/trial') {
    const u = await user(db, request);
    await limit(db, 'trial:' + ip, 5);
    const device = String(body.device || '');
    if (!/^[A-Za-z0-9]{8,64}$/.test(device)) throw new Fail('bad');
    if (u.sub_until) throw new Fail('trialused');
    // Primary key and unique user make a second trial impossible, even with two quick taps.
    try { await db.prepare('INSERT INTO trials (device, user_id, created) VALUES (?, ?, ?)').bind(await sha(device), u.id, Date.now()).run(); }
    catch (e) { if (String(e).includes('UNIQUE')) throw new Fail('trialused'); throw e; }
    const end = Date.now() + DAY;
    await db.prepare('UPDATE users SET sub_until = ? WHERE id = ?').bind(end, u.id).run();
    return info({ ...u, sub_until: end });
  }
  if (path === '/quote') {
    const u = await user(db, request);
    await limit(db, 'quote:' + u.id, 20);
    return { percent: await discount(db, cleanCode(body.code)) };
  }
  if (path === '/order') {
    const u = await user(db, request);
    await limit(db, 'order:' + u.id, 15);
    const plan = PLANS[body.plan];
    if (!plan) throw new Fail('plan');
    // A receipt that is still waiting must not be replaced by a new order.
    if (await db.prepare("SELECT id FROM orders WHERE user_id = ? AND status = 'pending'").bind(u.id).first()) throw new Fail('waiting');
    let price = plan[1];
    const code = cleanCode(body.code);
    if (code) price = Math.round(price * (100 - await discount(db, code)) / 100);
    await db.prepare("DELETE FROM orders WHERE user_id = ? AND status = 'draft'").bind(u.id).run();
    const order = await db.prepare("INSERT INTO orders (user_id, plan, price, code, status, created) VALUES (?, ?, ?, ?, 'draft', ?) RETURNING id, plan, price, status").bind(u.id, body.plan, price, code || null, Date.now()).first();
    return { order, pay: env.PAY_INFO || '' };
  }
  if (path === '/paid') {
    const u = await user(db, request);
    await limit(db, 'paid:' + u.id, 6);
    const ref = digits(body.ref), card = digits(body.card);
    if (!/^[0-9]{6,24}$/.test(ref)) throw new Fail('ref');
    if (!/^[0-9]{4}$/.test(card)) throw new Fail('card');
    if (await db.prepare("SELECT id FROM orders WHERE ref = ? AND status IN ('pending', 'paid')").bind(ref).first()) throw new Fail('used');
    const order = await db.prepare("UPDATE orders SET status = 'pending', ref = ?, card = ? WHERE id = ? AND user_id = ? AND status = 'draft' RETURNING id, plan, price, status").bind(ref, card, +body.id, u.id).first();
    if (!order) throw new Fail('bad');
    return { order };
  }

  if (!path.startsWith('/admin/')) throw new Fail('notfound', 404);
  await limit(db, 'admin:' + ip, 120);
  if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 12 || await sha(request.headers.get('X-Admin-Key') || '') !== await sha(env.ADMIN_KEY)) {
    await limit(db, 'badadmin:' + ip, 5);
    throw new Fail('admin', 403);
  }
  const extend = (id, days) => db.prepare('UPDATE users SET sub_until = MAX(sub_until, ?) + ? WHERE id = ?').bind(Date.now(), days * DAY, id);
  if (path === '/admin/users') {
    const q = cleanName(body.q).replace(/[^a-z0-9_]/g, '');
    const now = Date.now();
    const users = await db.prepare('SELECT username, sub_until AS subUntil FROM users WHERE (instr(username, ?) > 0 OR ? = \'\') AND sub_until > ? ORDER BY id DESC LIMIT 30').bind(q, q, body.active ? now : -1).all();
    const stats = await db.prepare("SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM users WHERE sub_until > ?) AS active, (SELECT COUNT(*) FROM trials) AS trials, (SELECT COUNT(*) FROM orders WHERE status = 'paid') AS sales, (SELECT COALESCE(SUM(price), 0) FROM orders WHERE status = 'paid') AS income, (SELECT COALESCE(SUM(price), 0) FROM orders WHERE status = 'paid' AND created > ?) AS month").bind(now, now - 30 * DAY).first();
    const orders = await db.prepare("SELECT o.id, o.plan, o.price, o.ref, o.card, u.username FROM orders o JOIN users u ON u.id = o.user_id WHERE o.status = 'pending' ORDER BY o.id DESC LIMIT 30").all();
    return { stats, users: users.results, orders: orders.results, now: Date.now() };
  }
  if (path === '/admin/charge') {
    const days = Math.trunc(+body.days);
    const u = await db.prepare('SELECT id FROM users WHERE username = ?').bind(cleanName(body.username)).first();
    if (!u || !days || Math.abs(days) > 1000) throw new Fail('bad');
    await extend(u.id, days).run();
    return { ok: true };
  }
  if (path === '/admin/gift') {
    // One gift to everybody. The same gift id twice (double tap, retry) counts only once.
    const days = Math.trunc(+body.days), gift = String(body.gift || '');
    if (!(days > 0 && days <= 365) || !/^[a-z0-9]{6,40}$/.test(gift)) throw new Fail('bad');
    await limit(db, 'gift:' + gift, 1);
    const done = await extendAll(db, days);
    return { ok: true, count: done.meta.changes };
  }
  if (path === '/admin/approve') {
    // Changing the status first means a double tap cannot charge twice.
    const o = await db.prepare("UPDATE orders SET status = 'paid' WHERE id = ? AND status = 'pending' RETURNING *").bind(+body.id).first();
    if (!o) throw new Fail('bad');
    const steps = [extend(o.user_id, PLANS[o.plan][0])];
    if (o.code) steps.push(db.prepare('UPDATE codes SET uses = uses - 1 WHERE code = ?').bind(o.code));
    await db.batch(steps);
    // The inviter gets three days, once, for a friend's first real purchase.
    if (o.price > 0) {
      const friend = await db.prepare('UPDATE users SET rewarded = 1 WHERE id = ? AND rewarded = 0 AND ref_by IS NOT NULL RETURNING ref_by').bind(o.user_id).first();
      if (friend) await extend(friend.ref_by, 3).run();
    }
    return { ok: true };
  }
  if (path === '/admin/reject') {
    await db.prepare("UPDATE orders SET status = 'rejected' WHERE id = ? AND status = 'pending'").bind(+body.id).run();
    return { ok: true };
  }
  if (path === '/admin/code') {
    const code = cleanCode(body.code), percent = Math.trunc(+body.percent), uses = body.uses === '' || body.uses === undefined ? 100 : Math.trunc(+body.uses);
    if (!/^[A-Z0-9]{3,20}$/.test(code) || !(percent > 0 && percent <= 100) || !(uses > 0)) throw new Fail('bad');
    await db.prepare('INSERT OR REPLACE INTO codes (code, percent, uses) VALUES (?, ?, ?)').bind(code, percent, uses).run();
    return { ok: true };
  }
  throw new Fail('notfound', 404);
}

export default {
  async fetch(request, env) {
    const reply = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
    if (request.method !== 'POST') return reply({ ok: true, name: 'persian' });
    try {
      const body = await request.json().catch(() => ({}));
      return reply(await handle(new URL(request.url).pathname, body, request, env));
    } catch (e) {
      if (e instanceof Fail) return reply({ error: e.message }, e.status);
      return reply({ error: 'server' }, 500);
    }
  }
};
