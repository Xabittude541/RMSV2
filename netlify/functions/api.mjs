import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";
import { takeSnapshot } from "../lib/snap.mjs";

export const config = { path: "/api/*" };

const ROLES = ["superadmin", "manager", "operator", "viewer"];
const COOKIE = "rms_session";
const store = () => getStore({ name: "rms", consistency: "strong" });
const get = (k) => store().get(k, { type: "json" });
const put = (k, v) => store().setJSON(k, v);
const list = async (prefix) => {
  const { blobs } = await store().list({ prefix });
  return (await Promise.all(blobs.map((b) => get(b.key)))).filter(Boolean);
};
const J = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers } });
const err = (s, m) => J(s, { error: m });

/* ---------- crypto ---------- */
const secret = () => {
  const s = (process.env.JWT_SECRET || "").trim();
  if (s.length < 32) throw new Error(`Server not configured: JWT_SECRET is ${s.length ? "too short (" + s.length + " chars, need 32+)" : "not visible to the function (empty)"}.`);
  return s;
};
const sig = (p) => crypto.createHmac("sha256", secret()).update(p).digest("base64url");
const makeToken = (u) => {
  const p = Buffer.from(JSON.stringify({ uid: u.id, tv: u.tv, exp: Date.now() + 8 * 3600e3 })).toString("base64url");
  return p + "." + sig(p);
};
function readToken(t) {
  const [p, s] = String(t || "").split(".");
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sig(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const d = JSON.parse(Buffer.from(p, "base64url")); return d.exp > Date.now() ? d : null; } catch { return null; }
}
const hash = (pw, salt = crypto.randomBytes(16).toString("hex")) => salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
function check(pw, h) {
  const [salt, hex] = String(h).split(":");
  const a = Buffer.from(hex || "", "hex"), b = crypto.scryptSync(pw, salt || "", 64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* ---------- helpers ---------- */
const pub = (u) => ({ id: u.id, name: u.name, role: u.role, companies: u.companies, viewBank: !!u.viewBank, active: u.active });
const isMgr = (u) => u.role === "superadmin" || u.role === "manager";
const canGen = (u) => u.role !== "viewer";
const seesBank = (u) => u.role === "superadmin" || !!u.viewBank;
const canCo = (u, id) => u.role === "superadmin" || u.companies === "all" || (Array.isArray(u.companies) && u.companies.includes(id));
const stripCo = (u, c) => (c && !seesBank(u) ? { ...c, bank: "", bankname: "" } : c);
const stripInv = (u, i) => ({ ...i, van: stripCo(u, i.van) });
const clean = (b, keys) => {
  const o = {};
  for (const k of keys) if (b[k] !== undefined) o[k] = String(b[k]).trim().slice(0, 200);
  return o;
};
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, "_").slice(0, 60);
const CF = ["name", "person", "addr", "city", "kvk", "btw", "bankname", "bank", "mail"];

async function auth(req) {
  const m = (req.headers.get("cookie") || "").match(/(?:^|; )rms_session=([^;]+)/);
  const t = readToken(m && m[1]);
  if (!t) return null;
  const u = await get("users/" + t.uid);
  return u && u.active && u.tv === t.tv ? u : null;
}

/* ---------- login ---------- */
async function login(req) {
  const b = await req.json().catch(() => ({}));
  const id = String(b.username || "").trim().toLowerCase();
  const password = String(b.password || "");
  const fk = "fail/" + id.replace(/[^a-z0-9._-]/g, "_").slice(0, 40);
  const f = (await get(fk)) || { n: 0, until: 0 };
  if (f.until > Date.now()) return err(429, "Too many attempts. Try again in 15 minutes.");
  let u = /^[a-z0-9._-]{3,32}$/.test(id) ? await get("users/" + id) : null;
  if (!u) {
    const bu = process.env.BOOTSTRAP_USER, bp = process.env.BOOTSTRAP_PASSWORD;
    if (bu && bp && id === bu.toLowerCase() && password === bp && (await list("users/")).length === 0) {
      u = { id, name: "Super Admin", role: "superadmin", companies: "all", viewBank: true, active: true, tv: 1, pw: hash(bp) };
      await put("users/" + id, u);
    }
  }
  if (!u || !u.active || !check(password, u.pw)) {
    f.n++;
    if (f.n >= 5) { f.until = Date.now() + 15 * 60e3; f.n = 0; }
    await put(fk, f);
    return err(401, "Invalid username or password.");
  }
  if (f.n || f.until) await put(fk, { n: 0, until: 0 });
  return J(200, { user: pub(u) }, { "set-cookie": `${COOKIE}=${makeToken(u)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
}

/* ---------- companies ---------- */
async function companies(req, u, id) {
  if (req.method === "GET") {
    const all = (await list("companies/")).filter((c) => canCo(u, c.id)).sort((a, b) => a.name.localeCompare(b.name));
    return J(200, { companies: all.map((c) => stripCo(u, c)) });
  }
  if (req.method === "DELETE") {
    if (u.role !== "superadmin") return err(403, "Only the superadmin can delete companies.");
    await takeSnapshot("before-delete-company", 10);
    await store().delete("companies/" + id);
    return J(200, { ok: true });
  }
  if (!isMgr(u)) return err(403, "Not allowed.");
  if (req.method === "POST" && id === "import") {
    const ib = await req.json().catch(() => ({}));
    await takeSnapshot("before-import", 10);
    const items = (Array.isArray(ib.companies) ? ib.companies : []).slice(0, 500);
    const all = await list("companies/");
    const nkey = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, "");
    const blank = Object.fromEntries(CF.map((k) => [k, ""]));
    const newIds = [], skipped = [];
    let created = 0, updated = 0;
    for (const it of items) {
      const o = clean(it, CF);
      if (!o.name) { skipped.push("(no name)"); continue; }
      if (!seesBank(u)) { delete o.bank; delete o.bankname; }
      const ex = all.find((c) => nkey(c.name) === nkey(o.name));
      if (ex) {
        if (!canCo(u, ex.id)) { skipped.push(o.name + " (no access)"); continue; }
        const c = { ...ex, updatedAt: new Date().toISOString() };
        for (const k of CF) if (o[k]) c[k] = o[k];
        await put("companies/" + c.id, c);
        updated++;
      } else {
        const c = { id: crypto.randomUUID(), ...blank, ...o, createdAt: new Date().toISOString() };
        await put("companies/" + c.id, c);
        all.push(c); newIds.push(c.id); created++;
      }
    }
    if (newIds.length && Array.isArray(u.companies)) { u.companies.push(...newIds); await put("users/" + u.id, u); }
    return J(200, { created, updated, skipped });
  }
  const b = await req.json().catch(() => ({}));
  const o = clean(b, CF);
  if (!o.name) return err(400, "Company name is required.");
  if (req.method === "POST") {
    const c = { id: crypto.randomUUID(), ...Object.fromEntries(CF.map((k) => [k, ""])), ...o, createdAt: new Date().toISOString() };
    if (!seesBank(u)) { c.bank = ""; c.bankname = ""; }
    await put("companies/" + c.id, c);
    if (Array.isArray(u.companies)) { u.companies.push(c.id); await put("users/" + u.id, u); }
    return J(201, { company: stripCo(u, c) });
  }
  if (req.method === "PUT") {
    const ex = await get("companies/" + id);
    if (!ex || !canCo(u, id)) return err(404, "Company not found.");
    const c = { ...ex, ...o, updatedAt: new Date().toISOString() };
    if (!seesBank(u)) { c.bank = ex.bank || ""; c.bankname = ex.bankname || ""; }
    await put("companies/" + id, c);
    return J(200, { company: stripCo(u, c) });
  }
  return err(405, "Method not allowed.");
}

/* ---------- invoices ---------- */
async function invoices(req, u, id, sub) {
  if (req.method === "POST" && id && sub === "pay") {
    if (!isMgr(u)) return err(403, "Only managers can record payments.");
    const ex = await get("invoices/" + id);
    if (!ex || !canCo(u, ex.vanId)) return err(404, "Invoice not found.");
    const b = await req.json().catch(() => ({}));
    const paid = !!b.paid;
    const doc = {
      ...ex, paid,
      paidDate: paid ? String(b.date || new Date().toISOString().slice(0, 10)).slice(0, 10) : "",
      paidNote: paid ? String(b.note || "").trim().slice(0, 200) : "",
      paidBy: paid ? u.id : "", paidByName: paid ? u.name : "",
      updatedAt: new Date().toISOString(),
    };
    await put("invoices/" + id, doc);
    return J(200, { invoice: stripInv(u, doc) });
  }
  if (req.method === "GET") {
    const url = new URL(req.url);
    const co = url.searchParams.get("company") || "";
    const q = (url.searchParams.get("q") || "").toLowerCase();
    let all = (await list("invoices/")).filter((i) => canCo(u, i.vanId));
    if (co) all = all.filter((i) => i.vanId === co);
    if (q) all = all.filter((i) => [i.nr, i.van?.name, i.aan?.name].some((x) => String(x || "").toLowerCase().includes(q)));
    all.sort((a, b) => String(b.date).localeCompare(String(a.date)) || String(b.createdAt).localeCompare(String(a.createdAt)));
    return J(200, { invoices: all.slice(0, url.searchParams.get("all") ? 5000 : 300).map((i) => stripInv(u, i)) });
  }
  if (req.method === "DELETE") {
    if (u.role !== "superadmin") return err(403, "Only the superadmin can delete invoices.");
    await takeSnapshot("before-delete-invoice", 10);
    await store().delete("invoices/" + id);
    return J(200, { ok: true });
  }
  if (req.method === "POST") {
    if (!canGen(u)) return err(403, "Not allowed.");
    const b = await req.json().catch(() => ({}));
    const items = Array.isArray(b.invoices) ? b.invoices.slice(0, 200) : [];
    const overwrite = !!b.overwrite && isMgr(u);
    const saved = [], duplicates = [];
    for (const i of items) {
      const nr = String(i.nr || "").trim().slice(0, 40) || (String(i.date || "").replace(/-/g, "") || "INV") + "-" + crypto.randomBytes(2).toString("hex").toUpperCase();
      if (!canCo(u, i.vanId)) return err(403, "No access to this supplier.");
      const van = await get("companies/" + i.vanId);
      if (!van) return err(400, "Supplier not found.");
      const key = slug(nr);
      const ex = await get("invoices/" + key);
      if (i.edit) {
        if (!ex) return err(404, "Invoice to edit was not found.");
        if (!isMgr(u) && ex.createdBy !== u.id) return err(403, "You can only edit your own invoices.");
      } else if (ex && !overwrite) { duplicates.push(nr); continue; }
      if (ex && !canCo(u, ex.vanId)) return err(403, "No access to the existing invoice.");
      const rows = (Array.isArray(i.rows) ? i.rows : []).slice(0, 100).map((r) => ({
        d: String(r.d ?? "").trim().slice(0, 300),
        t: String(r.t ?? "").trim() === "" ? null : Number(String(r.t).replace(",", ".")) || 0,
      }));
      const now = new Date().toISOString();
      const doc = {
        id: key, nr, date: String(i.date || "").slice(0, 10), due: String(i.due || "").slice(0, 10), week: String(i.week || "").trim().slice(0, 40), vanId: i.vanId, van,
        aan: clean(i.aan || {}, CF), rows, total: rows.reduce((s, r) => s + r.t, 0),
        createdBy: ex?.createdBy || u.id, createdByName: ex?.createdByName || u.name,
        createdAt: ex?.createdAt || now, updatedAt: now, updatedBy: u.id, updatedByName: u.name,
        paid: ex?.paid || false, paidDate: ex?.paidDate || "", paidNote: ex?.paidNote || "", paidBy: ex?.paidBy || "", paidByName: ex?.paidByName || "",
      };
      await put("invoices/" + key, doc);
      saved.push(nr);
    }
    return J(200, { saved, duplicates });
  }
  return err(405, "Method not allowed.");
}

/* ---------- users (superadmin only) ---------- */
async function users(req, u, id) {
  if (u.role !== "superadmin") return err(403, "Superadmin only.");
  const all = await list("users/");
  if (req.method === "GET" && !id) return J(200, { users: all.map(pub).sort((a, b) => a.id.localeCompare(b.id)) });
  const b = await req.json().catch(() => ({}));
  const ids = new Set((await list("companies/")).map((c) => c.id));
  const scope = (role, v) => (role === "superadmin" || v === "all" ? "all" : Array.isArray(v) ? v.filter((x) => ids.has(x)) : []);
  const admins = (ex) => all.filter((x) => x.role === "superadmin" && x.active && x.id !== ex).length;

  if (req.method === "POST" && !id) {
    const uid = String(b.username || "").trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(uid)) return err(400, "Username: 3-32 characters (a-z, 0-9, . _ -).");
    if (all.some((x) => x.id === uid)) return err(409, "Username already exists.");
    if (String(b.password || "").length < 10) return err(400, "Password must be at least 10 characters.");
    if (!ROLES.includes(b.role)) return err(400, "Invalid role.");
    const nu = {
      id: uid, name: String(b.name || uid).trim().slice(0, 80), role: b.role,
      companies: scope(b.role, b.companies), viewBank: b.role === "superadmin" || !!b.viewBank,
      active: true, tv: 1, pw: hash(String(b.password)), createdAt: new Date().toISOString(),
    };
    await put("users/" + uid, nu);
    return J(201, { user: pub(nu) });
  }
  const t = all.find((x) => x.id === id);
  if (!t) return err(404, "User not found.");
  if (req.method === "DELETE") {
    if (t.id === u.id) return err(400, "You cannot delete yourself.");
    if (t.role === "superadmin" && !admins(t.id)) return err(400, "Keep at least one superadmin.");
    await store().delete("users/" + id);
    return J(200, { ok: true });
  }
  if (req.method === "PUT") {
    const role = b.role === undefined ? t.role : b.role;
    if (!ROLES.includes(role)) return err(400, "Invalid role.");
    const active = b.active === undefined ? t.active : !!b.active;
    if (t.id === u.id && (role !== "superadmin" || !active)) return err(400, "You cannot demote or disable yourself.");
    if (t.role === "superadmin" && (role !== "superadmin" || !active) && !admins(t.id)) return err(400, "Keep at least one superadmin.");
    const n = {
      ...t, role, active,
      name: b.name === undefined ? t.name : String(b.name).trim().slice(0, 80),
      companies: scope(role, b.companies === undefined ? t.companies : b.companies),
      viewBank: role === "superadmin" || (b.viewBank === undefined ? t.viewBank : !!b.viewBank),
    };
    if (b.password) {
      if (String(b.password).length < 10) return err(400, "Password must be at least 10 characters.");
      n.pw = hash(String(b.password));
    }
    const changed = n.role !== t.role || n.active !== t.active || !!b.password || n.viewBank !== t.viewBank || JSON.stringify(n.companies) !== JSON.stringify(t.companies);
    n.tv = changed ? t.tv + 1 : t.tv; // forces re-login when access changes
    await put("users/" + id, n);
    return J(200, { user: pub(n) });
  }
  return err(405, "Method not allowed.");
}

/* ---------- backup / restore / snapshots (superadmin only) ---------- */
async function restoreData(u, b) {
  const cs = (Array.isArray(b.companies) ? b.companies : []).slice(0, 2000);
  const is = (Array.isArray(b.invoices) ? b.invoices : []).slice(0, 20000);
  const blank = Object.fromEntries(CF.map((k) => [k, ""]));
  const now = new Date().toISOString();
  let c = 0, i = 0;
  const many = async (arr, fn) => { for (let k = 0; k < arr.length; k += 25) await Promise.all(arr.slice(k, k + 25).map(fn)); };
  await many(cs, async (x) => {
    if (!x || typeof x.id !== "string" || !/^[\w-]{8,64}$/.test(x.id)) return;
    const o = clean(x, CF);
    if (!o.name) return;
    await put("companies/" + x.id, { id: x.id, ...blank, ...o, createdAt: String(x.createdAt || now), updatedAt: now });
    c++;
  });
  await many(is, async (x) => {
    if (!x || typeof x.id !== "string" || !/^[\w-]{1,64}$/.test(x.id) || !x.vanId) return;
    const rows = (Array.isArray(x.rows) ? x.rows : []).slice(0, 100).map((r) => ({ d: String(r.d ?? "").slice(0, 300), t: r.t == null || r.t === "" ? null : Number(r.t) || 0 }));
    await put("invoices/" + x.id, {
      id: x.id, nr: String(x.nr || x.id).slice(0, 40), date: String(x.date || "").slice(0, 10), due: String(x.due || "").slice(0, 10), week: String(x.week || "").slice(0, 40),
      vanId: String(x.vanId), van: { ...clean(x.van || {}, CF), id: String((x.van && x.van.id) || x.vanId) }, aan: clean(x.aan || {}, CF),
      rows, total: rows.reduce((s, r) => s + r.t, 0),
      createdBy: String(x.createdBy || u.id).slice(0, 40), createdByName: String(x.createdByName || u.name).slice(0, 80),
      paid: !!x.paid, paidDate: String(x.paidDate || "").slice(0, 10), paidNote: String(x.paidNote || "").slice(0, 200), paidBy: String(x.paidBy || "").slice(0, 40), paidByName: String(x.paidByName || "").slice(0, 80),
      createdAt: String(x.createdAt || now), updatedAt: now,
    });
    i++;
  });
  return { companies: c, invoices: i };
}

async function backupRoute(req, u, a) {
  if (u.role !== "superadmin") return err(403, "Superadmin only.");
  if (a === "backup" && req.method === "GET") {
    const [companies, invoices] = await Promise.all([list("companies/"), list("invoices/")]);
    return J(200, { app: "rms-invoice", version: 1, createdAt: new Date().toISOString(), companies, invoices });
  }
  if (a === "restore" && req.method === "POST") {
    const b = await req.json().catch(() => ({}));
    await takeSnapshot("before-restore");
    return J(200, await restoreData(u, b));
  }
  return err(405, "Method not allowed.");
}

async function snapshotsRoute(req, u, id, sub) {
  if (u.role !== "superadmin") return err(403, "Superadmin only.");
  if (!id) {
    if (req.method === "GET") {
      const m = (await list("backupmeta/")).sort((x, y) => String(y.createdAt).localeCompare(String(x.createdAt)));
      return J(200, { snapshots: m });
    }
    if (req.method === "POST") return J(200, { snapshot: await takeSnapshot("manual:" + u.id) });
    return err(405, "Method not allowed.");
  }
  if (!/^[\w-]{10,60}$/.test(id)) return err(400, "Bad id.");
  const snap = await get("backups/" + id);
  if (!snap) return err(404, "Snapshot not found.");
  if (req.method === "GET" && !sub) return J(200, snap);
  if (req.method === "POST" && sub === "restore") {
    await takeSnapshot("before-restore");
    return J(200, await restoreData(u, snap));
  }
  if (req.method === "DELETE" && !sub) {
    await store().delete("backups/" + id);
    await store().delete("backupmeta/" + id);
    return J(200, { ok: true });
  }
  return err(405, "Method not allowed.");
}

/* ---------- router ---------- */
export default async (req) => {
  try {
    const path = new URL(req.url).pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean);
    const [a, id, sub] = path;
    if (req.method !== "GET" && req.headers.get("x-requested-with") !== "rms") return err(403, "Forbidden.");
    if (a === "login" && req.method === "POST") return await login(req);
    if (a === "logout") return J(200, { ok: true }, { "set-cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
    const u = await auth(req);
    if (!u) return err(401, "Not signed in.");
    if (a === "me") return J(200, { user: pub(u) });
    if (a === "password" && req.method === "POST") {
      const b = await req.json().catch(() => ({}));
      if (!check(String(b.old || ""), u.pw)) return err(400, "Current password is wrong.");
      if (String(b.new || "").length < 10) return err(400, "New password must be at least 10 characters.");
      const n = { ...u, pw: hash(String(b.new)), tv: u.tv + 1 };
      await put("users/" + u.id, n);
      return J(200, { ok: true }, { "set-cookie": `${COOKIE}=${makeToken(n)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
    }
    if (a === "companies") return await companies(req, u, id);
    if (a === "invoices") return await invoices(req, u, id, sub);
    if (a === "users") return await users(req, u, id);
    if (a === "backup" || a === "restore") return await backupRoute(req, u, a);
    if (a === "snapshots") return await snapshotsRoute(req, u, id, sub);
    return err(404, "Not found.");
  } catch (e) {
    return err(500, e.message || "Server error");
  }
};
