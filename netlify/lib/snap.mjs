import { getStore } from "@netlify/blobs";

const KEEP = 60; // newest snapshots kept

export async function takeSnapshot(label = "manual", minGapMinutes = 0) {
  const s = getStore({ name: "rms", consistency: "strong" });
  const readAll = async (prefix) => {
    const { blobs } = await s.list({ prefix });
    return (await Promise.all(blobs.map((b) => s.get(b.key, { type: "json" })))).filter(Boolean);
  };
  if (minGapMinutes > 0) {
    const last = (await readAll("backupmeta/")).map((m) => Date.parse(m.createdAt) || 0).sort().pop() || 0;
    if (Date.now() - last < minGapMinutes * 60e3) return null; // a recent snapshot already exists
  }
  const [companies, invoices] = await Promise.all([readAll("companies/"), readAll("invoices/")]);
  const createdAt = new Date().toISOString();
  const id = createdAt.replace(/[:.]/g, "-");
  await s.setJSON("backups/" + id, { app: "rms-invoice", version: 1, label, createdAt, companies, invoices });
  const meta = { id, label, createdAt, companies: companies.length, invoices: invoices.length };
  await s.setJSON("backupmeta/" + id, meta);
  const { blobs } = await s.list({ prefix: "backupmeta/" });
  const keys = blobs.map((b) => b.key).sort();
  for (const k of keys.slice(0, Math.max(0, keys.length - KEEP))) {
    const old = k.replace("backupmeta/", "");
    await s.delete("backups/" + old);
    await s.delete(k);
  }
  return meta;
}
