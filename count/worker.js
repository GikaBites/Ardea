// Ardea install count: a small Cloudflare Worker behind count.ardeasecurity.com.
//
// install.sh sends one POST to /v1/install, only if the person said yes. The body is
//   {"id": "<random number>", "version": "v1.0.0", "edition": "community"}
// and that is all this Worker stores (plus the day it arrived). It does not store IP addresses,
// countries, user agents or anything else about the request.
//
// GET /stats?key=<STATS_KEY> shows the totals to the owner.
//
// Bindings: KV namespace COUNTS. Secret STATS_KEY (any long random text).

const EDITIONS = new Set(["community", "paid", "pro", "msp", "unknown"]);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/v1/install" && request.method === "POST") return install(request, env);
    if (url.pathname === "/stats" && request.method === "GET") return stats(url, env);
    if (url.pathname === "/") return text("Ardea install count. See https://ardeasecurity.com/privacy\n");
    return text("Not found\n", 404);
  },
};

async function install(request, env) {
  let body;
  try {
    const raw = await request.text();
    if (raw.length > 500) return text("Too large\n", 413);
    body = JSON.parse(raw);
  } catch {
    return text("Bad request\n", 400);
  }
  const id = String(body.id || "").toLowerCase();
  if (!/^[0-9a-f]{16,32}$/.test(id)) return text("Bad request\n", 400);
  const version = /^[A-Za-z0-9._+-]{1,40}$/.test(String(body.version)) ? String(body.version) : "unknown";
  const edition = EDITIONS.has(String(body.edition)) ? String(body.edition) : "unknown";
  const key = "i:" + id;
  if (await env.COUNTS.get(key) === null) {  // the same number twice (a retry) counts once
    const day = new Date().toISOString().slice(0, 10);
    const meta = { v: version, e: edition, d: day };
    await env.COUNTS.put(key, "1", { metadata: meta });
  }
  return new Response(null, { status: 204 });
}

async function stats(url, env) {
  if (!env.STATS_KEY || url.searchParams.get("key") !== env.STATS_KEY) return text("Not found\n", 404);
  const today = new Date();
  const daysAgo = (n) => new Date(today.getTime() - n * 86400000).toISOString().slice(0, 10);
  const last7 = daysAgo(7), last30 = daysAgo(30);
  const total = { all: 0, last7: 0, last30: 0 };
  const byEdition = {}, byVersion = {}, byMonth = {};
  let cursor;
  do {
    const page = await env.COUNTS.list({ prefix: "i:", cursor });
    for (const k of page.keys) {
      const m = k.metadata || {};
      total.all++;
      if (m.d > last7) total.last7++;
      if (m.d > last30) total.last30++;
      byEdition[m.e || "unknown"] = (byEdition[m.e || "unknown"] || 0) + 1;
      byVersion[m.v || "unknown"] = (byVersion[m.v || "unknown"] || 0) + 1;
      const month = (m.d || "unknown").slice(0, 7);
      byMonth[month] = (byMonth[month] || 0) + 1;
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  const rows = (obj) => Object.entries(obj).sort((a, b) => (a[0] < b[0] ? 1 : -1))
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join("");
  const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="robots" content="noindex"><title>Ardea installs</title>
<style>body{font:16px system-ui,sans-serif;max-width:560px;margin:2em auto;padding:0 16px}
td{padding:2px 16px 2px 0}h2{margin-top:1.5em;font-size:1.1em}.big{font-size:2.5em;font-weight:700}</style>
<h1>Ardea installs</h1>
<p>People who said yes to the anonymous count when they installed Ardea.</p>
<p><span class="big">${total.all}</span> in total &middot; ${total.last7} in the last 7 days &middot; ${total.last30} in the last 30 days</p>
<h2>By month</h2><table>${rows(byMonth)}</table>
<h2>By edition</h2><table>${rows(byEdition)}</table>
<h2>By version</h2><table>${rows(byVersion)}</table>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function text(body, status = 200) {
  return new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8" } });
}
