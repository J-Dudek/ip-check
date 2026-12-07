// Adaptateur Cloudflare Workers : routage, KV, limite de débit, secrets
import { test, beforeEach } from "node:test"
import assert from "node:assert/strict"
import worker from "../worker/index.ts"

const SECRET = "cle-tres-secrete-456"
let calls = [], kv, waits, env
globalThis.fetch = async (url, init = {}) => {
  const u = String(url); calls.push(u)
  if (u.includes("torbulkexitlist")) return new Response("185.220.101.1\n")
  if (u.includes("dns.google") && u.includes("PTR")) return Response.json({ Answer: [{ type: 12, data: "dns.google." }] })
  if (u.includes("internetdb.shodan.io")) return Response.json({ detail: "No information available" }, { status: 404 })
  return Response.json({ from: new URL(u).host })
}
function memKV() {
  const m = new Map()
  return {
    m, puts: [],
    async getWithMetadata(k) { const e = m.get(k); return e ? { value: JSON.parse(e.v), metadata: e.meta } : { value: null, metadata: null } },
    async put(k, v, o) { this.puts.push({ k, o }); m.set(k, { v, meta: o.metadata }) },
  }
}
const ctx = { waitUntil: p => waits.push(p) }
const call = async (path, init) => {
  const r = await worker.fetch(new Request("https://ip-check.example.workers.dev" + path, init), env, ctx)
  await Promise.all(waits)
  const ct = r.headers.get("content-type") || ""
  return { status: r.status, headers: r.headers, body: ct.includes("json") ? await r.json() : await r.text() }
}
beforeEach(() => {
  calls = []; waits = []; kv = memKV()
  env = { ASSETS: { fetch: async req => new Response("asset:" + new URL(req.url).pathname) }, CACHE: kv, RATE_LIMITER: { limit: async () => ({ success: true }) } }
})

test("les fichiers statiques sont délégués à ASSETS", async () => {
  assert.equal((await call("/")).body, "asset:/")
  assert.equal((await call("/sources.html")).body, "asset:/sources.html")
  assert.equal(calls.length, 0)
})

test("route /api inconnue -> 404 JSON, sans appel sortant", async () => {
  const r = await call("/api/autre")
  assert.equal(r.status, 404); assert.equal(calls.length, 0)
})

test("analyse complète, reverse DNS via DoH, puis cache KV avec TTL", async () => {
  const r = await call("/api/ip?ip=8.8.4.4")
  assert.equal(r.status, 200)
  assert.equal(r.headers.get("x-cache"), "MISS")
  assert.equal(Object.keys(r.body.sources).length, 17)
  assert.deepEqual(r.body.sources.reverse_dns.data.ptr, ["dns.google"])
  assert.equal(r.body.sources.shodan_internetdb.ok, true)
  assert.match(r.body.proxy_region, /^cloudflare/)
  const put = kv.puts.find(p => p.k === "v2/ip/8.8.4.4")
  assert.ok(put && put.o.expirationTtl === 6 * 3600)
  const n = calls.length
  const r2 = await call("/api/ip?ip=8.8.4.4")
  assert.equal(r2.headers.get("x-cache"), "HIT"); assert.equal(r2.body.cache.hit, true); assert.equal(calls.length, n)
})

test("forme canonique : une IPv6 écrite autrement partage la même entrée de cache", async () => {
  await call("/api/ip?ip=" + encodeURIComponent("2001:4860:4860:0:0:0:0:8888"))
  assert.ok(kv.m.has("v2/ip/2001:4860:4860::8888"))
  const r = await call("/api/ip?ip=" + encodeURIComponent("[2001:4860:4860::8888]"))
  assert.equal(r.headers.get("x-cache"), "HIT")
})

test("limite de débit dépassée -> 429, aucun appel sortant", async () => {
  env.RATE_LIMITER = { limit: async ({ key }) => ({ success: key !== "203.0.113.9" }) }
  const r = await call("/api/ip?ip=1.1.1.1", { headers: { "cf-connecting-ip": "203.0.113.9" } })
  assert.equal(r.status, 429); assert.equal(r.headers.get("retry-after"), "60"); assert.equal(calls.length, 0)
})

test("sans KV ni limiteur (bindings absents) : fonctionne, sans cache", async () => {
  delete env.CACHE; delete env.RATE_LIMITER
  assert.equal((await call("/api/ip?ip=1.1.1.1")).headers.get("x-cache"), "MISS")
  assert.equal((await call("/api/ip?ip=1.1.1.1")).headers.get("x-cache"), "MISS")
})

test("méthode autre que GET -> 405", async () => {
  const r = await call("/api/ip?ip=1.1.1.1", { method: "POST", body: "x" })
  assert.equal(r.status, 405); assert.equal(r.headers.get("allow"), "GET")
})

test("validation et SSRF identiques à Netlify", async () => {
  for (const q of ["ip=localhost", "ip=http%3A%2F%2F169.254.169.254", "ip=1.1.1.1%2F..%2Fx", "ip=" + "1".repeat(80)])
    assert.equal((await call("/api/ip?" + q)).status, 400, q)
  for (const ip of ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fd00::1", "::ffff:127.0.0.1"])
    assert.equal((await call("/api/ip?ip=" + encodeURIComponent(ip))).status, 422, ip)
  assert.equal(calls.length, 0)
})

test("secrets Workers : ACCESS_TOKEN exigé en en-tête, clés jamais renvoyées", async () => {
  Object.assign(env, { ACCESS_TOKEN: SECRET, ABUSEIPDB_KEY: SECRET, IPQS_KEY: SECRET })
  assert.equal((await call("/api/ip?ip=1.1.1.1")).status, 401)
  assert.equal((await call("/api/ip?ip=1.1.1.1&token=" + SECRET)).status, 401)
  const ok = await call("/api/ip?ip=1.1.1.1", { headers: { "x-access-token": SECRET } })
  assert.equal(ok.status, 200)
  assert.ok(!JSON.stringify(ok.body).includes(SECRET))
  assert.equal(ok.body.sources.abuseipdb.skipped, undefined)
})
