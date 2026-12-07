// Adaptateur Vercel : cache Runtime Cache, limite de débit en mémoire, secrets via process.env
import { test, mock, beforeEach } from "node:test"
import assert from "node:assert/strict"

const mem = new Map(); let cacheBroken = false, waits = [], sets = []
mock.module("@vercel/functions", { namedExports: {
  getCache: ({ namespace }) => ({
    async get(k) { if (cacheBroken) throw new Error("cache KO"); return mem.get(namespace + "$" + k) ?? null },
    async set(k, v, o) { if (cacheBroken) throw new Error("cache KO"); sets.push({ k, o }); mem.set(namespace + "$" + k, v) },
  }),
  ipAddress: req => req.headers.get("x-real-ip") ?? undefined,
  waitUntil: p => waits.push(p),
} })

const SECRET = "cle-vercel-tres-secrete"
let calls = []
globalThis.fetch = async u => { calls.push(String(u)); return Response.json({ from: new URL(String(u)).host }) }
const { default: fn } = await import("../api/ip.ts")
let n = 0
const call = async (q, headers = {}) => {
  const r = await fn.fetch(new Request("https://ip-check.vercel.app/api/ip?" + q, { headers: { "x-real-ip": headers.ip ?? `198.51.100.${++n % 250}`, ...headers } }))
  await Promise.all(waits)
  return { status: r.status, headers: r.headers, body: await r.json() }
}
beforeEach(() => { mem.clear(); waits = []; sets = []; calls = []; cacheBroken = false
  for (const k of ["ACCESS_TOKEN", "ABUSEIPDB_KEY", "IP_CHECK_RUNTIME_CACHE", "VERCEL_REGION"]) delete process.env[k] })

test("analyse complète puis cache Runtime Cache (clés préfixées, TTL en secondes)", async () => {
  process.env.VERCEL_REGION = "cdg1"
  const r = await call("ip=8.8.4.4")
  assert.equal(r.status, 200); assert.equal(r.headers.get("x-cache"), "MISS")
  assert.equal(Object.keys(r.body.sources).length, 17)
  assert.equal(r.body.proxy_region, "vercel-cdg1")
  assert.ok(sets.some(s => s.k === "v2/ip/8.8.4.4" && s.o.ttl === 6 * 3600))
  assert.ok(mem.has("ip-check$v2/ip/8.8.4.4"))
  const c = calls.length
  const r2 = await call("ip=8.8.4.4")
  assert.equal(r2.headers.get("x-cache"), "HIT"); assert.equal(calls.length, c)
})

test("IP_CHECK_RUNTIME_CACHE=off : aucun cache", async () => {
  process.env.IP_CHECK_RUNTIME_CACHE = "off"
  assert.equal((await call("ip=1.1.1.1")).headers.get("x-cache"), "MISS")
  assert.equal((await call("ip=1.1.1.1")).headers.get("x-cache"), "MISS")
  assert.equal(sets.length, 0)
})

test("cache en panne : l'analyse fonctionne quand même", async () => {
  cacheBroken = true
  const r = await call("ip=1.0.0.1")
  assert.equal(r.status, 200); assert.equal(Object.keys(r.body.sources).length, 17)
})

test("limite de débit : 30 requêtes par minute et par IP cliente, puis 429", async () => {
  const who = { ip: "203.0.113.77" }
  for (let i = 0; i < 30; i++) assert.equal((await call("ip=pasuneip", who)).status, 400)
  const r = await call("ip=pasuneip", who)
  assert.equal(r.status, 429); assert.equal(r.headers.get("retry-after"), "60")
  assert.equal((await call("ip=pasuneip", { ip: "203.0.113.78" })).status, 400) // une autre IP n'est pas bloquée
})

test("secrets lus dans process.env, jamais renvoyés ; jeton exigé en en-tête", async () => {
  process.env.ACCESS_TOKEN = SECRET; process.env.ABUSEIPDB_KEY = SECRET
  assert.equal((await call("ip=9.9.9.9")).status, 401)
  const ok = await call("ip=9.9.9.9", { "x-access-token": SECRET })
  assert.equal(ok.status, 200)
  assert.equal(ok.body.sources.abuseipdb.skipped, undefined)
  assert.ok(!JSON.stringify(ok.body).includes(SECRET))
})

test("SSRF et validation identiques aux autres hébergeurs", async () => {
  for (const ip of ["169.254.169.254", "127.0.0.1", "::ffff:10.0.0.1", "fd00::1"])
    assert.equal((await call("ip=" + encodeURIComponent(ip))).status, 422, ip)
  assert.equal((await call("ip=localhost")).status, 400)
  assert.equal(calls.length, 0)
})
