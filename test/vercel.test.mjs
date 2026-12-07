// Adaptateur Vercel : Runtime Cache, limite de débit en mémoire, secrets via process.env
import { test, mock, beforeEach } from "node:test"
import assert from "node:assert/strict"

const runtimeCache = new Map()
let cacheBroken = false, pending = [], writes = [], calls = []
mock.module("@vercel/functions", { namedExports: {
  getCache: ({ namespace }) => ({
    async get(key) { if (cacheBroken) throw new Error("cache KO"); return runtimeCache.get(`${namespace}$${key}`) ?? null },
    async set(key, value, options) { if (cacheBroken) throw new Error("cache KO"); writes.push({ key, options }); runtimeCache.set(`${namespace}$${key}`, value) },
  }),
  ipAddress: request => request.headers.get("x-real-ip") ?? undefined,
  waitUntil: task => pending.push(task),
} })

const SECRET = "cle-vercel-tres-secrete"
globalThis.fetch = async url => { calls.push(String(url)); return Response.json({ from: new URL(String(url)).host }) }
const { default: handler } = await import("../api/ip.ts")

let clients = 0
async function lookup(query, { client = `198.51.100.${++clients % 250}`, headers = {} } = {}) {
  const response = await handler.fetch(new Request(`https://ip-check.vercel.app/api/ip?${query}`, { headers: { "x-real-ip": client, ...headers } }))
  await Promise.all(pending)
  return { status: response.status, headers: response.headers, body: await response.json() }
}

beforeEach(() => {
  runtimeCache.clear()
  pending = []; writes = []; calls = []; cacheBroken = false
  for (const name of ["ACCESS_TOKEN", "ABUSEIPDB_KEY", "IP_CHECK_RUNTIME_CACHE", "VERCEL_REGION"]) delete process.env[name]
})

test("analyse complète puis Runtime Cache (clés préfixées, TTL en secondes)", async () => {
  process.env.VERCEL_REGION = "cdg1"
  const r = await lookup("ip=8.8.4.4")
  assert.equal(r.status, 200)
  assert.equal(r.headers.get("x-cache"), "MISS")
  assert.equal(Object.keys(r.body.sources).length, 17)
  assert.equal(r.body.proxy_region, "vercel-cdg1")
  assert.ok(writes.some(w => w.key === "v2/ip/8.8.4.4" && w.options.ttl === 6 * 3600))
  assert.ok(runtimeCache.has("ip-check$v2/ip/8.8.4.4"))
  const count = calls.length
  assert.equal((await lookup("ip=8.8.4.4")).headers.get("x-cache"), "HIT")
  assert.equal(calls.length, count)
})

test("IP_CHECK_RUNTIME_CACHE=off : aucun cache", async () => {
  process.env.IP_CHECK_RUNTIME_CACHE = "off"
  assert.equal((await lookup("ip=1.1.1.1")).headers.get("x-cache"), "MISS")
  assert.equal((await lookup("ip=1.1.1.1")).headers.get("x-cache"), "MISS")
  assert.equal(writes.length, 0)
})

test("cache en panne : l'analyse fonctionne quand même", async () => {
  cacheBroken = true
  const r = await lookup("ip=1.0.0.1")
  assert.equal(r.status, 200)
  assert.equal(Object.keys(r.body.sources).length, 17)
})

test("limite de débit : 30 requêtes par minute et par IP cliente, puis 429", async () => {
  const client = "203.0.113.77"
  for (let i = 0; i < 30; i++) assert.equal((await lookup("ip=pasuneip", { client })).status, 400)
  const r = await lookup("ip=pasuneip", { client })
  assert.equal(r.status, 429)
  assert.equal(r.headers.get("retry-after"), "60")
  assert.equal((await lookup("ip=pasuneip", { client: "203.0.113.78" })).status, 400) // une autre IP n'est pas bloquée
})

test("secrets lus dans process.env, jamais renvoyés ; jeton exigé en en-tête", async () => {
  process.env.ACCESS_TOKEN = SECRET
  process.env.ABUSEIPDB_KEY = SECRET
  assert.equal((await lookup("ip=9.9.9.9")).status, 401)
  const ok = await lookup("ip=9.9.9.9", { headers: { "x-access-token": SECRET } })
  assert.equal(ok.status, 200)
  assert.equal(ok.body.sources.abuseipdb.skipped, undefined)
  assert.ok(!JSON.stringify(ok.body).includes(SECRET))
})

test("validation du cœur appliquée : SSRF refusée sans appel sortant", async () => {
  for (const ip of ["169.254.169.254", "127.0.0.1", "::ffff:10.0.0.1", "fd00::1"])
    assert.equal((await lookup("ip=" + encodeURIComponent(ip))).status, 422, ip)
  assert.equal((await lookup("ip=localhost")).status, 400)
  assert.equal(calls.length, 0)
})
