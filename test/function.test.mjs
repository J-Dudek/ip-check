// Lancé avec : node --experimental-test-module-mocks --test
import { test, mock, beforeEach } from "node:test"
import assert from "node:assert/strict"

const mem = new Map()
mock.module("@netlify/blobs", { namedExports: { getStore: () => ({
  getWithMetadata: async k => mem.get(k) ?? null,
  set: async (k, data, o) => { mem.set(k, { data, metadata: o.metadata }) },
  setJSON: async (k, data, o) => { mem.set(k, { data, metadata: o.metadata }) },
}) } })

const envs = {}
globalThis.Netlify = { env: { get: k => envs[k] } }
let calls = []
const SECRET = "cle-tres-secrete-123"
globalThis.fetch = async (url, init = {}) => {
  const u = String(url); calls.push({ u, headers: init.headers || {} })
  if (u.includes("torbulkexitlist")) return new Response("185.220.101.1\n8.8.4.4\n")
  if (u.includes("abuseipdb")) return Response.json({ data: { abuseConfidenceScore: 3, totalReports: 2 } })
  if (u.includes("virustotal")) return Response.json({ data: { attributes: {
    reputation: 0, last_analysis_stats: { malicious: 1 }, rdap: { big: "doublon" }, whois: "très long",
    last_analysis_results: { A: { category: "malicious", result: "x" }, B: { category: "harmless", result: "clean" } } } } })
  if (u.includes("internetdb.shodan.io")) return Response.json({ detail: "No information available" }, { status: 404 })
  if (u.includes("greynoise")) return Response.json({ noise: false, riot: false, message: "IP not observed" }, { status: 404 })
  if (u.includes("ipinfo.io") && u.includes("500")) return new Response("boom", { status: 500 })
  if (u.includes("rdap.org")) throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } })
  if (u.includes("ipqualityscore")) throw new Error(`boom ${u}`) // l'URL contient la clé : ne doit pas fuiter
  return Response.json({ from: new URL(u).host })
}

const { default: handler, config } = await import("../netlify/functions/ip.mts")
const ctx = { server: { region: "cmh" }, waitUntil: p => p }
const call = async (q, headers = {}) => {
  const r = await handler(new Request("https://x.test/api/ip?" + q, { headers }), ctx)
  return { status: r.status, cache: r.headers.get("x-cache"), headers: r.headers, body: await r.json() }
}
beforeEach(() => { mem.clear(); calls = []; for (const k in envs) delete envs[k] })

test("config : route, méthode GET, limitation de débit", () => {
  assert.equal(config.path, "/api/ip")
  assert.equal(config.method, "GET")
  assert.ok(config.rateLimit.windowLimit > 0)
})

test("IP invalide -> 400, aucun appel sortant", async () => {
  for (const q of ["ip=999.1.1.1", "ip=", "ip=localhost", "ip=http://169.254.169.254", "ip=1.1.1.1/../x",
    "ip=" + encodeURIComponent("1.1.1.1#@evil.com"), "ip=" + "1".repeat(100)]) {
    const r = await call(q)
    assert.equal(r.status, 400, q)
  }
  assert.equal(calls.length, 0)
})

test("adresses non routables (SSRF interne, métadonnées cloud) -> 422, aucun appel", async () => {
  for (const ip of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "0.0.0.0",
    "::1", "::", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"]) {
    const r = await call("ip=" + encodeURIComponent(ip))
    assert.equal(r.status, 422, ip)
  }
  assert.equal(calls.length, 0)
})

test("IP publique : toutes les sources, clés absentes = skipped", async () => {
  const r = await call("ip=8.8.4.4")
  assert.equal(r.status, 200)
  assert.equal(r.cache, "MISS")
  assert.equal(r.headers.get("x-content-type-options"), "nosniff")
  assert.equal(r.headers.get("cache-control"), "no-store")
  const s = r.body.sources
  assert.equal(Object.keys(s).length, 17)
  assert.match(s.abuseipdb.skipped, /ABUSEIPDB_KEY/)
  assert.match(s.virustotal.skipped, /VIRUSTOTAL_KEY/)
  assert.equal(s.tor_exit.data.is_tor_exit, true)
  assert.equal(s.rdap.ok, false)
  assert.equal(s.rdap.error, "ECONNRESET")
  // tous les hôtes appelés sont dans la liste attendue
  const hosts = new Set(calls.map(c => new URL(c.u).host))
  for (const h of hosts) assert.ok(/^(ipwho\.is|ipapi\.co|ip-api\.com|ipinfo\.io|rdap\.org|stat\.ripe\.net|internetdb\.shodan\.io|check\.torproject\.org|dns\.google|api\.greynoise\.io|proxycheck\.io)$/.test(h), h)
})

test("aucune clé d'API ne fuit dans la réponse, même en cas d'erreur", async () => {
  Object.assign(envs, { ABUSEIPDB_KEY: SECRET, VIRUSTOTAL_KEY: SECRET, IPQS_KEY: SECRET, PROXYCHECK_KEY: SECRET, IPINFO_TOKEN: SECRET, GREYNOISE_KEY: SECRET })
  const r = await call("ip=1.1.1.1")
  assert.equal(r.status, 200)
  assert.ok(!JSON.stringify(r.body).includes(SECRET))
  assert.equal(r.body.sources.ipqualityscore.error, "échec de la requête")
  assert.equal(r.body.sources.abuseipdb.data.data.abuseConfidenceScore, 3)
  // VirusTotal : détail moteur par moteur retiré, moteurs positifs conservés
  assert.equal(r.body.sources.virustotal.data.last_analysis_results, undefined)
  assert.deepEqual(r.body.sources.virustotal.data.flagged_by.map(x => x.engine), ["A"])
  // ipinfo : jeton en header, jamais dans l'URL
  const ipinfo = calls.find(c => c.u.includes("ipinfo.io"))
  assert.ok(!ipinfo.u.includes(SECRET))
  assert.equal(ipinfo.headers.Authorization, `Bearer ${SECRET}`)
})

test("cache : 2e appel servi depuis Blobs, nocache=1 le contourne", async () => {
  await call("ip=8.8.4.4")
  const n = calls.length
  const r2 = await call("ip=8.8.4.4")
  assert.equal(r2.cache, "HIT")
  assert.equal(r2.body.cache.hit, true)
  assert.equal(calls.length, n)
  const r3 = await call("ip=8.8.4.4&nocache=1")
  assert.equal(r3.cache, "MISS")
  assert.ok(calls.length > n)
})

test("cache expiré -> nouvelles requêtes", async () => {
  await call("ip=8.8.4.4")
  const e = [...mem].find(([k]) => k.endsWith("/ip/8.8.4.4"))[1]; e.metadata.expiration = Date.now() - 1
  assert.equal((await call("ip=8.8.4.4")).cache, "MISS")
})

test("IPv6 publique acceptée (crochets tolérés)", async () => {
  const r = await call("ip=" + encodeURIComponent("[2001:4860:4860::8888]"))
  assert.equal(r.status, 200)
  assert.equal(r.body.version, 6)
  assert.match(r.body.sources.dnsbl.skipped, /IPv4/)
})

test("ACCESS_TOKEN : header requis, query string refusée", async () => {
  envs.ACCESS_TOKEN = SECRET
  assert.equal((await call("ip=1.1.1.1")).status, 401)
  assert.equal((await call("ip=1.1.1.1&token=" + SECRET)).status, 401)
  assert.equal((await call("ip=1.1.1.1", { "x-access-token": "mauvais" })).status, 401)
  const ok = await call("ip=1.1.1.1", { "x-access-token": SECRET })
  assert.equal(ok.status, 200)
  assert.ok(!JSON.stringify(ok.body).includes(SECRET))
})

test("404 de Shodan / GreyNoise = réponse valide « rien à signaler », pas un échec", async () => {
  const r = await call("ip=8.8.4.4")
  assert.equal(r.body.sources.shodan_internetdb.ok, true)
  assert.equal(r.body.sources.shodan_internetdb.http_status, 404)
  assert.equal(r.body.sources.greynoise.ok, true)
  assert.equal(r.body.sources.greynoise.data.noise, false)
})

test("VirusTotal : doublons rdap / whois retirés", async () => {
  envs.VIRUSTOTAL_KEY = SECRET
  const r = await call("ip=1.1.1.1")
  assert.equal(r.body.sources.virustotal.data.rdap, undefined)
  assert.equal(r.body.sources.virustotal.data.whois, undefined)
  assert.equal(r.body.sources.virustotal.data.reputation, 0)
})

test("cache versionné : une entrée d'un ancien format n'est pas servie", async () => {
  mem.set("ip/8.8.4.4", { data: { ip: "8.8.4.4", sources: { vieux: { ok: false } } }, metadata: { created: Date.now(), expiration: Date.now() + 3600_000 } })
  const r = await call("ip=8.8.4.4")
  assert.equal(r.cache, "MISS")
  assert.equal(r.body.sources.vieux, undefined)
  assert.equal(r.body.sources.shodan_internetdb.ok, true)
})
