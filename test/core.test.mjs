// Cœur du proxy : validation, protection SSRF, sources, secrets et cache, indépendamment de l'hébergeur
import { test, beforeEach } from "node:test"
import assert from "node:assert/strict"
import { handleLookup } from "../src/core.ts"

const SECRET = "cle-tres-secrete-123"
const env = {}
const cache = new Map()
let calls = []
let offline = false

const store = {
  async get(key) { return cache.get(key) ?? null },
  async set(key, data) { cache.set(key, { data, created: Date.now() }) },
}

globalThis.fetch = async (url, init = {}) => {
  const u = String(url)
  calls.push({ url: u, headers: init.headers || {} })
  if (offline) throw new TypeError("fetch failed")
  if (u.includes("torbulkexitlist")) return new Response("185.220.101.1\n8.8.4.4\n")
  if (u.includes("type=PTR")) return Response.json({ Answer: [{ type: 12, data: "dns.google." }] })
  if (u.includes("abuseipdb")) return Response.json({ data: { abuseConfidenceScore: 3, totalReports: 2 } })
  if (u.includes("virustotal")) return Response.json({ data: { attributes: {
    reputation: 0, last_analysis_stats: { malicious: 1 }, rdap: { big: "doublon" }, whois: "très long",
    last_analysis_results: { A: { category: "malicious", result: "x" }, B: { category: "harmless", result: "clean" } } } } })
  if (u.includes("internetdb.shodan.io")) return Response.json({ detail: "No information available" }, { status: 404 })
  if (u.includes("greynoise")) return Response.json({ noise: false, riot: false, message: "IP not observed" }, { status: 404 })
  if (u.includes("rdap.org")) throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } })
  if (u.includes("ipqualityscore")) throw new Error(`boom ${u}`) // l'URL contient la clé : elle ne doit pas fuiter
  return Response.json({ from: new URL(u).host })
}

async function lookup(query, { headers = {}, method = "GET" } = {}) {
  const pending = []
  const response = await handleLookup(new Request(`https://ip-check.test/api/ip?${query}`, { method, headers }), {
    env: name => env[name],
    store,
    waitUntil: task => pending.push(task),
    region: "test",
  })
  await Promise.all(pending)
  return { status: response.status, headers: response.headers, body: await response.json() }
}

beforeEach(() => {
  cache.clear()
  calls = []
  offline = false
  for (const name in env) delete env[name]
})

test("entrée invalide -> 400, aucun appel sortant", async () => {
  for (const query of ["ip=999.1.1.1", "ip=", "ip=localhost", "ip=http://169.254.169.254", "ip=1.1.1.1/../x",
    "ip=" + encodeURIComponent("1.1.1.1#@evil.com"), "ip=" + "1".repeat(100)])
    assert.equal((await lookup(query)).status, 400, query)
  assert.equal(calls.length, 0)
})

test("adresses non routables (réseau interne, métadonnées cloud) -> 422, aucun appel", async () => {
  for (const ip of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "0.0.0.0",
    "::1", "::", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"])
    assert.equal((await lookup("ip=" + encodeURIComponent(ip))).status, 422, ip)
  assert.equal(calls.length, 0)
})

test("méthode autre que GET -> 405", async () => {
  const r = await lookup("ip=1.1.1.1", { method: "POST" })
  assert.equal(r.status, 405)
  assert.equal(r.headers.get("allow"), "GET")
})

test("IP publique : les 17 sources, clés absentes = skipped", async () => {
  const r = await lookup("ip=8.8.4.4")
  assert.equal(r.status, 200)
  assert.equal(r.headers.get("x-cache"), "MISS")
  assert.equal(r.headers.get("x-content-type-options"), "nosniff")
  assert.equal(r.headers.get("cache-control"), "no-store")
  assert.equal(r.body.proxy_region, "test")
  const s = r.body.sources
  assert.equal(Object.keys(s).length, 17)
  assert.match(s.abuseipdb.skipped, /ABUSEIPDB_KEY/)
  assert.match(s.virustotal.skipped, /VIRUSTOTAL_KEY/)
  assert.equal(s.tor_exit.data.is_tor_exit, true)
  assert.deepEqual(s.reverse_dns.data.ptr, ["dns.google"])
  assert.equal(s.rdap.ok, false)
  assert.equal(s.rdap.error, "ECONNRESET")
  // aucun autre hôte que ceux des sources
  for (const host of new Set(calls.map(c => new URL(c.url).host)))
    assert.match(host, /^(ipwho\.is|ipapi\.co|ip-api\.com|ipinfo\.io|rdap\.org|stat\.ripe\.net|internetdb\.shodan\.io|check\.torproject\.org|dns\.google|api\.greynoise\.io|proxycheck\.io)$/)
})

test("404 de Shodan et GreyNoise = « rien à signaler », pas un échec", async () => {
  const { body } = await lookup("ip=8.8.4.4")
  assert.equal(body.sources.shodan_internetdb.ok, true)
  assert.equal(body.sources.shodan_internetdb.http_status, 404)
  assert.equal(body.sources.greynoise.ok, true)
  assert.equal(body.sources.greynoise.data.noise, false)
})

test("aucune clé d'API ne fuit dans la réponse, même en cas d'erreur", async () => {
  Object.assign(env, { ABUSEIPDB_KEY: SECRET, VIRUSTOTAL_KEY: SECRET, IPQS_KEY: SECRET, PROXYCHECK_KEY: SECRET, IPINFO_TOKEN: SECRET, GREYNOISE_KEY: SECRET })
  const r = await lookup("ip=1.1.1.1")
  assert.equal(r.status, 200)
  assert.ok(!JSON.stringify(r.body).includes(SECRET))
  assert.equal(r.body.sources.ipqualityscore.error, "échec de la requête")
  assert.equal(r.body.sources.abuseipdb.data.data.abuseConfidenceScore, 3)
  // ipinfo : jeton en en-tête, jamais dans l'URL
  const ipinfo = calls.find(c => c.url.includes("ipinfo.io"))
  assert.ok(!ipinfo.url.includes(SECRET))
  assert.equal(ipinfo.headers.Authorization, `Bearer ${SECRET}`)
})

test("VirusTotal : seuls les moteurs positifs sont gardés, doublons rdap et whois retirés", async () => {
  env.VIRUSTOTAL_KEY = SECRET
  const { data } = (await lookup("ip=1.1.1.1")).body.sources.virustotal
  assert.equal(data.last_analysis_results, undefined)
  assert.deepEqual(data.flagged_by.map(x => x.engine), ["A"])
  assert.equal(data.rdap, undefined)
  assert.equal(data.whois, undefined)
  assert.equal(data.reputation, 0)
})

test("IPv6 publique acceptée (crochets tolérés), listes noires ignorées", async () => {
  const r = await lookup("ip=" + encodeURIComponent("[2001:4860:4860::8888]"))
  assert.equal(r.status, 200)
  assert.equal(r.body.version, 6)
  assert.match(r.body.sources.dnsbl.skipped, /IPv4/)
})

test("ACCESS_TOKEN : exigé en en-tête, refusé en query string", async () => {
  env.ACCESS_TOKEN = SECRET
  assert.equal((await lookup("ip=1.1.1.1")).status, 401)
  assert.equal((await lookup("ip=1.1.1.1&token=" + SECRET)).status, 401)
  assert.equal((await lookup("ip=1.1.1.1", { headers: { "x-access-token": "mauvais" } })).status, 401)
  const ok = await lookup("ip=1.1.1.1", { headers: { "x-access-token": SECRET } })
  assert.equal(ok.status, 200)
  assert.ok(!JSON.stringify(ok.body).includes(SECRET))
})

test("cache : 2e appel servi depuis le cache, nocache=1 le contourne", async () => {
  await lookup("ip=8.8.4.4")
  const count = calls.length
  const hit = await lookup("ip=8.8.4.4")
  assert.equal(hit.headers.get("x-cache"), "HIT")
  assert.equal(hit.body.cache.hit, true)
  assert.equal(calls.length, count)
  assert.equal((await lookup("ip=8.8.4.4&nocache=1")).headers.get("x-cache"), "MISS")
  assert.ok(calls.length > count)
})

test("forme canonique : une IPv6 écrite autrement partage la même entrée de cache", async () => {
  await lookup("ip=" + encodeURIComponent("2001:4860:4860:0:0:0:0:8888"))
  const r = await lookup("ip=" + encodeURIComponent("[2001:4860:4860::8888]"))
  assert.equal(r.headers.get("x-cache"), "HIT")
})

test("cache versionné : une entrée d'un ancien format n'est pas servie", async () => {
  cache.set("ip/8.8.4.4", { data: { ip: "8.8.4.4", sources: { vieux: { ok: false } } }, created: Date.now() })
  const r = await lookup("ip=8.8.4.4")
  assert.equal(r.headers.get("x-cache"), "MISS")
  assert.equal(r.body.sources.vieux, undefined)
})

test("trop de sources en échec : le résultat n'est pas mis en cache", async () => {
  offline = true
  const r = await lookup("ip=8.8.4.4")
  assert.equal(r.status, 200)
  assert.equal(r.body.sources["ipwho.is"].ok, false)
  assert.equal(cache.size, 0)
})
