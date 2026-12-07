import type { Config, Context } from "@netlify/functions"
import { getStore } from "@netlify/blobs"
import { BlockList, isIP } from "node:net"
import { promises as dns } from "node:dns"
import { createHash, timingSafeEqual } from "node:crypto"

/* ------------------------------------------------------------------ *
 * IP Check — proxy d'enrichissement IP
 * GET /api/ip?ip=8.8.8.8[&nocache=1]
 * Interroge toutes les sources côté serveur (clés d'API protégées),
 * met le résultat en cache dans Netlify Blobs.
 * ------------------------------------------------------------------ */

const env = (k: string) => Netlify.env.get(k) || ""
const TIMEOUT_MS = 8000
const CACHE_TTL_MS = (Number(env("CACHE_TTL_HOURS")) || 6) * 3600_000
const UA = "ip-check/1.0"
// À incrémenter quand le format des résultats change : les anciennes entrées du cache sont alors ignorées
const CACHE_VERSION = 2
const MAX_BODY = 2_000_000 // on ne garde pas plus de 2 Mo par réponse amont

// Plages non routables : inutile d'interroger quoi que ce soit
// (deux listes séparées : une règle IPv6 comme ::/96 englobe aussi les IPv4 dans BlockList)
const reserved4 = new BlockList()
const reserved6 = new BlockList()
for (const [net, len] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) reserved4.addSubnet(net, len, "ipv4")
for (const [net, len] of [
  ["::", 96], ["::1", 128], ["::ffff:0:0", 96], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["2001:db8::", 32], ["100::", 64],
] as const) reserved6.addSubnet(net, len, "ipv6")

type SourceResult = {
  ok: boolean
  ms?: number
  http_status?: number
  data?: unknown
  error?: string
  skipped?: string
}

// notFoundOk : pour Shodan et GreyNoise, un 404 signifie « rien à signaler », pas une panne
async function get(url: string, init: RequestInit = {}, notFoundOk = false): Promise<SourceResult> {
  const t0 = Date.now()
  try {
    const r = await fetch(url, {
      ...init,
      headers: { "User-Agent": UA, Accept: "application/json, application/rdap+json", ...(init.headers || {}) },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    const txt = (await r.text()).slice(0, MAX_BODY)
    let data: unknown = txt
    try { data = JSON.parse(txt) } catch { /* texte brut */ }
    return { ok: r.ok || (notFoundOk && r.status === 404), http_status: r.status, ms: Date.now() - t0, data }
  } catch (e) {
    const err = e as Error
    // message générique : on ne renvoie jamais d'URL (elle peut contenir une clé d'API)
    const code = (err as { cause?: { code?: string } }).cause?.code
    return { ok: false, ms: Date.now() - t0, error: err.name === "TimeoutError" ? "timeout" : code || "échec de la requête" }
  }
}

const needKey = (name: string): SourceResult => ({ ok: true, skipped: `variable ${name} absente` })

function reversePointer(ip: string, v: number): string {
  if (v === 4) return ip.split(".").reverse().join(".") + ".in-addr.arpa"
  // expansion IPv6 complète
  const [l, r = ""] = ip.split("::")
  const L = l ? l.split(":") : [], R = r ? r.split(":") : []
  const groups = ip.includes("::") ? [...L, ...Array(8 - L.length - R.length).fill("0"), ...R] : L
  return groups.map(g => g.padStart(4, "0")).join("").split("").reverse().join(".") + ".ip6.arpa"
}

/* ---------- Liste des sorties Tor (mise en cache 1 h) ---------- */
async function torExit(ip: string, v: number): Promise<SourceResult> {
  if (v !== 4) return { ok: true, skipped: "liste Tor publique en IPv4 uniquement" }
  const t0 = Date.now()
  const store = getStore("ip-check-cache")
  let list = ""
  const cached = await store.getWithMetadata("tor-exit-list")
  if (cached !== null && Number(cached.metadata.expiration) > Date.now()) list = cached.data as string
  else {
    const r = await get("https://check.torproject.org/torbulkexitlist")
    if (!r.ok || typeof r.data !== "string") return { ...r, error: r.error || "liste Tor indisponible" }
    list = r.data
    await store.set("tor-exit-list", list, { metadata: { expiration: Date.now() + 3600_000 } })
  }
  const set = new Set(list.split("\n").map(s => s.trim()))
  return { ok: true, ms: Date.now() - t0, data: { is_tor_exit: set.has(ip), list_size: set.size } }
}

/* ---------- Reverse DNS natif ---------- */
async function reverseDns(ip: string): Promise<SourceResult> {
  const t0 = Date.now()
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<never>((_, rej) => setTimeout(() => rej(new Error("timeout")), TIMEOUT_MS)),
    ])
    return { ok: true, ms: Date.now() - t0, data: { ptr: names } }
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code
    if (code === "ENOTFOUND" || code === "ENODATA") return { ok: true, ms: Date.now() - t0, data: { ptr: [] } }
    return { ok: false, ms: Date.now() - t0, error: code || "échec de la résolution" }
  }
}

/* ---------- Listes noires DNS (via DoH) ---------- */
async function dnsbl(ip: string, v: number): Promise<SourceResult> {
  if (v !== 4) return { ok: true, skipped: "IPv4 uniquement" }
  const t0 = Date.now()
  const base = ip.split(".").reverse().join(".")
  const lists = ["bl.spamcop.net", "dnsbl-1.uceprotect.net", "psbl.surriel.com", "dnsbl.dronebl.org"]
  const data = await Promise.all(lists.map(async list => {
    const r = await get(`https://dns.google/resolve?name=${base}.${list}&type=A`)
    const ans = (r.data as { Answer?: { data: string }[] })?.Answer || []
    return { list, listed: ans.length > 0, answer: ans.map(a => a.data), error: r.error }
  }))
  return { ok: true, ms: Date.now() - t0, data }
}

/* ---------- VirusTotal : on retire le détail moteur par moteur (énorme) ---------- */
async function virusTotal(ip: string): Promise<SourceResult> {
  const key = env("VIRUSTOTAL_KEY")
  if (!key) return needKey("VIRUSTOTAL_KEY")
  const r = await get(`https://www.virustotal.com/api/v3/ip_addresses/${ip}`, { headers: { "x-apikey": key } })
  const attrs = (r.data as { data?: { attributes?: Record<string, unknown> } })?.data?.attributes
  if (r.ok && attrs) {
    const results = (attrs.last_analysis_results || {}) as Record<string, { category: string; result: string }>
    const flagged = Object.entries(results)
      .filter(([, x]) => x.category === "malicious" || x.category === "suspicious")
      .map(([engine, x]) => ({ engine, category: x.category, result: x.result }))
    // rdap/whois : doublons volumineux de la source "rdap"
    const { last_analysis_results, rdap, whois, ...rest } = attrs
    return { ...r, data: { ...rest, flagged_by: flagged } }
  }
  return r
}

/* ---------- Toutes les sources ---------- */
const RS = "&sourceapp=ip-check"
const SOURCES: Record<string, (ip: string, v: number) => Promise<SourceResult>> = {
  // Géolocalisation / réseau (sans clé)
  "ipwho.is": ip => get(`https://ipwho.is/${ip}`),
  "ipapi.co": ip => get(`https://ipapi.co/${ip}/json/`),
  // ip-api.com : HTTP seulement en gratuit, possible ici car appelé côté serveur
  "ip-api.com": ip => get(`http://ip-api.com/json/${ip}?fields=66846719`),
  "ipinfo.io": ip => get(`https://ipinfo.io/${ip}/json`,
    env("IPINFO_TOKEN") ? { headers: { Authorization: `Bearer ${env("IPINFO_TOKEN")}` } } : {}),
  rdap: ip => get(`https://rdap.org/ip/${ip}`),
  reverse_dns: ip => reverseDns(ip),
  ripestat_prefix: ip => get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${ip}${RS}`),
  ripestat_abuse: ip => get(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${ip}${RS}`),
  ripestat_rir: ip => get(`https://stat.ripe.net/data/rir-stats-country/data.json?resource=${ip}${RS}`),
  // Exposition / menace (sans clé)
  shodan_internetdb: ip => get(`https://internetdb.shodan.io/${ip}`, {}, true),
  tor_exit: torExit,
  dnsbl,
  greynoise: ip => get(`https://api.greynoise.io/v3/community/${ip}`,
    env("GREYNOISE_KEY") ? { headers: { key: env("GREYNOISE_KEY") } } : {}, true),
  // Sources à clé (ignorées proprement si la clé manque)
  abuseipdb: async ip => {
    const key = env("ABUSEIPDB_KEY")
    if (!key) return needKey("ABUSEIPDB_KEY")
    return get(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
      { headers: { Key: key } })
  },
  "proxycheck.io": ip => get(`https://proxycheck.io/v2/${ip}?vpn=3&asn=1&risk=2&port=1&seen=1${env("PROXYCHECK_KEY") ? `&key=${env("PROXYCHECK_KEY")}` : ""}`),
  ipqualityscore: async ip => {
    const key = env("IPQS_KEY")
    if (!key) return needKey("IPQS_KEY")
    return get(`https://ipqualityscore.com/api/json/ip/${key}/${encodeURIComponent(ip)}?strictness=1&allow_public_access_points=true`)
  },
  virustotal: ip => virusTotal(ip),
}

const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra },
  })

// Comparaison à temps constant (hash pour égaliser les longueurs)
const sameSecret = (a: string, b: string) =>
  timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest())

export default async (req: Request, context: Context) => {
  const url = new URL(req.url)

  // Jeton d'accès optionnel (header uniquement, jamais en query string : il finirait dans les logs)
  const token = env("ACCESS_TOKEN")
  if (token && !sameSecret(req.headers.get("x-access-token") || "", token))
    return json({ error: "Jeton d'accès invalide ou manquant" }, 401)

  const raw = url.searchParams.get("ip") || ""
  if (raw.length > 64) return json({ error: "Paramètre ip trop long" }, 400)
  const ip = raw.trim().replace(/^\[|\]$/g, "").replace(/%.*$/, "")
  const v = isIP(ip)
  if (!v) return json({ error: "Paramètre ip invalide (IPv4 ou IPv6 attendue)" }, 400)
  if (v === 4 ? reserved4.check(ip, "ipv4") : reserved6.check(ip, "ipv6"))
    return json({ ip, public: false, error: "Adresse non routable : aucune source interrogée" }, 422)

  // Cache
  const store = getStore("ip-check-cache")
  const key = `v${CACHE_VERSION}/ip/${ip.toLowerCase()}`
  if (url.searchParams.get("nocache") !== "1") {
    const hit = await store.getWithMetadata(key, { type: "json" })
    if (hit !== null && Number(hit.metadata.expiration) > Date.now()) {
      const age = Math.round((Date.now() - Number(hit.metadata.created)) / 1000)
      return json({ ...(hit.data as object), cache: { hit: true, age_s: age } }, 200, { "X-Cache": "HIT" })
    }
  }

  const t0 = Date.now()
  const entries = await Promise.all(Object.entries(SOURCES).map(async ([name, fn]) => {
    try { return [name, await fn(ip, v)] as const }
    catch (e) {
      // on ne logge pas le message : il peut contenir une URL avec une clé d'API
      console.error(`source ${name} : ${(e as Error).name}`)
      return [name, { ok: false, error: "erreur interne" } as SourceResult] as const
    }
  }))
  const result = {
    ip,
    version: v,
    generated_at: new Date().toISOString(),
    duration_ms: Date.now() - t0,
    proxy_region: context.server?.region,
    sources: Object.fromEntries(entries),
  }

  // On ne met en cache que si la majorité des sources a répondu
  const okCount = entries.filter(([, r]) => r.ok && !r.skipped).length
  if (okCount >= 5) {
    context.waitUntil(store.setJSON(key, result, {
      metadata: { created: Date.now(), expiration: Date.now() + CACHE_TTL_MS },
    }))
  }
  return json({ ...result, cache: { hit: false } }, 200, { "X-Cache": "MISS" })
}

export const config: Config = {
  path: "/api/ip",
  method: "GET",
  rateLimit: { windowLimit: 30, windowSize: 60, aggregateBy: ["ip", "domain"] },
}
