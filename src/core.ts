/* ------------------------------------------------------------------ *
 * IP Check — cœur du proxy d'enrichissement IP, indépendant de l'hébergeur
 * GET /api/ip?ip=8.8.8.8[&nocache=1]
 * Interroge toutes les sources côté serveur (clés d'API protégées) et met le
 * résultat en cache. Aucune API Node : tourne sur Cloudflare Workers comme sur
 * Netlify Functions. Chaque hébergeur fournit un petit adaptateur (Deps).
 * ------------------------------------------------------------------ */
import { analyse } from "../public/ip-utils.js"

/** Stockage clé/valeur JSON avec date d'expiration (KV, Netlify Blobs…) */
export interface Store {
  get(key: string): Promise<{ data: unknown; created: number } | null>
  set(key: string, data: unknown, ttlMs: number): Promise<void>
}
export interface Deps {
  env: (name: string) => string | undefined
  store: Store
  waitUntil: (p: Promise<unknown>) => void
  region?: string
}
export type SourceResult = {
  ok: boolean
  ms?: number
  http_status?: number
  data?: unknown
  error?: string
  skipped?: string
}
type Ctx = { ip: string; v: 4 | 6; ptr: string; env: (k: string) => string; store: Store }

const TIMEOUT_MS = 8000
const UA = "ip-check/1.0"
// À incrémenter quand le format des résultats change : les anciennes entrées du cache sont alors ignorées
export const CACHE_VERSION = 2
const MAX_BODY = 2_000_000 // on ne garde pas plus de 2 Mo par réponse amont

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
const doh = (name: string, type: string) => get(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`)

/* ---------- Liste des sorties Tor (téléchargée entière, mise en cache 1 h) ---------- */
async function torExit({ ip, v, store }: Ctx): Promise<SourceResult> {
  if (v !== 4) return { ok: true, skipped: "liste Tor publique en IPv4 uniquement" }
  const t0 = Date.now()
  let list = ""
  const cached = await store.get("tor-exit-list")
  if (cached && typeof cached.data === "string") list = cached.data
  else {
    const r = await get("https://check.torproject.org/torbulkexitlist")
    if (!r.ok || typeof r.data !== "string") return { ...r, error: r.error || "liste Tor indisponible" }
    list = r.data
    await store.set("tor-exit-list", list, 3600_000)
  }
  const set = new Set(list.split("\n").map(s => s.trim()))
  return { ok: true, ms: Date.now() - t0, data: { is_tor_exit: set.has(ip), list_size: set.size } }
}

/* ---------- Reverse DNS (PTR via DNS over HTTPS) ---------- */
async function reverseDns({ ptr }: Ctx): Promise<SourceResult> {
  const r = await doh(ptr, "PTR")
  if (!r.ok) return r
  const ans = ((r.data as { Answer?: { type: number; data: string }[] })?.Answer || []).filter(a => a.type === 12)
  return { ok: true, ms: r.ms, data: { ptr: ans.map(a => a.data.replace(/\.$/, "")) } }
}

/* ---------- Listes noires DNS (via DoH) ---------- */
async function dnsbl({ ip, v }: Ctx): Promise<SourceResult> {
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
async function virusTotal({ ip, env }: Ctx): Promise<SourceResult> {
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
export const SOURCES: Record<string, (c: Ctx) => Promise<SourceResult>> = {
  // Géolocalisation / réseau (sans clé)
  "ipwho.is": ({ ip }) => get(`https://ipwho.is/${ip}`),
  "ipapi.co": ({ ip }) => get(`https://ipapi.co/${ip}/json/`),
  // ip-api.com : HTTP seulement en gratuit, possible ici car appelé côté serveur
  "ip-api.com": ({ ip }) => get(`http://ip-api.com/json/${ip}?fields=66846719`),
  "ipinfo.io": ({ ip, env }) => get(`https://ipinfo.io/${ip}/json`,
    env("IPINFO_TOKEN") ? { headers: { Authorization: `Bearer ${env("IPINFO_TOKEN")}` } } : {}),
  rdap: ({ ip }) => get(`https://rdap.org/ip/${ip}`),
  reverse_dns: reverseDns,
  ripestat_prefix: ({ ip }) => get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${ip}${RS}`),
  ripestat_abuse: ({ ip }) => get(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${ip}${RS}`),
  ripestat_rir: ({ ip }) => get(`https://stat.ripe.net/data/rir-stats-country/data.json?resource=${ip}${RS}`),
  // Exposition / menace (sans clé)
  shodan_internetdb: ({ ip }) => get(`https://internetdb.shodan.io/${ip}`, {}, true),
  tor_exit: torExit,
  dnsbl,
  greynoise: ({ ip, env }) => get(`https://api.greynoise.io/v3/community/${ip}`,
    env("GREYNOISE_KEY") ? { headers: { key: env("GREYNOISE_KEY") } } : {}, true),
  // Sources à clé (ignorées proprement si la clé manque)
  abuseipdb: async ({ ip, env }) => {
    const key = env("ABUSEIPDB_KEY")
    if (!key) return needKey("ABUSEIPDB_KEY")
    return get(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
      { headers: { Key: key } })
  },
  "proxycheck.io": ({ ip, env }) => get(`https://proxycheck.io/v2/${ip}?vpn=3&asn=1&risk=2&port=1&seen=1${env("PROXYCHECK_KEY") ? `&key=${env("PROXYCHECK_KEY")}` : ""}`),
  ipqualityscore: async ({ ip, env }) => {
    const key = env("IPQS_KEY")
    if (!key) return needKey("IPQS_KEY")
    return get(`https://ipqualityscore.com/api/json/ip/${key}/${encodeURIComponent(ip)}?strictness=1&allow_public_access_points=true`)
  },
  virustotal: virusTotal,
}

export const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra },
  })

// Comparaison à temps constant : empreintes SHA-256 (longueurs égalisées) comparées octet par octet sans arrêt anticipé
async function sameSecret(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder()
  const [x, y] = await Promise.all([a, b].map(s => crypto.subtle.digest("SHA-256", enc.encode(s))))
  const u = new Uint8Array(x), w = new Uint8Array(y)
  let diff = 0
  for (let i = 0; i < u.length; i++) diff |= u[i] ^ w[i]
  return diff === 0
}

export async function handleLookup(req: Request, deps: Deps): Promise<Response> {
  if (req.method !== "GET") return json({ error: "Méthode non autorisée" }, 405, { Allow: "GET" })
  const url = new URL(req.url)
  const env = (k: string) => deps.env(k) || ""

  // Jeton d'accès optionnel (header uniquement, jamais en query string : il finirait dans les logs)
  const token = env("ACCESS_TOKEN")
  if (token && !(await sameSecret(req.headers.get("x-access-token") || "", token)))
    return json({ error: "Jeton d'accès invalide ou manquant" }, 401)

  const raw = url.searchParams.get("ip") || ""
  if (raw.length > 64) return json({ error: "Paramètre ip trop long" }, 400)
  const a = analyse(raw.trim().replace(/^\[|\]$/g, ""))
  if (!a) return json({ error: "Paramètre ip invalide (IPv4 ou IPv6 attendue)" }, 400)
  // forme canonique : seule valeur transmise aux sources, et clé de cache unique par adresse
  const ip: string = a.canonical
  if (!a.is_public) return json({ ip, public: false, error: "Adresse non routable : aucune source interrogée" }, 422)

  const cacheKey = `v${CACHE_VERSION}/ip/${ip}`
  const ttlMs = (Number(env("CACHE_TTL_HOURS")) || 6) * 3600_000
  if (url.searchParams.get("nocache") !== "1") {
    const hit = await deps.store.get(cacheKey)
    if (hit) {
      const age = Math.round((Date.now() - hit.created) / 1000)
      return json({ ...(hit.data as object), cache: { hit: true, age_s: age } }, 200, { "X-Cache": "HIT" })
    }
  }

  const ctx: Ctx = { ip, v: a.version as 4 | 6, ptr: a.reverse_pointer, env, store: deps.store }
  const t0 = Date.now()
  const entries = await Promise.all(Object.entries(SOURCES).map(async ([name, fn]) => {
    try { return [name, await fn(ctx)] as const }
    catch (e) {
      // on ne logge pas le message : il peut contenir une URL avec une clé d'API
      console.error(`source ${name} : ${(e as Error).name}`)
      return [name, { ok: false, error: "erreur interne" } as SourceResult] as const
    }
  }))
  const result = {
    ip,
    version: a.version,
    generated_at: new Date().toISOString(),
    duration_ms: Date.now() - t0,
    proxy_region: deps.region,
    sources: Object.fromEntries(entries),
  }

  // On ne met en cache que si la majorité des sources a répondu
  const okCount = entries.filter(([, r]) => r.ok && !r.skipped).length
  if (okCount >= 5) deps.waitUntil(deps.store.set(cacheKey, result, ttlMs).catch(() => {}))
  return json({ ...result, cache: { hit: false } }, 200, { "X-Cache": "MISS" })
}
