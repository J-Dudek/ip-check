/* Les 17 sources interrogées par le proxy. Toute URL est fixe : seule l'adresse, déjà validée,
   y est insérée. Chaque appel est décrit sur la page Sources (public/js/sources-data.js). */
import { fetchSource } from "./http.ts"
import type { SourceResult, Store } from "./types.ts"

export interface SourceContext {
  /** Forme canonique de l'adresse, publique et validée. */
  ip: string
  version: 4 | 6
  /** Nom inversé, par exemple 4.3.2.1.in-addr.arpa */
  reversePointer: string
  /** Variable d'environnement, ou chaîne vide si elle est absente. */
  env: (name: string) => string
  store: Store
}

type Source = (ctx: SourceContext) => Promise<SourceResult>

const RIPESTAT = "https://stat.ripe.net/data"
const DNSBL_ZONES = ["bl.spamcop.net", "dnsbl-1.uceprotect.net", "psbl.surriel.com", "dnsbl.dronebl.org"]
const TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
const TOR_LIST_CACHE_KEY = "tor-exit-list"
const TOR_LIST_TTL_MS = 3_600_000
const DNS_TYPE_PTR = 12

const skipped = (reason: string): SourceResult => ({ ok: true, skipped: reason })

/** Source qui exige une clé : ignorée proprement quand la variable d'environnement manque. */
const withKey = (name: string, query: (key: string, ctx: SourceContext) => Promise<SourceResult>): Source =>
  async ctx => {
    const key = ctx.env(name)
    return key ? query(key, ctx) : skipped(`variable ${name} absente`)
  }

const optionalParam = (name: string, value: string) => (value ? `&${name}=${encodeURIComponent(value)}` : "")

const ripeStat = (endpoint: string, ip: string) =>
  fetchSource(`${RIPESTAT}/${endpoint}/data.json?resource=${ip}&sourceapp=ip-check`)

const dnsOverHttps = (name: string, type: string) =>
  fetchSource(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`)

type DnsAnswer = { type: number; data: string }
const dnsAnswers = (data: unknown): DnsAnswer[] => (data as { Answer?: DnsAnswer[] } | null)?.Answer ?? []

async function reverseDns({ reversePointer }: SourceContext): Promise<SourceResult> {
  const result = await dnsOverHttps(reversePointer, "PTR")
  if (!result.ok) return result
  const names = dnsAnswers(result.data)
    .filter(answer => answer.type === DNS_TYPE_PTR)
    .map(answer => answer.data.replace(/\.$/, ""))
  return { ok: true, ms: result.ms, data: { ptr: names } }
}

/** Listes noires anti-spam, interrogées en DNS (via DoH) sous le nom inversé de l'IPv4. */
async function dnsbl({ ip, version }: SourceContext): Promise<SourceResult> {
  if (version !== 4) return skipped("IPv4 uniquement")
  const startedAt = Date.now()
  const reversed = ip.split(".").reverse().join(".")
  const data = await Promise.all(DNSBL_ZONES.map(async list => {
    const result = await dnsOverHttps(`${reversed}.${list}`, "A")
    const answers = dnsAnswers(result.data)
    return { list, listed: answers.length > 0, answer: answers.map(answer => answer.data), error: result.error }
  }))
  return { ok: true, ms: Date.now() - startedAt, data }
}

/** Sorties Tor : la liste complète est téléchargée (et gardée 1 h), l'IP n'est jamais envoyée au projet Tor. */
async function torExit({ ip, version, store }: SourceContext): Promise<SourceResult> {
  if (version !== 4) return skipped("liste Tor publique en IPv4 uniquement")
  const startedAt = Date.now()
  const cached = (await store.get(TOR_LIST_CACHE_KEY))?.data
  let list: string
  if (typeof cached === "string") list = cached
  else {
    const download = await fetchSource(TOR_LIST_URL)
    if (!download.ok || typeof download.data !== "string") return { ...download, error: download.error || "liste Tor indisponible" }
    list = download.data
    await store.set(TOR_LIST_CACHE_KEY, list, TOR_LIST_TTL_MS)
  }
  const exits = new Set(list.split("\n").map(line => line.trim()))
  return { ok: true, ms: Date.now() - startedAt, data: { is_tor_exit: exits.has(ip), list_size: exits.size } }
}

type EngineVerdict = { category: string; result: string }

/** VirusTotal : le détail des ~90 moteurs est réduit aux seuls verdicts positifs. */
const virusTotal = withKey("VIRUSTOTAL_KEY", async (key, { ip }) => {
  const result = await fetchSource(`https://www.virustotal.com/api/v3/ip_addresses/${ip}`, { headers: { "x-apikey": key } })
  const attributes = (result.data as { data?: { attributes?: Record<string, unknown> } } | null)?.data?.attributes
  if (!result.ok || !attributes) return result
  // rdap et whois : doublons volumineux de la source « rdap »
  const { last_analysis_results, rdap, whois, ...rest } = attributes
  const verdicts = Object.entries((last_analysis_results ?? {}) as Record<string, EngineVerdict>)
  const flagged_by = verdicts
    .filter(([, verdict]) => verdict.category === "malicious" || verdict.category === "suspicious")
    .map(([engine, { category, result }]) => ({ engine, category, result }))
  return { ...result, data: { ...rest, flagged_by } }
})

/** Dans l'ordre du JSON renvoyé. */
export const SOURCES: Record<string, Source> = {
  // Localisation et réseau
  "ipwho.is": ({ ip }) => fetchSource(`https://ipwho.is/${ip}`),
  "ipapi.co": ({ ip }) => fetchSource(`https://ipapi.co/${ip}/json/`),
  // offre gratuite en HTTP seulement : possible ici, car appelée côté serveur
  "ip-api.com": ({ ip }) => fetchSource(`http://ip-api.com/json/${ip}?fields=66846719`),
  "ipinfo.io": ({ ip, env }) => {
    const token = env("IPINFO_TOKEN")
    return fetchSource(`https://ipinfo.io/${ip}/json`, { headers: token ? { Authorization: `Bearer ${token}` } : {} })
  },

  // Registres et DNS
  rdap: ({ ip }) => fetchSource(`https://rdap.org/ip/${ip}`),
  reverse_dns: reverseDns,
  ripestat_prefix: ({ ip }) => ripeStat("prefix-overview", ip),
  ripestat_abuse: ({ ip }) => ripeStat("abuse-contact-finder", ip),
  ripestat_rir: ({ ip }) => ripeStat("rir-stats-country", ip),

  // Exposition et réputation
  shodan_internetdb: ({ ip }) => fetchSource(`https://internetdb.shodan.io/${ip}`, { notFoundIsOk: true }),
  tor_exit: torExit,
  dnsbl,
  greynoise: ({ ip, env }) => {
    const key = env("GREYNOISE_KEY")
    return fetchSource(`https://api.greynoise.io/v3/community/${ip}`, { headers: key ? { key } : {}, notFoundIsOk: true })
  },
  abuseipdb: withKey("ABUSEIPDB_KEY", (key, { ip }) =>
    fetchSource(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`, { headers: { Key: key } })),
  "proxycheck.io": ({ ip, env }) =>
    fetchSource(`https://proxycheck.io/v2/${ip}?vpn=3&asn=1&risk=2&port=1&seen=1${optionalParam("key", env("PROXYCHECK_KEY"))}`),
  ipqualityscore: withKey("IPQS_KEY", (key, { ip }) =>
    fetchSource(`https://ipqualityscore.com/api/json/ip/${key}/${encodeURIComponent(ip)}?strictness=1&allow_public_access_points=true`)),
  virustotal: virusTotal,
}
