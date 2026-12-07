/* Appels faits directement par le navigateur : les sources du mode navigateur (quand le proxy
   /api/ip est absent), la résolution d'un domaine et le bouton « Mon IP ».
   Seulement des services gratuits, sans clé et ouverts en CORS ; chaque hôte est autorisé
   par la CSP (connect-src dans vercel.json). */

const TIMEOUT_MS = 9_000
const DNSBL_ZONES = ['bl.spamcop.net', 'dnsbl-1.uceprotect.net', 'psbl.surriel.com']
const DNS_TYPES = { A: 1, AAAA: 28, PTR: 12 }

/** Interroge une source ; même format de résultat que le proxy, sans jamais lever d'exception. */
async function fetchSource(url, { notFoundIsOk = false } = {}) {
  const startedAt = performance.now()
  const elapsed = () => Math.round(performance.now() - startedAt)
  try {
    const response = await fetch(url, {
      headers: { Accept: 'application/json, application/rdap+json' },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    const body = await response.text()
    return {
      ok: response.ok || (notFoundIsOk && response.status === 404),
      http_status: response.status,
      ms: elapsed(),
      data: parseJsonOrText(body),
    }
  } catch (error) {
    return { ok: false, ms: elapsed(), error: error.name === 'TimeoutError' ? 'timeout' : 'erreur réseau (CORS ou bloqueur ?)' }
  }
}

function parseJsonOrText(body) {
  try {
    return JSON.parse(body)
  } catch {
    return body
  }
}

const ripeStat = (endpoint, ip) =>
  fetchSource(`https://stat.ripe.net/data/${endpoint}/data.json?resource=${ip}&sourceapp=ip-check`)

const dnsOverHttps = (name, type) =>
  fetchSource(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`)

const answersOf = (result, type) => {
  const answers = Array.isArray(result.data?.Answer) ? result.data.Answer : []
  return type ? answers.filter(answer => answer.type === DNS_TYPES[type]) : answers
}

async function reverseDns({ reversePointer }) {
  const result = await dnsOverHttps(reversePointer, 'PTR')
  if (!result.ok) return result
  const names = answersOf(result, 'PTR').map(answer => String(answer.data).replace(/\.$/, ''))
  return { ok: true, ms: result.ms, data: { ptr: names } }
}

async function dnsbl({ ip, version }) {
  if (version !== 4) return { ok: true, skipped: 'IPv4 uniquement' }
  const startedAt = performance.now()
  const reversed = ip.split('.').reverse().join('.')
  const data = await Promise.all(DNSBL_ZONES.map(async list => {
    const result = await dnsOverHttps(`${reversed}.${list}`, 'A')
    const answers = answersOf(result)
    return { list, listed: answers.length > 0, answer: answers.map(answer => answer.data), error: result.error }
  }))
  return { ok: true, ms: Math.round(performance.now() - startedAt), data }
}

/** Sources du mode navigateur : mêmes noms et même format que celles du proxy (src/sources.ts). */
export const BROWSER_SOURCES = {
  'ipwho.is': ({ ip }) => fetchSource(`https://ipwho.is/${ip}`),
  'ipapi.co': ({ ip }) => fetchSource(`https://ipapi.co/${ip}/json/`),
  'ipinfo.io': ({ ip }) => fetchSource(`https://ipinfo.io/${ip}/json`),
  rdap: ({ ip }) => fetchSource(`https://rdap.org/ip/${ip}`),
  reverse_dns: reverseDns,
  shodan_internetdb: ({ ip }) => fetchSource(`https://internetdb.shodan.io/${ip}`, { notFoundIsOk: true }),
  ripestat_prefix: ({ ip }) => ripeStat('prefix-overview', ip),
  ripestat_abuse: ({ ip }) => ripeStat('abuse-contact-finder', ip),
  ripestat_rir: ({ ip }) => ripeStat('rir-stats-country', ip),
  dnsbl,
}

/** Adresses IPv4 et IPv6 d'un nom de domaine. */
export async function resolveDomain(domain) {
  const [A, AAAA] = await Promise.all(['A', 'AAAA'].map(async type => {
    const result = await dnsOverHttps(domain, type)
    return answersOf(result, type).map(answer => answer.data)
  }))
  return { A, AAAA }
}

/** Adresse publique du visiteur, ou null. */
export async function fetchOwnIp() {
  const result = await fetchSource('https://api64.ipify.org?format=json')
  return result.ok && typeof result.data?.ip === 'string' ? result.data.ip : null
}
