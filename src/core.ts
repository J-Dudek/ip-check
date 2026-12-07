/* Cœur du proxy GET /api/ip?ip=8.8.8.8[&nocache=1]
   Valide l'adresse, interroge toutes les sources en parallèle (les clés d'API restent côté serveur)
   et met le résultat en cache. Sans API propre à l'hébergeur : api/ip.ts fournit les Deps. */
import { analyse } from "../public/js/ip-utils.js"
import { jsonResponse } from "./http.ts"
import { SOURCES, type SourceContext } from "./sources.ts"
import type { Deps, SourceResult, Store } from "./types.ts"

export { jsonResponse } from "./http.ts"
export type { Deps, SourceResult, Store } from "./types.ts"

/** À incrémenter quand le format des résultats change : les entrées d'un ancien format sont alors ignorées. */
export const CACHE_VERSION = 2
const DEFAULT_CACHE_TTL_HOURS = 6
const MAX_INPUT_LENGTH = 64
/** En dessous, trop de sources ont échoué pour garder le résultat en cache. */
const MIN_SUCCESSFUL_SOURCES = 5

/** Cache inerte, quand il est désactivé ou indisponible : tout fonctionne, sans cache. */
export const NO_CACHE: Store = { get: async () => null, set: async () => {} }

/** Durée de vie en secondes, 60 au minimum, pour les caches qui expirent eux-mêmes les entrées. */
export const ttlSeconds = (ttlMs: number) => Math.max(60, Math.round(ttlMs / 1000))

export const tooManyRequests = () =>
  jsonResponse({ error: "Trop de requêtes, réessaie dans une minute" }, 429, { "Retry-After": "60" })

export async function handleLookup(request: Request, deps: Deps): Promise<Response> {
  if (request.method !== "GET") return jsonResponse({ error: "Méthode non autorisée" }, 405, { Allow: "GET" })
  const env = (name: string) => deps.env(name) || ""

  if (!(await isAuthorized(request, env("ACCESS_TOKEN"))))
    return jsonResponse({ error: "Jeton d'accès invalide ou manquant" }, 401)

  const params = new URL(request.url).searchParams
  const input = params.get("ip") || ""
  if (input.length > MAX_INPUT_LENGTH) return jsonResponse({ error: "Paramètre ip trop long" }, 400)
  const address = analyse(input.trim().replace(/^\[|\]$/g, ""))
  if (!address) return jsonResponse({ error: "Paramètre ip invalide (IPv4 ou IPv6 attendue)" }, 400)
  // seule la forme canonique est transmise aux sources ; elle sert aussi de clé de cache
  const ip = address.canonical
  if (!address.is_public) return jsonResponse({ ip, public: false, error: "Adresse non routable : aucune source interrogée" }, 422)

  const cacheKey = `v${CACHE_VERSION}/ip/${ip}`
  if (params.get("nocache") !== "1") {
    const hit = await deps.store.get(cacheKey)
    if (hit) return jsonResponse({ ...(hit.data as object), cache: { hit: true, age_s: secondsSince(hit.created) } }, 200, { "X-Cache": "HIT" })
  }

  const startedAt = Date.now()
  const sources = await queryAllSources({ ip, version: address.version, reversePointer: address.reverse_pointer, env, store: deps.store })
  const result = {
    ip,
    version: address.version,
    generated_at: new Date().toISOString(),
    duration_ms: Date.now() - startedAt,
    proxy_region: deps.region,
    sources,
  }
  if (countSuccessful(sources) >= MIN_SUCCESSFUL_SOURCES) {
    const ttlMs = (Number(env("CACHE_TTL_HOURS")) || DEFAULT_CACHE_TTL_HOURS) * 3_600_000
    deps.waitUntil(deps.store.set(cacheKey, result, ttlMs).catch(() => {}))
  }
  return jsonResponse({ ...result, cache: { hit: false } }, 200, { "X-Cache": "MISS" })
}

/** Jeton d'accès optionnel, lu seulement dans l'en-tête : en query string, il finirait dans les logs. */
async function isAuthorized(request: Request, token: string): Promise<boolean> {
  return !token || sameSecret(request.headers.get("x-access-token") || "", token)
}

/** Comparaison à temps constant : empreintes SHA-256 (même longueur) comparées sans arrêt anticipé. */
async function sameSecret(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder()
  const [x, y] = await Promise.all([a, b].map(async text => new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)))))
  let difference = 0
  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i]
  return difference === 0
}

async function queryAllSources(ctx: SourceContext): Promise<Record<string, SourceResult>> {
  const failure: SourceResult = { ok: false, error: "erreur interne" }
  const entries = await Promise.all(Object.entries(SOURCES).map(async ([name, query]) => {
    try {
      return [name, await query(ctx)] as const
    } catch (error) {
      // seulement le type d'erreur : le message peut contenir une URL avec une clé d'API
      console.error(`source ${name} : ${(error as Error).name}`)
      return [name, failure] as const
    }
  }))
  return Object.fromEntries(entries)
}

const countSuccessful = (sources: Record<string, SourceResult>) =>
  Object.values(sources).filter(result => result.ok && !result.skipped).length

const secondsSince = (timestamp: number) => Math.round((Date.now() - timestamp) / 1000)
