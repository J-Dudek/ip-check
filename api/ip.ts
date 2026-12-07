/* Fonction Vercel GET /api/ip (runtime Node.js) : branche le cœur du proxy sur la plateforme.
   - les fichiers de public/ sont servis par le CDN, avec les en-têtes de vercel.json ;
   - cache dans le Runtime Cache Vercel (désactivable avec IP_CHECK_RUNTIME_CACHE=off) ;
   - limite de débit en mémoire, par instance : approximative, mais sans dépendance. */
import { getCache, ipAddress, waitUntil } from "@vercel/functions"
import { handleLookup, NO_CACHE, tooManyRequests, ttlSeconds, type Store } from "../src/core.ts"

// process.env sans dépendre des types Node, que le compilateur de Vercel ne résout pas toujours
const ENV: Record<string, string | undefined> =
  (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {}

const RATE_LIMIT = 30
const RATE_WINDOW_MS = 60_000
const MAX_TRACKED_CLIENTS = 10_000
const requestsByClient = new Map<string, { count: number; resetAt: number }>()

function isWithinRateLimit(client: string, now = Date.now()): boolean {
  if (requestsByClient.size > MAX_TRACKED_CLIENTS) forgetExpiredWindows(now)
  const entry = requestsByClient.get(client)
  if (!entry || entry.resetAt <= now) {
    requestsByClient.set(client, { count: 1, resetAt: now + RATE_WINDOW_MS })
    return true
  }
  entry.count++
  return entry.count <= RATE_LIMIT
}

function forgetExpiredWindows(now: number) {
  for (const [client, entry] of requestsByClient) if (entry.resetAt <= now) requestsByClient.delete(client)
}

type CacheEntry = { data: unknown; created: number }
const isCacheEntry = (value: unknown): value is CacheEntry => typeof value === "object" && value !== null && "data" in value

function runtimeCache(): Store {
  if (ENV.IP_CHECK_RUNTIME_CACHE === "off") return NO_CACHE
  // sur l'offre Hobby, le cache est partagé entre projets : clés préfixées par le namespace
  const cache = getCache({ namespace: "ip-check" })
  return {
    async get(key) {
      try {
        const entry = await cache.get(key)
        return isCacheEntry(entry) ? entry : null
      } catch {
        return null // cache indisponible : l'analyse continue sans
      }
    },
    async set(key, data, ttlMs) {
      try {
        await cache.set(key, { data, created: Date.now() }, { ttl: ttlSeconds(ttlMs), name: "ip-check" })
      } catch {
        // écriture du cache facultative
      }
    },
  }
}

export default {
  async fetch(request: Request): Promise<Response> {
    if (!isWithinRateLimit(ipAddress(request) || "inconnu")) return tooManyRequests()
    return handleLookup(request, {
      env: name => ENV[name],
      store: runtimeCache(),
      waitUntil,
      region: ENV.VERCEL_REGION ? `vercel-${ENV.VERCEL_REGION}` : "vercel",
    })
  },
}
