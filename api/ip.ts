import { getCache, ipAddress, waitUntil } from "@vercel/functions"
import { handleLookup, json, type Store } from "../src/core.ts"

/* Adaptateur Vercel Functions (runtime Node.js).
   - les fichiers de public/ sont servis par le CDN Vercel, en-têtes dans vercel.json ;
   - cache dans le Runtime Cache Vercel (désactivable avec IP_CHECK_RUNTIME_CACHE=off) ;
   - limite de débit en mémoire, par instance : approximative, mais sans dépendance. */

// process.env sans dépendre des types Node (le compilateur de Vercel ne les résout pas toujours)
const ENV: Record<string, string | undefined> = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {}

const LIMIT = 30, WINDOW_MS = 60_000
const hits = new Map<string, { n: number; reset: number }>()
function allowed(who: string, now = Date.now()): boolean {
  if (hits.size > 10_000) for (const [k, v] of hits) if (v.reset <= now) hits.delete(k) // évite de grossir sans fin
  const e = hits.get(who)
  if (!e || e.reset <= now) { hits.set(who, { n: 1, reset: now + WINDOW_MS }); return true }
  return ++e.n <= LIMIT
}

function runtimeCache(): Store {
  if (ENV.IP_CHECK_RUNTIME_CACHE === "off") return { get: async () => null, set: async () => {} }
  const cache = getCache({ namespace: "ip-check" }) // sur Hobby, cache partagé entre projets : clés préfixées
  return {
    async get(key) {
      try {
        const v = (await cache.get(key)) as { data: unknown; created: number } | null
        return v && typeof v === "object" && "data" in v ? v : null
      } catch { return null } // cache indisponible : on continue sans
    },
    async set(key, data, ttlMs) {
      try { await cache.set(key, { data, created: Date.now() }, { ttl: Math.max(60, Math.round(ttlMs / 1000)), name: "ip-check" }) }
      catch { /* écriture du cache facultative */ }
    },
  }
}

export default {
  async fetch(request: Request): Promise<Response> {
    if (!allowed(ipAddress(request) || "inconnu"))
      return json({ error: "Trop de requêtes, réessaie dans une minute" }, 429, { "Retry-After": "60" })
    return handleLookup(request, {
      env: k => ENV[k],
      store: runtimeCache(),
      waitUntil,
      region: ENV.VERCEL_REGION ? `vercel-${ENV.VERCEL_REGION}` : "vercel",
    })
  },
}
