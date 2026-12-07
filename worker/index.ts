import { handleLookup, json, type Store } from "../src/core.ts"

/* Adaptateur Cloudflare Workers.
   - les fichiers de public/ sont servis directement (gratuit et illimité), en-têtes via public/_headers ;
   - seul /api/* exécute ce script (assets.run_worker_first dans wrangler.jsonc) ;
   - cache dans Workers KV (binding CACHE), limite de débit via le binding RATE_LIMITER. */

// types minimaux des bindings utilisés (évite une dépendance de types)
interface KV {
  getWithMetadata<M>(key: string, type: "json"): Promise<{ value: unknown; metadata: M | null }>
  put(key: string, value: string, opts?: { expirationTtl?: number; metadata?: unknown }): Promise<void>
}
interface RateLimiter { limit(o: { key: string }): Promise<{ success: boolean }> }
interface Env {
  ASSETS: { fetch(req: Request): Promise<Response> }
  CACHE?: KV
  RATE_LIMITER?: RateLimiter
  [secret: string]: unknown
}
interface ExecCtx { waitUntil(p: Promise<unknown>): void }

function kvStore(kv?: KV): Store {
  if (!kv) return { get: async () => null, set: async () => {} } // sans KV : pas de cache, tout fonctionne quand même
  return {
    async get(key) {
      const r = await kv.getWithMetadata<{ created: number }>(key, "json")
      return r.value == null ? null : { data: r.value, created: Number(r.metadata?.created) || Date.now() }
    },
    async set(key, data, ttlMs) {
      // KV expire lui-même l'entrée (60 s minimum)
      await kv.put(key, JSON.stringify(data), { expirationTtl: Math.max(60, Math.round(ttlMs / 1000)), metadata: { created: Date.now() } })
    },
  }
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecCtx): Promise<Response> {
    const { pathname } = new URL(req.url)
    if (pathname !== "/api/ip") {
      if (pathname.startsWith("/api/")) return json({ error: "Introuvable" }, 404)
      return env.ASSETS.fetch(req)
    }
    if (env.RATE_LIMITER) {
      const who = req.headers.get("cf-connecting-ip") || "inconnu"
      const { success } = await env.RATE_LIMITER.limit({ key: who })
      if (!success) return json({ error: "Trop de requêtes, réessaie dans une minute" }, 429, { "Retry-After": "60" })
    }
    const colo = (req as Request & { cf?: { colo?: string } }).cf?.colo
    return handleLookup(req, {
      env: k => (typeof env[k] === "string" ? (env[k] as string) : undefined),
      store: kvStore(env.CACHE),
      waitUntil: p => ctx.waitUntil(p),
      region: colo ? `cloudflare-${colo}` : "cloudflare",
    })
  },
}
