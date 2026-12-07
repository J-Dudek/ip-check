import type { Config, Context } from "@netlify/functions"
import { getStore } from "@netlify/blobs"
import { handleLookup, type Store } from "../../src/core.ts"

/* Adaptateur Netlify : cache dans Netlify Blobs, limite de débit native. Toute la logique est dans src/core.ts. */
function blobStore(): Store {
  const s = getStore("ip-check-cache")
  return {
    async get(key) {
      const hit = await s.getWithMetadata(key, { type: "json" })
      if (hit === null || !(Number(hit.metadata.expiration) > Date.now())) return null
      return { data: hit.data, created: Number(hit.metadata.created) }
    },
    async set(key, data, ttlMs) {
      await s.setJSON(key, data, { metadata: { created: Date.now(), expiration: Date.now() + ttlMs } })
    },
  }
}

export default async (req: Request, context: Context) =>
  handleLookup(req, {
    env: k => Netlify.env.get(k),
    store: blobStore(),
    waitUntil: p => context.waitUntil(p),
    region: context.server?.region,
  })

export const config: Config = {
  path: "/api/ip",
  method: "GET",
  rateLimit: { windowLimit: 30, windowSize: 60, aggregateBy: ["ip", "domain"] },
}
