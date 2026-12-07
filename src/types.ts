/** Résultat d'une source, tel qu'il figure dans le JSON renvoyé. */
export interface SourceResult {
  ok: boolean
  ms?: number
  http_status?: number
  data?: unknown
  error?: string
  /** Raison pour laquelle la source n'a pas été interrogée (clé absente, IPv6…). */
  skipped?: string
}

/** Stockage clé/valeur avec expiration (Runtime Cache Vercel, mémoire pour les tests). */
export interface Store {
  get(key: string): Promise<{ data: unknown; created: number } | null>
  set(key: string, data: unknown, ttlMs: number): Promise<void>
}

/** Ce que l'hébergeur fournit au cœur du proxy. */
export interface Deps {
  env: (name: string) => string | undefined
  store: Store
  /** Prolonge l'exécution au-delà de la réponse (écriture du cache). */
  waitUntil: (task: Promise<unknown>) => void
  region?: string
}
