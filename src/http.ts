import type { SourceResult } from "./types.ts"

const TIMEOUT_MS = 8_000
const MAX_BODY_CHARS = 2_000_000
const USER_AGENT = "ip-check/1.0"

export interface FetchOptions {
  headers?: Record<string, string>
  /** Pour Shodan et GreyNoise, un 404 signifie « rien à signaler », pas une panne. */
  notFoundIsOk?: boolean
}

/** Interroge une source et renvoie sa réponse (JSON si possible, sinon texte), sans jamais lever d'exception. */
export async function fetchSource(url: string, { headers = {}, notFoundIsOk = false }: FetchOptions = {}): Promise<SourceResult> {
  const startedAt = Date.now()
  try {
    const response = await fetch(url, {
      headers: { "User-Agent": USER_AGENT, Accept: "application/json, application/rdap+json", ...headers },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    const body = (await response.text()).slice(0, MAX_BODY_CHARS)
    return {
      ok: response.ok || (notFoundIsOk && response.status === 404),
      http_status: response.status,
      ms: Date.now() - startedAt,
      data: parseJsonOrText(body),
    }
  } catch (error) {
    return { ok: false, ms: Date.now() - startedAt, error: describeFailure(error) }
  }
}

function parseJsonOrText(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch {
    return body
  }
}

/** Message générique : jamais celui de l'erreur, qui peut contenir l'URL et donc une clé d'API. */
function describeFailure(error: unknown): string {
  const { name, cause } = error as Error & { cause?: { code?: string } }
  if (name === "TimeoutError") return "timeout"
  return cause?.code || "échec de la requête"
}

/** Réponse JSON de l'API, jamais mise en cache par le navigateur. */
export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers },
  })
}
