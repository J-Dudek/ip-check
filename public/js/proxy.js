/* Appel du proxy /api/ip, qui interroge toutes les sources côté serveur. */

const TIMEOUT_MS = 30_000

/**
 * @returns {Promise<{ status: 'ok', data: object } | { status: 'unauthorized' } | { status: 'unavailable', reason: string }>}
 */
export async function queryProxy(ip, { token = '', bypassCache = false } = {}) {
  const params = new URLSearchParams({ ip })
  if (bypassCache) params.set('nocache', '1')
  try {
    const response = await fetch(`/api/ip?${params}`, {
      headers: token ? { 'x-access-token': token } : {},
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    // page hébergée seule : la route n'existe pas et renvoie autre chose que du JSON
    if (!(response.headers.get('content-type') || '').includes('json')) return unavailable(`proxy absent (HTTP ${response.status})`)
    const data = await response.json()
    if (response.status === 401) return { status: 'unauthorized' }
    if (response.status === 429) return unavailable('limite de requêtes du proxy atteinte')
    if (!response.ok || !data.sources) return unavailable(data.error || `HTTP ${response.status}`)
    return { status: 'ok', data }
  } catch (error) {
    return unavailable(error.name === 'TimeoutError' ? 'proxy trop lent' : 'proxy injoignable')
  }
}

const unavailable = reason => ({ status: 'unavailable', reason })
