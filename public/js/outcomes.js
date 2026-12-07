/* Statut d'un appel de source, présenté de la même façon sur les deux pages. */

/** @returns {'ok' | 'failed' | 'skipped'} */
export const outcomeOf = result => (result.skipped ? 'skipped' : result.ok ? 'ok' : 'failed')

export function outcomeLabel(result) {
  switch (outcomeOf(result)) {
    case 'skipped':
      return 'ignorée'
    case 'ok':
      if (result.http_status === 404) return 'rien de connu'
      return result.ms != null ? `${result.ms} ms` : 'ok'
    default:
      return result.error || `HTTP ${result.http_status}`
  }
}

/** Bilan d'un ensemble d'appels, par exemple « 12 ok · 2 en échec · 3 ignorée(s) ». */
export function outcomeTotals(results, separator = ' · ') {
  const totals = { ok: 0, failed: 0, skipped: 0 }
  for (const result of results) totals[outcomeOf(result)]++
  return [
    `${totals.ok} ok`,
    totals.failed && `${totals.failed} en échec`,
    totals.skipped && `${totals.skipped} ignorée(s)`,
  ].filter(Boolean).join(separator)
}
