/* Liste des sources de la fiche, avec le statut de chaque appel au fil des réponses. */
import { $, html } from './dom.js'
import { outcomeLabel, outcomeOf, outcomeTotals } from './outcomes.js'
import { SOURCE_LABELS } from './sources-data.js'

export function listSources(names) {
  $('#source-count').textContent = ''
  $('#source-list').innerHTML = html`${names.map(name => html`
    <li data-source="${name}">
      <span>${name} <span class="muted">· ${SOURCE_LABELS[name] || ''}</span></span>
      <span class="source-status source-status--pending">…</span>
    </li>`)}`
}

export function showSourceResult(name, result) {
  const status = document.querySelector(`[data-source="${CSS.escape(name)}"] .source-status`)
  if (!status) return
  status.className = `source-status source-status--${outcomeOf(result)}`
  status.textContent = outcomeLabel(result)
  status.title = result.skipped || ''
}

export function showSourceTotals(sources) {
  $('#source-count').textContent = outcomeTotals(Object.values(sources))
}

export function clearSources() {
  $('#source-list').innerHTML = ''
  $('#source-count').textContent = ''
}
