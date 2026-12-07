/* Page Sources : chaque appel effectué, et son statut lors de la dernière analyse de l'onglet. */
import { $, html } from './dom.js'
import { outcomeLabel, outcomeOf, outcomeTotals } from './outcomes.js'
import { GROUPS, SOURCES } from './sources-data.js'
import { loadLastRun } from './storage.js'

const OUTCOME_BADGES = { ok: 'j6n-badge j6n-badge--success', failed: 'j6n-badge j6n-badge--danger', skipped: 'j6n-badge' }

const lastRun = loadLastRun()

const anchorOf = name => `src-${name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`

/** Appel affiché avec ses {variables} mises en évidence. */
const callTemplate = call => html`<code class="call">${call.split(/(\{[^}]+\})/).map(part =>
  part.startsWith('{') ? html`<span class="call__variable">${part}</span>` : part)}</code>`

function sourceCard(source) {
  const result = lastRun?.sources?.[source.name]
  return html`
    <article class="card j6n-card source-card" id="${anchorOf(source.name)}">
      <h3>
        <span class="source-card__name">${source.name}</span>
        ${source.modes.map(mode => html`<span class="${mode === 'proxy' ? 'j6n-badge j6n-badge--pine' : 'j6n-badge'}">${mode}</span>`)}
        ${result && html`<span class="${OUTCOME_BADGES[outcomeOf(result)]}">${outcomeLabel(result)}</span>`}
      </h3>
      <dl>
        <dt>${source.calls.length > 1 ? 'Appels' : 'Appel'}</dt>
        <dd class="source-card__calls">${source.calls.map(callTemplate)}</dd>
        <dt>Récupère</dt>
        <dd>${source.gets}</dd>
        <dt>Clé</dt>
        <dd>${source.key || 'aucune'}</dd>
        <dt>Quota</dt>
        <dd>${source.quota}</dd>
        ${source.note && html`<dt>À noter</dt><dd>${source.note}</dd>`}
        <dt>Doc</dt>
        <dd><a href="${source.doc}" target="_blank" rel="noopener noreferrer">documentation</a></dd>
      </dl>
    </article>`
}

function renderGroups() {
  const groups = GROUPS.map(([id, label]) => ({ id, label, sources: SOURCES.filter(source => source.group === id) }))
  $('#group-nav').innerHTML = html`${groups.map(({ id, label, sources }) =>
    html`<a class="j6n-btn j6n-btn--secondary j6n-btn--sm" href="#g-${id}">${label} (${sources.length})</a>`)}`
  $('#source-groups').innerHTML = html`${groups.map(({ id, label, sources }) => html`
    <section class="source-group" id="g-${id}">
      <h2>${label}</h2>
      <div class="source-group__grid">${sources.map(sourceCard)}</div>
    </section>`)}`
}

function renderLastRun(run) {
  if (!run?.ip) return
  const date = new Date(run.at)
  const details = [
    Number.isNaN(date.getTime()) ? '' : date.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }),
    `mode ${run.mode === 'proxy' ? 'proxy' : 'navigateur'}${run.cache ? ' (depuis le cache)' : ''}`,
    outcomeTotals(Object.values(run.sources || {}), ', '),
  ].filter(Boolean)
  const box = $('#last-run')
  box.innerHTML = html`
    <h2>Ta dernière analyse</h2>
    <p><code class="call">${run.ip}</code> · ${details.join(' · ')}</p>
    <p class="muted">Le résultat de chaque appel est indiqué sur sa fiche ci-dessous.</p>`
  box.hidden = false
}

renderLastRun(lastRun)
renderGroups()
